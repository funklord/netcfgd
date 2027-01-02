/*
 * nft.h -- nftables over `NETLINK_NETFILTER`: one table, NAT, and nothing
 * else.
 *
 * **Bytes in, structures out, and no socket anywhere**, which is wire.h's
 * split: everything here builds a transaction into a buffer or reads a dump
 * payload the caller already has.
 *
 * THE WHOLE LICENCE THIS MODULE HAS
 *   Decision 0022: **netcfgd may own exactly one nftables table, named
 *   `netcfgd`, containing NAT and nothing else.** It replaces that table
 *   wholesale on every apply and never writes to or deletes any other. The
 *   reason the rule is stated as an invariant rather than as a default is
 *   container runtimes: Docker, podman and libvirt insert rules into their own
 *   tables as containers come and go, and a netcfgd that touched what it did
 *   not recognise would break every container host intermittently, depending on
 *   what happened to be running when the apply landed.
 *
 *   **NAT, never filtering.** netcfgd translates addresses because address
 *   translation is addressing; it does not filter packets, because filtering is
 *   security policy and netcfgd has no model of risk. The practical test is
 *   whether a rule's content is derivable from the addressing already in the
 *   document: masquerade on the interface marked as the uplink is, and `accept
 *   tcp dport 22` is not and never will be.
 *
 * HOW THAT IS ENFORCED HERE, RATHER THAN PROMISED
 *   Three things, and the third is the one that would survive a mistake in the
 *   first two:
 *
 *     * **No call in this header takes a table or chain name.** There is no
 *       argument a caller could pass to reach another table; `NCFG_NFT_TABLE`
 *       and `NCFG_NFT_CHAIN` are the only two names written, and they are
 *       constants.
 *     * **Every read refuses a payload from another table.** The kernel's dump
 *       filter is asked to return only netcfgd's rules and is not trusted to
 *       have done it -- see `ncfg_nft_rule_uplink`.
 *     * **The assembled transaction is audited as bytes before it is handed
 *       back.** `ncfg_nft_build_replace_nat` builds privately, walks what it
 *       built with `ncfg_nft_writes_only_our_table`, and appends nothing to the
 *       caller's buffer if any message in it names anything else. A rule about
 *       what the code intends is a rule nobody checked; this one is checked
 *       against the artifact.
 *
 *   Reading another table is deliberately *not* refused, and that is not a
 *   hole. 0022 requires netcfgd to detect a second table doing source NAT at
 *   the same hook -- which double-translates -- and report it. Detecting it
 *   means dumping every table and every chain. Reporting is all that ever
 *   happens: deleting somebody's table to resolve a NAT conflict would trade a
 *   working firewall for working NAT, silently, and that is not a trade a
 *   network daemon makes on an operator's behalf.
 *
 * TWO WAYS THIS PROTOCOL DIFFERS FROM RTNETLINK, BOTH SILENT WHEN GOT WRONG
 *   **Integers are big-endian.** rtnetlink attributes carry the host's byte
 *   order and nftables attributes do not. A chain priority sent native-endian
 *   is accepted and the chain sits at 1677721600 instead of 100. wire.h says
 *   there is no `ntohl` anywhere in that file and one would be a bug; here the
 *   opposite holds, and every integer attribute this module writes or reads
 *   goes through a byte-order conversion on purpose.
 *
 *   **Changes are transactional.** A modification is a run of messages between
 *   a batch-begin and a batch-end, applied all or nothing. A `NEWRULE` sent on
 *   its own does not fail -- the kernel ignores it, because it was not inside a
 *   transaction. One failure rolls the whole thing back, so the previous table
 *   survives a bad apply.
 *
 * NO ALLOCATION, SO NO FREE
 *   Every aggregate below is fixed-size and the caller owns it.
 */
#ifndef NCFG_NFT_H
#define NCFG_NFT_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"
#include "ncfg/shared_address.h"

/* The one table netcfgd owns, and the chains in it. Decision 0022 gave it the
 * NAT chain; 0294 added the three filter chains of layer one's firewall. */
#define NCFG_NFT_TABLE "netcfgd"
#define NCFG_NFT_CHAIN "postrouting"
#define NCFG_NFT_CHAIN_INPUT   "input"
#define NCFG_NFT_CHAIN_FORWARD "forward"
#define NCFG_NFT_CHAIN_OUTPUT  "output"
/* Port forwards (0298): a `nat` chain at the prerouting hook, written only
 * when some interface forwards a port. */
#define NCFG_NFT_CHAIN_PREROUTING "prerouting"
/* Flow offload (0319): a flowtable and the `filter` chain at the forward hook
 * that moves an established TCP or UDP flow into it, written only where the
 * document asks. The same word for both, as `flow add @fastpath` reads.
 *
 * **Not `offload`**, which 0319 named them and nft's grammar takes as a
 * keyword: `nft list ruleset` printed `chain offload {`, and a ruleset saved
 * from it would not load back with `nft -f`, which loads all of a file or
 * none of it (10.900). Every name in this table is one nft reads back as a
 * name; `tests/live/firewall.sh` saves and loads the ruleset to hold that. */
#define NCFG_NFT_CHAIN_OFFLOAD "fastpath"
/* Behind the filter chains at the forward hook, netcfgd's and another program's
 * -- firewalld's stand at 10 -- and how many rules it holds. A chain added last at
 * the same priority runs first (project.md 10.1172). */
#define NCFG_NFT_OFFLOAD_PRIORITY 20
#define NCFG_NFT_OFFLOAD_RULES 5u
/* The connections it knows, by `ct id`: ones a rule asks something of at every
 * packet, and ones let through answering and asking. */
#define NCFG_NFT_SET_FLOW_SLOW     "flow-slow"
#define NCFG_NFT_SET_FLOW_REPLY    "flow-reply"
#define NCFG_NFT_SET_FLOW_ORIGINAL "flow-original"
#define NCFG_NFT_FLOWTABLE     "fastpath"
/* MSS clamping (0334): a `filter` chain at the forward hook, priority mangle,
 * holding two rules per interface that clamps. */
#define NCFG_NFT_CHAIN_MSS     "mss"
/* The mangle-priority chains of 0346, and the raw-priority ones a `notrack`
 * rule is written to: netcfgd's table already has a `prerouting` (port
 * forwards) and NAT's `postrouting`, so these carry what they are for. */
#define NCFG_NFT_CHAIN_MANGLE_PRE  "mangle-prerouting"
#define NCFG_NFT_CHAIN_MANGLE_POST "mangle-postrouting"
#define NCFG_NFT_CHAIN_RAW_PRE     "raw-prerouting"
#define NCFG_NFT_CHAIN_RAW_OUTPUT  "raw-output"
/* A chain of the firewall's own (10.1011): the prefix, then its name, so it
 * can be none of the chains above. */
#define NCFG_NFT_CHAIN_USER_PREFIX "chain-"

/* Whether `kernel_chain` is a chain of the firewall's own, and its name in
 * the document where it is: past the prefix, a name a chain can have. */
const char *ncfg_nft_user_chain(const char *kernel_chain);

/* The firewall's kernel chains in the one order the builder writes them and
 * the observer reads them: input, forward, output, then the four above. */
#define NCFG_NFT_FILTER_CHAIN_COUNT 7u
const char *ncfg_nft_filter_chain(size_t index);

/* The kernel chain a rule of the firewall's chain `index` (0 input to 4
 * postrouting, `ncfg_firewall_chain_word`'s order) is written to: its own,
 * or its hook's raw chain where it carries `notrack` (0346). */
const char *ncfg_nft_kernel_chain(size_t index, int notrack);

/* The language's chain, 0 to 4, a kernel chain holds the rules of; and -1
 * for a name that is none of the seven. */
int ncfg_nft_document_chain(const char *kernel_chain);

/*
 * The table miniupnpd adds UPnP and NAT-PMP mappings to (0310): netcfgd's by
 * name and by lifetime, made when the backend starts and deleted when it
 * stops, and NOT replaced on every apply as the table above is -- that would
 * drop every mapping a client holds. Three hooked chains that accept by
 * policy and hold nothing of netcfgd's; miniupnpd is told their names and
 * adds its rules to them directly, which was measured to work.
 */
#define NCFG_NFT_UPNP_TABLE             "netcfgd_upnp"
#define NCFG_NFT_UPNP_CHAIN_FORWARD     "forward"
#define NCFG_NFT_UPNP_CHAIN_PREROUTING  "prerouting"
#define NCFG_NFT_UPNP_CHAIN_POSTROUTING "postrouting"

/* The packet mark's bit netcfgd reserves, `document.h`'s (0338). */
#define NCFG_NFT_MARK_BIT NCFG_FIREWALL_MARK_BIT

/*
 * What a rule's comment can hold: nft refuses a comment over 128 characters,
 * measured (0295), so the name and the digest share that rather than the
 * kernel's 256.
 */
#define NCFG_NFT_COMMENT_MAX 128u
/* The digest's hex characters in a comment: the first 64 bits of SHA-256,
 * which is identity against accidental difference rather than a signature. */
#define NCFG_NFT_DIGEST_HEX 16u

/*
 * `NETLINK_NETFILTER`, the protocol a socket for this module is opened with.
 *
 * Published here because it is the one fact about nftables that lives outside
 * the bytes, and the socket module has to know it. Written out rather than
 * included, so that a caller of this header is not handed the whole netfilter
 * vocabulary along with it; nft.c proves the number against
 * `linux/netlink.h` at compile time.
 */
#define NCFG_NFT_NETLINK_PROTOCOL 12

/*
 * `NFT_NAME_MAXLEN`, the longest a table or chain name can be, and the size of
 * the buffer one is read into. Written out and proved in nft.c, as above.
 */
#define NCFG_NFT_NAME_MAX 256u

/*
 * How long an interface name in a masquerade rule can be.
 *
 * `IFNAMSIZ`, and also `NFT_REG_SIZE` -- the two are the same 16 and the
 * second is why: `meta oifname` loads the name into one register and the
 * comparison is against those 16 bytes, so a longer name has no expressible
 * rule at all rather than a truncated one. nft.c proves this against the
 * kernel's `NFT_REG_SIZE`, which is the half that can be checked without
 * pulling `linux/if.h` into everything that includes this header.
 */
#define NCFG_NFT_IFNAME_MAX 16u

/* An uplink entry: an interface name, `NAME ADDRESS` for source NAT to that
 * address (10.1007), or `NAME ipv4` for IPv4 alone (10.1071) -- the name, a space,
 * and the longest IPv6 text. */
#define NCFG_NFT_UPLINK_MAX (NCFG_NFT_IFNAME_MAX + 1u + 46u)

/* `sizeof(struct nfgenmsg)`: the family, a version byte and a big-endian
 * `res_id`, in front of every nftables message's attributes. */
#define NCFG_NFT_NFGENMSG_LEN 4u

/* A table the kernel currently holds. */
typedef struct {
	/* Address family, as `NFPROTO_*`. Part of a table's identity: `inet
	 * netcfgd` and `ip netcfgd` are two different tables. */
	uint8_t family;
	char    name[NCFG_NFT_NAME_MAX];
} ncfg_nft_table_t;

/* A chain, and enough about it to tell whether it does NAT. */
typedef struct {
	/* Which table it belongs to, and that table's family as `NFPROTO_*`:
	 * iptables-nft makes an `ip filter` and an `ip6 filter`, both `filter`. */
	uint8_t  family;
	char     table[NCFG_NFT_NAME_MAX];
	char     name[NCFG_NFT_NAME_MAX];
	/* Its type where it is a base chain: `filter`, `nat`, `route`. Empty
	 * where it is a regular chain, which has neither a type nor a hook. */
	char     kind[NCFG_NFT_NAME_MAX];
	/* Which hook it registers at, where it is a base chain. */
	uint32_t hook;
	int      has_hook;
	/* A base chain's policy, `NF_ACCEPT` or `NF_DROP` (10.592). */
	uint32_t policy;
	int      has_policy;
} ncfg_nft_chain_t;

/*
 * What one transaction used, so the caller can wait for the right reply.
 *
 * `last_acked` is the last message *inside* the transaction that asked for an
 * acknowledgement, and it is deliberately not the batch-end marker: the kernel
 * acknowledges the contents of a transaction and says nothing about its end,
 * so a reply loop waiting for the end waits for the timeout instead.
 */
typedef struct {
	uint32_t last_acked;
	/* One past the last sequence number the transaction used. */
	uint32_t next_seq;
	/* **Nothing was built and nothing must be sent.** There was no table to
	 * remove and none to create, so the transaction would be a begin and an
	 * end with no contents -- which asks for no acknowledgement, receives no
	 * reply, and leaves a reply loop waiting for a message the kernel was
	 * never going to send. */
	int      empty;
} ncfg_nft_batch_t;

/* ------------------------------------------------------------------------ *
 * Building requests
 * ------------------------------------------------------------------------ */

/* Every table the kernel holds, in every family, and every chain with enough
 * detail to tell what it hooks. Both dumps read outside netcfgd's table on
 * purpose: they are the conflict check of 0022 and they only ever report. */
int ncfg_nft_build_table_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);
int ncfg_nft_build_chain_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/* The rules in netcfgd's own chain, which is the observation half of the
 * reconciliation: what the kernel holds, in the same shape as what the
 * document asks for, so the two can be compared without either side knowing
 * how a rule is encoded. `ENOENT` in the reply means the table does not exist,
 * which is not an error -- no table is no uplinks. */
int ncfg_nft_build_rule_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/*
 * The ruleset's generation, which is how netcfgd tells a torn read from a
 * quiet machine.
 *
 * **nftables has no compare-and-swap.** A transaction is atomic, so what
 * netcfgd *writes* is never half-applied -- but the conflict report in
 * `observe/netfilter.c` is computed from dumps taken one after another, and
 * docker, podman, libvirt and `firewalld` all add and remove tables while
 * netcfgd runs. A table that appears or vanishes between two dumps makes that
 * report wrong in both directions: a conflict named that has gone, or one
 * missed that arrived.
 *
 * The kernel bumps a counter on every committed change and will hand it over,
 * which is the only synchronisation nftables offers. Read it, take the dumps,
 * read it again: equal means the dumps describe one ruleset, and different
 * means they describe two and the observation should be taken again. 0283 and
 * 0284.
 *
 * `NFT_MSG_GETGEN` answers with one message rather than a dump, so the reply
 * carries exactly one payload for `ncfg_nft_gen_read`.
 */
int ncfg_nft_build_gen_request(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/*
 * The kernel's own name for an nftables message type, or NULL where this port
 * has none.
 *
 * It is what makes one errno legible. Three unrelated faults refuse a NAT
 * transaction with `ENOENT` -- no `nat` chain type, no `masq` expression, and
 * a table that vanished between the dump and the send -- and the message the
 * kernel echoes back is the only thing that says which. `socket.c` reaches for
 * this when `ncfg_netlink_kind_text` has no name, and nft.c says why no
 * protocol is passed and which single message type is ambiguous.
 */
const char *ncfg_nft_message_text(uint16_t kind);

/* Whether a datagram of nftables' group says that a table, a chain or a rule
 * came or went -- and not only a set's elements, which change as a firewall
 * works (10.1059). One that does not parse does. */
int ncfg_nft_event_is_rules(const void *bytes, size_t length);

/*
 * The generation out of that answer.
 *
 * 1 with `out` set. 0 for a payload that is not one, which includes the reply
 * from a kernel that answered something else -- the attribute is required and
 * its absence is a message netcfgd did not ask for rather than a generation of
 * zero, because zero is a value a counter can hold.
 */
int ncfg_nft_gen_read(const void *payload, size_t length, uint32_t *out, char *err,
    size_t err_size);

/*
 * Replace netcfgd's table with one masquerading each named interface.
 *
 * The whole table goes and comes back inside one transaction, so there is no
 * moment where a packet could be translated by half a configuration. An empty
 * `uplinks` removes the table and puts nothing back, which is how a document
 * that stops asking for NAT is honoured -- and rules an operator added by hand
 * inside netcfgd's table go with it, exactly as an address netcfgd owns is
 * removed when the document stops asking for it. That is what owning a table
 * means, and it is ordinary reconciliation rather than special machinery.
 *
 * `table_exists` says whether `inet netcfgd` is currently there, from a table
 * dump the caller has already read. The delete is conditional on it because
 * deleting a table that is not there is `ENOENT`, and one failure aborts the
 * whole transaction -- so the error would not be "no table", it would be "no
 * NAT".
 *
 * Nothing is appended to `out` unless the finished transaction passes
 * `ncfg_nft_writes_only_our_table`.
 */
/*
 * The UPnP table (0310): deleted where `table_exists`, then -- where
 * `wanted` -- made again with its three empty accepting chains. Audited on
 * its own terms: the one table, the three chains, and no rule, since every
 * rule in it is miniupnpd's. Marked empty where there is nothing to delete
 * and nothing wanted, which asks for no acknowledgement and must not be sent.
 */
int ncfg_nft_build_upnp_table(ncfg_buf_t *out, uint32_t first_seq, int table_exists, int wanted,
    ncfg_nft_batch_t *batch, char *err, size_t err_size);
/* Whether a transaction touches only the UPnP table, and holds no rule. */
int ncfg_nft_writes_only_upnp_table(const void *bytes, size_t length, char *err,
    size_t err_size);

int ncfg_nft_build_replace_nat(ncfg_buf_t *out, uint32_t first_seq, int table_exists,
    const char *const *uplinks, size_t uplink_count, ncfg_nft_batch_t *batch,
    char *err, size_t err_size);

/*
 * The same transaction, carrying layer one's firewall as well (0294, 10.592).
 *
 * **One transaction for the whole table**, because the NAT chain and the
 * three filter chains share it and the table is replaced wholesale: a NAT
 * replacement that did not carry the firewall would delete it, and the
 * reverse. `firewall` NULL is a document with no `firewall` block, which is
 * the NAT-only transaction above, byte for byte.
 *
 * Each filter chain is a base chain at `filter` priority 0 on its hook, with
 * the document's policy. Each rule is the expressions nftables itself would
 * write for it, then the verdict, and carries its identity in nft's comment
 * TLV (0295 B): `name=NAME sha256=DIGEST`, the digest over
 * `ncfg_nft_firewall_rule_text`.
 *
 * **A rule with several values is several kernel rules**, one per
 * combination, each carrying the written rule's comment -- so a decoder groups
 * them by name. A combination of an IPv4 source and an IPv6 destination
 * matches no packet and is not written.
 *
 * **Refused before a byte is written**, rather than half-built: a rule whose
 * name and digest do not fit a comment, a rule no combination of which any
 * packet could match, and one that would become more kernel rules than the
 * bound in nft.c allows.
 */
int ncfg_nft_build_replace(ncfg_buf_t *out, uint32_t first_seq, int table_exists,
    const char *const *uplinks, size_t uplink_count, const ncfg_firewall_t *firewall,
    ncfg_nft_batch_t *batch, char *err, size_t err_size);

/*
 * The whole table with port forwards as well: `ncfg_nft_build_replace` with
 * a `prerouting` nat chain carrying one rule per forward, written only where
 * `forward_count` is not 0. Each rule is the expressions nft 1.1.3 writes for
 * `iifname "IF" tcp dport P dnat ip to A:Q`, measured, and carries 0295's
 * comment with `name=IF/NAME`. Refused before a byte is written where a
 * forward's interface, address or name cannot be expressed.
 */
/*
 * Flow offload's objects, appended to a transaction that has already created
 * netcfgd's table and the sets of connections (0319, project.md 10.1172): the
 * flowtable `fastpath` at the ingress hook, priority `filter`, over `devices`, with
 * `flags offload` where `hardware`; the chain `fastpath` at the forward hook, behind
 * the filter chains, policy accept; and its rules, which move a connection once the
 * firewall has let a packet each way through and no rule asks of each one. `seq` and
 * `last_acked` advance as `ncfg_nft_build_replace_all` advances them.
 * Refused before a byte is written where there is no device or a name cannot
 * be an interface's.
 */
int ncfg_nft_put_offload(ncfg_buf_t *transaction, uint32_t *seq, uint32_t *last_acked,
    int hardware, const char *const *devices, size_t device_count, char *err,
    size_t err_size);

/* How many devices a flowtable read back may name; more is refused. */
#define NCFG_NFT_FLOWTABLE_DEVICES_MAX 64u

/* A flowtable as the kernel reports one (0319). */
typedef struct {
	char   table[NCFG_NFT_NAME_MAX];
	char   name[NCFG_NFT_NAME_MAX];
	int    hardware;
	char   devices[NCFG_NFT_FLOWTABLE_DEVICES_MAX][NCFG_NFT_IFNAME_MAX];
	size_t device_count;
} ncfg_nft_flowtable_t;

/* A dump of netcfgd's table's flowtables, filtered by the table; the reader
 * checks each reply's table again rather than trusting the filter. */
int ncfg_nft_build_flowtable_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/* One `NFT_MSG_NEWFLOWTABLE` reply. Refused where a name or a device is
 * malformed, or there are more devices than the bound above. */
int ncfg_nft_flowtable_read(const void *payload, size_t length, ncfg_nft_flowtable_t *out,
    char *err, size_t err_size);

/* Whether a rule reply is one of 0319's: in netcfgd's table, in its `fastpath`
 * chain, moving flows with `flow_offload` or asking which connection this is. */
int ncfg_nft_rule_is_offload(const void *payload, size_t length);

/* Flow offload as a replacement writes it (0319); NULL where there is none. */
typedef struct {
	int                hardware;
	const char *const *devices;
	size_t             device_count;
} ncfg_nft_offload_t;

/*
 * One member of a slot (0340): an address of one family, and what is left of
 * its lifetime in milliseconds -- 0 for none, a member that stays until it is
 * removed.
 */
typedef struct {
	char     slot[NCFG_FIREWALL_SLOT_NAME_MAX + 1u];
	int      ipv6;
	uint8_t  address[16];
	uint64_t remaining_ms;
} ncfg_nft_slot_member_t;

/* `clamp` names the interfaces whose forwarded TCP connections have their
 * MSS clamped to the route's (0334), sorted; NULL and 0 for none. */
int ncfg_nft_build_replace_all(ncfg_buf_t *out, uint32_t first_seq, int table_exists,
    const char *const *uplinks, size_t uplink_count, const ncfg_firewall_t *firewall,
    const ncfg_forward_rule_t *forwards, size_t forward_count,
    const ncfg_nft_offload_t *offload, const char *const *clamp, size_t clamp_count,
    ncfg_nft_batch_t *batch, char *err, size_t err_size);

/* The same, carrying a slot's members into its new sets (0340): each member
 * whose slot the firewall still declares is written with what is left of its
 * lifetime, in the transaction that replaces the table, so a slot keeps its
 * membership across an apply. */
int ncfg_nft_build_replace_carrying(ncfg_buf_t *out, uint32_t first_seq, int table_exists,
    const char *const *uplinks, size_t uplink_count, const ncfg_firewall_t *firewall,
    const ncfg_forward_rule_t *forwards, size_t forward_count,
    const ncfg_nft_offload_t *offload, const char *const *clamp, size_t clamp_count,
    const ncfg_nft_slot_member_t *members, size_t member_count, ncfg_nft_batch_t *batch,
    char *err, size_t err_size);

/* The set a slot's members of one family are in (0340): `slot-NAME-4` or
 * `slot-NAME-6`. */
void ncfg_nft_slot_set_name(const char *slot, int ipv6, char *out, size_t out_size);

/* ------------------------------------------------------------------------
 * A host list's files, as two kernel sets (10.1017)
 * ------------------------------------------------------------------------ */

/* The sets' names, `hosts-NAME-4` and `hosts-NAME-6`. */
#define NCFG_NFT_LIST_SET_PREFIX "hosts-"

/* The most a list file may be, and the most ranges a list holds after
 * merging: block lists' bounds (0305), which nftables measured well inside. */
#define NCFG_NFT_LIST_FILE_MAX (64u * 1024u * 1024u)
#define NCFG_NFT_LIST_RANGES_MAX (1u << 20)

/* Elements in one NEWSETELEM message: an attribute's length is 16 bits, and
 * an IPv6 element with its flags is 36 bytes. */
#define NCFG_NFT_LIST_ELEMENTS_PER_MESSAGE 1024u

/* libnftnl's NFTNL_UDATA_SET_COMMENT, the comment `nft list set` prints. */
#define NCFG_NFT_UDATA_SET_COMMENT 7u

/* One range of addresses, both ends included, in network order. */
typedef struct {
	uint8_t from[16];
	uint8_t to[16];
} ncfg_nft_list_range_t;

/* A host list as read: [0] IPv4 and [1] IPv6, each sorted and merged. */
typedef struct {
	ncfg_nft_list_range_t *ranges[2];
	size_t                 range_count[2];
	size_t                 range_room[2];
	/* SHA-256 of the ranges, which the set carries as `sha256=DIGEST`. */
	char                   digest[65];
	/* Lines that were not an entry, files left out, and the first file left
	 * out with why, "" where none was. Cut at NCFG_NFT_LIST_RANGES_MAX sets
	 * `over`. */
	size_t                 skipped;
	size_t                 left_out;
	int                    over;
	char                   problem[512];
} ncfg_nft_list_t;

void ncfg_nft_list_set_name(const char *list, int ipv6, char *out, size_t out_size);

/* `list`'s own addresses and its files read, merged and digested: 1, or 0
 * for out of memory. A file that cannot be used is left out and said in
 * `problem`; that is not a failure. */
int ncfg_nft_list_load(const ncfg_host_list_t *list, ncfg_nft_list_t *out, char *err,
    size_t err_size);

/* A binary list file's first bytes (10.1018); nft_list.c has the records. */
#define NCFG_NFT_LIST_MAGIC "NCFGLIST\x01"
#define NCFG_NFT_LIST_MAGIC_SIZE 9u

/* A loaded list as a binary list file: the magic, then each merged range as
 * a network record where it is one and a range record where not. */
int ncfg_nft_list_pack(const ncfg_nft_list_t *loaded, ncfg_buf_t *out);

/* One entry as a list file writes it: 1 taken, -1 not an entry, 0 memory. */
int ncfg_nft_list_entry(ncfg_nft_list_t *out, const char *text);

void ncfg_nft_list_free(ncfg_nft_list_t *list);

/* What `list` would fill its sets with, as the digest its sets carry, without
 * reading a file whose device, inode, size and time are as they were when it
 * was last read: the planner asks every pass. `problem` as the load's; 1, or
 * 0 for out of memory. */
int ncfg_nft_list_digest(const ncfg_host_list_t *list, char *digest, size_t digest_size,
    char *problem, size_t problem_size);

/* A dump of netcfgd's table's sets. */
int ncfg_nft_build_set_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/* One set of the dump: 1 where it is a host list's, its kernel name and the
 * digest its comment carries ("" for none); 0 for any other set. */
int ncfg_nft_list_set_read(const void *payload, size_t length, char *name, size_t name_size,
    char *digest, size_t digest_size);

/* Both sets of a loaded list into a transaction that has made netcfgd's
 * table, before any rule that looks in them. */
int ncfg_nft_put_list(ncfg_buf_t *transaction, uint32_t *seq, uint32_t *last_acked,
    const char *name, const ncfg_nft_list_t *loaded, char *err, size_t err_size);

/* One slot rule read back (0340): the chain, and the slot as its comment
 * carries it, checked against the rule's lookup and verdict. */
typedef struct {
	char                 chain[NCFG_NFT_NAME_MAX];
	char                 name[NCFG_FIREWALL_SLOT_NAME_MAX + 1u];
	int                  ipv6;
	ncfg_firewall_slot_t slot; /* `name` points at the member above */
	uint64_t             packets;
	uint64_t             bytes;
} ncfg_nft_kernel_slot_t;


/* A member as text, "ADDRESS", and back: 1, or 0 for text that is not a
 * single address. `remaining_ms` is left as the caller set it. */
void ncfg_nft_slot_member_text(const ncfg_nft_slot_member_t *member, char *out,
    size_t out_size);
int ncfg_nft_slot_member_parse(const char *slot, const char *address,
    ncfg_nft_slot_member_t *out);

/* A dump of one set's members, for `slot-NAME-4` or `slot-NAME-6`. */
int ncfg_nft_build_slot_dump(ncfg_buf_t *out, uint32_t seq, const char *slot, int ipv6,
    char *err, size_t err_size);

/*
 * The members one reply to that dump carries, appended to `*members` (grown
 * with realloc, `*count` advanced). Only a reply for a slot's set in
 * netcfgd's table is read; anything else is 0 with the reason.
 */
int ncfg_nft_slot_members_read(const void *payload, size_t length,
    ncfg_nft_slot_member_t **members, size_t *count, char *err, size_t err_size);

/*
 * A live write (0340): one member added to (`add` 1) or removed from a
 * slot's set, as one transaction of its own, audited as the replacement is.
 * `seconds` is the member's lifetime, 0 for the slot's own.
 */
int ncfg_nft_build_slot_write(ncfg_buf_t *out, uint32_t first_seq, const char *slot, int add,
    const char *address, uint64_t seconds, ncfg_nft_batch_t *batch, char *err,
    size_t err_size);

/*
 * Flow offload taken down and written again as it was, in one transaction: every
 * connection it had moved goes through the firewall once more (project.md 10.1174).
 * For what changes the firewall's answer and not its table, which a slot's member does.
 */
int ncfg_nft_build_offload_again(ncfg_buf_t *out, uint32_t first_seq,
    const ncfg_nft_offload_t *offload, ncfg_nft_batch_t *batch, char *err, size_t err_size);

/* Whether a rule reply is a slot's, in netcfgd's table and one of its three
 * filter chains, exactly as `ncfg_nft_build_replace_all` writes one. 0 for
 * anything else. */
int ncfg_nft_rule_slot(const void *payload, size_t length, ncfg_nft_kernel_slot_t *out);

/*
 * Whether a rule reply is one of 0334's, in netcfgd's table, in its `mss`
 * chain, exactly as `ncfg_nft_build_replace_all` writes one: the interface
 * into `interface` and which way it matches into `*leaving` (1 for
 * `oifname`, 0 for `iifname`). 0 for anything else.
 */
int ncfg_nft_rule_mss(const void *payload, size_t length, char *interface,
    size_t interface_size, int *leaving);

/* The text a forward's digest is taken over, as `ncfg_nft_firewall_rule_text`
 * is for a firewall rule: every field, one fixed order. */
int ncfg_nft_forward_text(const ncfg_forward_rule_t *forward, ncfg_buf_t *out);

/* One port forward rule read back (0298, 0299): a forward or a reflection out
 * of `prerouting`, or a return path out of `postrouting`. For a return path
 * `port` is the host's, as the planner gives it. */
typedef struct {
	int      kind; /* ncfg_forward_rule_kind_t */
	char     interface[NCFG_NFT_IFNAME_MAX];
	char     name[NCFG_NFT_COMMENT_MAX + 1u];
	char     digest[NCFG_NFT_DIGEST_HEX + 1u];
	int      protocol;
	uint16_t port;
	uint16_t port_last;    /* a range's last port, or 0 (10.1006) */
	char     to[48];       /* an IPv6 host only for a forward (0305) */
	uint16_t to_port;
	char     address[16];  /* reflect */
	char     network[20];  /* hairpin, a CIDR */
	char     via[NCFG_NFT_IFNAME_MAX]; /* hairpin */
	char     from[20];     /* forward and reflect: the source allowed, or empty (0336) */
} ncfg_nft_kernel_forward_t;

/*
 * Read one entry of a rule dump as a port forward rule netcfgd wrote: in
 * netcfgd's `prerouting` chain, or a return path in `postrouting`, with
 * exactly the matches the builder writes for the role its `name=IF/NAME[@ROLE]
 * sha256=...` comment names. Anything else is refused, saying what.
 */
int ncfg_nft_forward_read(const void *payload, size_t length, ncfg_nft_kernel_forward_t *out,
    char *err, size_t err_size);

/*
 * The text a rule's digest is taken over: every field that decides what the
 * rule does, in one fixed order, with the chain it sits in.
 *
 * **netcfgd's own form, never the kernel's**: the bytes a dump returns are
 * normalised by the kernel and differ between kernel versions (0295), so the
 * digest is of what netcfgd meant. Public because the decoder (0295 A)
 * recomputes it from what it read back, and the two must agree.
 */
int ncfg_nft_firewall_rule_text(const char *chain, const ncfg_firewall_rule_t *rule,
    ncfg_buf_t *out);

/*
 * Whether every nftables message in `bytes` that would *change* something
 * names netcfgd's own table and chain.
 *
 * This is decision 0022 written as a check rather than as a comment, and it is
 * public because a test asserts it directly on messages this module would
 * never build -- which is the only way to show that the refusal is real and
 * not just absent input.
 *
 * A message type this module does not write is refused outright, rather than
 * inspected for a table name it might not carry: the set of things netcfgd
 * sends is closed, and a set-element or flowtable message arriving here means
 * something upstream is doing more than NAT.
 */
int ncfg_nft_writes_only_our_table(const void *bytes, size_t length, char *err,
    size_t err_size);

/* Every rule in netcfgd's table, in every chain: what the firewall's reader
 * walks (0295 A). */
int ncfg_nft_build_table_rule_dump(ncfg_buf_t *out, uint32_t seq, char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * Reading replies
 * ------------------------------------------------------------------------ */

/*
 * One kernel rule of the firewall, read back (0295 A, 10.592 slice 2c).
 *
 * Every match single-valued, because that is what one kernel rule holds; a
 * written rule with several values is several of these sharing a name, and
 * putting them back together is the observer's. Addresses are in the form
 * `ncfg_nft_firewall_rule_text` uses -- the network masked, the prefix
 * written only where it is short of the family's length -- so a digest
 * recomputed from this agrees with the one netcfgd wrote.
 */
typedef struct ncfg_nft_kernel_rule {
	char     chain[NCFG_NFT_NAME_MAX];
	char     name[NCFG_NFT_COMMENT_MAX + 1u];
	char     digest[NCFG_NFT_DIGEST_HEX + 1u];
	int      action;   /* ncfg_firewall_action_t */
	/* Where a `jump` or `goto` goes (10.1011): the chain's document name,
	 * "" for any other verdict. */
	char     jump[NCFG_NFT_NAME_MAX];
	/* `fib saddr . iif oif missing` (10.1013). */
	int      spoofed;
	/* `fib daddr type WORD` (10.1062), "" for none. */
	char     to_type[12];
	int      protocol; /* ncfg_firewall_protocol_t */
	uint8_t  protocol_number; /* where `protocol` is NCFG_FIREWALL_PROTO_NUMBER, 10.1004 */
	int      has_port;
	uint16_t port;
	/* A destination port range, "LOW-HIGH", or empty (0331). */
	char     port_range[16];
	/* An ICMP or ICMPv6 type (0333). */
	int      has_icmp_type;
	uint8_t  icmp_type;
	char     from[64]; /* "" where the rule matches no source address */
	char     to[64];
	char     interface[NCFG_NFT_IFNAME_MAX];
	char     out_interface[NCFG_NFT_IFNAME_MAX]; /* forward chain only, 0302 */
	/* Conntrack states as bits: new, established, related, invalid, in the
	 * language's order -- bit 0 is `new`. */
	unsigned states;
	int      translated; /* `ct status dnat`, 0310 */
	/* A log rule, 0330: the rule's matches, a rated `log` and no verdict --
	 * the kernel rule ahead of the verdict's, carrying its name and digest.
	 * `action` means nothing in one. */
	int      log;
	/* `reject with tcp reset`, 0332. */
	int      reset;
	/* An `over` meter's rate as the document keeps it, "COUNT/SECONDSs", or
	 * empty (10.885). */
	char     over[48];
	/* The reserved mark bit (0338): a log's rule that sets it past its
	 * `over` meter, or the verdict's rule after it that matches it in place
	 * of the meter. */
	int      marked;
	/* A `counter` just ahead of the verdict, on every verdict rule netcfgd
	 * writes, and what it has counted since the table was last replaced
	 * (10.901). A log rule carries none. */
	int      counted;
	uint64_t packets;
	uint64_t bytes;
	char     mac[NCFG_STATION_ADDRESS_SIZE];
	/* One UTC piece of a schedule (10.663, `schedule.h`): `meta hour` in an
	 * inclusive range of seconds, and `meta day` where one day is matched. */
	int      has_hours;
	uint32_t hour_from;
	uint32_t hour_to;
	int      has_day;
	uint8_t  day; /* 0 Sunday to 6 Saturday */
	/* What the packet must not be (0345), each list in the order the
	 * builder tests it: the addresses of this kernel rule's family only, and
	 * slots as `@slot:NAME`; ports as "N" or "LOW-HIGH"; protocols as
	 * `ncfg_firewall_protocol_t`. An interface pattern, "eth*", is read back
	 * as written, in these and in `interface` and `out_interface`. */
	char     not_from[NCFG_FIREWALL_NOT_MAX][64];
	size_t   not_from_count;
	char     not_to[NCFG_FIREWALL_NOT_MAX][64];
	size_t   not_to_count;
	char     not_ports[NCFG_FIREWALL_NOT_MAX][16];
	size_t   not_port_count;
	char     not_interfaces[NCFG_FIREWALL_NOT_MAX][NCFG_NFT_IFNAME_MAX];
	size_t   not_interface_count;
	char     not_out_interfaces[NCFG_FIREWALL_NOT_MAX][NCFG_NFT_IFNAME_MAX];
	size_t   not_out_interface_count;
	char     not_mac[NCFG_FIREWALL_NOT_MAX][NCFG_STATION_ADDRESS_SIZE];
	size_t   not_mac_count;
	uint8_t  not_icmp_types[NCFG_FIREWALL_NOT_MAX];
	size_t   not_icmp_type_count;
	/* IANA numbers (10.1004). */
	int      not_protocols[NCFG_FIREWALL_NOT_MAX];
	size_t   not_protocol_count;
	/* The source port, "N" or "LOW-HIGH", or empty; and the ones it must
	 * not be (10.997). */
	char     source_port[16];
	char     not_source_ports[NCFG_FIREWALL_NOT_MAX][16];
	size_t   not_source_port_count;
	/* A reject's answer where not the default, as its word (10.998). */
	char     reject_with[24];
	/* TCP flags (10.999): the bits looked at, and of those the ones set. */
	int      has_tcp_flags;
	uint8_t  tcp_flags_mask;
	uint8_t  tcp_flags_set;
	/* A rate for the whole rule, "COUNT/SECONDSs", or empty; and whether it
	 * matches past the rate rather than within it (10.1000). */
	char     limit[48];
	int      limit_over;
	/* `ct count over N` per source, or 0 (10.1001). */
	uint32_t connections_over;
	/* Who sent it (10.1002): the socket's user and group ids, and the ones
	 * it must not be. */
	int      has_uid;
	uint32_t uid;
	int      has_gid;
	uint32_t gid;
	uint32_t not_uids[NCFG_FIREWALL_NOT_MAX];
	size_t   not_uid_count;
	uint32_t not_gids[NCFG_FIREWALL_NOT_MAX];
	size_t   not_gid_count;
	/* What it matches and sets of marks and DSCP (0346): marks as
	 * `ncfg_firewall_mark_normal` writes them, empty where none. */
	char     mark[32];
	char     ct_mark[32];
	int      has_dscp;
	uint8_t  dscp;
	char     set_mark[32];
	char     set_ct_mark[32];
	int      restore_mark;
	int      save_mark;
	int      has_set_dscp;
	/* `meta priority set` (10.1008): the htb class a packet is queued in,
	 * `0x6e0000 | minor`, or 0 where the rule sets none. */
	uint32_t set_priority;
	uint8_t  set_dscp;
	int      notrack;
} ncfg_nft_kernel_rule_t;

/* A user or group, a name or a number, as this host's id (10.1002): 1, or 0
 * where it has no such account. */
int ncfg_nft_owner_id(const char *text, int group, uint32_t *id);

/* A kernel rule's owner as the observation's text, the id in decimal, ""
 * where none: `which` 0 the user, 1 the group, 2 and 3 excluded users and
 * groups by index. */
void ncfg_nft_owner_texts(const ncfg_nft_kernel_rule_t *rule, int which, size_t at,
    char *out, size_t out_size);

/* A kernel rule's TCP flags as the observation's words, "syn,ack" for the set
 * ones (`clear` 0) or the clear ones (`clear` 1); "" for none (10.999). */
void ncfg_nft_tcp_flags_text(const ncfg_nft_kernel_rule_t *rule, int clear, char *out,
    size_t out_size);

/* "log" for a log rule (0330), else the action's word. */
const char *ncfg_nft_kernel_rule_action_word(const ncfg_nft_kernel_rule_t *rule);

/*
 * Read one entry of a rule dump as a firewall rule netcfgd wrote.
 *
 * **Refused, not guessed at**: a rule from another table, from the NAT chain,
 * with an expression or a comparison netcfgd does not write, or with no
 * `name=... sha256=...` comment. A refusal says which, because a rule inside
 * netcfgd's table that is not as netcfgd writes rules is somebody's hand edit,
 * reported as such and replaced on the next apply.
 */
int ncfg_nft_firewall_rule_read(const void *payload, size_t length,
    ncfg_nft_kernel_rule_t *out, char *err, size_t err_size);

/* A kernel rule's schedule piece as `schedule.h`'s text, `"any 0 21599"` or
 * `"1 28800 32399"`; "" where it has none. */
#define NCFG_NFT_TIME_TEXT 32u
void ncfg_nft_kernel_rule_time(const ncfg_nft_kernel_rule_t *rule, char *out, size_t out_size);

/* The words the observation and `ncfg status` use: `accept`, `drop`,
 * `reject`; `any`, `tcp`, `udp`, `icmp`, `icmpv6`; and the state for one of
 * `ncfg_nft_kernel_rule_t`'s bits, by index. NULL outside each set. */
const char *ncfg_nft_action_word(int action);
const char *ncfg_nft_protocol_word(int protocol);
/* The protocol a number is, by its word where the language has one, and
 * NCFG_FIREWALL_PROTO_NUMBER otherwise; and a kernel rule's protocol as the
 * observation writes it, a word or a decimal number (10.1004). */
int  ncfg_nft_protocol_of_number(uint8_t number);
void ncfg_nft_kernel_protocol_text(const ncfg_nft_kernel_rule_t *rule, char *out,
    size_t out_size);
/* The protocol a word of those names, or -1 (0345). */
int ncfg_nft_protocol_from_word(const char *word);
/* An exclusion of a kernel rule as the observation's text (0345): `which` 0
 * an ICMP type as its number, 1 a protocol as its word. 0 past the list. */
int ncfg_nft_kernel_rule_exclusion_text(const ncfg_nft_kernel_rule_t *rule, int which,
    size_t at, char *out, size_t out_size);
const char *ncfg_nft_state_word(unsigned bit);

/*
 * Whether an installed rule, as observed, is exactly this decoded one.
 *
 * What the planner converges on (10.592): it encodes the document's firewall,
 * decodes its own transaction into the kernel rules it should find, and
 * compares those against the observation in order with this -- every field and
 * the identity -- so a hand edit is a difference even where it kept the
 * comment.
 */
int ncfg_nft_kernel_rule_matches(const ncfg_nft_kernel_rule_t *expected,
    const ncfg_observed_firewall_rule_t *observed);

/*
 * Whether the installed firewall is the document's, exactly (10.592): each
 * policy, no rule the decoder refused, and every kernel rule the document's
 * own transaction decodes to, matched in order. NULL and NULL agree.
 * `refusal` is set, and the answer is 0, where the document's firewall cannot
 * be built at all.
 */
int ncfg_nft_firewall_matches(const ncfg_firewall_t *desired,
    const ncfg_observed_firewall_t *observed, char *refusal, size_t refusal_size);

/*
 * Whether the installed firewall differs from the document's only in the UTC
 * pieces of its schedules (10.663) -- which is the clock's offset having
 * moved, a summer-time change, since the document did not. Asked by taking
 * the document's firewall, giving each scheduled rule the pieces the kernel
 * holds for it, and matching that exactly. 0 where the two already match,
 * and where anything else differs.
 */
int ncfg_nft_firewall_only_schedule_moved(const ncfg_firewall_t *desired,
    const ncfg_observed_firewall_t *observed);

/* One entry of a table dump. */
int ncfg_nft_table_read(const void *payload, size_t length, ncfg_nft_table_t *out,
    char *err, size_t err_size);
/* One entry of a chain dump. */
int ncfg_nft_chain_read(const void *payload, size_t length, ncfg_nft_chain_t *out,
    char *err, size_t err_size);

/* Whether this is the table netcfgd owns -- family and name together, because
 * `ip netcfgd` would be somebody else's table with the same name. */
int ncfg_nft_table_is_ours(const ncfg_nft_table_t *table);

/*
 * Whether this chain translates source addresses on the way out.
 *
 * Two of these on one machine double-NAT, which is the conflict 0022 says to
 * detect and report in the same words and the same places as the
 * NetworkManager contention check.
 */
int ncfg_nft_chain_is_source_nat(const ncfg_nft_chain_t *chain);

/*
 * The interface one rule masquerades, if the rule has the shape
 * `ncfg_nft_build_replace_nat` writes.
 *
 * Reads the three expressions back the way they went out: a `meta` loading
 * `oifname` into a register, a `cmp` testing that register for equality with
 * the name, and a `masq`. All three must be there, and a rule from any other
 * table is refused before its expressions are looked at.
 *
 * Anything else is refused rather than guessed at. A rule with the comparison
 * and no `masq` matches traffic and does nothing to it, and calling that an
 * uplink would report NAT that is not happening; a rule netcfgd did not write
 * is not netcfgd's to describe, and the next apply replaces the table wholesale
 * anyway -- so reporting one as an uplink would produce a plan claiming to
 * remove something it never installed.
 */
int ncfg_nft_rule_uplink(const void *payload, size_t length, char *out, size_t out_size,
    char *err, size_t err_size);

/*
 * What an uplink entry says. An entry is text, one rule each, since it is what the
 * observation, the plan and its inverse hold and compare:
 *
 *     wan0                                masquerade
 *     wan0 ipv4                           masquerade IPv4 alone (10.1071)
 *     wan0 192.0.2.1                      source NAT to an address (10.1007)
 *     map0 192.0.2.18 6/8/52 keep         and to ports 6/8/52 of it (10.1210), the same
 *                                         one for a socket whomever it talks to,
 *     map0 192.0.2.18 6/8/52 turn         and the next one for each connection
 *
 * The three numbers are `offset`, `length` and `set` of `ncfg_shared_address_t`. `keep` is
 * for UDP to ports from 1024 up, and `turn` for all that is left: it asks nothing of a
 * packet, so the other goes before it, which is how they sort.
 */
typedef struct {
	char                  name[NCFG_NFT_IFNAME_MAX];
	uint8_t               address[16];
	size_t                address_length; /* 4 or 16; 0 for a masquerade */
	int                   ipv4_only;
	int                   shared;         /* only to `ports` of the address */
	int                   keep;           /* one port for a socket, to everybody */
	ncfg_shared_address_t ports;          /* its numbers alone */
} ncfg_nft_uplink_t;

/* 0 for an entry that is none of these. */
int ncfg_nft_uplink_split(const char *entry, ncfg_nft_uplink_t *out);

#endif /* NCFG_NFT_H */
