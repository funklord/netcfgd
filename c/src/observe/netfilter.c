/*
 * netfilter.c -- netcfgd's own NAT, and anybody else's, read back from the
 * kernel.
 *
 * WHY THIS IS A ROUND OF ITS OWN
 *   `collect.c` takes seven dumps over one rtnetlink socket. nftables is
 *   `NETLINK_NETFILTER`, which is a different protocol on a different socket
 *   -- so it cannot join that round, and it is not a file either, which is
 *   what keeps it out of `host.c`. It is the third shape the observer has: a
 *   second exchange, asked two questions.
 *
 * WHAT IT ANSWERS, AND WHY BOTH HALVES MATTER
 *   `nat` is what netcfgd's own table currently masquerades, which is the
 *   observation half of the reconciliation: without it the planner compares
 *   the document against an empty list, emits `nftables.replace` on every pass and
 *   never converges -- and its *inverse* is the observed list, so a revert
 *   would put back nothing rather than what was there. `nat_conflicts` is the
 *   other half of decision 0022: a second table doing source NAT at the same
 *   hook double-translates, which breaks return paths in ways that look like
 *   packet loss, and netcfgd reports it rather than touching it.
 *
 * NOTHING HERE FAILS AN OBSERVATION BECAUSE THE KERNEL WOULD NOT ANSWER
 *   A kernel with no `nf_tables`, a container whose netlink is denied, and a
 *   machine where netcfgd has simply never installed a table are all ordinary,
 *   and `observed.h` already says the planner treats them the same: no NAT is
 *   installed. So a dump that cannot be taken leaves both lists empty and says
 *   so in a note. What *is* refused is an answer larger than this will hold --
 *   the ceiling `collect.c` argues for, applied to the one list here that is
 *   input to a planner rather than to a report.
 *
 * WHERE THE NAMES COME FROM
 *   `nft.h` and nowhere else. No call in that header takes a table or a chain
 *   name, every read refuses a payload from another table, and both facts are
 *   what stop this file from being a second opinion about what netcfgd owns.
 */
#include "ncfg/observe.h"

#include "observe_internal.h"

#include "ncfg/log.h"
#include "ncfg/nft.h"
#include "ncfg/sha256.h"
#include "ncfg/wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/netfilter.h>

/*
 * One dump, built by nft.c and performed by the caller's exchange.
 *
 * 0 is a request this port could not build, which is a fault in netcfgd; a
 * kernel that would not answer is 1 with an empty reply, which is not.
 */
static int dump(const ncfg_observe_kernel_t *kernel,
    int (*build)(ncfg_buf_t *, uint32_t, char *, size_t), const char *about,
    ncfg_netlink_reply_t *reply, char *err, size_t err_size)
{
	ncfg_buf_t message;
	ncfg_buf_t body;
	uint16_t   kind = 0;
	uint16_t   flags = 0;
	char       why[NCFG_ERROR_MAX];
	int        parts;
	int        answered;

	memset(reply, 0, sizeof(*reply));
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	if (!build(&message, 0, err, err_size)) {
		ncfg_buf_free(&message);
		ncfg_buf_free(&body);
		return 0;
	}
	parts = ncfg_wire_request_parts(&message, "nftables", &kind, &flags, &body, err, err_size);
	ncfg_buf_free(&message);
	if (!parts) {
		ncfg_buf_free(&body);
		return 0;
	}
	why[0] = '\0';
	answered = kernel->exchange(kernel->context, kind, flags, &body, NULL, reply, why,
	    sizeof(why));
	ncfg_buf_free(&body);
	if (!answered) {
		/*
		 * **The one place this file is deliberately incurious.** `ENOENT` is
		 * a table that does not exist, `EPERM` is a netlink this process may
		 * not ask, `EPROTONOSUPPORT` is a kernel built without nftables --
		 * and all three mean the same thing to a planner, which `observed.h`
		 * says where the field is declared. The sentence is kept in a note so
		 * that a machine which stopped answering is not silent.
		 */
		ncfg_netlink_reply_free(reply);
		memset(reply, 0, sizeof(*reply));
		/*
		 * **`about` is why this says which dump, and it is not
		 * decoration.** There are two -- rules and chains -- and both
		 * fail together on a process that may not ask netlink, so an
		 * operator saw this sentence twice, identically, each copy
		 * claiming both outcomes. Two failures are two facts; a line
		 * that cannot be told from the one above it reads as a log
		 * repeating itself rather than as a second request refused.
		 * doc/journal.md 10.386, and the same shape as the resolv.conf
		 * episode count in 10.348.
		 */
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "the nftables %s dump was not answered (%s), so this observation reports "
		    "nothing from it",
		    about, why[0] ? why : "no sentence was given");
	}
	return 1;
}

/*
 * The ruleset's generation, through the same exchange the dumps use.
 *
 * 1 with `*out` set, or 1 with `*have` cleared where the kernel would not
 * answer -- a generation netcfgd cannot read is not a reason to report no NAT,
 * it is a reason to stop claiming the two dumps describe one ruleset. 0 is a
 * request this port could not build, as everywhere else in this file.
 */
static int generation(const ncfg_observe_kernel_t *kernel, uint32_t *out, int *have, char *err,
    size_t err_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	ncfg_buf_t           body;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	char                 why[NCFG_ERROR_MAX];
	int                  parts;

	*have = 0;
	*out = 0;
	ncfg_buf_init(&message, 0);
	ncfg_buf_init(&body, 0);
	if (!ncfg_nft_build_gen_request(&message, 0, err, err_size)) {
		ncfg_buf_free(&message);
		ncfg_buf_free(&body);
		return 0;
	}
	parts = ncfg_wire_request_parts(&message, "nftables", &kind, &flags, &body, err, err_size);
	ncfg_buf_free(&message);
	if (!parts) {
		ncfg_buf_free(&body);
		return 0;
	}
	memset(&reply, 0, sizeof(reply));
	why[0] = '\0';
	if (kernel->exchange(kernel->context, kind, flags, &body, NULL, &reply, why, sizeof(why)) &&
	    reply.count != 0u &&
	    ncfg_nft_gen_read(reply.items[0].bytes, reply.items[0].length, out, NULL, 0)) {
		*have = 1;
	}
	ncfg_buf_free(&body);
	ncfg_netlink_reply_free(&reply);
	return 1;
}

/* Sorted already, so a repeat is the one before it. */
static size_t dedup(char **names, size_t count)
{
	size_t kept = 0;
	size_t at;

	for (at = 0; at < count; at++) {
		if (kept != 0 && names[kept - 1u] && names[at] &&
		    strcmp(names[kept - 1u], names[at]) == 0) {
			free(names[at]);
			names[at] = NULL;
			continue;
		}
		names[kept++] = names[at];
	}
	return kept;
}

/* The ceiling this round holds one list to. A field on the kernel struct for
 * `collect.c`'s reason: the kernel will not produce an oversized answer on
 * demand, so a test that could not lower it could never reach the refusal. */
static size_t ceiling_of(const ncfg_observe_kernel_t *kernel)
{
	return kernel->records_max ? kernel->records_max : NCFG_OBSERVE_RECORDS_MAX;
}

static int read_uplinks(const ncfg_observe_kernel_t *kernel, const ncfg_netlink_reply_t *rules,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	const ncfg_netlink_reply_t *reply_of = rules;
	char               **found = NULL;
	size_t               count = 0;
	size_t               skipped = 0;
	size_t               at;
	/* The first sentence a payload was refused with, kept for the reason
	 * `collect.c` keeps one: a count with no sentence is a number nobody can
	 * act on, and a sentence per payload is a log nobody reads. */
	char                 note[NCFG_ERROR_MAX];

	note[0] = '\0';
	for (at = 0; at < reply_of->count; at++) {
		char                   name[NCFG_NFT_UPLINK_MAX];
		char                   why[NCFG_ERROR_MAX];
		ncfg_nft_kernel_rule_t firewall;

		ncfg_nft_kernel_forward_t forward;

		why[0] = '\0';
		/* The dump is the whole table now (10.592), so the firewall's rules,
		 * the port forwards (0298) and flow offload's (0319) are in it: they
		 * are read below, and are not refusals here. */
		ncfg_nft_kernel_slot_t opened;

		if (ncfg_nft_firewall_rule_read(reply_of->items[at].bytes, reply_of->items[at].length,
		        &firewall, NULL, 0) ||
		    ncfg_nft_rule_slot(reply_of->items[at].bytes, reply_of->items[at].length,
		        &opened) ||
		    ncfg_nft_forward_read(reply_of->items[at].bytes, reply_of->items[at].length,
		        &forward, NULL, 0) ||
		    ncfg_nft_rule_is_offload(reply_of->items[at].bytes, reply_of->items[at].length)) {
			continue;
		}
		/* MSS clamping's (0334), read by `read_clamp`. */
		{
			int leaving;

			if (ncfg_nft_rule_mss(reply_of->items[at].bytes, reply_of->items[at].length, name,
			        sizeof(name), &leaving)) {
				continue;
			}
		}
		if (!ncfg_nft_rule_uplink(reply_of->items[at].bytes, reply_of->items[at].length, name,
		    sizeof(name), why, sizeof(why))) {
			/*
			 * A rule netcfgd did not write is not netcfgd's to describe, and
			 * `nft.h` refuses it rather than guessing. That is an ordinary
			 * answer here -- the kernel is asked for netcfgd's own chain and
			 * is not trusted to have honoured the filter -- so it is counted
			 * rather than failing the round.
			 */
			if (note[0] == '\0' && why[0] != '\0') {
				ncfg_error_set(note, sizeof(note), "%s", why);
			}
			skipped++;
			continue;
		}
		if (count >= ceiling_of(kernel)) {
			ncfg_error_set(err, err_size,
			    "netcfgd's nftables chain holds more than %zu masquerade rule(s), "
			    "which is more than an observation holds",
			    ceiling_of(kernel));
			observe_names_free(found, count);
			return 0;
		}
		if (!observe_list_add(&found, &count, name)) {
			ncfg_error_set(err, err_size, "out of memory recording the installed NAT");
			observe_names_free(found, count);
			return 0;
		}
	}
	if (skipped != 0) {
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "%zu rule(s) in the nftables dump were not netcfgd's own masquerade and "
		    "were not read as uplinks: %s", skipped,
		    note[0] ? note : "no sentence was kept");
	}
	/*
	 * Sorted and deduplicated, which the planner depends on rather than
	 * merely likes: it sorts the document's uplinks and compares the two
	 * lists in order, so an unsorted observation would differ from a machine
	 * that is already right and replace the table on every pass.
	 */
	observe_list_sort(found, count);
	count = dedup(found, count);
	observe_names_free(observed->nat, observed->nat_count);
	observed->nat = found;
	observed->nat_count = count;
	return 1;
}

/* A table's family as `nft list` writes it, with a space. "" for one nothing here
 * has a name for. */
static const char *family_word(int family)
{
	return family == NFPROTO_IPV4 ? "ip " : family == NFPROTO_IPV6 ? "ip6 "
	    : family == NFPROTO_INET ? "inet " : family == NFPROTO_BRIDGE ? "bridge "
	    : family == NFPROTO_ARP ? "arp " : "";
}

static int read_conflicts(const ncfg_observe_kernel_t *kernel, const ncfg_netlink_reply_t *chains,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	const ncfg_netlink_reply_t *reply_of = chains;
	char               **found = NULL;
	size_t               count = 0;
	size_t               skipped = 0;
	size_t               at;
	char                 note[NCFG_ERROR_MAX];

	note[0] = '\0';
	for (at = 0; at < reply_of->count; at++) {
		ncfg_nft_chain_t chain;
		char             why[NCFG_ERROR_MAX];
		char             named[NCFG_NFT_NAME_MAX + 16u];

		why[0] = '\0';
		if (!ncfg_nft_chain_read(reply_of->items[at].bytes, reply_of->items[at].length, &chain,
		    why, sizeof(why))) {
			if (note[0] == '\0' && why[0] != '\0') {
				ncfg_error_set(note, sizeof(note), "%s", why);
			}
			skipped++;
			continue;
		}
		/* Nor the UPnP table, whose translations netcfgd arranged (0310). */
		if (!ncfg_nft_chain_is_source_nat(&chain) ||
		    strcmp(chain.table, NCFG_NFT_TABLE) == 0 ||
		    strcmp(chain.table, NCFG_NFT_UPNP_TABLE) == 0) {
			continue;
		}
		if (count >= ceiling_of(kernel)) {
			/*
			 * Reported rather than refused, which is the opposite of the
			 * uplinks above and is the difference between a planner's input
			 * and a warning's: this list is only ever printed, and a machine
			 * with a million NAT chains has a sentence to show either way.
			 */
			ncfg_log_emitf("observe", NCFG_LOG_WARNING,
			    "more than %zu table(s) do source NAT beside netcfgd's; the rest "
			    "are not in this observation", ceiling_of(kernel));
			break;
		}
		/* With its family, by which iptables' `ip nat` is known and `replaces`
		 * names a table (10.1070). */
		(void)snprintf(named, sizeof(named), "%s%s", family_word(chain.family), chain.table);
		if (!observe_list_add(&found, &count, named)) {
			ncfg_error_set(err, err_size,
			    "out of memory recording a conflicting nftables table");
			observe_names_free(found, count);
			return 0;
		}
	}
	if (skipped != 0) {
		ncfg_log_emitf("observe", NCFG_LOG_NOTE,
		    "%zu payload(s) in the nftables chain dump could not be read, so a table "
		    "doing NAT beside netcfgd's may be missing from this observation: %s",
		    skipped, note[0] ? note : "no sentence was kept");
	}
	observe_list_sort(found, count);
	count = dedup(found, count);
	observe_names_free(observed->nat_conflicts, observed->nat_conflict_count);
	observed->nat_conflicts = found;
	observed->nat_conflict_count = count;
	return 1;
}

/* One decoded kernel rule, in the observation's words. */
/* One slot rule, appended in words (0340). */
static int observed_slot_add(ncfg_observed_firewall_t *found, const ncfg_nft_kernel_slot_t *one)
{
	ncfg_observed_firewall_slot_t *grown;
	ncfg_observed_firewall_slot_t *out;

	grown = realloc(found->slots, (found->slot_count + 1u) * sizeof(*grown));
	if (!grown) {
		return 0;
	}
	found->slots = grown;
	out = &found->slots[found->slot_count++];
	memset(out, 0, sizeof(*out));
	out->chain = observe_dup(one->chain);
	out->name = observe_dup(one->name);
	out->action = observe_dup(ncfg_nft_action_word(one->slot.action));
	out->match = observe_dup(one->slot.match == NCFG_FIREWALL_SLOT_TO ? "to" : "from");
	out->timeout = one->slot.timeout;
	out->ipv6 = one->ipv6;
	out->packets.has = 1;
	out->packets.value = (int64_t)one->packets;
	out->bytes.has = 1;
	out->bytes.value = (int64_t)one->bytes;
	return out->chain && out->name && out->action && out->match;
}

int ncfg_observe_firewall_rule(const ncfg_nft_kernel_rule_t *one,
    ncfg_observed_firewall_rule_t *out)
{
	unsigned bit;

	memset(out, 0, sizeof(*out));
	out->chain = observe_dup(one->chain);
	out->name = observe_dup(one->name);
	out->digest = observe_dup(one->digest);
	out->action = observe_dup(ncfg_nft_kernel_rule_action_word(one));
	{
		/* A word, or a number where the language has none (10.1004). */
		char protocol[16];

		ncfg_nft_kernel_protocol_text(one, protocol, sizeof(protocol));
		out->protocol = observe_dup(protocol);
	}
	if (!out->chain || !out->name || !out->digest || !out->action || !out->protocol) {
		return 0;
	}
	if (one->has_port) {
		out->port.has = 1;
		out->port.value = one->port;
	}
	if (one->has_icmp_type) {
		out->icmp_type.has = 1;
		out->icmp_type.value = one->icmp_type;
	}
	if ((one->from[0] && !(out->from = observe_dup(one->from))) ||
	    (one->to[0] && !(out->to = observe_dup(one->to))) ||
	    (one->interface[0] && !(out->interface = observe_dup(one->interface))) ||
	    (one->out_interface[0] && !(out->out_interface = observe_dup(one->out_interface))) ||
	    (one->mac[0] && !(out->mac = observe_dup(one->mac))) ||
	    (one->over[0] && !(out->over = observe_dup(one->over))) ||
	    (one->port_range[0] && !(out->port_range = observe_dup(one->port_range))) ||
	    (one->source_port[0] && !(out->source_port = observe_dup(one->source_port))) ||
	    (one->to_type[0] && !(out->to_type = observe_dup(one->to_type))) ||
	    (one->reject_with[0] && !(out->reject_with = observe_dup(one->reject_with)))) {
		return 0;
	}
	out->connections_over = one->connections_over;
	/* Marks and DSCP (0346). */
	if ((one->mark[0] && !(out->mark = observe_dup(one->mark))) ||
	    (one->ct_mark[0] && !(out->ct_mark = observe_dup(one->ct_mark))) ||
	    (one->set_mark[0] && !(out->set_mark = observe_dup(one->set_mark))) ||
	    (one->jump[0] && !(out->jump = observe_dup(one->jump))) ||
	    (one->set_ct_mark[0] && !(out->set_ct_mark = observe_dup(one->set_ct_mark)))) {
		return 0;
	}
	out->dscp.has = one->has_dscp;
	out->dscp.value = one->dscp;
	out->class_id = one->set_priority;
	out->spoofed = one->spoofed;
	out->set_dscp.has = one->has_set_dscp;
	out->set_dscp.value = one->set_dscp;
	out->restore_mark = one->restore_mark;
	out->save_mark = one->save_mark;
	out->notrack = one->notrack;
	{
		char   text[16];
		size_t at;

		ncfg_nft_owner_texts(one, 0, 0, text, sizeof(text));
		if (text[0] && !(out->user = observe_dup(text))) {
			return 0;
		}
		ncfg_nft_owner_texts(one, 1, 0, text, sizeof(text));
		if (text[0] && !(out->group = observe_dup(text))) {
			return 0;
		}
		for (at = 0; at < one->not_uid_count; at++) {
			ncfg_nft_owner_texts(one, 2, at, text, sizeof(text));
			if (!observe_list_add(&out->not_users, &out->not_user_count, text)) {
				return 0;
			}
		}
		for (at = 0; at < one->not_gid_count; at++) {
			ncfg_nft_owner_texts(one, 3, at, text, sizeof(text));
			if (!observe_list_add(&out->not_groups, &out->not_group_count, text)) {
				return 0;
			}
		}
	}
	if (one->limit[0] &&
	    !(*(one->limit_over ? &out->limit_over : &out->limit) = observe_dup(one->limit))) {
		return 0;
	}
	if (one->has_tcp_flags) {
		char flags[64];

		ncfg_nft_tcp_flags_text(one, 0, flags, sizeof(flags));
		if (flags[0] && !(out->tcp_flags = observe_dup(flags))) {
			return 0;
		}
		ncfg_nft_tcp_flags_text(one, 1, flags, sizeof(flags));
		if (flags[0] && !(out->not_tcp_flags = observe_dup(flags))) {
			return 0;
		}
	}
	if (one->has_hours) {
		char text[NCFG_NFT_TIME_TEXT];

		ncfg_nft_kernel_rule_time(one, text, sizeof(text));
		if (!(out->time = observe_dup(text))) {
			return 0;
		}
	}
	for (bit = 0; bit < 4u; bit++) {
		if ((one->states & (1u << bit)) &&
		    !observe_list_add(&out->states, &out->state_count, ncfg_nft_state_word(bit))) {
			return 0;
		}
	}
	/* The exclusions (0345), as text. */
	{
		struct {
			const char *base;
			size_t      stride;
			size_t      count;
			char     ***list;
			size_t     *list_count;
		} lists[] = {
			{ one->not_from[0], sizeof(one->not_from[0]), one->not_from_count, &out->not_from,
			    &out->not_from_count },
			{ one->not_to[0], sizeof(one->not_to[0]), one->not_to_count, &out->not_to,
			    &out->not_to_count },
			{ one->not_ports[0], sizeof(one->not_ports[0]), one->not_port_count,
			    &out->not_ports, &out->not_port_count },
			{ one->not_interfaces[0], sizeof(one->not_interfaces[0]),
			    one->not_interface_count, &out->not_interfaces, &out->not_interface_count },
			{ one->not_out_interfaces[0], sizeof(one->not_out_interfaces[0]),
			    one->not_out_interface_count, &out->not_out_interfaces,
			    &out->not_out_interface_count },
			{ one->not_mac[0], sizeof(one->not_mac[0]), one->not_mac_count, &out->not_mac,
			    &out->not_mac_count },
			{ one->not_source_ports[0], sizeof(one->not_source_ports[0]),
			    one->not_source_port_count, &out->not_source_ports,
			    &out->not_source_port_count },
		};
		size_t l;
		size_t at;

		for (l = 0; l < sizeof(lists) / sizeof(lists[0]); l++) {
			for (at = 0; at < lists[l].count; at++) {
				if (!observe_list_add(lists[l].list, lists[l].list_count,
				        lists[l].base + at * lists[l].stride)) {
					return 0;
				}
			}
		}
		for (l = 0; l < 2u; l++) {
			const size_t count = l == 0 ? one->not_icmp_type_count : one->not_protocol_count;

			for (at = 0; at < count; at++) {
				char text[16];

				if (!ncfg_nft_kernel_rule_exclusion_text(one, (int)l, at, text, sizeof(text)) ||
				    !observe_list_add(l == 0 ? &out->not_icmp_types : &out->not_protocols,
				        l == 0 ? &out->not_icmp_type_count : &out->not_protocol_count,
				        text)) {
					return 0;
				}
			}
		}
	}
	out->translated = one->translated;
	out->reset = one->reset;
	out->marked = one->marked;
	if (one->counted) {
		out->packets.has = 1;
		out->packets.value = one->packets > (uint64_t)INT64_MAX ? INT64_MAX
		                                                        : (int64_t)one->packets;
		out->bytes.has = 1;
		out->bytes.value = one->bytes > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)one->bytes;
	}
	return 1;
}

/*
 * The firewall netcfgd's table holds (0295 A, 10.592): each filter chain's
 * policy, and every rule in it read back through the decoder. A rule the
 * decoder refuses is kept as its reason, because a hand edit inside netcfgd's
 * table is a thing to report and replace rather than to skip in silence.
 */
static int read_firewall(const ncfg_observe_kernel_t *kernel, const ncfg_netlink_reply_t *rule_dump,
    const ncfg_netlink_reply_t *chain_dump, ncfg_observed_t *observed, char *err,
    size_t err_size)
{
	const ncfg_netlink_reply_t *reply = chain_dump;
	ncfg_observed_firewall_t   *found;
	size_t                      at;
	size_t                      c;
	int                         any = 0;

	found = calloc(1u, sizeof(*found));
	if (!found) {
		ncfg_error_set(err, err_size, "out of memory recording the installed firewall");
		return 0;
	}
	observe_names_free(observed->filter_neighbours, observed->filter_neighbour_count);
	observed->filter_neighbours = NULL;
	observed->filter_neighbour_count = 0;
	observe_names_free(observed->forward_droppers, observed->forward_dropper_count);
	observed->forward_droppers = NULL;
	observe_names_free(observed->input_droppers, observed->input_dropper_count);
	observed->input_droppers = NULL;
	observed->input_dropper_count = 0;
	observed->forward_dropper_count = 0;
	for (at = 0; at < reply->count; at++) {
		ncfg_nft_chain_t chain;
		char           **slot = NULL;

		/* A chain of the firewall's own (10.1011): no hook, in netcfgd's
		 * table, under the prefix. Kept by name; its rules are read after
		 * the base chains'. */
		if (ncfg_nft_chain_read(reply->items[at].bytes, reply->items[at].length, &chain, NULL,
		        0) && !chain.has_hook && strcmp(chain.table, NCFG_NFT_TABLE) == 0 &&
		    ncfg_nft_user_chain(chain.name)) {
			if (!observe_list_add(&found->chains, &found->chain_count,
			        ncfg_nft_user_chain(chain.name))) {
				ncfg_observed_firewall_free(found);
				ncfg_error_set(err, err_size, "out of memory recording the firewall");
				return 0;
			}
			continue;
		}
		/* netcfgd's own output chain is a `route` one where a rule there sets
		 * a mark (0346); every other chain read here is a filter. */
		if (!ncfg_nft_chain_read(reply->items[at].bytes, reply->items[at].length, &chain, NULL,
		        0) || !chain.has_hook ||
		    (strcmp(chain.kind, "filter") != 0 &&
		    !(strcmp(chain.kind, "route") == 0 && strcmp(chain.table, NCFG_NFT_TABLE) == 0 &&
		    strcmp(chain.name, NCFG_NFT_CHAIN_OUTPUT) == 0))) {
			continue;
		}
		/*
		 * **The UPnP table is skipped outright** (0310): netcfgd's, accepting
		 * by policy, so no neighbour to name -- and NOT netcfgd's firewall
		 * either, though its forward chain has the firewall's name. The first
		 * version only kept it out of the neighbours, and it fell through to
		 * here: its `forward` was read as the firewall's policy, `drop` came
		 * back as `accept`, and every plan replaced a firewall that had not
		 * changed. The UPnP rig's second plan is what showed it.
		 */
		if (strcmp(chain.table, NCFG_NFT_UPNP_TABLE) == 0) {
			continue;
		}
		/* Somebody else's filter chain at one of the three hooks: reported,
		 * never touched (0294). */
		if (strcmp(chain.table, NCFG_NFT_TABLE) != 0) {
			const char *hook = chain.hook == NF_INET_LOCAL_IN ? "input"
			    : chain.hook == NF_INET_FORWARD ? "forward"
			    : chain.hook == NF_INET_LOCAL_OUT ? "output" : NULL;
			char        named[2u * NCFG_NFT_NAME_MAX + 16u];

			/* With the family, as `nft list` names a table: iptables-nft makes
			 * `ip filter` and `ip6 filter`, and without it the two read as
			 * one chain listed twice (project.md 10.884's rig). */
			const char *family = family_word(chain.family);

			if (hook) {
				(void)snprintf(named, sizeof(named), "%s%s/%s (%s)", family, chain.table,
				    chain.name, hook);
				if (!observe_list_add(&observed->filter_neighbours,
				        &observed->filter_neighbour_count, named)) {
					ncfg_observed_firewall_free(found);
					ncfg_error_set(err, err_size, "out of memory recording the firewall");
					return 0;
				}
			}
			/* Docker's `ip filter/FORWARD` is one: a bridge's own ports
			 * pass it once br_netfilter is on (10.891). */
			if ((chain.hook == NF_INET_FORWARD || chain.hook == NF_INET_LOCAL_IN) &&
			    chain.has_policy && chain.policy == NF_DROP && family[0]) {
				const int in = chain.hook == NF_INET_LOCAL_IN;

				(void)snprintf(named, sizeof(named), "%s%s/%s", family, chain.table,
				    chain.name);
				if (!observe_list_add(in ? &observed->input_droppers
				        : &observed->forward_droppers,
				        in ? &observed->input_dropper_count
				        : &observed->forward_dropper_count, named)) {
					ncfg_observed_firewall_free(found);
					ncfg_error_set(err, err_size, "out of memory recording the firewall");
					return 0;
				}
			}
			continue;
		}
		if (!chain.has_policy) {
			continue;
		}
		if (strcmp(chain.name, NCFG_NFT_CHAIN_INPUT) == 0) {
			slot = &found->input;
		} else if (strcmp(chain.name, NCFG_NFT_CHAIN_FORWARD) == 0) {
			slot = &found->forward;
		} else if (strcmp(chain.name, NCFG_NFT_CHAIN_OUTPUT) == 0) {
			slot = &found->output;
		} else if (strcmp(chain.name, NCFG_NFT_CHAIN_MANGLE_PRE) == 0) {
			slot = &found->prerouting;
		} else if (strcmp(chain.name, NCFG_NFT_CHAIN_MANGLE_POST) == 0) {
			slot = &found->postrouting;
		}
		if (slot) {
			free(*slot);
			*slot = observe_dup(chain.policy == NF_DROP ? "drop" : "accept");
			any = 1;
		}
	}
	if (!any) {
		/* No filter chain: no firewall is installed, which is the observation
		 * of every machine whose document has none. */
		ncfg_observed_firewall_free(found);
		ncfg_observed_firewall_free(observed->firewall);
		observed->firewall = NULL;
		return 1;
	}

	reply = rule_dump;
	/* The firewall's own chains in the builder's order, by name (10.1011). */
	observe_list_sort(found->chains, found->chain_count);
	/* Chain order, then the kernel's: the dump's order is per chain, so the
	 * rules are taken a chain at a time. */
	/* Every kernel chain of the firewall's, in the builder's order (0346),
	 * then the firewall's own (10.1011). */
	for (c = 0; c < NCFG_NFT_FILTER_CHAIN_COUNT + found->chain_count; c++) {
		char kernel_chain[NCFG_NFT_NAME_MAX];

		if (c < NCFG_NFT_FILTER_CHAIN_COUNT) {
			(void)snprintf(kernel_chain, sizeof(kernel_chain), "%s", ncfg_nft_filter_chain(c));
		} else {
			(void)snprintf(kernel_chain, sizeof(kernel_chain), "%s%s",
			    NCFG_NFT_CHAIN_USER_PREFIX, found->chains[c - NCFG_NFT_FILTER_CHAIN_COUNT]);
		}
		for (at = 0; at < reply->count; at++) {
			ncfg_nft_kernel_rule_t         one;
			ncfg_observed_firewall_rule_t *slot;
			char                           why[NCFG_ERROR_MAX];
			ncfg_nft_kernel_slot_t         opened;

			/* A slot's rule (0340) is read as one, in its chain's pass. */
			if (ncfg_nft_rule_slot(reply->items[at].bytes, reply->items[at].length,
			        &opened)) {
				if (strcmp(opened.chain, kernel_chain) == 0 &&
				    !observed_slot_add(found, &opened)) {
					ncfg_observed_firewall_free(found);
					ncfg_error_set(err, err_size, "out of memory recording the firewall");
					return 0;
				}
				continue;
			}
			if (!ncfg_nft_firewall_rule_read(reply->items[at].bytes, reply->items[at].length,
			        &one, why, sizeof(why))) {
				/* The NAT chain's rules are not the firewall's, and are read
				 * as uplinks above; anything else is a refusal worth
				 * keeping, once. */
				if (c == 0u && strstr(why, "outside the firewall's chains") == NULL &&
				    !observe_list_add(&found->unread, &found->unread_count, why)) {
					ncfg_observed_firewall_free(found);
					ncfg_error_set(err, err_size, "out of memory recording the firewall");
					return 0;
				}
				continue;
			}
			if (strcmp(one.chain, kernel_chain) != 0) {
				continue;
			}
			if (found->rule_count >= ceiling_of(kernel)) {
				ncfg_observed_firewall_free(found);
				ncfg_error_set(err, err_size,
				    "netcfgd's firewall holds more than %zu rule(s), which is more than "
				    "an observation holds", ceiling_of(kernel));
				return 0;
			}
			slot = realloc(found->rules, (found->rule_count + 1u) * sizeof(*found->rules));
			if (!slot) {
				ncfg_observed_firewall_free(found);
				ncfg_error_set(err, err_size, "out of memory recording the firewall");
				return 0;
			}
			found->rules = slot;
			found->rule_count++;
			if (!ncfg_observe_firewall_rule(&one, &found->rules[found->rule_count - 1u])) {
				ncfg_observed_firewall_free(found);
				ncfg_error_set(err, err_size, "out of memory recording the firewall");
				return 0;
			}
		}
	}
	ncfg_observed_firewall_free(observed->firewall);
	observed->firewall = found;
	return 1;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * netcfgd's flowtable, read back (0319): which devices it names, whether it
 * carries `flags offload`, and how many of the `offload` chain's rules move
 * flows into it. NULL where the table has none. Another table's flowtable is
 * somebody else's and is not read.
 */
static int read_offload(const ncfg_netlink_reply_t *flowtables, const ncfg_netlink_reply_t *rules,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	ncfg_observed_offload_t *found;
	ncfg_nft_flowtable_t     one;
	size_t                   at;
	size_t                   d;

	ncfg_observed_offload_free(observed->offload);
	observed->offload = NULL;
	for (at = 0; at < flowtables->count; at++) {
		if (ncfg_nft_flowtable_read(flowtables->items[at].bytes, flowtables->items[at].length,
		        &one, NULL, 0) &&
		    strcmp(one.table, NCFG_NFT_TABLE) == 0 && strcmp(one.name, NCFG_NFT_FLOWTABLE) == 0) {
			break;
		}
	}
	if (at == flowtables->count) {
		return 1;
	}
	found = calloc(1u, sizeof(*found));
	for (d = 0; found && d < one.device_count; d++) {
		if (!observe_list_add(&found->devices, &found->device_count, one.devices[d])) {
			ncfg_observed_offload_free(found);
			found = NULL;
		}
	}
	if (!found) {
		ncfg_error_set(err, err_size, "out of memory recording the flowtable");
		return 0;
	}
	found->hardware = one.hardware;
	if (found->device_count > 1u) {
		qsort(found->devices, found->device_count, sizeof(*found->devices), by_name);
	}
	for (at = 0; at < rules->count; at++) {
		if (ncfg_nft_rule_is_offload(rules->items[at].bytes, rules->items[at].length)) {
			found->rules++;
		}
	}
	observed->offload = found;
	return 1;
}

/*
 * The interfaces the `mss` chain clamps (0334): every one a clamp rule names,
 * and how many such rules there are. A chain as written holds two per
 * interface, so a rule left on its own is a count the planner sees differ.
 */
static int read_clamp(const ncfg_netlink_reply_t *rules, ncfg_observed_t *observed, char *err,
    size_t err_size)
{
	size_t at;
	size_t seen;

	observe_names_free(observed->clamp, observed->clamp_count);
	observed->clamp = NULL;
	observed->clamp_count = 0;
	observed->clamp_rules = 0;
	for (at = 0; at < rules->count; at++) {
		char name[NCFG_NFT_IFNAME_MAX];
		int  leaving;
		int  known = 0;

		if (!ncfg_nft_rule_mss(rules->items[at].bytes, rules->items[at].length, name,
		        sizeof(name), &leaving)) {
			continue;
		}
		observed->clamp_rules++;
		for (seen = 0; seen < observed->clamp_count; seen++) {
			known = known || strcmp(observed->clamp[seen], name) == 0;
		}
		if (!known && !observe_list_add(&observed->clamp, &observed->clamp_count, name)) {
			ncfg_error_set(err, err_size, "out of memory recording the MSS clamp");
			return 0;
		}
	}
	if (observed->clamp_count > 1u) {
		qsort(observed->clamp, observed->clamp_count, sizeof(*observed->clamp), by_name);
	}
	return 1;
}

/* Forget the forwards an observation holds, for a pass that has none. */
static void clear_forwards(ncfg_observed_t *observed)
{
	ncfg_observed_forwards_free(observed->port_forwards, observed->port_forward_count);
	observed->port_forwards = NULL;
	observed->port_forward_count = 0;
	observe_names_free(observed->port_forwards_unread, observed->port_forward_unread_count);
	observed->port_forwards_unread = NULL;
	observed->port_forward_unread_count = 0;
}

/*
 * The port forwards netcfgd's table holds (0298): every rule of its
 * `prerouting` chain, through the decoder. One the decoder refuses is kept as
 * its reason, as a firewall rule is; a rule of any other chain is not this
 * reader's and is passed over.
 */
static int read_forwards(const ncfg_observe_kernel_t *kernel, const ncfg_netlink_reply_t *rules,
    ncfg_observed_t *observed, char *err, size_t err_size)
{
	size_t at;

	clear_forwards(observed);
	for (at = 0; at < rules->count; at++) {
		ncfg_nft_kernel_forward_t one;
		ncfg_observed_forward_t  *grown;
		ncfg_observed_forward_t  *slot;
		char                      why[NCFG_ERROR_MAX];

		if (!ncfg_nft_forward_read(rules->items[at].bytes, rules->items[at].length, &one, why,
		        sizeof(why))) {
			if (strstr(why, "outside the prerouting chain") == NULL &&
			    strstr(why, "outside netcfgd's table") == NULL &&
			    !observe_list_add(&observed->port_forwards_unread,
			        &observed->port_forward_unread_count, why)) {
				ncfg_error_set(err, err_size, "out of memory recording the port forwards");
				return 0;
			}
			continue;
		}
		if (observed->port_forward_count >= ceiling_of(kernel)) {
			ncfg_error_set(err, err_size,
			    "netcfgd's table holds more than %zu port forward(s), which is more than an "
			    "observation holds", ceiling_of(kernel));
			return 0;
		}
		grown = realloc(observed->port_forwards,
		    (observed->port_forward_count + 1u) * sizeof(*grown));
		if (!grown) {
			ncfg_error_set(err, err_size, "out of memory recording the port forwards");
			return 0;
		}
		observed->port_forwards = grown;
		slot = &grown[observed->port_forward_count++];
		memset(slot, 0, sizeof(*slot));
		slot->kind = observe_dup(one.kind == NCFG_FORWARD_RULE_REFLECT ? "reflect"
		    : one.kind == NCFG_FORWARD_RULE_HAIRPIN ? "hairpin"
		    : one.kind == NCFG_FORWARD_RULE_REDIRECT ? "redirect" : "forward");
		slot->port_last = one.port_last;
		if ((one.address[0] && !(slot->address = observe_dup(one.address))) ||
		    (one.from[0] && !(slot->from = observe_dup(one.from))) ||
		    (one.network[0] && !(slot->network = observe_dup(one.network))) ||
		    (one.via[0] && !(slot->via = observe_dup(one.via))) || !slot->kind) {
			ncfg_error_set(err, err_size, "out of memory recording the port forwards");
			return 0;
		}
		slot->interface = observe_dup(one.interface);
		slot->name = observe_dup(one.name);
		slot->digest = observe_dup(one.digest);
		slot->protocol = observe_dup(one.protocol == NCFG_PORT_FORWARD_UDP ? "udp" : "tcp");
		slot->to = observe_dup(one.to);
		slot->port = one.port;
		slot->to_port = one.to_port;
		if (!slot->interface || !slot->name || !slot->digest || !slot->protocol || !slot->to) {
			ncfg_error_set(err, err_size, "out of memory recording the port forwards");
			return 0;
		}
	}
	return 1;
}

/*
 * What each slot holds (0340), one dump a slot and family, after the rules
 * have said which slots there are. A dump that is not answered leaves that
 * slot's members unlisted rather than failing the observation: the members
 * are for a person reading `ncfg status`, and nothing plans from them.
 */
static int read_slot_members(const ncfg_observe_kernel_t *kernel, ncfg_observed_t *observed,
    char *err, size_t err_size)
{
	size_t at;

	if (!observed->firewall) {
		return 1;
	}
	for (at = 0; at < observed->firewall->slot_count; at++) {
		ncfg_observed_firewall_slot_t *slot = &observed->firewall->slots[at];
		ncfg_nft_slot_member_t        *members = NULL;
		ncfg_netlink_reply_t           reply;
		ncfg_buf_t                     message;
		ncfg_buf_t                     body;
		uint16_t                       kind = 0;
		uint16_t                       flags = 0;
		char                           why[NCFG_ERROR_MAX];
		size_t                         count = 0;
		size_t                         one;

		memset(&reply, 0, sizeof(reply));
		ncfg_buf_init(&message, 0);
		ncfg_buf_init(&body, 0);
		why[0] = '\0';
		if (!ncfg_nft_build_slot_dump(&message, 0, slot->name, slot->ipv6, why, sizeof(why)) ||
		    !ncfg_wire_request_parts(&message, "nftables", &kind, &flags, &body, why,
		        sizeof(why)) ||
		    !kernel->exchange(kernel->context, kind, flags, &body, NULL, &reply, why,
		        sizeof(why))) {
			ncfg_netlink_reply_free(&reply);
			ncfg_buf_free(&message);
			ncfg_buf_free(&body);
			continue;
		}
		ncfg_buf_free(&message);
		ncfg_buf_free(&body);
		for (one = 0; one < reply.count; one++) {
			(void)ncfg_nft_slot_members_read(reply.items[one].bytes, reply.items[one].length,
			    &members, &count, NULL, 0);
		}
		ncfg_netlink_reply_free(&reply);
		for (one = 0; one < count && one < ceiling_of(kernel); one++) {
			char address[64];
			char line[96];

			ncfg_nft_slot_member_text(&members[one], address, sizeof(address));
			(void)snprintf(line, sizeof(line), "%s", address);
			if (!observe_list_add(&slot->members, &slot->member_count, line)) {
				free(members);
				ncfg_error_set(err, err_size, "out of memory recording a slot's members");
				return 0;
			}
		}
		free(members);
	}
	return 1;
}

/* The host lists' sets (10.1017): each one's name and the digest it carries,
 * from a dump of netcfgd's table's sets. */
static int read_lists(const ncfg_netlink_reply_t *sets, ncfg_observed_t *observed, char *err,
    size_t err_size)
{
	size_t at;

	if (!observed->firewall) {
		return 1;
	}
	for (at = 0; at < sets->count; at++) {
		char name[NCFG_NFT_NAME_MAX];
		char digest[NCFG_SHA256_HEX_SIZE];
		char line[NCFG_NFT_NAME_MAX + NCFG_SHA256_HEX_SIZE + 2u];

		if (!ncfg_nft_list_set_read(sets->items[at].bytes, sets->items[at].length, name,
		        sizeof(name), digest, sizeof(digest))) {
			continue;
		}
		(void)snprintf(line, sizeof(line), "%s %s", name, digest[0] ? digest : "-");
		if (!observe_list_add(&observed->firewall->lists, &observed->firewall->list_count,
		        line)) {
			ncfg_error_set(err, err_size, "out of memory recording a host list's set");
			return 0;
		}
	}
	observe_list_sort(observed->firewall->lists, observed->firewall->list_count);
	return 1;
}

int ncfg_observe_netfilter_from(const ncfg_observe_kernel_t *kernel, ncfg_observed_t *observed,
    char *err, size_t err_size)
{
	if (!observed) {
		ncfg_error_set(err, err_size, "there is no observation to read the NAT into");
		return 0;
	}
	if (!kernel || !kernel->exchange) {
		/*
		 * **A seam that is absent costs exactly what it says.** A caller with
		 * no netfilter exchange observes everything else and reports no NAT,
		 * which is `ncfg_reconcile_world_t`'s bargain and is what lets a test
		 * install only the seam its case is about. The lists are cleared
		 * rather than left, so a second observation through a source without
		 * one does not carry the first's answer.
		 */
		observe_names_free(observed->nat, observed->nat_count);
		observed->nat = NULL;
		observed->nat_count = 0;
		observe_names_free(observed->nat_conflicts, observed->nat_conflict_count);
		observed->nat_conflicts = NULL;
		observed->nat_conflict_count = 0;
		ncfg_observed_firewall_free(observed->firewall);
		observed->firewall = NULL;
		ncfg_observed_offload_free(observed->offload);
		observed->offload = NULL;
		observe_names_free(observed->clamp, observed->clamp_count);
		observed->clamp = NULL;
		observed->clamp_count = 0;
		observed->clamp_rules = 0;
		clear_forwards(observed);
		return 1;
	}
	/*
	 * **Taken between two readings of the generation, and taken again when it
	 * moved.**
	 *
	 * The two dumps below are separate requests, and docker, podman, libvirt
	 * and `firewalld` add and remove tables while netcfgd runs. A table that
	 * appears or vanishes between them makes the conflict report wrong in
	 * both directions -- naming one that has gone, or missing one that
	 * arrived -- and nothing in the dumps themselves can tell. The kernel's
	 * generation counter can: equal before and after means they describe one
	 * ruleset. nft.h has the argument, 0283 and 0284 the direction.
	 *
	 * **Bounded, and a bound that is reached is reported rather than hidden.**
	 * A machine whose ruleset changes faster than two dumps take is a real
	 * machine -- a container host starting a compose file is exactly that --
	 * and the honest answer there is the last observation plus a sentence
	 * saying it may be torn, not an unbounded retry inside a reconcile pass
	 * that has a deadline.
	 *
	 * Three attempts because the second catches the ordinary case of one
	 * change landing mid-observation, and a third that still disagrees is a
	 * machine busy enough that a fourth would not help.
	 */
	{
		int attempt;

		for (attempt = 0; attempt < 3; attempt++) {
			uint32_t before = 0;
			uint32_t after = 0;
			int      had_before = 0;
			int      had_after = 0;

			if (!generation(kernel, &before, &had_before, err, err_size)) {
				return 0;
			}
			/* The uplinks first, because they are the half a planner acts on:
			 * a conflict list that could not be built must not cost the
			 * observation the answer it reconciles against. */
			{
				ncfg_netlink_reply_t rules;
				ncfg_netlink_reply_t chains;
				ncfg_netlink_reply_t flowtables;
				ncfg_netlink_reply_t sets;
				int                  read;

				/* Two dumps a round, as before the firewall: the whole
				 * table's rules and every chain, each read by the three
				 * readers that need it. */
				if (!dump(kernel, ncfg_nft_build_table_rule_dump, "rule", &rules, err,
				        err_size)) {
					return 0;
				}
				if (!dump(kernel, ncfg_nft_build_chain_dump, "chain", &chains, err,
				        err_size)) {
					ncfg_netlink_reply_free(&rules);
					return 0;
				}
				/* The third (0319), inside the same generation bracket so a
				 * flowtable and the rules feeding it describe one ruleset. */
				if (!dump(kernel, ncfg_nft_build_flowtable_dump, "flowtable", &flowtables,
				        err, err_size)) {
					ncfg_netlink_reply_free(&rules);
					ncfg_netlink_reply_free(&chains);
					return 0;
				}
				/* The fourth (10.1017): the sets, for the host lists'. */
				if (!dump(kernel, ncfg_nft_build_set_dump, "set", &sets, err, err_size)) {
					ncfg_netlink_reply_free(&rules);
					ncfg_netlink_reply_free(&chains);
					ncfg_netlink_reply_free(&flowtables);
					return 0;
				}
				read = read_uplinks(kernel, &rules, observed, err, err_size) &&
				    read_conflicts(kernel, &chains, observed, err, err_size) &&
				    read_firewall(kernel, &rules, &chains, observed, err, err_size) &&
				    read_forwards(kernel, &rules, observed, err, err_size) &&
				    read_offload(&flowtables, &rules, observed, err, err_size) &&
				    read_clamp(&rules, observed, err, err_size) &&
				    read_slot_members(kernel, observed, err, err_size) &&
				    read_lists(&sets, observed, err, err_size);
				ncfg_netlink_reply_free(&rules);
				ncfg_netlink_reply_free(&chains);
				ncfg_netlink_reply_free(&flowtables);
				ncfg_netlink_reply_free(&sets);
				if (!read) {
					return 0;
				}
			}
			if (!generation(kernel, &after, &had_after, err, err_size)) {
				return 0;
			}
			/*
			 * **A kernel that will not say is not a kernel that moved.** No
			 * generation means no check -- an older kernel, or a netlink this
			 * process may not ask -- and the observation stands as it did
			 * before this check existed rather than being retried three times
			 * for nothing.
			 */
			if (!had_before || !had_after || before == after) {
				return 1;
			}
			ncfg_log_emitf("observe", NCFG_LOG_NOTE,
			    "the nftables ruleset changed while it was being read (generation %u "
			    "to %u), so this observation is being taken again",
			    (unsigned)before, (unsigned)after);
		}
		ncfg_log_emit("observe", NCFG_LOG_WARNING,
		    "the nftables ruleset is changing faster than it can be read, so the NAT "
		    "conflict list may name a table that has gone or miss one that arrived");
	}
	return 1;
}

/*
 * Whether the note below has been said since a socket last opened. The
 * daemon observes every few seconds, and a kernel built without nf_tables
 * fails the same way on every pass: said each time, the note was a line every
 * few seconds in a router's `logread` (10.672), which buries everything else
 * in a log that small. So it is said when the condition starts and again only
 * after a socket has opened in between. Atomic, because a request on a
 * connection thread observes too.
 */
static int unavailable_said;

int observe_netfilter_open(ncfg_netlink_t *socket, ncfg_observe_kernel_t *out)
{
	char why[NCFG_ERROR_MAX];

	ncfg_netlink_init(socket);
	memset(out, 0, sizeof(*out));
	why[0] = '\0';
	if (!ncfg_netlink_open_protocol(socket, NCFG_NFT_NETLINK_PROTOCOL, 0, why, sizeof(why)) ||
	    !ncfg_netlink_set_timeout(socket, NCFG_OBSERVE_TIMEOUT_SECONDS, why, sizeof(why))) {
		/*
		 * A kernel with no `nf_tables` has no socket to open, and that is the
		 * commonest reason this fails. It is the same "no NAT is installed"
		 * the dump itself answers with, so it is a note rather than a refusal
		 * -- and the observation goes on being taken.
		 */
		ncfg_netlink_close(socket);
		if (!__atomic_exchange_n(&unavailable_said, 1, __ATOMIC_RELAXED)) {
			ncfg_log_emitf("observe", NCFG_LOG_NOTE,
			    "no netfilter socket could be opened (%s), so observations report no "
			    "NAT installed and no conflicting table; said once until one opens", why);
		}
		return 0;
	}
	__atomic_store_n(&unavailable_said, 0, __ATOMIC_RELAXED);
	/* Without a timeout a lost message wedges the caller for ever, which is
	 * `ncfg_observe_collect`'s argument and is asked above rather than here so
	 * that a socket which opened and could not be timed out is closed with the
	 * one that never opened. */
	out->exchange = ncfg_observe_exchange_socket;
	out->context = socket;
	return 1;
}
