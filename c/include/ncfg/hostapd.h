/*
 * hostapd.h -- running an access point through `hostapd`.
 *
 * WHY A FILE AND NOT A SOCKET
 *   The shape differs from the supplicant in one way that drives everything
 *   here. A supplicant is filled over its control socket, so 0015 can say it
 *   holds no state; hostapd reads a file once at startup and offers no way to
 *   hand it a network afterwards. So netcfgd writes that file, into the run
 *   directory where derived state belongs (constraint 1), and regenerates it
 *   on every apply. **Nothing is read back out of it** -- the document remains
 *   the only authority, and the file is a rendering of the document rather
 *   than a second place a network can be defined.
 *
 * THE CREDENTIAL, WHICH IS THE WHOLE OF THIS MODULE'S RISK
 *   hostapd has no indirection for a passphrase: the generated configuration
 *   carries it in the clear. Three things follow, and all three are checked:
 *
 *   * **The passphrase arrives as an argument**, already resolved, rather than
 *     through a resolver this module holds. That is what keeps the rendering
 *     testable without fixtures -- a check that WPA3 spells its key management
 *     `SAE` should not have to lay out a secrets directory.
 *   * **It goes into the file exactly as the operator wrote it**, and nothing
 *     else does. `wpa_passphrase` and `sae_password` are the only lines marked
 *     sensitive, hostapd takes the rest of the line verbatim after the first
 *     `=`, and a value carrying a newline or a NUL is refused rather than
 *     written -- because those two end the line and hostapd would read a
 *     *different* passphrase, or a stray key, without either end noticing.
 *   * **It reaches no diagnostic at all.** `ncfg_hostapd_to_redacted` is what a
 *     log or an `ncfg plan` prints; the refusals below name lengths, bands and
 *     block ids and never a value.
 *
 * WHAT THIS BUILD DOES NOT CARRY YET
 *   `stop`, the live access-control convergence (0041) and the station walk
 *   (0040) all speak hostapd's `wpa_ctrl` control socket, and that client is
 *   the supplicant module's. **The parsers for both are here** --
 *   `ncfg_hostapd_parse_acl_show` and `ncfg_hostapd_parse_station` -- because
 *   they are pure and they are where the reply format was got wrong twice; what
 *   is missing is the round trip that carries a reply to them.
 *
 * WHERE THE BAND RULE LIVES, WHICH IS SETTLED NOW
 *   It is in the model, as `ncfg_access_point_effective_band`,
 *   `ncfg_channel_in_band`, `ncfg_channel_needs_radar_detection` and
 *   `ncfg_security_key_mgmt`. This header used to hold all four, public, with
 *   a paragraph saying they would move when the C model grew them and that a
 *   second copy appearing **in the model** was the failure to watch for. The
 *   model never grew them and the second copy appeared anyway, in
 *   `compile/lower_network.c`, which needed the rule and could not include a
 *   backend header to get it -- so the guard was pointed at the one direction
 *   the copy did not come from. `src/model/device.c` has the argument and what
 *   it cost.
 *
 *   `ncfg_hostapd_band_of_hw_mode` stays, and the line is whose vocabulary a
 *   function is in rather than what it is about: `hw_mode` is hostapd's
 *   spelling, read back out of a file hostapd wrote, and the Rust keeps its
 *   equivalent in `netcfgd-hostapd` for the same reason.
 */
#ifndef NCFG_HOSTAPD_H
#define NCFG_HOSTAPD_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"
#include "ncfg/secrets.h"

/* Long enough for a run directory, a subdirectory and `<device>.conf`. */
#define NCFG_HOSTAPD_PATH_MAX 512

/*
 * What `wpa_passphrase` accepts, in octets.
 *
 * **The limit belongs to `wpa_passphrase`, not to WPA** (0205). Counted the way
 * both daemons count it -- octets, so a character outside ASCII counts as more
 * than one.
 *
 * Published because the renderer is no longer the only one that needs it: the
 * currency pass reads the line back out of a generated file to compare it
 * against the store, and a reader with a bound of its own would either refuse a
 * passphrase the renderer wrote or truncate one -- and a truncated passphrase
 * compares unequal to the store's, which restarts a working access point on
 * every reconcile.
 */
#define NCFG_HOSTAPD_PASSPHRASE_MIN 8u
#define NCFG_HOSTAPD_PASSPHRASE_MAX 63u

/*
 * Something the document asks for that this build cannot render.
 *
 * A code beside the sentence, because the sentence is for an operator and the
 * code is for a check: the Rust's cases compare an enum variant, and a port
 * that could only compare prose would pass against a refusal that names the
 * wrong thing in the right words.
 *
 * `NonUtf8CtrlDir` has no counterpart. A path in C is bytes and goes into the
 * file as bytes, so the question the Rust had to ask does not arise.
 */
typedef enum {
	NCFG_HOSTAPD_OK,
	/* `security { eap }` on an access point. An access point using EAP
	 * authenticates against a RADIUS server and the document has no field for
	 * one -- an `eap` block on an `access_point` describes a *client's*
	 * credentials, which is the wrong end of the exchange. */
	NCFG_HOSTAPD_ENTERPRISE_NEEDS_RADIUS,
	NCFG_HOSTAPD_MISSING_PASSPHRASE,
	/* Outside the 8..=63 range `wpa_passphrase` accepts. **The field's range
	 * and not WPA's** (0205): an access point that writes only `sae_password`
	 * has no such limit and is not checked against it. */
	NCFG_HOSTAPD_PASSPHRASE_LENGTH,
	NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE,
	NCFG_HOSTAPD_UNKNOWN_BAND,
	/* No network of this security on 6 GHz: open, or WPA2 alone (10.959). */
	NCFG_HOSTAPD_SIX_GIGAHERTZ,
	NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
	NCFG_HOSTAPD_MALFORMED_REGDOM,
	/* FT-SAE without its resolved key, or without the radio's address to
	 * name the access point by -- each an access point that would come up
	 * offering a fast roam it cannot complete. */
	NCFG_HOSTAPD_MISSING_ROAMING_KEY,
	NCFG_HOSTAPD_MISSING_ADDRESS
} ncfg_hostapd_unsupported_t;

/*
 * One `key=value` line of the file.
 *
 * **Sensitivity is per line rather than per file.** An operator debugging an
 * access point wants to see `hw_mode` and `channel`, and a blanket "the
 * configuration contains a secret, so here is nothing" is how people end up
 * reading the real file with `cat` instead.
 */
typedef struct {
	char *key;   /* `ssid2`, `wpa_key_mgmt`, ... */
	char *value; /* exactly as it goes in the file */
	int   sensitive;
} ncfg_hostapd_line_t;

typedef struct {
	ncfg_hostapd_line_t *at;
	size_t               count;
	size_t               capacity;
} ncfg_hostapd_lines_t;

void ncfg_hostapd_lines_free(ncfg_hostapd_lines_t *lines);

/* The value of one key, or NULL. For a caller reading back what it rendered. */
const char *ncfg_hostapd_value_of(const ncfg_hostapd_lines_t *lines, const char *key);

/*
 * Render one access point.
 *
 * `passphrase` is the already-resolved secret, or NULL for a network that needs
 * none. `ctrl_dir` is where the control sockets and the station list live, and
 * is a parameter for the same reason the run directory is.
 *
 * 0 with the code in `*why` (which may be NULL) and a sentence in `err`. The
 * sentence never carries the passphrase -- a length is said, a value is not.
 */
/*
 * What the machine running an access point knows about its radio and the
 * document does not say.
 *
 * `bridge` is the bridge the radio is in, or NULL. hostapd is told it as
 * `bridge`, since only hostapd can bridge the radio -- after making it an
 * access point -- and as `wds_bridge` where the access point takes
 * four-address stations, whose interfaces join nothing otherwise. Both
 * measured (10.587 item 4). It is also where the access points of a network
 * reach each other: FT-SAE's key exchange (RRB) goes over it.
 *
 * `address` is the radio's MAC, or NULL. FT-SAE names each access point by
 * it, because the exchange needs every access point of a network to have a
 * name of its own -- measured: with one name shared, a WPA3 roam is not a
 * fast one.
 */
typedef struct {
	const char *bridge;
	const char *address;
	/* The radio has 802.11n, so the access point is given `ieee80211n=1`
	 * (10.596). */
	int         high_throughput;
	/* And what widths it can do, and 802.11ac (10.597, 10.598). */
	ncfg_radio_widths_t widths;
} ncfg_hostapd_local_t;


/* `roaming_key` is the resolved `roaming_key` secret, or NULL; it is what
 * `passphrase` is for the passphrase. */
int ncfg_hostapd_config(const ncfg_access_point_t *access_point,
    const ncfg_hostapd_local_t *local, const char *ctrl_dir, const char *passphrase,
    const char *roaming_key, ncfg_hostapd_lines_t *out, ncfg_hostapd_unsupported_t *why,
    char *err, size_t err_size);

/* The file, with secrets in it. **Never log this.** */
char *ncfg_hostapd_to_file(const char *id, const ncfg_hostapd_lines_t *lines, char *err,
    size_t err_size);

/* The file as it is safe to print: every sensitive value replaced, everything
 * else kept. */
char *ncfg_hostapd_to_redacted(const char *id, const ncfg_hostapd_lines_t *lines, char *err,
    size_t err_size);

/*
 * The station list as hostapd reads it, with the policy recorded above it.
 *
 * One address per line. hostapd accepts an optional VLAN id after the address,
 * which nothing here writes: putting a station on a VLAN is an `interface`
 * question and the document says it there.
 *
 * **The first line is the record 0041 needs.** `macaddr_acl` is not readable
 * over the control socket -- `GET_CONFIG` reports the SSID, the BSSID and the
 * ciphers and says nothing about it -- so without a record netcfgd could
 * converge the lists of a running access point without knowing which one it
 * reads, and an operator who flipped `deny` to `allow` would get an open
 * network reported as converged.
 *
 * It is a comment because `hostapd_config_read_maclist` skips a line whose
 * *first byte* is `#`, at column zero with no leading whitespace allowed. It is
 * short for a second reason from the same function: it reads with `fgets` into
 * a 128-byte buffer, so a longer line would arrive split, and the tail of a
 * comment is not a comment -- it would be parsed as an address, fail, and take
 * the access point down at startup.
 */
char *ncfg_hostapd_acl_contents(const ncfg_access_control_t *access_control, char *err,
    size_t err_size);

/*
 * Which policy a written station list records, if it records one.
 *
 * 0 for a file written before this record existed, and for one written by
 * something that is not netcfgd. Both mean "netcfgd does not know which list
 * this hostapd reads", which is a state the planner has to be able to say out
 * loud rather than guess at.
 */
int ncfg_hostapd_policy_in(const char *contents, int *policy_out);

/*
 * The band a `hw_mode` came from, as the document spells it.
 *
 * NULL for anything this build does not render, which is the honest answer
 * rather than a guess: a file with a mode netcfgd never writes was not written
 * by this netcfgd.
 */
const char *ncfg_hostapd_band_of_hw_mode(const char *hw_mode);


/* ------------------------------------------------------------- the files */

/*
 * The five paths one access point has, under `<run>/hostapd/`.
 *
 * Under netcfgd's own run directory rather than `/run/hostapd`, because a
 * socket in the distribution's location would be found by that distribution's
 * `hostapd_cli` and its init script, which would then be talking to an access
 * point netcfgd owns.
 */
int ncfg_hostapd_ctrl_dir(const char *run, char *out, size_t out_size, char *err,
    size_t err_size);
int ncfg_hostapd_config_path(const char *run, const char *device, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_hostapd_acl_path(const char *run, const char *device, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_hostapd_log_path(const char *run, const char *device, char *out, size_t out_size,
    char *err, size_t err_size);
/*
 * Where the access point on this device records its pid.
 *
 * netcfgd chooses the path and passes it as `-P`, which is what makes it a
 * usable marker: it names the interface and it lands in hostapd's command line,
 * so `/proc/<pid>/cmdline` can confirm that the pid belongs to *this* access
 * point rather than to whatever recycled the number (0080).
 */
int ncfg_hostapd_pid_path(const char *run, const char *device, char *out, size_t out_size,
    char *err, size_t err_size);

/*
 * Whether netcfgd's own hostapd is running on this device, and its pid.
 *
 * The sixth answer to one question, written last and for the reason the
 * comment above `ncfg_hostapd_start_args` gives: **an access point was the one
 * backend netcfgd could never tell had died.** Without it the liveness pass
 * has five kinds and a hole, `running: true` stays the only account of a
 * daemon that crashed an hour ago, and 0079's restart cannot fire for it
 * (0110).
 *
 * **The pid file's own path is the marker**, which is the strongest kind:
 * netcfgd chose it, it names the device, and `-P` puts it in hostapd's command
 * line. That is `ncfg_dhcp_running_pid`'s arrangement and the supplicant's
 * (0080); radvd and openvpn use a generated configuration and a management
 * socket instead, for want of a `-P`. 0 covers every way of not knowing -- no
 * file, no number in it, no such process, or a process that is somebody
 * else's -- and the ownership rule itself is `ncfg_process_pid_of`'s, written
 * once rather than in each of the six places that needed it.
 */
pid_t ncfg_hostapd_running_pid(const char *run, const char *device);

/*
 * Write the configuration for one access point, and say where it went.
 *
 * **Mode 0600, set on the open handle before a byte is written**, because the
 * file holds the passphrase in the clear. `open(2)`'s mode applies only when
 * the call creates the file, so rewriting one that already exists keeps
 * whatever mode it had -- measured: a file left at 0644 stayed 0644 through
 * exactly this call, and the passphrase went into it. The run directory
 * survives a restart by design, so "it cannot already exist" is not true
 * either.
 *
 * The station list is written *before* the configuration that names it:
 * hostapd refuses to start when `deny_mac_file` points at nothing, so a run
 * where this failed silently would take the access point down rather than leave
 * the list unenforced.
 */
int ncfg_hostapd_write_config(const char *run, const ncfg_access_point_t *access_point,
    const ncfg_hostapd_local_t *local, const ncfg_secret_resolver_t *resolver, char *path_out,
    size_t path_size, char *err, size_t err_size);

/*
 * Write the station list, or remove it when the document asks for none.
 *
 * Mode 0644 rather than the configuration's 0600: this holds no secret, and a
 * list of MAC addresses that only root can read is a list nobody debugging an
 * access point can read either.
 *
 * **A block that was there and is not any more removes the file.** Leaving it
 * would leave a list that nothing reads, which is worse than no file: the next
 * person to look would find an ACL and believe it.
 */
/*
 * The access point's own passwords, hostapd's `wpa_psk_file` under `dir`
 * (10.935): `keyid=NAME 00:00:00:00:00:00 PASSPHRASE` a line, 0600. Nothing
 * where it has none.
 */
int ncfg_hostapd_write_keys(const char *dir, const ncfg_access_point_t *access_point,
    const ncfg_secret_resolver_t *resolver, char *err, size_t err_size);
/* The file's text, which holds the passphrases: the caller wipes it. */
int ncfg_hostapd_keys_text(const ncfg_access_point_t *access_point,
    const ncfg_secret_resolver_t *resolver, ncfg_buf_t *out, char *err, size_t err_size);
/* `DIR/DEVICE.psk`; 0 where it does not fit. */
int ncfg_hostapd_keys_path(const char *dir, const char *device, char *out, size_t out_size);

int ncfg_hostapd_write_acl(const char *run, const ncfg_access_point_t *access_point, char *err,
    size_t err_size);

/*
 * The VLANs a RADIUS server may put a station in (10.949), hostapd's
 * `vlan_file` under `dir`: `ID RADIO.ID BRIDGE` a line, so hostapd makes the
 * VLAN's interface on the radio and adds it to the bridge. Nothing where
 * there are none. The text is `ncfg_access_point_vlans_text`, which the
 * planner compares a running access point's file against.
 */
int ncfg_hostapd_write_vlans(const char *dir, const ncfg_access_point_t *access_point,
    char *err, size_t err_size);
/* `DIR/DEVICE.vlan`; 0 where it does not fit. */
int ncfg_hostapd_vlans_path(const char *dir, const char *device, char *out, size_t out_size);

/*
 * Which policy the access point on this device was started with.
 *
 * Three answers, because the two ways of finding no policy mean opposite
 * things: **no file** is `UNSET`, since `ncfg_hostapd_write_acl` removes it when
 * the document carries no `access_control` block; **a file with no record** is
 * `UNKNOWN`, written by a netcfgd from before this existed; and a file with a
 * record is that policy. **Present and unreadable is `UNKNOWN` too** -- a file
 * netcfgd cannot open says nothing about what hostapd read out of it, and
 * reporting `UNSET` would have the planner restart an access point over a
 * permissions problem.
 *
 * This is only the truth about a *running* hostapd: the file is written by the
 * start and by nothing else, so once the process has exited it is a leftover.
 */
void ncfg_hostapd_recorded_policy(const char *run, const char *device,
    ncfg_observed_policy_t *out);

/*
 * The stations netcfgd has steered off an access point (doc/journal.md 10.595
 * item 2), `<run>/hostapd/<device>.steered`: one `<station> <unix time>
 * <imminent>` line each, the last steer of each station only. The record is
 * what keeps a station that came back from being moved again every round, so
 * it is kept for `NCFG_STEER_RECORD_SECONDS` and nothing older is read or
 * rewritten -- which also bounds the file.
 *
 * Read: what is in the record within the window, as of `now`; an absent or
 * unreadable file is nobody steered. Note: one steer, `now`, replacing that
 * station's line.
 */
#define NCFG_STEER_RECORD_SECONDS 3600

/*
 * Whether the hostapd at `path` was built with 802.11ax (10.600): whether
 * its binary carries `he_oper_chwidth`, a configuration keyword that exists
 * only where `CONFIG_IEEE80211AX` compiled its parser in. A hostapd without
 * it does not ignore `ieee80211ax=1` -- it refuses the file as an unknown
 * item and does not start, so this is asked before the line is written.
 * The answer is kept per file, by its size and modification time, so a
 * daemon's every pass does not read a megabyte. -1 where the file cannot be
 * read, which is not "no" and is not "yes".
 */
int ncfg_hostapd_program_has_he(const char *path);

/*
 * The configuration keywords netcfgd writes that a hostapd has only where
 * a build option compiled their parser in (10.600), and which of them the
 * binary at `path` carries, as a bit per entry of this table.
 *
 * **A keyword missing from the binary is certain**: hostapd matches each
 * line's key by comparing strings, so a key whose string is not in the
 * program is one it cannot accept, whatever its build options were. It
 * refuses the whole file and does not start. A keyword present is only
 * likely to be parsed, which is the direction that costs nothing.
 *
 * Read once per file, by size and modification time, as
 * `ncfg_hostapd_program_has_he` is; -1 where the file cannot be read.
 */
enum {
	NCFG_HOSTAPD_KEY_SAE,        /* sae_password: CONFIG_SAE, for WPA3 */
	NCFG_HOSTAPD_KEY_FT,         /* mobility_domain: CONFIG_IEEE80211R_AP */
	NCFG_HOSTAPD_KEY_WNM,        /* bss_transition: CONFIG_WNM_AP, 802.11v */
	NCFG_HOSTAPD_KEY_RRM,        /* rrm_neighbor_report: 802.11k */
	NCFG_HOSTAPD_KEY_WDS,        /* wds_sta: four-address stations */
	NCFG_HOSTAPD_KEY_WPS,        /* wps_state: CONFIG_WPS, joining by a button, 10.1183 */
	NCFG_HOSTAPD_KEY_VHT,        /* vht_oper_chwidth: CONFIG_IEEE80211AC */
	NCFG_HOSTAPD_KEY_HE,         /* he_oper_chwidth: CONFIG_IEEE80211AX */
	NCFG_HOSTAPD_KEY_RADIUS,     /* auth_server_addr: a RADIUS client, 10.947 */
	NCFG_HOSTAPD_KEY_COUNT
};
extern const char *const ncfg_hostapd_optional_keys[NCFG_HOSTAPD_KEY_COUNT];
int ncfg_hostapd_program_keys(const char *path, unsigned *present);
int ncfg_hostapd_steered_path(const char *run, const char *device, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_hostapd_steered_read(const char *run, const char *device, int64_t now,
    ncfg_observed_steered_t **out, size_t *count);
int ncfg_hostapd_steered_note(const char *run, const char *device, const char *station,
    int imminent, int64_t now, char *err, size_t err_size);

/*
 * How hostapd is invoked, as a list something can assert against.
 *
 * A function rather than four appends for the reason `udhcpc_start_args` is one
 * (0108): an argument list nothing can read back is one a rewrite can quietly
 * drop a flag from, and both flags here are load-bearing in ways no compiler
 * notices.
 *
 * `-B` daemonizes, which is what makes the exit status mean "hostapd started"
 * rather than "hostapd was launched" -- it forks only after the interface is
 * up, so a configuration it will not parse and a driver it cannot attach to
 * both come back as a failure rather than as a daemon that dies later.
 *
 * `-P` names the pid file, and without it an access point is the one backend
 * netcfgd can never tell has died: the liveness pass (0078) needs a handle, and
 * the recorded `running: true` would otherwise be the only account of a daemon
 * that crashed an hour ago -- so 0079's restart could not fire for it either
 * (0110).
 *
 * The order is hostapd's own usage, which puts the flags before the
 * configuration file.
 *
 * Writes at most `out_size` pointers, NULL-terminated, and returns how many
 * arguments were written excluding the terminator -- or 0 where they would not
 * fit. `argv[0]` is the program.
 */
size_t ncfg_hostapd_start_args(const char *program, const char *pid_path, const char *config_path,
    const char **out, size_t out_size);

/*
 * Start an access point.
 *
 * `program` is the hostapd to run; NULL searches `/usr/sbin` first, then
 * `PATH`. A caller that passes a path is why a check can exercise the whole
 * start without a radio and without hostapd installed.
 *
 * 0 with a message naming what failed: no hostapd installed, a document this
 * build cannot render, or hostapd refusing to start -- quoting the lines it
 * wrote rather than its exit status, because "unknown configuration item" and
 * "nl80211 driver initialization failed" send the operator to different places
 * and the *tail* of a failed start is neither of them.
 */
int ncfg_hostapd_start(const char *run, const ncfg_access_point_t *access_point,
    const ncfg_hostapd_local_t *local, const ncfg_secret_resolver_t *resolver,
    const char *program, char *err, size_t err_size);

/* Find `hostapd`, `/usr/sbin` first. Allocated, or NULL. */
char *ncfg_hostapd_binary(void);

/* ------------------------------------------- what the control socket says */

/*
 * Parse a `DENY_ACL SHOW` or `ACCEPT_ACL SHOW` reply into the observation.
 *
 * `hostapd_ctrl_iface_acl_show_mac` prints one entry per line as
 * `MACSTR " VLAN_ID=%d"`, so the address arrives in exactly the normalised
 * form. **It is normalised anyway rather than trusted**: this is one daemon
 * reading another's output, the comparison it feeds decides whether a station
 * is denied, and a mismatched case would silently re-add an address that is
 * already there on every reconcile.
 *
 * Sorted and deduplicated, so that comparing against the document's stations --
 * which the compiler sorts and deduplicates (0039) -- is a comparison of two
 * lists rather than of two sets pretending to be lists. Without it a plan would
 * differ on ordering alone and never converge.
 *
 * An empty list is an empty reply: the printer returns zero bytes when there is
 * nothing to print, so "denies nobody" and "nothing to say" are one answer.
 *
 * The VLAN suffix is dropped. netcfgd never writes one (0039), so the only
 * value it can see is hostapd's default of 0, and carrying a field the document
 * cannot express would be state nothing could ever reconcile.
 */
int ncfg_hostapd_parse_acl_show(const char *reply, char ***out, size_t *count_out, char *err,
    size_t err_size);

void ncfg_hostapd_stations_free(char **stations, size_t count);

/*
 * One associated station, as hostapd reports it.
 *
 * **Every field but the address is optional because hostapd genuinely omits
 * them.** `hostapd_get_sta_info` writes nothing at all when
 * `hostapd_drv_read_sta_data` fails, so a station with no `signal=`, no
 * `rx_bytes=` and no `connected_time=` is a normal reply and not a malformed
 * one -- a parser that required `signal=` would drop a client that is really
 * there, which is the worst way for this feature to be wrong.
 */
typedef struct {
	char          address[18]; /* normalised the way an `access_control` list is */
	int           authorized;  /* finished authenticating, not merely associated */
	ncfg_optint_t signal_dbm;  /* closer to zero is stronger */
	ncfg_optint_t connected_seconds;
	ncfg_optint_t inactive_msec;
	ncfg_optint_t rx_bytes;
	ncfg_optint_t tx_bytes;
	/* It takes BSS transition requests: bit 19 of its extended capabilities
	 * (`ext_capab`, hex, least significant octet first), measured on a
	 * wpa_supplicant station (doc/journal.md 10.595). */
	int           bss_transition;
	/* Which of the access point's keys it joined with, by the name the key
	 * was written under (`keyid=` in hostapd's per-key file, 10.935); ""
	 * for the network's one passphrase. Only a name netcfgd could have
	 * written -- a key's name -- is kept. */
	char          keyid[49];
	/* Who it logged in as through 802.1X (10.948): hostapd's
	 * `dot1xAuthSessionUserName`, which is the identity the station gave
	 * until the RADIUS server's Access-Accept names somebody, and then that
	 * name -- so an anonymous outer identity is replaced by the user the
	 * server accepted, where the server says. "" where nobody logged in.
	 * Kept only when printable and short enough to be whole; a claim
	 * until `authorized`, and reported only then. */
	char          user[254];
} ncfg_hostapd_station_t;

/*
 * One station's MIB block, or 0 at the end of the walk.
 *
 * **The walk ends on an empty reply.** `hostapd_ctrl_iface_sta_mib` returns
 * zero bytes for a null station, so `STA-FIRST` with nobody associated and
 * `STA-NEXT <last>` at the end of the list are the same answer -- and so is
 * `FAIL`, which is what hostapd answers for an address it does not know.
 * Neither is an error worth showing somebody.
 */
int ncfg_hostapd_parse_station(const char *reply, ncfg_hostapd_station_t *out);

/* What came of the join button (10.1183). */
typedef enum {
	NCFG_HOSTAPD_BUTTON_IDLE = 0, /* not pressed since hostapd started */
	NCFG_HOSTAPD_BUTTON_WAITING,
	NCFG_HOSTAPD_BUTTON_JOINED,
	NCFG_HOSTAPD_BUTTON_EXPIRED,  /* two minutes, and nobody */
	NCFG_HOSTAPD_BUTTON_OVERLAP,  /* two devices at once, so neither */
	NCFG_HOSTAPD_BUTTON_FAILED    /* one tried and did not get through it */
} ncfg_hostapd_button_t;

/* `WPS_GET_STATUS`, and in `station` who it was, "" where it does not say. */
ncfg_hostapd_button_t ncfg_hostapd_parse_button(const char *reply,
    char station[NCFG_STATION_ADDRESS_SIZE]);
/* The word a client is told it by. */
const char *ncfg_hostapd_button_word(ncfg_hostapd_button_t button);

#endif /* NCFG_HOSTAPD_H */
