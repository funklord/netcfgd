/*
 * hostapd_test.c -- the file hostapd reads, and the credential that must not
 * leave it.
 *
 * WHAT THESE CASES ARE FOR
 *   The rendering cases are the Rust's, each keeping the sentence that says
 *   which defect it is about. The ones that are not obvious:
 *
 *   * **Only the arms that write `wpa_passphrase` are length-checked** (0205).
 *     Asked of hostapd 2.10 with 70 characters, `wpa_passphrase` gives "invalid
 *     WPA passphrase length 70 (expected 8..63)" and `sae_password` is parsed
 *     without complaint -- so netcfgd was refusing a WPA3 access point that
 *     hostapd would have run, and telling the operator it was WPA's rule.
 *   * **A channel in no band is refused even with no band declared.** Inferring
 *     a band from the channel and then not checking it is how channel 20 became
 *     `hw_mode=a`: a 5 GHz mode on a channel that only exists in 2.4 GHz.
 *   * **A regdom is advertised as well as recorded**, and brings radar
 *     detection with it (0232) -- hostapd defaults DFS support off and
 *     documents it as "required on outdoor 5 GHz channels in most countries of
 *     the world", and the pair travels together because hostapd says
 *     `ieee80211h` "can be used only with ieee80211d=1".
 *   * **Transition mode still protects SAE.** Without `sae_require_mfp` an
 *     attacker could downgrade every client to WPA2, which is the thing
 *     transition mode is accused of.
 *   * **The record is short enough that hostapd reads it as one line.**
 *     `hostapd_config_read_maclist` reads with `fgets` into a 128-byte buffer
 *     and treats a line as a comment only when its first byte is `#`; a longer
 *     record would arrive split, and the tail would be parsed as an address,
 *     fail, and take the access point down at startup.
 *   * **A rewritten configuration is still only readable by root.**
 *     `.mode()` applies when `open(2)` creates the file and not otherwise, so
 *     rewriting one that already exists kept whatever mode it had -- measured:
 *     a file left at 0644 stayed 0644 through exactly the write that put the
 *     passphrase in it. The pre-existing file here is 0644 deliberately, since
 *     the first write is the case that always worked.
 *   * **The reply parsers' cases**, which came from reading hostapd's own
 *     source rather than its documentation: an empty reply is an answer, a
 *     station with no driver statistics is still a station, and a VLAN
 *     assignment is still an address.
 *
 * AND THE SWEEP
 *   `secrets_test.c`'s method, applied to the one module whose whole risk is a
 *   credential: one `CANARY` passphrase, every failure this module can produce
 *   driven with it, and three channels then read back for the value -- every
 *   `err` buffer, this process' whole standard error, and the redacted
 *   rendering. **And the sweep is checked for being vacuous**: the canary is
 *   asserted to be in the real file first, so the channels really are empty
 *   rather than the material never having been in this process.
 *
 * NOTHING OUTSIDE ITS OWN DIRECTORY, AND NO RADIO
 *   The real netcfgd is running here. Every path is under one `mkdtemp`
 *   directory and is passed explicitly; the secrets directory is one this test
 *   made, never `/etc/netcfgd/secrets`; and the program started is a shell
 *   script this test wrote. Nothing here runs hostapd or touches a radio.
 */
#include "ncfg/base.h"
#include "ncfg/document.h"
#include "ncfg/hostapd.h"
#include "ncfg/login.h"
#include "ncfg/observed.h"
#include "ncfg/secrets.h"

#include "testdir.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The value nothing may repeat. Distinctive enough that finding it in a buffer
 * is never a coincidence, and 48 octets so it fits `wpa_passphrase`. */
#define CANARY "zq7-CANARY-hostapd-passphrase-never-printed-4f1e"

static int    failures;
static char   every_message[64u * 1024u];
static size_t every_message_length;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

/* Keep a diagnostic for the sweep, and hand it back for a caller that wants to
 * look at it now. */
static const char *kept(const char *message)
{
	size_t length = strlen(message);

	if (every_message_length + length + 2u < sizeof(every_message)) {
		memcpy(every_message + every_message_length, message, length);
		every_message_length += length;
		every_message[every_message_length++] = '\n';
		every_message[every_message_length] = '\0';
	}
	return message;
}

static void check_text(const char *got, const char *want, const char *what)
{
	int same = got != NULL && strcmp(got, want) == 0;

	check(same, what);
	if (!same) {
		printf("  wanted: %s\n  got:    %s\n", want, got ? got : "(null)");
	}
}

/* ------------------------------------------------------------- fixtures */

static ncfg_access_point_t point_of(int security_kind, int proto)
{
	ncfg_access_point_t point;

	memset(&point, 0, sizeof(point));
	point.id = (char *)(void *)"guest";
	point.ssid.has = 1;
	point.ssid.length = 5u;
	memcpy(point.ssid.bytes, "guest", 5u);
	point.device = (char *)(void *)"wlan0";
	point.security.kind = security_kind;
	point.security.psk.proto = proto;
	point.security.psk.passphrase.provider = NCFG_SECRET_PROVIDER_FILE;
	point.security.psk.passphrase.name = (char *)(void *)"guest";
	point.channel.has = 1;
	point.channel.value = 6;
	return point;
}

/* Render, and complain rather than crash where a fixture was supposed to
 * render and did not. */
static int rendered(const ncfg_access_point_t *point, const char *passphrase,
    ncfg_hostapd_lines_t *out)
{
	char message[NCFG_ERROR_MAX];
	int  ok;

	message[0] = '\0';
	ok = ncfg_hostapd_config(point, NULL, "/run/netcfgd/hostapd", passphrase, NULL, out, NULL,
	    message, sizeof(message));
	if (!ok) {
		printf("  this access point was expected to render: %s\n", kept(message));
	}
	return ok;
}

/* Render on a machine with `local`, expecting a refusal, and say which one it
 * was. */
static int refused_on(const ncfg_access_point_t *point, const ncfg_hostapd_local_t *local,
    const char *passphrase, const char *roaming_key, ncfg_hostapd_unsupported_t want,
    const char *what)
{
	ncfg_hostapd_lines_t       lines;
	ncfg_hostapd_unsupported_t why = NCFG_HOSTAPD_OK;
	char                       message[NCFG_ERROR_MAX];
	int                        ok;

	message[0] = '\0';
	ok = ncfg_hostapd_config(point, local, "/run", passphrase, roaming_key, &lines, &why,
	    message, sizeof(message));
	if (ok) {
		ncfg_hostapd_lines_free(&lines);
	}
	(void)kept(message);
	check(!ok && why == want, what);
	if (ok || why != want) {
		printf("  said: %s\n", message);
	}
	return !ok;
}

/* Render, expecting a refusal, and say which one it was. */
static int refused(const ncfg_access_point_t *point, const char *passphrase,
    ncfg_hostapd_unsupported_t want, const char *what)
{
	return refused_on(point, NULL, passphrase, NULL, want, what);
}

/* --------------------------------------------------------- the rendering */

static void an_open_network_carries_no_wpa_lines(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	if (!rendered(&point, NULL, &lines)) {
		check(0, "an open network renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "ssid2"), "6775657374",
	    "an SSID goes in as bare hex, because `ssid=` is text and an SSID is octets");
	check_text(ncfg_hostapd_value_of(&lines, "hw_mode"), "g", "channel 6 is 2.4 GHz");
	check_text(ncfg_hostapd_value_of(&lines, "channel"), "6", "and the channel is the one asked "
	                             "for");
	check(ncfg_hostapd_value_of(&lines, "wpa") == NULL &&
	    ncfg_hostapd_value_of(&lines, "wpa_key_mgmt") == NULL,
	    "an open network carries no wpa lines at all");
	ncfg_hostapd_lines_free(&lines);
}

static void wpa2_uses_a_passphrase_and_wpa3_uses_sae(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	if (rendered(&point, CANARY, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-PSK", "WPA2 is WPA-PSK");
		check_text(ncfg_hostapd_value_of(&lines, "wpa_passphrase"), CANARY,
		    "and the passphrase goes in exactly as the operator wrote it");
		check(ncfg_hostapd_value_of(&lines, "sae_password") == NULL,
		    "with no sae_password beside it");
		/* WPA2 must not require management frame protection: a client that
		 * cannot do it is the entire reason somebody chose WPA2. */
		check(ncfg_hostapd_value_of(&lines, "ieee80211w") == NULL,
		    "and no ieee80211w, since a client that cannot do it is why WPA2 was chosen");
		ncfg_hostapd_lines_free(&lines);
	}

	point.security.psk.proto = NCFG_PSK_PROTO_WPA3;
	if (rendered(&point, CANARY, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "SAE", "WPA3 is SAE");
		check_text(ncfg_hostapd_value_of(&lines, "sae_password"), CANARY,
		    "carried in sae_password");
		check(ncfg_hostapd_value_of(&lines, "wpa_passphrase") == NULL,
		    "and not in wpa_passphrase");
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211w"), "2",
		    "with management frame protection required, which WPA3 is not WPA3 without");
		check_text(ncfg_hostapd_value_of(&lines, "wpa"), "2",
		    "and `wpa=2`, because there is no wpa=3 -- the generation is the key management");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void transition_mode_offers_both_and_still_protects_sae(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2_WPA3);
	ncfg_hostapd_lines_t lines;

	if (!rendered(&point, CANARY, &lines)) {
		check(0, "transition mode renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-PSK SAE",
	    "transition mode offers both key managements");
	check_text(ncfg_hostapd_value_of(&lines, "wpa_passphrase"), CANARY, "with both fields set");
	check_text(ncfg_hostapd_value_of(&lines, "sae_password"), CANARY, "from the one value");
	check_text(ncfg_hostapd_value_of(&lines, "ieee80211w"), "1",
	    "protection optional overall, since a WPA2 client cannot do it");
	check_text(ncfg_hostapd_value_of(&lines, "sae_require_mfp"), "1",
	    "and required for whoever negotiates SAE, or the mode is a downgrade for everybody");
	ncfg_hostapd_lines_free(&lines);
}

/*
 * The length limit is `wpa_passphrase`'s, and only two arms emit one.
 *
 * 0205 settled this for the station and left the access point enforcing 8..=63
 * for all three, under a comment saying hostapd checks it anyway. It does --
 * for the field it checks.
 */
static void only_the_arms_that_write_wpa_passphrase_are_length_checked(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA3);
	ncfg_hostapd_lines_t lines;
	char                 very_long[71];

	memset(very_long, 'a', sizeof(very_long) - 1u);
	very_long[sizeof(very_long) - 1u] = '\0';

	/* WPA3 alone writes `sae_password` and nothing else, so nothing downstream
	 * limits it and neither does this. */
	if (rendered(&point, very_long, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "sae_password"), very_long,
		    "a 70-octet WPA3 passphrase is rendered, because hostapd takes one");
		check(ncfg_hostapd_value_of(&lines, "wpa_passphrase") == NULL,
		    "and nothing writes it into the field that is length-checked");
		ncfg_hostapd_lines_free(&lines);
	}

	/* Transition mode keeps the limit, because it writes `wpa_passphrase` too. */
	point.security.psk.proto = NCFG_PSK_PROTO_WPA2_WPA3;
	(void)refused(&point, very_long, NCFG_HOSTAPD_PASSPHRASE_LENGTH,
	    "transition mode keeps the limit, because it writes wpa_passphrase too");
	point.security.psk.proto = NCFG_PSK_PROTO_WPA2;
	(void)refused(&point, very_long, NCFG_HOSTAPD_PASSPHRASE_LENGTH,
	    "and plain WPA2, which is the case the rule was written for");

	/* The short end is not special-cased either way: SAE has no minimum in
	 * hostapd, and the two arms that carry `wpa_passphrase` do. */
	point.security.psk.proto = NCFG_PSK_PROTO_WPA2_WPA3;
	(void)refused(&point, "short", NCFG_HOSTAPD_PASSPHRASE_LENGTH,
	    "the short end is checked for the same two arms");
	point.security.psk.proto = NCFG_PSK_PROTO_WPA3;
	if (rendered(&point, "short", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "sae_password"), "short",
		    "and not for WPA3, which has no minimum in hostapd either");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void owe_needs_no_secret(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OWE, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	if (!rendered(&point, NULL, &lines)) {
		check(0, "an OWE network renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "OWE", "OWE needs no secret");
	check_text(ncfg_hostapd_value_of(&lines, "ieee80211w"), "2",
	    "and requires management frame protection");
	ncfg_hostapd_lines_free(&lines);
}

/*
 * FT-SAE: WPA3 clients roam fast once a `roaming_key` lets the access points
 * hand each other their keys, each line as the vm experiment of 10.587 found
 * hostapd needs it -- every access point named by its radio, and the key
 * holders wildcarded, so nothing lists the others.
 *
 * The key is SHA-256 over `roamingsecret`, computed outside this program with
 * `printf %s roamingsecret | sha256sum`: an access point netcfgd does not run
 * is given exactly that, so it is checked against the number.
 */
static void fast_roaming_carries_sae_keys_under_a_roaming_key(void)
{
	static const char          digest[] =
	    "1e76efa2f1c48e99dc6ed03ae8cfd81a88ccc960995b427cccd51d47cc168e2f";
	ncfg_access_point_t        point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA3);
	ncfg_secret_ref_t          key = { NCFG_SECRET_PROVIDER_FILE, (char *)(void *)"roam" };
	const ncfg_hostapd_local_t local = { "br0", "02:00:00:AB:01:00", 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t       lines;
	char                       message[NCFG_ERROR_MAX];
	char                       want[160];
	char                      *redacted;

	point.fast_roaming = 1;
	point.roaming_key = &key;
	if (!ncfg_hostapd_config(&point, &local, "/run", "correcthorse", "roamingsecret", &lines,
	    NULL, message, sizeof(message))) {
		printf("  %s\n", kept(message));
		check(0, "a WPA3 access point with fast roaming and a roaming key renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "SAE FT-SAE",
	    "WPA3 with a roaming key offers FT-SAE beside SAE");
	check_text(ncfg_hostapd_value_of(&lines, "nas_identifier"), "netcfgd-8498-020000ab0100",
	    "  each access point is named by its radio, since a shared name makes the target "
	    "take itself for the key holder");
	(void)snprintf(want, sizeof(want), "ff:ff:ff:ff:ff:ff * %s", digest);
	check_text(ncfg_hostapd_value_of(&lines, "r0kh"), want,
	    "  the keys are asked of every access point on the segment");
	(void)snprintf(want, sizeof(want), "00:00:00:00:00:00 00:00:00:00:00:00 %s", digest);
	check_text(ncfg_hostapd_value_of(&lines, "r1kh"), want,
	    "  and any is answered, under SHA-256 of the secret");
	redacted = ncfg_hostapd_to_redacted(point.id, &lines, message, sizeof(message));
	check(redacted && !strstr(redacted, digest),
	    "  the key is a secret: the printable file does not carry it");
	free(redacted);
	ncfg_hostapd_lines_free(&lines);

	point.security.psk.proto = NCFG_PSK_PROTO_WPA2_WPA3;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", "roamingsecret", &lines,
	    NULL, message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"),
		    "WPA-PSK FT-PSK SAE FT-SAE",
		    "transition mode with a roaming key roams both kinds of client fast");
		check_text(ncfg_hostapd_value_of(&lines, "ft_psk_generate_local"), "1",
		    "  its WPA2 clients still by local derivation, which distinct names do not "
		    "disturb");
		ncfg_hostapd_lines_free(&lines);
	} else {
		check(0, "transition mode with a roaming key renders");
	}

	(void)refused_on(&point, &local, "correcthorse", NULL, NCFG_HOSTAPD_MISSING_ROAMING_KEY,
	    "an unresolved roaming key is refused rather than rendered as a roam that fails");
	{
		const ncfg_hostapd_local_t nowhere = { "br0", NULL, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

		(void)refused_on(&point, &nowhere, "correcthorse", "roamingsecret",
		    NCFG_HOSTAPD_MISSING_ADDRESS,
		    "and so is a radio whose address is not known");
	}
}

/*
 * FT-EAP (10.1211): a login's keys handed on the same way, and let go when hostapd would
 * forget the login itself.
 */
static void fast_roaming_carries_logins_keys(void)
{
	ncfg_access_point_t        point = point_of(NCFG_SECURITY_RADIUS, NCFG_PSK_PROTO_WPA2);
	ncfg_secret_ref_t          key = { NCFG_SECRET_PROVIDER_FILE, (char *)(void *)"roam" };
	const ncfg_hostapd_local_t local = { "br0", "02:00:00:AB:01:00", 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t       lines;
	char                       message[NCFG_ERROR_MAX];

	point.security.radius.server = (char *)(void *)"192.0.2.5";
	point.fast_roaming = 1;
	point.roaming_key = &key;
	if (!ncfg_hostapd_config(&point, &local, "/run", "shared", "roamingsecret", &lines, NULL,
	    message, sizeof(message))) {
		printf("  %s\n", kept(message));
		check(0, "a RADIUS access point with fast roaming renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-EAP WPA-EAP-SHA256 FT-EAP",
	    "a RADIUS network with a roaming key offers FT-EAP beside the rest");
	check_text(ncfg_hostapd_value_of(&lines, "nas_identifier"), "netcfgd-8498-020000ab0100",
	    "  each access point named by its radio");
	check(ncfg_hostapd_value_of(&lines, "r0kh") && ncfg_hostapd_value_of(&lines, "r1kh"),
	    "  handing the keys on");
	check_text(ncfg_hostapd_value_of(&lines, "ft_r0_key_lifetime"), "43200",
	    "  for twelve hours and not fourteen days");
	check(!ncfg_hostapd_value_of(&lines, "ft_psk_generate_local"), "  with no passphrase to derive from");
	ncfg_hostapd_lines_free(&lines);
	(void)refused_on(&point, &local, "shared", NULL, NCFG_HOSTAPD_MISSING_ROAMING_KEY,
	    "  and refused where the key was not resolved");
}

/*
 * Fast roaming: 802.11r by FT-PSK, each line as the two-access-point hwsim
 * experiment of 10.587 found hostapd needs it.
 *
 * `8498` is the first two octets of SHA-256 over `guest`, computed outside
 * this program -- the derivation is what lets two machines agree without
 * being told, so it is checked against a number and not against itself.
 */
static void fast_roaming_is_ft_psk_derived_where_it_runs(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	point.fast_roaming = 1;
	if (!rendered(&point, "correcthorse", &lines)) {
		check(0, "a WPA2 access point with fast roaming renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-PSK FT-PSK",
	    "fast roaming offers FT-PSK beside WPA-PSK, so a client without 802.11r still joins");
	check_text(ncfg_hostapd_value_of(&lines, "mobility_domain"), "8498",
	    "the mobility domain is derived from the SSID");
	check_text(ncfg_hostapd_value_of(&lines, "nas_identifier"), "netcfgd-8498",
	    "and so is the key holder's name, which hostapd refuses FT without");
	check_text(ncfg_hostapd_value_of(&lines, "ft_psk_generate_local"), "1",
	    "each access point derives the keys itself, so nothing is shared");
	check_text(ncfg_hostapd_value_of(&lines, "ft_over_ds"), "0",
	    "over the air, not through the LAN");
	check_text(ncfg_hostapd_value_of(&lines, "bss_transition"), "1",
	    "and 802.11v transition management is advertised");
	ncfg_hostapd_lines_free(&lines);

	point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2_WPA3);
	point.fast_roaming = 1;
	point.mobility_domain = (char *)(void *)"4F2A";
	if (rendered(&point, "correcthorse", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-PSK FT-PSK SAE",
		    "transition mode roams its WPA2 clients fast and offers SAE as before");
		check_text(ncfg_hostapd_value_of(&lines, "mobility_domain"), "4f2a",
		    "a stated domain is used, in hostapd's lower case");
		ncfg_hostapd_lines_free(&lines);
	}

	point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "r0kh") == NULL &&
		        ncfg_hostapd_value_of(&lines, "r1kh") == NULL,
		    "FT-PSK alone exchanges no keys, so names no key holders");
		check(ncfg_hostapd_value_of(&lines, "mobility_domain") == NULL &&
		        ncfg_hostapd_value_of(&lines, "bss_transition") == NULL,
		    "without it, no 802.11r or 802.11v line is written");
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-PSK",
		    "  and the key management is what it was");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* 802.11n where the radio has it, and only there (10.596): HT20 with no
 * `ht_capab`, which every HT radio can do. */
static void a_radio_with_802_11n_is_given_it(void)
{
	ncfg_access_point_t        point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	const ncfg_hostapd_local_t ht = { NULL, NULL, 1, { 0, 0, 0, 0, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t       lines;
	char                       message[NCFG_ERROR_MAX];

	if (ncfg_hostapd_config(&point, &ht, "/run", "correcthorse", NULL, &lines, NULL, message,
	    sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211n"), "1",
		    "an access point on a radio with 802.11n is given it");
		check(ncfg_hostapd_value_of(&lines, "ht_capab") == NULL,
		    "  as HT20 with no optional capabilities, which every HT radio has");
		ncfg_hostapd_lines_free(&lines);
	} else {
		check(0, "an access point on a radio with 802.11n renders");
	}
	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "ieee80211n") == NULL,
		    "and one on a radio without it, or not known to have it, is not");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* One access point on a band and channel, for the width rule. */
static ncfg_channel_plan_t plan_of(const char *band, int64_t channel, int64_t width,
    int forty_24, int forty_5, int vht)
{
	ncfg_access_point_t point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_radio_widths_t radio = { forty_24, forty_5, vht, vht > 1, 0, 0, 0, 0 };
	ncfg_channel_plan_t plan;
	char                text[4];

	(void)snprintf(text, sizeof(text), "%s", band ? band : "");
	point.band = band ? text : NULL;
	point.channel.has = channel >= 0;
	point.channel.value = channel >= 0 ? channel : 0;
	point.width.has = width > 0;
	point.width.value = width;
	ncfg_access_point_channel_plan(&point, &radio, &plan, NULL);
	return plan;
}

static int secondary_of(const char *band, int64_t channel, int64_t width, int forty_24,
    int forty_5)
{
	return plan_of(band, channel, width, forty_24, forty_5, 0).secondary;
}

/*
 * 40 MHz, and which way (10.597). Measured against hostapd 2.10 on hwsim: the
 * wrong direction, and a secondary the domain forbids, each make it refuse to
 * start rather than run at 20 MHz -- so every pair here is one the band plan
 * fixes, and a channel without a safe one is 20 MHz.
 */
static void forty_megahertz_is_given_only_where_it_can_start(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_local_t local = { NULL, NULL, 1, { 0, 1, 0, 0, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t lines;
	char                 message[NCFG_ERROR_MAX];
	char                 five[] = "5";
	const char          *why = NULL;

	check(secondary_of("5", 36, 0, 0, 1) == 1 && secondary_of("5", 40, 0, 0, 1) == -1 &&
	    secondary_of("5", 44, 0, 0, 1) == 1 && secondary_of("5", 64, 0, 0, 1) == -1,
	    "on 5 GHz, 40 MHz by default, up from 36 and 44 and down from 40 and 64");
	check(secondary_of("5", 100, 0, 0, 1) == 1 && secondary_of("5", 136, 0, 0, 1) == -1 &&
	    secondary_of("5", 149, 0, 0, 1) == 1 && secondary_of("5", 161, 0, 0, 1) == -1,
	    "  and so through 100 to 136 and 149 to 161");
	check(secondary_of("5", 140, 0, 0, 1) == 0 && secondary_of("5", 144, 0, 0, 1) == 0 &&
	    secondary_of("5", 165, 0, 0, 1) == 0,
	    "  while 140, 144 and 165, whose partner some domain lacks, stay at 20 MHz");
	check(secondary_of("5", -1, 0, 0, 1) == 1,
	    "  and with no channel, automatic selection is told up, which it pairs");
	check(secondary_of("5", 36, 20, 0, 1) == 0, "a `width = 20` on 5 GHz is 20 MHz");
	check(secondary_of("5", 36, 0, 1, 0) == 0,
	    "a radio that can do 40 MHz only on 2.4 GHz is 20 MHz on 5");
	check(secondary_of(NULL, 1, 0, 1, 1) == 0, "on 2.4 GHz, 20 MHz by default");
	check(secondary_of(NULL, 1, 40, 1, 1) == 1 && secondary_of(NULL, 11, 40, 1, 1) == -1,
	    "  and `width = 40` there goes up from 1 and down from 11");
	check(secondary_of(NULL, -1, 40, 1, 1) == 0,
	    "  but not with no channel, whose direction cannot be known beforehand");
	point.band = NULL;
	point.channel.has = 0;
	point.width.has = 1;
	point.width.value = 40;
	why = NULL;
	{
		ncfg_radio_widths_t radio = { 1, 1, 0, 0, 0, 0, 0, 0 };
		ncfg_channel_plan_t plan;

		ncfg_access_point_channel_plan(&point, &radio, &plan, &why);
	}
	check(why && strstr(why, "needs a `channel`"), "  and says so");
	point.width.has = 0;

	point.band = five;
	point.channel.has = 1;
	point.channel.value = 36;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "ht_capab"), "[HT40+]",
		    "an access point on 36 is written [HT40+]");
		ncfg_hostapd_lines_free(&lines);
	}
	point.channel.value = 165;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check(ncfg_hostapd_value_of(&lines, "ht_capab") == NULL &&
		    ncfg_hostapd_value_of(&lines, "ieee80211n") != NULL,
		    "  and one on 165 no ht_capab at all, still 802.11n");
		ncfg_hostapd_lines_free(&lines);
	}
}

/*
 * 80 MHz and 802.11ac (10.598). The centre is the block's, which hwsim does
 * not check -- measured, a wrong one ran -- so it is pinned here, block by
 * block. 132-144 is left out with 144; a wider width that cannot be given
 * falls back one step, and says why.
 */
static void eighty_megahertz_is_the_block_the_channel_is_in(void)
{
	static const int channel[] = { 36, 40, 44, 48, 52, 64, 100, 112, 116, 128, 149, 161 };
	static const int centre[] = { 42, 42, 42, 42, 58, 58, 106, 106, 122, 122, 155, 155 };
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_local_t local = { NULL, NULL, 1, { 0, 1, 1, 1, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t lines;
	ncfg_channel_plan_t  plan;
	char                 message[NCFG_ERROR_MAX];
	char                 five[] = "5";
	size_t               at;
	int                  all = 1;

	for (at = 0; at < sizeof(channel) / sizeof(channel[0]); at++) {
		plan = plan_of("5", channel[at], 0, 0, 1, 1);
		if (plan.width != 80 || plan.centre != centre[at] || !plan.vht ||
		    plan.secondary != (channel[at] % 8 == 4 || channel[at] % 8 == 5 ? 1 : -1)) {
			printf("  channel %d: width %d, centre %d, secondary %d\n", channel[at], plan.width,
			    plan.centre, plan.secondary);
			all = 0;
		}
	}
	check(all, "an 802.11ac radio on 5 GHz is 80 MHz by default, centred on its block");
	plan = plan_of("5", 132, 0, 0, 1, 1);
	check(plan.width == 40 && plan.vht, "  except 132 to 140, whose block needs 144: 40 MHz there");
	plan = plan_of("5", 165, 0, 0, 1, 1);
	check(plan.width == 20 && plan.vht, "  and 165, with no partner at all, 20 -- still 802.11ac");
	plan = plan_of("5", -1, 0, 0, 1, 1);
	check(plan.width == 80 && plan.centre == 0 && plan.secondary == 1,
	    "  and with no channel, automatic selection is left to fill the centre in");
	plan = plan_of("5", 36, 0, 0, 1, 0);
	check(plan.width == 40 && !plan.vht, "a radio without 802.11ac is 40 MHz, and no 802.11ac");
	plan = plan_of("5", 36, 40, 0, 1, 1);
	check(plan.width == 40 && plan.vht, "`width = 40` on an 802.11ac radio is 40, with its rates");
	plan = plan_of(NULL, 6, 0, 1, 1, 1);
	check(plan.width == 20 && !plan.vht, "on 2.4 GHz there is no 802.11ac");

	/* 160 MHz (10.599): only when asked, with the radio's bits, a channel,
	 * and one of the two blocks; otherwise 80, saying why. `vht` of 2 below
	 * is a radio that can do 160. */
	plan = plan_of("5", 36, 160, 0, 1, 2);
	check(plan.width == 160 && plan.centre == 50 && plan.secondary == 1,
	    "`width = 160` on 36 is the block 36 to 64, centred on 50");
	plan = plan_of("5", 64, 160, 0, 1, 2);
	check(plan.width == 160 && plan.centre == 50 && plan.secondary == -1,
	    "  and so on 64, with its own direction");
	plan = plan_of("5", 100, 160, 0, 1, 2);
	check(plan.width == 160 && plan.centre == 114, "  and on 100 the block 100 to 128, on 114");
	plan = plan_of("5", 149, 160, 0, 1, 2);
	check(plan.width == 80 && plan.centre == 155,
	    "  while 149, in neither block, is 80 MHz");
	plan = plan_of("5", -1, 160, 0, 1, 2);
	check(plan.width == 80 && plan.centre == 0, "  and with no channel, 80 MHz");
	plan = plan_of("5", 36, 160, 0, 1, 1);
	check(plan.width == 80, "  and on a radio whose capability lacks 160 MHz, 80");
	plan = plan_of("5", 36, 0, 0, 1, 2);
	check(plan.width == 80, "and a radio that can do 160 is 80 MHz unless asked");

	point.band = five;
	point.channel.has = 1;
	point.channel.value = 44;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211ac"), "1",
		    "an access point on 44 is written ieee80211ac=1");
		check_text(ncfg_hostapd_value_of(&lines, "vht_oper_chwidth"), "1", "  80 MHz");
		check_text(ncfg_hostapd_value_of(&lines, "vht_oper_centr_freq_seg0_idx"), "42",
		    "  centred on 42");
		check_text(ncfg_hostapd_value_of(&lines, "ht_capab"), "[HT40+]",
		    "  with 44's own 40 MHz direction");
		ncfg_hostapd_lines_free(&lines);
	}
	point.channel.value = 100;
	point.width.has = 1;
	point.width.value = 160;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "vht_oper_chwidth"), "2",
		    "`width = 160` on 100 is written vht_oper_chwidth=2");
		check_text(ncfg_hostapd_value_of(&lines, "vht_oper_centr_freq_seg0_idx"), "114",
		    "  centred on 114");
		check_text(ncfg_hostapd_value_of(&lines, "vht_capab"), "[VHT160]",
		    "  with [VHT160], without which hostapd ran 80 MHz and said nothing");
		ncfg_hostapd_lines_free(&lines);
	}
	point.width.has = 0;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check(ncfg_hostapd_value_of(&lines, "vht_capab") == NULL,
		    "and an 80 MHz one has no vht_capab at all");
		ncfg_hostapd_lines_free(&lines);
	}
	point.channel.has = 0;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check(ncfg_hostapd_value_of(&lines, "vht_oper_chwidth") != NULL &&
		    ncfg_hostapd_value_of(&lines, "vht_oper_centr_freq_seg0_idx") == NULL,
		    "and one with no channel has the width and no centre");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* 802.11k (10.595): the file turns reports on, and the neighbours themselves
 * go over the control socket, so none of them is in it. */
static void neighbour_reports_are_two_lines_and_no_neighbours(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_neighbour_t     neighbour;
	ncfg_hostapd_lines_t lines;
	char                 bssid[] = "02:00:00:00:09:00";

	memset(&neighbour, 0, sizeof(neighbour));
	neighbour.bssid = bssid;
	neighbour.channel.has = 1;
	neighbour.channel.value = 36;
	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "rrm_neighbor_report") == NULL &&
		        ncfg_hostapd_value_of(&lines, "rrm_beacon_report") == NULL,
		    "an access point without neighbour reports writes neither line");
		ncfg_hostapd_lines_free(&lines);
	}
	point.neighbour_reports = 1;
	point.neighbours = &neighbour;
	point.neighbour_count = 1u;
	if (rendered(&point, "correcthorse", &lines)) {
		size_t at;
		int    named = 0;

		check_text(ncfg_hostapd_value_of(&lines, "rrm_neighbor_report"), "1",
		    "one with them answers a station's neighbour report request");
		check_text(ncfg_hostapd_value_of(&lines, "rrm_beacon_report"), "1",
		    "  and asks stations what they hear");
		check_text(ncfg_hostapd_value_of(&lines, "bss_transition"), "1",
		    "  and says a station may be steered, which steering then needs nothing more for");
		for (at = 0; at < lines.count; at++) {
			named |= strstr(lines.at[at].value, "02:00:00:00:09:00") != NULL;
		}
		check(!named, "  and no declared neighbour is written into the file");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* A guest network (10.648): `ap_isolate` only where the document asks. */
static void isolated_stations_are_ap_isolate(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "ap_isolate") == NULL,
		    "an access point whose stations are free writes no ap_isolate");
		ncfg_hostapd_lines_free(&lines);
	}
	point.isolate_stations = 1;
	if (rendered(&point, "correcthorse", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "ap_isolate"), "1",
		    "one keeping them apart tells hostapd to relay nothing between them");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* Joining by the button (10.1183): only where asked, and never the PIN. */
static void the_join_button_is_wps_without_its_pin(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "wps_state") == NULL,
		    "an access point without the button says nothing of WPS");
		ncfg_hostapd_lines_free(&lines);
	}
	point.join_button = 1;
	if (rendered(&point, "correcthorse", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "wps_state"), "2",
		    "one with it is set up already, so a device gets this network's passphrase");
		check_text(ncfg_hostapd_value_of(&lines, "ap_setup_locked"), "1",
		    "  and takes no PIN from outside");
		check(ncfg_hostapd_value_of(&lines, "ap_pin") == NULL, "  nor has one");
		ncfg_hostapd_lines_free(&lines);
	}
}

/* Four-address stations, and the bridge their interfaces join -- without it
 * hostapd makes them and they carry nothing (10.587 item 4). */
static void a_repeater_s_interface_joins_the_radio_s_bridge(void)
{
	ncfg_access_point_t        point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	const ncfg_hostapd_local_t bridged = { "br0", NULL, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
	ncfg_hostapd_lines_t       lines;
	char                       message[NCFG_ERROR_MAX];

	point.wds = 1;
	if (ncfg_hostapd_config(&point, &bridged, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "wds_sta"), "1",
		    "an access point taking repeaters takes four-address stations");
		check_text(ncfg_hostapd_value_of(&lines, "wds_bridge"), "br0",
		    "  and puts each one's interface in the radio's bridge");
		check_text(ncfg_hostapd_value_of(&lines, "bridge"), "br0",
		    "  and hostapd bridges the radio itself, which the kernel will not do for a "
		    "station");
		ncfg_hostapd_lines_free(&lines);
	} else {
		check(0, "an access point taking repeaters renders");
	}
	if (rendered(&point, "correcthorse", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "wds_sta") != NULL &&
		        ncfg_hostapd_value_of(&lines, "wds_bridge") == NULL,
		    "  with no bridge to name, none is invented -- the planner says so instead");
		ncfg_hostapd_lines_free(&lines);
	}
	point.wds = 0;
	if (ncfg_hostapd_config(&point, &bridged, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check(ncfg_hostapd_value_of(&lines, "wds_sta") == NULL &&
		        ncfg_hostapd_value_of(&lines, "wds_bridge") == NULL,
		    "and one that does not take them writes neither, bridged or not");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void an_ssid_that_is_not_text_survives_as_hex(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	/* 802.11 places no encoding requirement on an SSID, and real networks ship
	 * ones that are not valid UTF-8. `ssid2=` takes bare hex, which is exactly
	 * what the model already holds. */
	point.ssid.length = 3u;
	point.ssid.bytes[0] = 0x00;
	point.ssid.bytes[1] = 0xff;
	point.ssid.bytes[2] = 0x20;
	if (!rendered(&point, NULL, &lines)) {
		check(0, "an SSID that is not text renders");
		return;
	}
	check_text(ncfg_hostapd_value_of(&lines, "ssid2"), "00ff20",
	    "an SSID that is not text survives as hex, including a NUL and a space");
	ncfg_hostapd_lines_free(&lines);
}

static void the_band_follows_the_channel_when_nothing_says_otherwise(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	point.channel.value = 36;
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "hw_mode"), "a", "channel 36 is 5 GHz");
		ncfg_hostapd_lines_free(&lines);
	}
	point.channel.value = 11;
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "hw_mode"), "g", "channel 11 is 2.4 GHz");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void no_channel_asks_hostapd_to_choose(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	point.channel.has = 0;
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "channel"), "0",
		    "no channel is written as 0, which asks hostapd to survey and choose");
		check_text(ncfg_hostapd_value_of(&lines, "hw_mode"), "g",
		    "in 2.4 GHz, which every radio has");
		ncfg_hostapd_lines_free(&lines);
	}
	point.band = (char *)(void *)"5";
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "channel"), "0", "a band with no channel still "
		                               "chooses");
		check_text(ncfg_hostapd_value_of(&lines, "hw_mode"), "a", "but within the band stated");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void a_channel_that_contradicts_its_band_is_refused(void)
{
	ncfg_access_point_t point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);

	point.band = (char *)(void *)"5";
	point.channel.value = 6;
	(void)refused(&point, NULL, NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
	    "a channel that contradicts its stated band is refused");
}

/*
 * The gap between the bands is nobody's channel.
 *
 * Inferring a band from the channel and then not checking it is how channel 20
 * became `hw_mode=a`: a 5 GHz mode on a channel that only exists in 2.4 GHz,
 * which hostapd would have refused much later and much less clearly.
 */
static void a_channel_in_no_band_is_refused_even_with_no_band_declared(void)
{
	ncfg_access_point_t point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);

	point.channel.value = 20;
	(void)refused(&point, NULL, NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
	    "channel 20 is in no band, and is refused rather than inferred into 5 GHz");
	point.channel.value = 200;
	(void)refused(&point, NULL, NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
	    "and so is channel 200, past the top of the 5 GHz range");
}

/*
 * 6 GHz (10.959), every width as hostapd 2.10 ran it in a vm: the operating
 * class names the band and the width, the centre is the block's, and nothing
 * older than 802.11ax is written.
 */
static void six_gigahertz_says_its_band_and_width_by_operating_class(void)
{
	static const struct {
		int         channel;
		int         width;
		const char *op_class;
		const char *chwidth;
		const char *centre;
	} rows[] = {
		{ 5, 20, "131", NULL, NULL }, { 5, 40, "132", NULL, "3" }, { 5, 80, "133", "1", "7" },
		{ 5, 160, "134", "2", "15" }, { 37, 160, "134", "2", "47" }, { 221, 80, "133", "1", "215" },
		{ 229, 80, "132", NULL, "227" }, { 233, 160, "131", NULL, NULL },
	};
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2_WPA3);
	ncfg_hostapd_local_t local;
	ncfg_hostapd_lines_t lines;
	size_t               at;
	char                 err[NCFG_ERROR_MAX];
	int                  as_measured = 1;

	memset(&local, 0, sizeof(local));
	local.high_throughput = 1;
	local.widths.vht_5 = 1;
	local.widths.he_5 = 1;
	local.widths.he_6 = 1;
	local.widths.he160_6 = 1;
	point.band = (char *)(void *)"6";
	point.channel.has = 1;
	point.width.has = 1;
	for (at = 0; at < sizeof(rows) / sizeof(rows[0]); at++) {
		const char *got;

		point.channel.value = rows[at].channel;
		point.width.value = rows[at].width;
		err[0] = '\0';
		if (!ncfg_hostapd_config(&point, &local, "/run/h", "correcthorse", NULL, &lines, NULL, err,
		        sizeof(err))) {
			as_measured = 0;
			continue;
		}
		got = ncfg_hostapd_value_of(&lines, "op_class");
		as_measured = as_measured && got && strcmp(got, rows[at].op_class) == 0;
		got = ncfg_hostapd_value_of(&lines, "he_oper_chwidth");
		as_measured = as_measured && (got ? rows[at].chwidth && strcmp(got, rows[at].chwidth) == 0
		                                  : !rows[at].chwidth);
		got = ncfg_hostapd_value_of(&lines, "he_oper_centr_freq_seg0_idx");
		as_measured = as_measured && (got ? rows[at].centre && strcmp(got, rows[at].centre) == 0
		                                  : !rows[at].centre);
		as_measured = as_measured && !ncfg_hostapd_value_of(&lines, "ieee80211n") &&
		    !ncfg_hostapd_value_of(&lines, "ieee80211ac") &&
		    !ncfg_hostapd_value_of(&lines, "ht_capab");
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "SAE",
		    "6 GHz: WPA3 alone, whatever the other bands offer beside it");
		check_text(ncfg_hostapd_value_of(&lines, "sae_pwe"), "1", "  by hash-to-element");
		ncfg_hostapd_lines_free(&lines);
	}
	check(as_measured, "6 GHz: the class, the width and the centre hostapd ran with");
	point.channel.has = 0;
	point.width.has = 0;
	if (ncfg_hostapd_config(&point, &local, "/run/h", "correcthorse", NULL, &lines, NULL, err,
	        sizeof(err))) {
		check_text(ncfg_hostapd_value_of(&lines, "channel"), "5",
		    "  and with no channel, one of its own, since hostapd would choose a 5 GHz one");
		ncfg_hostapd_lines_free(&lines);
	}
	point.channel.has = 1;
	point.channel.value = 6;
	(void)refused(&point, "correcthorse", NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
	    "  and channel 6 is no channel of its");
}

static void six_gigahertz_and_unknown_bands_are_refused_differently(void)
{
	ncfg_access_point_t point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);

	point.band = (char *)(void *)"6";
	point.channel.value = 5;
	(void)refused(&point, NULL, NCFG_HOSTAPD_SIX_GIGAHERTZ,
	    "an open network is refused on 6 GHz, which has none");
	point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	point.band = (char *)(void *)"6";
	point.channel.value = 5;
	(void)refused(&point, "correcthorse", NCFG_HOSTAPD_SIX_GIGAHERTZ,
	    "and so is WPA2 alone");
	point.band = (char *)(void *)"5g";
	(void)refused(&point, NULL, NCFG_HOSTAPD_UNKNOWN_BAND,
	    "and `5g` is refused as not a band at all, which is a different answer");
}

static void a_regdom_is_advertised_as_well_as_recorded(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	point.regdom = (char *)(void *)"se";
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "country_code"), "SE",
		    "a regulatory domain is uppercased");
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211d"), "1",
		    "and advertised, or clients never learn which domain they are in");
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211h"), "1",
		    "with radar detection, without which half of 5 GHz cannot be used (0232)");
		ncfg_hostapd_lines_free(&lines);
	}

	/* Neither line without a country, because hostapd says `ieee80211h` "can be
	 * used only with ieee80211d=1" -- so the pair travels together or not at
	 * all. */
	point.regdom = NULL;
	if (rendered(&point, NULL, &lines)) {
		check(ncfg_hostapd_value_of(&lines, "ieee80211d") == NULL &&
		    ncfg_hostapd_value_of(&lines, "ieee80211h") == NULL,
		    "and neither line appears without a country, since the pair travels together");
		ncfg_hostapd_lines_free(&lines);
	}

	point.regdom = (char *)(void *)"SWE";
	(void)refused(&point, NULL, NCFG_HOSTAPD_MALFORMED_REGDOM,
	    "a three-letter country is refused: it is an ISO 3166-1 alpha-2 code");
}

/*
 * An access point asking a RADIUS server (10.947): hostapd the authenticator
 * only, WPA2- and WPA3-Enterprise both offered, the secret marked so a
 * printed file never carries it -- and none without a secret.
 */
static void a_radius_access_point_asks_its_server(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_RADIUS, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;
	char                 message[NCFG_ERROR_MAX];
	char                *shown;

	point.security.radius.server = (char *)(void *)"192.0.2.5";
	point.security.radius.secret.name = (char *)(void *)"office-radius";
	if (rendered(&point, "s3cret-shared", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "ieee8021x"), "1",
		    "a RADIUS access point is an 802.1X authenticator");
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-EAP WPA-EAP-SHA256",
		    "  offering WPA2-Enterprise and WPA3-Enterprise both");
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211w"), "1",
		    "  with management frame protection offered, which WPA3's half needs");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_addr"), "192.0.2.5",
		    "  asking the server the document names");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_port"), "1812",
		    "  on RADIUS's own port when none is given");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_shared_secret"), "s3cret-shared",
		    "  with the secret the store resolved");
		check(ncfg_hostapd_value_of(&lines, "eap_server") == NULL &&
		        ncfg_hostapd_value_of(&lines, "wpa_passphrase") == NULL,
		    "  and no EAP server or passphrase of its own");
		check(ncfg_hostapd_value_of(&lines, "disable_pmksa_caching") == NULL,
		    "  and how long a login lasts left to that server");
		message[0] = '\0';
		shown = ncfg_hostapd_to_redacted("guest", &lines, message, sizeof(message));
		check(shown && !strstr(shown, "s3cret-shared") && strstr(shown, "auth_server_addr"),
		    "  and the file as printed keeps the server and hides the secret");
		free(shown);
		ncfg_hostapd_lines_free(&lines);
	}
	point.security.radius.port.has = 1;
	point.security.radius.port.value = 11812;
	if (rendered(&point, "s3cret-shared", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_port"), "11812",
		    "a stated port is the one asked");
		ncfg_hostapd_lines_free(&lines);
	}
	if (rendered(&point, "s3cret-shared", &lines)) {
		check(ncfg_hostapd_value_of(&lines, "dynamic_vlan") == NULL &&
		        ncfg_hostapd_value_of(&lines, "vlan_file") == NULL,
		    "one with no VLANs leaves them to the default, which ignores them");
		ncfg_hostapd_lines_free(&lines);
	}
	{
		ncfg_radius_vlan_t vlans[2] = { { 10, (char *)(void *)"br-staff" },
			                        { 20, (char *)(void *)"br-guest" } };
		char              *text;

		point.security.radius.vlans = vlans;
		point.security.radius.vlan_count = 2u;
		if (rendered(&point, "s3cret-shared", &lines)) {
			check_text(ncfg_hostapd_value_of(&lines, "dynamic_vlan"), "1",
			    "one mapping VLANs takes the server's, optionally (10.950)");
			check_text(ncfg_hostapd_value_of(&lines, "vlan_file"),
			    "/run/netcfgd/hostapd/wlan0.vlan", "  from a file beside its own");
			ncfg_hostapd_lines_free(&lines);
		}
		text = ncfg_access_point_vlans_text(&point);
		check_text(text, "10 wlan0.10 br-staff\n20 wlan0.20 br-guest\n",
		    "  which puts each VLAN's interface on the radio in its bridge");
		free(text);
		point.security.radius.vlans = NULL;
		point.security.radius.vlan_count = 0u;
	}
	(void)refused(&point, NULL, NCFG_HOSTAPD_MISSING_PASSPHRASE,
	    "a RADIUS access point with no secret resolved is refused, not started open");
	(void)refused(&point, "two\nlines", NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE,
	    "  and a secret that would end the line is refused");
}

/*
 * An access point taking logins on this host (10.954): the same 802.1X
 * authenticator, asking the FreeRADIUS beside it on loopback at its radio's
 * port, with the secret the two were given -- and that FreeRADIUS's file,
 * listening on loopback alone and asking `ncfg login radius`.
 */
static void a_login_access_point_asks_the_freeradius_beside_it(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_LOGIN, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;
	char                 port[16];
	char                 err[NCFG_ERROR_MAX];
	char                *text;
	const char           secret[] =
	    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

	point.security.radius.certificate.name = (char *)(void *)"office-cert";
	(void)snprintf(port, sizeof(port), "%u", ncfg_login_port("wlan0"));
	if (rendered(&point, secret, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "ieee8021x"), "1",
		    "a login access point is an 802.1X authenticator");
		check_text(ncfg_hostapd_value_of(&lines, "wpa_key_mgmt"), "WPA-EAP WPA-EAP-SHA256",
		    "  offering WPA2-Enterprise and WPA3-Enterprise both");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_addr"), "127.0.0.1",
		    "  asking on loopback");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_port"), port,
		    "  at its radio's own port");
		check_text(ncfg_hostapd_value_of(&lines, "auth_server_shared_secret"), secret,
		    "  with the secret it shares with that FreeRADIUS");
		check_text(ncfg_hostapd_value_of(&lines, "disable_pmksa_caching"), "1",
		    "  keeping no key a removed login could come back by");
		check_text(ncfg_hostapd_value_of(&lines, "eap_reauth_period"), "3600",
		    "  and asking who is connected again every hour");
		ncfg_hostapd_lines_free(&lines);
	}
	(void)refused(&point, NULL, NCFG_HOSTAPD_MISSING_PASSPHRASE,
	    "  and with none, refused rather than started open");

	err[0] = '\0';
	text = ncfg_login_config_text(&point, "/run/netcfgd", "/run/netcfgd/hostapd/wlan0.login",
	    secret, "/usr/bin/ncfg", 200u, err, sizeof(err));
	check(text != NULL, "its FreeRADIUS configuration is written");
	if (text) {
		char listen[64];

		(void)snprintf(listen, sizeof(listen), "ipaddr = 127.0.0.1\n\t\tport = %s\n", port);
		check(strstr(text, listen) != NULL, "  listening on loopback at that port alone");
		check(strstr(text, "\t\tmax_sessions = 200\n") && strstr(text, "\t\ttimer_expire = 15\n"),
		    "  with as many logins under way as the host was said to hold");
		check(strstr(text, "\t\tdefault_eap_type = peap\n") && strstr(text, "\t\tpeap {\n") &&
		        strstr(text, "login radius challenge /run/netcfgd/hostapd/wlan0.login "
		                     "%{outer.request:Calling-Station-Id} user=%{%{mschap:User-Name}:-"
		                     "%{User-Name}} %{%{mschap:Challenge}:-00} "
		                     "%{%{mschap:NT-Response}:-00}\"\n"),
		    "  offering PEAP first, its answer checked by whoever knows the password");
		check(strstr(text, "pidfile = /run/netcfgd/hostapd/wlan0.login.pid\n") != NULL,
		    "  its pid where netcfgd looks for the ones it recorded");
		check(strstr(text, "client hostapd {\n\tipaddr = 127.0.0.1\n\tsecret = 001122") != NULL,
		    "  knowing hostapd on loopback by the shared secret");
		check(strstr(text, "certificate_file = /run/netcfgd/hostapd/wlan0.login/server.pem") &&
		        strstr(text, "\t\tttls {\n\t\t\ttls = tls-common\n"),
		    "  ending TTLS with the stored certificate");
		check(strstr(text, "program = \"/usr/bin/env NCFG_RUN_DIR=/run/netcfgd /usr/bin/ncfg "
		                   "login radius password /run/netcfgd/hostapd/wlan0.login "
		                   "%{outer.request:Calling-Station-Id}\"") != NULL,
		    "  and asking `ncfg login radius`, with the daemon's run directory");
		free(text);
	}
	{
		ncfg_secret_ref_t ca = { 0, (char *)(void *)"office-ca" };
		char             *both;

		text = ncfg_login_config_text(&point, "/run/netcfgd", "/run/x", secret, "/usr/bin/ncfg", 200u,
		    err, sizeof(err));
		check(text && !strstr(text, "tls-devices") && !strstr(text, "certified"),
		    "one naming no CA of devices offers no login by certificate");
		point.security.radius.client_ca = &ca;
		both = ncfg_login_config_text(&point, "/run/netcfgd", "/run/x", secret, "/usr/bin/ncfg", 200u,
		    err, sizeof(err));
		check(both && strstr(both, "ca_file = /run/x/devices.pem\n") &&
		        strstr(both, "login radius certificate %{TLS-Client-Cert-Filename}\"") &&
		        strstr(both, "virtual_server = \"certified\"\n") &&
		        strstr(both, "login radius certified /run/x %{Calling-Station-Id}\""),
		    "  and one that does asks whose each is, and says so after (10.956)");
		free(text);
		free(both);
		point.security.radius.client_ca = NULL;
	}
	check(ncfg_login_sessions(0u) == 64u && ncfg_login_sessions(128ull << 20) == 64u &&
	        ncfg_login_sessions(1ull << 30) == 170u && ncfg_login_sessions(64ull << 30) == 1024u,
	    "logins under way are as many as a sixteenth of the memory holds, within bounds");
	text = ncfg_login_config_text(&point, "/run/net cfgd", "/run/x", secret, "/usr/bin/ncfg", 200u,
	    err, sizeof(err));
	check(text == NULL && strstr(err, "space"),
	    "  and a run directory `exec` would split is refused, not written");
	free(text);
	text = ncfg_login_config_text(&point, "/run/netcfgd", "/run/x", "short", "/usr/bin/ncfg", 200u,
	    err, sizeof(err));
	check(text == NULL, "  as is a secret not of netcfgd's making");
	free(text);
}

static void enterprise_is_refused_by_name(void)
{
	ncfg_access_point_t point = point_of(NCFG_SECURITY_EAP, NCFG_PSK_PROTO_WPA2);

	point.security.eap.method = NCFG_EAP_METHOD_PEAP;
	point.security.eap.identity = (char *)(void *)"someone";
	(void)refused(&point, NULL, NCFG_HOSTAPD_ENTERPRISE_NEEDS_RADIUS,
	    "EAP is refused by name: an `eap` block is a client's end of the exchange");
}

/*
 * A passphrase that would break the file is refused.
 *
 * Only two bytes are a problem, and neither is one hostapd rejects -- they end
 * the line, so hostapd would read a *different* passphrase, or a stray key,
 * without either end noticing. `#`, spaces and quotes are ordinary passphrase
 * characters and are kept.
 */
static void a_passphrase_that_would_break_the_file_is_refused(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;

	(void)refused(&point, "good enough\nssid2=deadbeef", NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE,
	    "a passphrase carrying a newline is refused, since it would smuggle a second key");
	(void)refused(&point, NULL, NCFG_HOSTAPD_MISSING_PASSPHRASE,
	    "and a psk network with nothing resolved for it is refused by name");

	if (rendered(&point, "a pass#word", &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "wpa_passphrase"), "a pass#word",
		    "a `#` is not a comment once the line has a key, and a space is not a separator");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void the_redacted_form_keeps_everything_that_is_not_the_secret(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_hostapd_lines_t lines;
	char                 message[NCFG_ERROR_MAX];
	char                *safe;
	char                *real;

	if (!rendered(&point, CANARY, &lines)) {
		check(0, "a psk network renders");
		return;
	}
	safe = ncfg_hostapd_to_redacted("guest", &lines, message, sizeof(message));
	check(safe != NULL && strstr(safe, "wpa_passphrase=<redacted>") != NULL,
	    "the redacted form replaces the passphrase");
	check(safe != NULL && strstr(safe, CANARY) == NULL, "and carries no trace of the value");
	/* Per line rather than per file: an operator debugging an access point
	 * wants to see these, and "the file has a secret so here is nothing" is how
	 * people end up reading the real file with `cat` instead. */
	check(safe != NULL && strstr(safe, "hw_mode=g") != NULL &&
	    strstr(safe, "channel=6") != NULL,
	    "while keeping everything that is not the secret");
	free(safe);

	real = ncfg_hostapd_to_file("guest", &lines, message, sizeof(message));
	check(real != NULL && strstr(real, "wpa_passphrase=" CANARY) != NULL,
	    "and the real file carries the value, which is what its 0600 is for");
	if (real) {
		memset(real, 0, strlen(real));
	}
	free(real);
	ncfg_hostapd_lines_free(&lines);
}

/* ------------------------------------------------------ the station list */

static void the_acl_files_are_alternatives(void)
{
	ncfg_access_point_t   point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_access_control_t control;
	char                 *stations[] = { (char *)(void *)"aa:bb:cc:dd:ee:ff" };
	ncfg_hostapd_lines_t  lines;

	memset(&control, 0, sizeof(control));
	control.policy = NCFG_ACL_POLICY_DENY;
	control.stations = stations;
	control.station_count = 1u;
	point.access_control = &control;

	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "macaddr_acl"), "0", "a deny list is "
		                                "macaddr_acl=0");
		check_text(ncfg_hostapd_value_of(&lines, "deny_mac_file"),
		    "/run/netcfgd/hostapd/wlan0.acl", "and names the deny file beside the config");
		/* The two files are alternatives in hostapd, so naming both would leave
		 * one of them silently unread. */
		check(ncfg_hostapd_value_of(&lines, "accept_mac_file") == NULL,
		    "and never the accept file too, which hostapd would silently not read");
		ncfg_hostapd_lines_free(&lines);
	}

	control.policy = NCFG_ACL_POLICY_ALLOW;
	if (rendered(&point, NULL, &lines)) {
		check_text(ncfg_hostapd_value_of(&lines, "macaddr_acl"), "1", "an allow list is "
		                                "macaddr_acl=1");
		check_text(ncfg_hostapd_value_of(&lines, "accept_mac_file"),
		    "/run/netcfgd/hostapd/wlan0.acl", "and names the accept file");
		check(ncfg_hostapd_value_of(&lines, "deny_mac_file") == NULL, "and not the deny file");
		ncfg_hostapd_lines_free(&lines);
	}

	/* Not `macaddr_acl=0`: an access point that never mentions an ACL and one
	 * whose deny list is empty behave the same, but only the second should
	 * leave a file behind for somebody to find and believe. */
	point.access_control = NULL;
	if (rendered(&point, NULL, &lines)) {
		check(ncfg_hostapd_value_of(&lines, "macaddr_acl") == NULL,
		    "no access_control block says nothing about ACLs at all");
		ncfg_hostapd_lines_free(&lines);
	}
}

static void the_station_file_records_its_policy_above_the_list(void)
{
	ncfg_access_control_t control;
	char                 *stations[] = { (char *)(void *)"aa:bb:cc:dd:ee:ff",
		(char *)(void *)"00:11:22:33:44:55" };
	char                  message[NCFG_ERROR_MAX];
	char                 *text;
	int                   policy = -1;

	memset(&control, 0, sizeof(control));
	control.policy = NCFG_ACL_POLICY_DENY;
	/* An empty list is still a file, and still records its policy: hostapd
	 * refuses to start when `deny_mac_file` points at nothing, so "nobody is
	 * denied" has to be spelled rather than left out (0039). */
	text = ncfg_hostapd_acl_contents(&control, message, sizeof(message));
	check_text(text, "# netcfgd policy: deny\n", "an empty deny list is still a file with a "
	                        "policy");
	/* `hostapd_config_read_maclist` reads with `fgets` into a 128-byte buffer
	 * and treats a line as a comment only when its first byte is `#`. A longer
	 * record would arrive split and its tail parsed as an address. */
	check(text != NULL && strlen(text) < 127u && text[0] == '#',
	    "and is short enough, and starts at byte zero, that hostapd reads it as one comment");
	free(text);

	control.policy = NCFG_ACL_POLICY_ALLOW;
	control.stations = stations;
	control.station_count = 2u;
	text = ncfg_hostapd_acl_contents(&control, message, sizeof(message));
	check_text(text, "# netcfgd policy: allow\naa:bb:cc:dd:ee:ff\n00:11:22:33:44:55\n",
	    "and a filled list is one address per line under the record");
	check(text != NULL && ncfg_hostapd_policy_in(text, &policy) &&
	    policy == NCFG_ACL_POLICY_ALLOW,
	    "the policy is read back out of the file that records it");
	free(text);

	/* A list written by an older netcfgd, or by something that is not netcfgd.
	 * Guessing here would be guessing which list a running hostapd reads, and
	 * getting that wrong opens a network. */
	check(!ncfg_hostapd_policy_in("aa:bb:cc:dd:ee:ff\n", NULL),
	    "a file with no record claims no policy");
	check(!ncfg_hostapd_policy_in("", NULL), "and nor does an empty one");
	check(!ncfg_hostapd_policy_in("# netcfgd policy: whatever\n", NULL),
	    "nor one whose record says something else");
	check(!ncfg_hostapd_policy_in(" # netcfgd policy: deny\n", NULL),
	    "nor an indented one, which hostapd would not treat as a comment either");
}

/* ----------------------------------------------------- the reply parsers */

static void an_acl_show_reply_is_read(void)
{
	char **found = NULL;
	size_t count = 0;
	char   message[NCFG_ERROR_MAX];

	/* Exactly what `hostapd_ctrl_iface_acl_show_mac` prints: `MACSTR
	 * " VLAN_ID=%d\n"` per entry, and hostapd's own default vlan of 0. */
	check(ncfg_hostapd_parse_acl_show(
	      "00:11:22:33:44:55 VLAN_ID=0\naa:bb:cc:dd:ee:ff VLAN_ID=0\n", &found, &count,
	      message, sizeof(message)) &&
	    count == 2u && strcmp(found[0], "00:11:22:33:44:55") == 0 &&
	    strcmp(found[1], "aa:bb:cc:dd:ee:ff") == 0,
	    "a SHOW reply is read, and the VLAN suffix dropped");
	ncfg_hostapd_stations_free(found, count);

	/* Not an error and not a failure: the printer returns zero bytes when there
	 * is nothing to print, so this is what "denies nobody" looks like. */
	check(ncfg_hostapd_parse_acl_show("", &found, &count, message, sizeof(message)) &&
	    count == 0u,
	    "an empty list is an empty reply, not a failure");
	ncfg_hostapd_stations_free(found, count);
	check(ncfg_hostapd_parse_acl_show("\n", &found, &count, message, sizeof(message)) &&
	    count == 0u,
	    "and so is a reply that is only a newline");
	ncfg_hostapd_stations_free(found, count);

	/* hostapd prints a nonzero VLAN_ID for a list netcfgd did not write. The
	 * address still names a station, and dropping it would leave netcfgd unable
	 * to see an entry it then could not remove. */
	check(ncfg_hostapd_parse_acl_show("aa:bb:cc:dd:ee:ff VLAN_ID=7\n", &found, &count, message,
	      sizeof(message)) &&
	    count == 1u && strcmp(found[0], "aa:bb:cc:dd:ee:ff") == 0,
	    "a VLAN assignment is still a station");
	ncfg_hostapd_stations_free(found, count);

	/* Sorted and deduplicated, or a plan would differ on ordering alone and
	 * never converge. */
	check(ncfg_hostapd_parse_acl_show("aa:bb:cc:dd:ee:ff VLAN_ID=0\n"
	                  "00:11:22:33:44:55 VLAN_ID=0\n"
	                  "AA:BB:CC:DD:EE:FF VLAN_ID=0\n",
	      &found, &count, message, sizeof(message)) &&
	    count == 2u && strcmp(found[0], "00:11:22:33:44:55") == 0 &&
	    strcmp(found[1], "aa:bb:cc:dd:ee:ff") == 0,
	    "the list comes back sorted and deduplicated, case-folded first");
	ncfg_hostapd_stations_free(found, count);

	/* `FAIL`, `UNKNOWN COMMAND` and a truncated line all reach here as text.
	 * None of them may become an entry netcfgd then tries to delete. */
	check(ncfg_hostapd_parse_acl_show("FAIL\nUNKNOWN COMMAND\naa:bb:cc VLAN_ID=0\n", &found,
	      &count, message, sizeof(message)) &&
	    count == 0u,
	    "what is not an address is not a station");
	ncfg_hostapd_stations_free(found, count);
}

static void a_station_reply_is_read(void)
{
	/* Exactly what hostapd 2.10 prints, in its order, taken from
	 * `hostapd_ctrl_iface_sta_mib` and `hostapd_get_sta_info`. */
	static const char FULL[] = "aa:bb:cc:dd:ee:ff\n"
	               "flags=[AUTH][ASSOC][AUTHORIZED][SHORT_PREAMBLE][WMM][HT]\n"
	               "aid=1\n"
	               "capability=0x431\n"
	               "listen_interval=10\n"
	               "supported_rates=02 04 0b 16 0c 12 18 24 30 48 60 6c\n"
	               "timeout_next=NULLFUNC POLL\n"
	               "rx_packets=1234\n"
	               "tx_packets=5678\n"
	               "rx_bytes=100000\n"
	               "tx_bytes=200000\n"
	               "inactive_msec=40\n"
	               "signal=-52\n"
	               "rx_rate_info=650 mcs 7 shortGI\n"
	               "tx_rate_info=650 mcs 7 shortGI\n"
	               "connected_time=3600\n";
	/* `hostapd_get_sta_info` writes nothing at all when the driver read fails,
	 * so this is a normal reply. A parser that required `signal=` would drop a
	 * client that is really there. */
	static const char BARE[] = "aa:bb:cc:dd:ee:ff\n"
	               "flags=[AUTH][ASSOC]\n"
	               "aid=1\n"
	               "capability=0x431\n"
	               "listen_interval=10\n"
	               "supported_rates=02 04\n"
	               "timeout_next=NULLFUNC POLL\n";
	ncfg_hostapd_station_t station;

	check(ncfg_hostapd_parse_station(FULL, &station) &&
	    strcmp(station.address, "aa:bb:cc:dd:ee:ff") == 0 && station.authorized &&
	    station.signal_dbm.has && station.signal_dbm.value == -52 &&
	    station.connected_seconds.has && station.connected_seconds.value == 3600 &&
	    station.inactive_msec.has && station.inactive_msec.value == 40 &&
	    station.rx_bytes.has && station.rx_bytes.value == 100000 &&
	    station.tx_bytes.has && station.tx_bytes.value == 200000,
	    "a full station reply is read, every field");

	check(ncfg_hostapd_parse_station(BARE, &station) &&
	    strcmp(station.address, "aa:bb:cc:dd:ee:ff") == 0 && !station.signal_dbm.has &&
	    !station.rx_bytes.has && !station.authorized,
	    "a station with no driver statistics is still a station, and not authorized yet");

	/* 10.1183: the join button, in the replies a real hostapd 2.10 gave. */
	{
		char who[NCFG_STATION_ADDRESS_SIZE];

		check(ncfg_hostapd_parse_button("PBC Status: Active\nLast WPS result: Success\n"
		          "Peer Address: 02:00:00:00:01:00\n", who) == NCFG_HOSTAPD_BUTTON_WAITING && !who[0],
		    "a button just pressed waits, whatever came of the time before");
		check(ncfg_hostapd_parse_button("PBC Status: Disabled\nLast WPS result: Success\n"
		          "Peer Address: 02:00:00:00:01:00\n", who) == NCFG_HOSTAPD_BUTTON_JOINED &&
		    strcmp(who, "02:00:00:00:01:00") == 0, "  one that let a device in says which");
		check(ncfg_hostapd_parse_button("PBC Status: Overlap\nLast WPS result: None\n", who) ==
		        NCFG_HOSTAPD_BUTTON_OVERLAP &&
		    ncfg_hostapd_parse_button("PBC Status: Timed-out\nLast WPS result: None\n", who) ==
		        NCFG_HOSTAPD_BUTTON_EXPIRED &&
		    ncfg_hostapd_parse_button("PBC Status: Disabled\nLast WPS result: Failed\n", who) ==
		        NCFG_HOSTAPD_BUTTON_FAILED &&
		    ncfg_hostapd_parse_button("PBC Status: Disabled\nLast WPS result: None\n", who) ==
		        NCFG_HOSTAPD_BUTTON_IDLE &&
		    ncfg_hostapd_parse_button("FAIL\n", who) == NCFG_HOSTAPD_BUTTON_IDLE && !who[0],
		    "  and two at once, nobody in time, one that failed and none pressed are told apart");
	}

	/* BSS transition support, bit 19 of `ext_capab`, in the reply measured from a
	 * wpa_supplicant station (10.595) and with that one bit cleared. */
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\next_capab=04004a0201404040000120\n",
	    &station) && station.bss_transition,
	    "a station whose extended capabilities carry BSS transition can be steered");
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\next_capab=0400420201404040000120\n",
	    &station) && !station.bss_transition,
	    "  and one with that bit clear cannot");
	check(ncfg_hostapd_parse_station(BARE, &station) && !station.bss_transition,
	    "  and nor can one that does not say");

	/* 10.935: the key a station joined with, `keyid=` -- a string hostapd
	 * 2.10 carries (measured in /usr/sbin/hostapd) -- kept only as a name
	 * netcfgd could have written. */
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\nkeyid=kids\n", &station) &&
	    strcmp(station.keyid, "kids") == 0,
	    "a station that joined with a named key says which");
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\nkeyid=a b;rm\n", &station) &&
	    station.keyid[0] == '\0',
	    "  and a keyid that is no name netcfgd writes is not kept");
	check(ncfg_hostapd_parse_station(BARE, &station) && station.keyid[0] == '\0',
	    "  and one with none has none");

	/* 10.948: who logged in through 802.1X, `dot1xAuthSessionUserName=` --
	 * also measured in /usr/sbin/hostapd -- kept whole and printable or not
	 * at all. */
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\ndot1xPaePortNumber=1\n"
	    "dot1xAuthSessionUserName=alice@example.org\n", &station) &&
	    strcmp(station.user, "alice@example.org") == 0,
	    "a station that logged in through 802.1X says who");
	check(ncfg_hostapd_parse_station("aa:bb:cc:dd:ee:ff\ndot1xAuthSessionUserName=a\tb\n",
	    &station) && station.user[0] == '\0',
	    "  and a name with a control character in it is not kept");
	check(ncfg_hostapd_parse_station(BARE, &station) && station.user[0] == '\0',
	    "  and one that did not log in names nobody");

	/* Both spellings hostapd uses for "no more": an empty reply from a null
	 * station, and FAIL for an address it does not know. */
	check(!ncfg_hostapd_parse_station("", &station), "an empty reply is the end of the walk");
	check(!ncfg_hostapd_parse_station("\n", &station), "and so is a bare newline");
	check(!ncfg_hostapd_parse_station("FAIL\n", &station), "and so is FAIL");
	check(!ncfg_hostapd_parse_station("UNKNOWN COMMAND\n", &station),
	    "and a reply whose first line is not an address is not trusted into the list");

	/* So that a station read back from hostapd compares equal to one written in
	 * an `access_control` block, which is what makes "deny the one I can see" a
	 * string comparison. */
	check(ncfg_hostapd_parse_station("AA-BB-CC-DD-EE-FF\nflags=[AUTH]\n", &station) &&
	    strcmp(station.address, "aa:bb:cc:dd:ee:ff") == 0,
	    "the address is normalised like every other station address");
	check(!ncfg_station_address_normalize("aabbccddeeff", station.address,
	      sizeof(station.address), NULL, 0),
	    "and a bare twelve digits is refused, because an ACL is the wrong place to guess");
}

/*
 * 802.11ax (10.600): in the plan where the radio has it in that band, on 5
 * GHz only beside 802.11ac, and written with its width beside 802.11ac's.
 */
static void eleven_ax_runs_where_the_radio_and_802_11ac_allow(void)
{
	ncfg_access_point_t  point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_radio_widths_t  both = { 1, 1, 1, 0, 1, 1, 0, 0 };
	ncfg_radio_widths_t  no_ac = { 1, 1, 0, 0, 1, 1, 0, 0 };
	ncfg_hostapd_local_t local = { NULL, NULL, 1, { 1, 1, 1, 0, 1, 1, 0, 0 } };
	ncfg_hostapd_lines_t lines;
	ncfg_channel_plan_t  plan;
	char                 message[NCFG_ERROR_MAX];
	char                 five[] = "5";

	point.channel.has = 1;
	point.channel.value = 6;
	ncfg_access_point_channel_plan(&point, &both, &plan, NULL);
	check(plan.he && plan.width == 20, "on 2.4 GHz a radio with 802.11ax runs it, at 20 MHz");
	point.band = five;
	point.channel.value = 36;
	ncfg_access_point_channel_plan(&point, &no_ac, &plan, NULL);
	check(!plan.he, "on 5 GHz without 802.11ac it does not -- measured, it ran as Wi-Fi 4");
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check_text(ncfg_hostapd_value_of(&lines, "ieee80211ax"), "1",
		    "an access point on 36 with both is written ieee80211ax=1");
		check_text(ncfg_hostapd_value_of(&lines, "he_oper_chwidth"), "1",
		    "  its width in 802.11ax's own words");
		check_text(ncfg_hostapd_value_of(&lines, "he_oper_centr_freq_seg0_idx"), "42",
		    "  and its centre");
		ncfg_hostapd_lines_free(&lines);
	}
	local.widths.he_5 = 0;
	if (ncfg_hostapd_config(&point, &local, "/run", "correcthorse", NULL, &lines, NULL,
	    message, sizeof(message))) {
		check(ncfg_hostapd_value_of(&lines, "ieee80211ax") == NULL &&
		    ncfg_hostapd_value_of(&lines, "he_oper_chwidth") == NULL,
		    "and one on a radio, or a hostapd, without it has neither line");
		ncfg_hostapd_lines_free(&lines);
	}
}

/*
 * Whether a hostapd binary has 802.11ax, by its keyword (10.600): present,
 * absent, across the probe's chunk boundary, and unreadable.
 */
static void the_hostapd_build_is_asked_for_802_11ax(const char *run)
{
	char        path[512];
	static char big[65536 + 64];
	size_t      at;

	(void)snprintf(path, sizeof(path), "%s/hostapd-with", run);
	check(testdir_write(path, "\177ELF...vht_oper_chwidth\0he_oper_chwidth\0...", 43u) &&
	    ncfg_hostapd_program_has_he(path) == 1,
	    "a hostapd whose binary carries he_oper_chwidth has 802.11ax");
	(void)snprintf(path, sizeof(path), "%s/hostapd-without", run);
	check(testdir_write(path, "\177ELF...vht_oper_chwidth\0ieee80211ac\0", 36u) &&
	    ncfg_hostapd_program_has_he(path) == 0,
	    "  and one without it has not");
	for (at = 0; at < sizeof(big); at++) {
		big[at] = 'x';
	}
	memcpy(big + 65536 - 7, "he_oper_chwidth", 15u);
	(void)snprintf(path, sizeof(path), "%s/hostapd-straddling", run);
	check(testdir_write(path, big, sizeof(big)) && ncfg_hostapd_program_has_he(path) == 1,
	    "  and a keyword across the probe's chunk boundary is still found");
	(void)snprintf(path, sizeof(path), "%s/hostapd-absent", run);
	check(ncfg_hostapd_program_has_he(path) == -1,
	    "a hostapd that is not there is not known, rather than a no");
	{
		unsigned present = 0;

		(void)snprintf(path, sizeof(path), "%s/hostapd-minimal", run);
		check(testdir_write(path, "\177ELF.wpa_passphrase.vht_oper_chwidth.rrm_neighbor_report.",
		    57u) && ncfg_hostapd_program_keys(path, &present) == 1 &&
		    present == ((1u << NCFG_HOSTAPD_KEY_VHT) | (1u << NCFG_HOSTAPD_KEY_RRM)),
		    "a minimal hostapd is read for exactly the optional keywords it carries");
	}
}

/* ------------------------------------------------------------- the files */

/*
 * The record of who was steered (10.595 item 2): the last steer per station,
 * an hour of it, and nothing malformed or out of the window read back -- the
 * window is also what bounds the file, since a rewrite keeps nothing older.
 */
static void a_steer_is_recorded_for_the_hour_and_no_longer(const char *run)
{
	char                     directory[512];
	char                     path[NCFG_HOSTAPD_PATH_MAX];
	char                     message[NCFG_ERROR_MAX];
	ncfg_observed_steered_t *steered = NULL;
	size_t                   count = 0;
	size_t                   at;
	char                    *body;
	const int64_t            now = 1000000;

	(void)snprintf(directory, sizeof(directory), "%s/hostapd", run);
	testdir_mkdirp(directory);
	check(ncfg_hostapd_steered_read(run, "wlan0", now, &steered, &count) && count == 0u,
	    "no record is nobody steered");
	check(ncfg_hostapd_steered_note(run, "wlan0", "aa:bb:cc:00:00:01", 1, now - 4000, message,
	    sizeof(message)) &&
	    ncfg_hostapd_steered_note(run, "wlan0", "aa:bb:cc:00:00:02", 0, now - 100, message,
	    sizeof(message)) &&
	    ncfg_hostapd_steered_note(run, "wlan0", "aa:bb:cc:00:00:02", 1, now - 10, message,
	    sizeof(message)),
	    "three steers are noted");
	check(ncfg_hostapd_steered_read(run, "wlan0", now, &steered, &count) && count == 1u &&
	    strcmp(steered[0].station, "aa:bb:cc:00:00:02") == 0 && steered[0].ago == 10 &&
	    steered[0].imminent,
	    "  and read back as one station's last steer, the hour-old one gone");
	for (at = 0; at < count; at++) {
		free(steered[at].station);
	}
	free(steered);
	if (ncfg_hostapd_steered_path(run, "wlan0", path, sizeof(path), NULL, 0)) {
		body = testdir_read(path, NULL);
		check(body && strstr(body, "aa:bb:cc:00:00:01") == NULL &&
		    strstr(body, "aa:bb:cc:00:00:02 999990 1\n") != NULL,
		    "  and the file holds nothing older than the window");
		free(body);
		check(testdir_write(path, "nonsense\naa:bb:cc:00:00:03 2000000 0\n"
		    "aa:bb:cc:00:00:04 999000 0\n", 64u),
		    "a record somebody else wrote");
		check(ncfg_hostapd_steered_read(run, "wlan0", now, &steered, &count) && count == 1u &&
		    strcmp(steered[0].station, "aa:bb:cc:00:00:04") == 0 && !steered[0].imminent,
		    "  is read for its good lines only, a steer in the future not among them");
		for (at = 0; at < count; at++) {
			free(steered[at].station);
		}
		free(steered);
	}
}

static void a_rewritten_configuration_is_still_only_readable_by_root(const char *run)
{
	ncfg_access_point_t     point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_secret_resolver_t  resolver;
	char                    secret[512];
	char                    path[NCFG_HOSTAPD_PATH_MAX];
	char                    message[NCFG_ERROR_MAX];
	char                   *body;

	memset(&resolver, 0, sizeof(resolver));
	resolver.secrets_dir = run;
	(void)testdir_in(run, "guest", secret, sizeof(secret));
	check(testdir_write(secret, CANARY "\n", strlen(CANARY) + 1u) && chmod(secret, 0600) == 0,
	    "a secret of this test's own, never the machine's");

	message[0] = '\0';
	check(ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	      sizeof(message)),
	    "the first write");
	if (message[0] != '\0') {
		printf("  said: %s\n", kept(message));
	}
	check(testdir_mode(path) == 0600, "leaves the configuration readable only by root");

	/* Something -- an older netcfgd, another tool, a hand -- leaves it
	 * world-readable, and netcfgd writes over it. This is the case that was
	 * broken: `open`'s mode applies only when the call creates the file. */
	check(chmod(path, 0644) == 0, "and something widens it");
	message[0] = '\0';
	check(ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	      sizeof(message)),
	    "the second write");
	check(testdir_mode(path) == 0600, "narrows it again, which is the defect this exists for");

	/* And the thing the mode is for is in fact in the file, so this is not
	 * passing over an empty one. */
	body = testdir_read(path, NULL);
	check(body != NULL && strstr(body, CANARY) != NULL,
	    "the passphrase is what the mode protects, and it really is in there");
	if (body) {
		memset(body, 0, strlen(body));
	}
	free(body);
}

/*
 * 10.935: the access point's own passwords, in hostapd's per-key file -- one
 * `keyid=NAME 00:00:00:00:00:00 PASSPHRASE` a line, 0600 -- named by the
 * configuration; a key whose secret is short or missing refuses the write.
 */
static void its_own_keys_go_in_a_file_of_their_own(const char *run)
{
	ncfg_access_point_t     point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2);
	ncfg_access_point_key_t keys[2];
	ncfg_secret_resolver_t  resolver;
	char                    secret[512];
	char                    path[NCFG_HOSTAPD_PATH_MAX];
	char                    keys_path[NCFG_HOSTAPD_PATH_MAX];
	char                    dir[NCFG_HOSTAPD_PATH_MAX];
	char                    message[NCFG_ERROR_MAX];
	char                   *body;

	memset(&resolver, 0, sizeof(resolver));
	resolver.secrets_dir = run;
	(void)testdir_in(run, "guest", secret, sizeof(secret));
	(void)(testdir_write(secret, CANARY "\n", strlen(CANARY) + 1u) && chmod(secret, 0600) == 0);
	(void)testdir_in(run, "kids-wifi", secret, sizeof(secret));
	check(testdir_write(secret, "kids-only-1\n", 12u) && chmod(secret, 0600) == 0,
	    "a key's secret of this test's own");
	(void)testdir_in(run, "guests-wifi", secret, sizeof(secret));
	(void)(testdir_write(secret, "guests-only-2\n", 14u) && chmod(secret, 0600) == 0);
	memset(keys, 0, sizeof(keys));
	keys[0].name = (char *)(void *)"guests";
	keys[0].passphrase.provider = NCFG_SECRET_PROVIDER_FILE;
	keys[0].passphrase.name = (char *)(void *)"guests-wifi";
	keys[1].name = (char *)(void *)"kids";
	keys[1].passphrase.provider = NCFG_SECRET_PROVIDER_FILE;
	keys[1].passphrase.name = (char *)(void *)"kids-wifi";
	keys[1].zone = (char *)(void *)"kids";
	point.keys = keys;
	point.key_count = 2u;

	message[0] = '\0';
	check(ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	          sizeof(message)),
	    "an access point with keys of its own is written");
	if (message[0] != '\0') {
		printf("  said: %s\n", kept(message));
	}
	(void)ncfg_hostapd_ctrl_dir(run, dir, sizeof(dir), NULL, 0);
	(void)ncfg_hostapd_keys_path(dir, point.device, keys_path, sizeof(keys_path));
	body = testdir_read(keys_path, NULL);
	check(body != NULL && strcmp(body, "keyid=guests 00:00:00:00:00:00 guests-only-2\n"
	                                   "keyid=kids 00:00:00:00:00:00 kids-only-1\n") == 0,
	    "  each key a line of hostapd's per-key file, by its name");
	check(testdir_mode(keys_path) == 0600, "  readable only by root, as the configuration is");
	if (body) {
		memset(body, 0, strlen(body));
	}
	free(body);
	body = testdir_read(path, NULL);
	check(body != NULL && strstr(body, "wpa_psk_file=") != NULL &&
	        strstr(body, keys_path) != NULL,
	    "  and the configuration names it");
	if (body) {
		memset(body, 0, strlen(body));
	}
	free(body);

	(void)testdir_in(run, "kids-wifi", secret, sizeof(secret));
	(void)(testdir_write(secret, "short\n", 6u) && chmod(secret, 0600) == 0);
	message[0] = '\0';
	check(!ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	          sizeof(message)) &&
	        strstr(message, "8 to 63") != NULL && strstr(message, "short") == NULL,
	    "a key under 8 characters is refused, and the refusal does not say it");
	keys[1].passphrase.name = (char *)(void *)"nobody-wrote-this";
	message[0] = '\0';
	check(!ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	          sizeof(message)) &&
	        strstr(message, "key `kids`") != NULL,
	    "a key whose secret is not there is refused, naming the key");
}

static void the_access_point_is_told_where_to_record_its_pid(void)
{
	const char *argv[8];
	size_t      count;
	char        pid[NCFG_HOSTAPD_PATH_MAX];
	char        other[NCFG_HOSTAPD_PATH_MAX];
	char        config[NCFG_HOSTAPD_PATH_MAX];

	check(ncfg_hostapd_pid_path("/run/netcfgd", "ap0", pid, sizeof(pid), NULL, 0) &&
	    strcmp(pid, "/run/netcfgd/hostapd/ap0.pid") == 0,
	    "the pid file sits beside the socket and the configuration, named for the device");
	check(ncfg_hostapd_pid_path("/run/netcfgd", "ap1", other, sizeof(other), NULL, 0) &&
	    strcmp(pid, other) != 0,
	    "and two devices never collide");
	check(ncfg_hostapd_config_path("/run/netcfgd", "ap0", config, sizeof(config), NULL, 0),
	    "the config path");

	count = ncfg_hostapd_start_args("/usr/sbin/hostapd", pid, config, argv,
	    sizeof(argv) / sizeof(argv[0]));
	/* The pid path is asserted as a whole string rather than "contains -P",
	 * because the path is not decoration: it is the marker the liveness check
	 * looks for in `/proc/<pid>/cmdline`, so a `-P` pointing somewhere netcfgd
	 * does not read would satisfy a looser check and tell netcfgd nothing. */
	check(count == 5u && strcmp(argv[0], "/usr/sbin/hostapd") == 0 &&
	    strcmp(argv[1], "-B") == 0 && strcmp(argv[2], "-P") == 0 &&
	    strcmp(argv[3], "/run/netcfgd/hostapd/ap0.pid") == 0 &&
	    strcmp(argv[4], "/run/netcfgd/hostapd/ap0.conf") == 0 && argv[5] == NULL,
	    "both flags in hostapd's order, with the pid file netcfgd chose");
}

/*
 * The station list's lifecycle, and the three answers a recorded policy has.
 *
 * The two ways of finding no policy mean opposite things, and confusing them
 * either restarts an access point over a permissions problem or converges a
 * list netcfgd does not know hostapd reads.
 */
static void the_station_list_lives_and_dies_with_its_block(const char *run)
{
	ncfg_access_point_t    point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_access_control_t  control;
	char                  *stations[] = { (char *)(void *)"aa:bb:cc:dd:ee:ff" };
	ncfg_observed_policy_t seen;
	char                   acl[NCFG_HOSTAPD_PATH_MAX];
	char                   message[NCFG_ERROR_MAX];
	char                   dir[NCFG_HOSTAPD_PATH_MAX];

	point.device = (char *)(void *)"aptest";
	memset(&control, 0, sizeof(control));
	control.policy = NCFG_ACL_POLICY_DENY;
	control.stations = stations;
	control.station_count = 1u;
	point.access_control = &control;

	check(ncfg_hostapd_ctrl_dir(run, dir, sizeof(dir), NULL, 0) &&
	    (mkdir(dir, 0755) == 0 || testdir_exists(dir)),
	    "the control directory exists");
	check(ncfg_hostapd_acl_path(run, "aptest", acl, sizeof(acl), NULL, 0), "the acl path");

	ncfg_hostapd_recorded_policy(run, "aptest", &seen);
	check(seen.kind == NCFG_OBSERVED_POLICY_UNSET,
	    "no file at all is `unset`: hostapd was started with no macaddr_acl");

	message[0] = '\0';
	check(ncfg_hostapd_write_acl(run, &point, message, sizeof(message)), "the list is written");
	if (message[0] != '\0') {
		printf("  said: %s\n", kept(message));
	}
	/* 0644, because a list of MAC addresses only root can read is a list nobody
	 * debugging an access point can read either. */
	check(testdir_mode(acl) == 0644, "at 0644, since it holds no secret");
	ncfg_hostapd_recorded_policy(run, "aptest", &seen);
	check(seen.kind == NCFG_OBSERVED_POLICY_SET && seen.policy == NCFG_ACL_POLICY_DENY,
	    "and the policy hostapd was started with is read back out of it");

	check(testdir_write(acl, "aa:bb:cc:dd:ee:ff\n", 18u), "a list from an older netcfgd");
	ncfg_hostapd_recorded_policy(run, "aptest", &seen);
	check(seen.kind == NCFG_OBSERVED_POLICY_UNKNOWN,
	    "a file with no record is `unknown`, and nothing may be converged from there");

	/* A block that was there and is not any more. Leaving the file would leave
	 * a list that nothing reads, which is worse than no file: the next person
	 * to look would find an ACL and believe it. */
	point.access_control = NULL;
	check(ncfg_hostapd_write_acl(run, &point, message, sizeof(message)) &&
	    !testdir_exists(acl),
	    "a block that went takes its file with it");
	check(ncfg_hostapd_write_acl(run, &point, message, sizeof(message)),
	    "and removing one that is already gone is not an error");
}

/*
 * A daemon that refuses the configuration is quoted, not summarised.
 *
 * hostapd announces the problem and then narrates its shutdown, so the last
 * three lines of a failed start are `AP-DISABLED`, `CTRL-EVENT-TERMINATING` and
 * `Interface ap0 wasn't started` -- all true, none of them the reason. The
 * stand-in below writes exactly that shape.
 */
static void a_daemon_that_will_not_start_is_quoted(const char *run)
{
	ncfg_access_point_t    point = point_of(NCFG_SECURITY_OPEN, NCFG_PSK_PROTO_WPA2);
	ncfg_secret_resolver_t resolver;
	char                   fake[512];
	char                   body[1024];
	char                   message[NCFG_ERROR_MAX];

	memset(&resolver, 0, sizeof(resolver));
	resolver.secrets_dir = run;
	point.device = (char *)(void *)"apangry";

	(void)testdir_in(run, "fake-hostapd", fake, sizeof(fake));
	(void)snprintf(body, sizeof(body),
	    "#!/bin/sh\n"
	    "echo 'Configuration file: /run/netcfgd/hostapd/apangry.conf'\n"
	    "echo 'Line 6: unknown configuration item'\n"
	    "echo 'apangry: AP-DISABLED'\n"
	    "echo 'apangry: CTRL-EVENT-TERMINATING'\n"
	    "echo \"Interface apangry wasn't started\"\n"
	    "exit 1\n");
	check(testdir_write(fake, body, strlen(body)) && chmod(fake, 0755) == 0,
	    "the stand-in daemon is written and executable");

	message[0] = '\0';
	check(!ncfg_hostapd_start(run, &point, NULL, &resolver, fake, message, sizeof(message)),
	    "a daemon that refuses the configuration fails the start");
	(void)kept(message);
	check(strstr(message, "Line 6: unknown configuration item") != NULL,
	    "and the refusal quotes the line hostapd objected to");
	check(strstr(message, "wasn't started") == NULL && strstr(message, "AP-DISABLED") == NULL,
	    "rather than the tail, which is hostapd narrating its own shutdown");
	check(strstr(message, ".log") != NULL, "and says where the rest of the output is");
}

/* --------------------------------------------------------------- the sweep */

/*
 * Every channel a passphrase could leak through, read back for the canary.
 *
 * `secrets_test.c`'s method. The vacuity check comes first: the canary must be
 * shown to have been in this process at all, or every sweep below would pass
 * while proving nothing.
 */
static void the_credential_reaches_no_diagnostic(const char *run, const char *stderr_path)
{
	ncfg_access_point_t    point = point_of(NCFG_SECURITY_PSK, NCFG_PSK_PROTO_WPA2_WPA3);
	ncfg_secret_resolver_t resolver;
	char                   secret[512];
	char                   path[NCFG_HOSTAPD_PATH_MAX];
	char                   message[NCFG_ERROR_MAX];
	char                  *written;
	char                  *errors;

	memset(&resolver, 0, sizeof(resolver));
	resolver.secrets_dir = run;
	point.device = (char *)(void *)"apsweep";
	(void)testdir_in(run, "guest", secret, sizeof(secret));

	message[0] = '\0';
	check(ncfg_hostapd_write_config(run, &point, NULL, &resolver, path, sizeof(path), message,
	      sizeof(message)),
	    "the sweep's configuration is written");
	if (message[0] != '\0') {
		printf("  said: %s\n", kept(message));
	}
	written = testdir_read(path, NULL);
	check(written != NULL && strstr(written, CANARY) != NULL,
	    "the canary really was in this process, so the sweeps below are not vacuous");
	if (written) {
		memset(written, 0, strlen(written));
	}
	free(written);

	/* Every failure path this module has, driven with the canary in hand. */
	(void)refused(&point, CANARY "\nssid2=deadbeef", NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE,
	    "a canary with a newline is refused");
	{
		ncfg_access_point_t bad = point;
		/* Two canaries, which is 96 octets and past `wpa_passphrase`'s 63 --
		 * and still the canary, so the refusal it produces is swept. */
		static const char too_long[] = CANARY CANARY;

		(void)refused(&bad, too_long, NCFG_HOSTAPD_PASSPHRASE_LENGTH,
		    "a canary too long for the field is refused");
		bad.band = (char *)(void *)"5";
		(void)refused(&bad, CANARY, NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
		    "a canary on a channel outside its band is refused");
		bad.band = (char *)(void *)"6";
		bad.channel.value = 6;
		(void)refused(&bad, CANARY, NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND,
		    "a canary on a channel 6 GHz has not is refused");
		bad.band = NULL;
		bad.regdom = (char *)(void *)"SWE";
		(void)refused(&bad, CANARY, NCFG_HOSTAPD_MALFORMED_REGDOM,
		    "a canary with a malformed regdom is refused");
	}

	check(strstr(every_message, CANARY) == NULL,
	    "and no `err` buffer this file has filled carries the passphrase");

	(void)fflush(stderr);
	errors = testdir_read(stderr_path, NULL);
	check(errors != NULL && strstr(errors, CANARY) == NULL,
	    "nor does this process' whole standard error");
	free(errors);
}

int main(void)
{
	eleven_ax_runs_where_the_radio_and_802_11ac_allow();
	eighty_megahertz_is_the_block_the_channel_is_in();
	forty_megahertz_is_given_only_where_it_can_start();
	a_radio_with_802_11n_is_given_it();
	neighbour_reports_are_two_lines_and_no_neighbours();
	isolated_stations_are_ap_isolate();
	the_join_button_is_wps_without_its_pin();
	const char *run = testdir_make("hostapd");
	char        stderr_path[512];
	int         saved;
	int         redirected;

	/* Standard error to a file for the length of the run, which is where a log
	 * line would land -- and where a secret helper's own diagnostics would land
	 * if anything let them through. */
	(void)testdir_in(run, "stderr", stderr_path, sizeof(stderr_path));
	saved = dup(STDERR_FILENO);
	redirected = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (redirected >= 0) {
		(void)dup2(redirected, STDERR_FILENO);
		(void)close(redirected);
	}

	an_open_network_carries_no_wpa_lines();
	wpa2_uses_a_passphrase_and_wpa3_uses_sae();
	transition_mode_offers_both_and_still_protects_sae();
	only_the_arms_that_write_wpa_passphrase_are_length_checked();
	owe_needs_no_secret();
	fast_roaming_is_ft_psk_derived_where_it_runs();
	fast_roaming_carries_sae_keys_under_a_roaming_key();
	fast_roaming_carries_logins_keys();
	a_repeater_s_interface_joins_the_radio_s_bridge();
	an_ssid_that_is_not_text_survives_as_hex();
	the_band_follows_the_channel_when_nothing_says_otherwise();
	no_channel_asks_hostapd_to_choose();
	a_channel_that_contradicts_its_band_is_refused();
	a_channel_in_no_band_is_refused_even_with_no_band_declared();
	six_gigahertz_says_its_band_and_width_by_operating_class();
	six_gigahertz_and_unknown_bands_are_refused_differently();
	a_regdom_is_advertised_as_well_as_recorded();
	enterprise_is_refused_by_name();
	a_radius_access_point_asks_its_server();
	a_login_access_point_asks_the_freeradius_beside_it();
	a_passphrase_that_would_break_the_file_is_refused();
	the_redacted_form_keeps_everything_that_is_not_the_secret();

	the_acl_files_are_alternatives();
	the_station_file_records_its_policy_above_the_list();

	an_acl_show_reply_is_read();
	a_station_reply_is_read();

	a_rewritten_configuration_is_still_only_readable_by_root(run);
	its_own_keys_go_in_a_file_of_their_own(run);
	a_steer_is_recorded_for_the_hour_and_no_longer(run);
	the_hostapd_build_is_asked_for_802_11ax(run);
	the_access_point_is_told_where_to_record_its_pid();
	the_station_list_lives_and_dies_with_its_block(run);
	a_daemon_that_will_not_start_is_quoted(run);
	the_credential_reaches_no_diagnostic(run, stderr_path);

	if (saved >= 0) {
		(void)fflush(stderr);
		(void)dup2(saved, STDERR_FILENO);
		(void)close(saved);
	}
	testdir_remove(run);
	if (failures > 0) {
		printf("hostapd: %d check(s) failed\n", failures);
		return 1;
	}
	printf("hostapd: every check passed\n");
	return 0;
}
