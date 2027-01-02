/*
 * render.c -- an access point from the document, as a hostapd configuration.
 *
 * Pure, and deliberately so. hostapd has no way to be handed a network over its
 * control socket the way `wpa_supplicant` takes one (0015) -- the configuration
 * is a file it reads once at startup -- so **the file is the interface**, and
 * getting a key name or a value spelling wrong is the whole failure mode.
 * Keeping the rendering here means every variant can be checked on a machine
 * with no radio, and `tests/live/ap.sh` then feeds the same output to a real
 * hostapd, which parses it and says which line it dislikes.
 */
#include "ncfg/hostapd.h"

#include "../backend_internal.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/sha256.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A generated configuration. Small by any measure -- hostapd's expressible
 * surface is a couple of dozen keys (0046) -- and bounded all the same. */
#define HOSTAPD_FILE_MAX (64u * 1024u)

/*
 * The prefix of the line that records which policy hostapd was started with.
 *
 * At column zero with no leading whitespace, because
 * `hostapd_config_read_maclist` treats a line as a comment only when its *first
 * byte* is `#`. Short because the same function reads with `fgets` into a
 * 128-byte buffer.
 */
static const char POLICY_MARKER[] = "# netcfgd policy: ";

/* The 2.4 GHz band, as hostapd spells the mode and the document spells the
 * band; and the 5 GHz one likewise. */
static const char BAND_24[] = "2.4";
static const char BAND_5[] = "5";
static const char BAND_6[] = "6";

/* `hostapd.h`'s, now that the currency pass reads the line back and has to
 * agree with what this writes. Kept as names here so the checks below read as
 * they did. */
#define PASSPHRASE_MIN NCFG_HOSTAPD_PASSPHRASE_MIN
#define PASSPHRASE_MAX NCFG_HOSTAPD_PASSPHRASE_MAX

void ncfg_hostapd_lines_free(ncfg_hostapd_lines_t *lines)
{
	size_t at;

	if (!lines) {
		return;
	}
	for (at = 0u; at < lines->count; at++) {
		free(lines->at[at].key);
		/* The value may be a passphrase. Wiped before it is released, because
		 * a freed allocation is a freed allocation and this one was the whole
		 * reason the file is 0600. */
		if (lines->at[at].value && lines->at[at].sensitive) {
			memset(lines->at[at].value, 0, strlen(lines->at[at].value));
		}
		free(lines->at[at].value);
	}
	free(lines->at);
	memset(lines, 0, sizeof(*lines));
}

const char *ncfg_hostapd_value_of(const ncfg_hostapd_lines_t *lines, const char *key)
{
	size_t at;

	if (!lines || !key) {
		return NULL;
	}
	for (at = 0u; at < lines->count; at++) {
		if (strcmp(lines->at[at].key, key) == 0) {
			return lines->at[at].value;
		}
	}
	return NULL;
}

static int add_line(ncfg_hostapd_lines_t *lines, const char *key, const char *value, int sensitive)
{
	ncfg_hostapd_line_t *one;

	if (lines->count == lines->capacity) {
		size_t               wanted = lines->capacity ? lines->capacity * 2u : 16u;
		ncfg_hostapd_line_t *grown = realloc(lines->at, wanted * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		lines->at = grown;
		lines->capacity = wanted;
	}
	one = &lines->at[lines->count];
	one->key = ncfg_backend_strdup(key);
	one->value = ncfg_backend_strdup(value);
	one->sensitive = sensitive;
	if (!one->key || !one->value) {
		free(one->key);
		free(one->value);
		return 0;
	}
	lines->count++;
	return 1;
}

static int refuse(ncfg_hostapd_unsupported_t code, ncfg_hostapd_unsupported_t *why, char *err,
    size_t err_size, const char *text)
{
	if (why) {
		*why = code;
	}
	ncfg_error_set(err, err_size, "%s", text);
	return 0;
}

const char *ncfg_hostapd_band_of_hw_mode(const char *hw_mode)
{
	if (!hw_mode) {
		return NULL;
	}
	if (strcmp(hw_mode, "g") == 0) {
		return BAND_24;
	}
	if (strcmp(hw_mode, "a") == 0) {
		return BAND_5;
	}
	return NULL;
}

/* The `hw_mode` for a band, which is hostapd's word for the same thing. */
static const char *hw_mode_of(const char *band)
{
	return strcmp(band, BAND_24) == 0 ? "g" : "a";
}

/*
 * Which band and hardware mode to operate in.
 *
 * The channel number alone is ambiguous in one direction only: 1..=14 is 2.4
 * GHz and nothing else, while the numbers above it belong to 5 GHz -- but
 * channel 6 exists in both 6 GHz and 2.4 GHz, which is exactly why the model
 * carries `band` at all. So `band` decides when it is present, the channel
 * decides when it is not, and **a channel that belongs to neither band is
 * refused either way** rather than passed to hostapd to fail on later:
 * inferring a band and skipping the check is how channel 20 would have become
 * `hw_mode=a`, a 5 GHz mode on a channel that only exists in 2.4 GHz.
 */
static int band_of(const ncfg_access_point_t *access_point, const char **band_out,
    ncfg_hostapd_unsupported_t *why, char *err, size_t err_size)
{
	const char *declared = NULL;
	const char *band;

	if (access_point->band) {
		declared = ncfg_access_point_effective_band(access_point->band, NULL);
		if (!declared) {
			if (why) {
				*why = NCFG_HOSTAPD_UNKNOWN_BAND;
			}
			ncfg_error_set(err, err_size,
			    "`%s` is not a band this build knows. Use \"2.4\", \"5\" or \"6\", or leave "
			    "`band` out and let the channel number say which",
			    access_point->band);
			return 0;
		}
	}
	if (!access_point->channel.has) {
		/* No channel: the band as declared, or 2.4 GHz, which every radio has
		 * and which the automatic channel selection can then choose within. */
		*band_out = declared ? declared : BAND_24;
		return 1;
	}
	band = declared ? declared : ncfg_access_point_effective_band(NULL, &access_point->channel);
	if (!ncfg_channel_in_band(band, access_point->channel.value)) {
		if (why) {
			*why = NCFG_HOSTAPD_CHANNEL_NOT_IN_BAND;
		}
		ncfg_error_set(err, err_size, "channel %lld is not in the %s GHz band",
		    (long long)access_point->channel.value, band);
		return 0;
	}
	*band_out = band;
	return 1;
}

/*
 * Whether a passphrase can go in the file at all.
 *
 * **Only two bytes are a problem, and neither is one hostapd rejects** -- they
 * end the line, so hostapd would read a *different* passphrase, or a stray key,
 * without either end noticing. `#`, spaces and quotes are all fine: hostapd
 * splits on the first `=` and takes the rest of the line verbatim, which was
 * checked against hostapd 2.10 rather than assumed.
 */
static int is_writable(const char *passphrase)
{
	size_t at;

	for (at = 0u; passphrase[at] != '\0'; at++) {
		if (passphrase[at] == '\n') {
			return 0;
		}
	}
	/* A NUL cannot be inside a C string, so the `\0` half of the rule is
	 * structural here rather than checked -- and `ncfg_secret_expose` hands
	 * back a NUL-terminated value, so a credential carrying one is already
	 * truncated before it arrives. Said out loud because the Rust checks both
	 * and a reader comparing the two would otherwise find one missing. */
	return 1;
}

/* The `wpa_*` lines for a pre-shared key network. */
static int psk_lines(ncfg_hostapd_lines_t *lines, int proto, const char *key_mgmt,
    const char *passphrase, ncfg_hostapd_unsupported_t *why, char *err, size_t err_size)
{
	size_t length = strlen(passphrase);

	if (!is_writable(passphrase)) {
		return refuse(NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE, why, err, err_size,
		    "the passphrase contains a newline or NUL, which cannot go in a hostapd "
		    "configuration file -- the file is one key per line");
	}
	/*
	 * **Only the two arms that write `wpa_passphrase` are length-checked**
	 * (0205). Asked of hostapd 2.10 with 70 characters: `wpa_passphrase` gives
	 * "invalid WPA passphrase length 70 (expected 8..63)" and `sae_password` is
	 * parsed without complaint. So netcfgd was refusing a WPA3 access point
	 * hostapd would have run, and telling the operator it was WPA's rule.
	 *
	 * Transition mode keeps the limit, and that is the whole subtlety: it emits
	 * `wpa_passphrase` as well.
	 *
	 * Checked here at all so the operator hears it from netcfgd naming their
	 * `access_point` block rather than from a daemon naming a line number in a
	 * file under the run directory that netcfgd wrote.
	 */
	if (proto != NCFG_PSK_PROTO_WPA3 && (length < PASSPHRASE_MIN || length > PASSPHRASE_MAX)) {
		if (why) {
			*why = NCFG_HOSTAPD_PASSPHRASE_LENGTH;
		}
		/* The length and never the value: this sentence reaches a log. */
		ncfg_error_set(err, err_size,
		    "a `wpa_passphrase` is %u to %u octets and this one is %zu -- a character "
		    "outside ASCII counts as more than one, which is how hostapd counts it. That "
		    "limit is the field's rather than WPA's: an access point on `proto = \"wpa3\"` "
		    "alone writes `sae_password`, which hostapd does not length-check, so it would "
		    "take this one",
		    (unsigned int)PASSPHRASE_MIN, (unsigned int)PASSPHRASE_MAX, length);
		return 0;
	}

	/* `wpa=2` for all three: it selects RSN, which is what WPA2 and WPA3 both
	 * are. **WPA3 is not `wpa=3`** -- there is no such value, and the generation
	 * is carried by the key management and the management frame protection. */
	if (!add_line(lines, "wpa", "2", 0)) {
		return refuse(NCFG_HOSTAPD_OK, why, err, err_size, "out of memory rendering wpa lines");
	}
	switch (proto) {
	case NCFG_PSK_PROTO_WPA2:
		if (!add_line(lines, "wpa_key_mgmt", key_mgmt, 0) ||
		    !add_line(lines, "rsn_pairwise", "CCMP", 0) ||
		    !add_line(lines, "wpa_passphrase", passphrase, 1)) {
			return refuse(NCFG_HOSTAPD_OK, why, err, err_size, "out of memory rendering wpa "
			                         "lines");
		}
		break;
	case NCFG_PSK_PROTO_WPA3:
		if (!add_line(lines, "wpa_key_mgmt", key_mgmt, 0) ||
		    !add_line(lines, "rsn_pairwise", "CCMP", 0) ||
		    /* Management frame protection is required for WPA3, not optional. */
		    !add_line(lines, "ieee80211w", "2", 0) ||
		    !add_line(lines, "sae_password", passphrase, 1)) {
			return refuse(NCFG_HOSTAPD_OK, why, err, err_size, "out of memory rendering wpa "
			                         "lines");
		}
		break;
	case NCFG_PSK_PROTO_WPA2_WPA3:
	default:
		if (!add_line(lines, "wpa_key_mgmt", key_mgmt, 0) ||
		    !add_line(lines, "rsn_pairwise", "CCMP", 0) ||
		    /* Optional, because a WPA2 client cannot do it and the point of
		     * transition mode is that such a client can still associate. */
		    !add_line(lines, "ieee80211w", "1", 0) ||
		    /* But a client that negotiates SAE must use it, which is what stops
		     * transition mode being a downgrade to WPA2 for everybody. */
		    !add_line(lines, "sae_require_mfp", "1", 0) ||
		    !add_line(lines, "wpa_passphrase", passphrase, 1) ||
		    !add_line(lines, "sae_password", passphrase, 1)) {
			return refuse(NCFG_HOSTAPD_OK, why, err, err_size, "out of memory rendering wpa "
			                         "lines");
		}
		break;
	}
	return 1;
}

/*
 * 802.11r by FT-PSK, and 802.11v's transition management advertised beside it.
 *
 * **Each line is measured, not read off the manual**, in a two-access-point
 * hwsim experiment (doc/journal.md 10.587):
 *
 *   * `nas_identifier` is required -- without it hostapd refuses the file, "FT
 *     (IEEE 802.11r) requires nas_identifier to be configured as a 1..48 octet
 *     string". It is the R0 key holder's name, and **the same one on every
 *     access point works** with local derivation: a station roamed between two
 *     carrying the same name. So it is derived from the mobility domain, which
 *     every access point of the network already agrees on.
 *   * `ft_psk_generate_local` is what makes it need nothing shared: the target
 *     access point derives the key from the passphrase rather than asking the
 *     one the station came from.
 *   * `ft_over_ds=0` -- over the air. Over the distribution system the station
 *     asks through its current access point, which forwards to the target over
 *     the LAN, and that is the key exchange local derivation exists to avoid.
 *
 * **FT-SAE, where a `roaming_key` is given, measured the same way** with the
 * two access points on two bridges joined by a veth -- two machines' worth:
 *
 *   * the keys travel: `r0kh=ff:ff:ff:ff:ff:ff * <key>` asks every access
 *     point on the segment, and `r1kh=00:00:00:00:00:00 00:00:00:00:00:00
 *     <key>` answers any, so nothing lists the others. With mismatched keys
 *     the roam is not a fast one.
 *   * **so the name stops being shared**: with one `nas_identifier` on both,
 *     the target takes itself for the key holder and the roam is not a fast
 *     one either. Each is named by its radio's address instead -- and FT-PSK
 *     roamed fast beside it under distinct names, keys mismatched, so local
 *     derivation does not care.
 *   * the key is SHA-256 of the secret, 64 hex digits, so the secret can be
 *     any text and an access point netcfgd does not run is given
 *     `printf %s <secret> | sha256sum`.
 */
static int roaming_lines(ncfg_hostapd_lines_t *lines, const ncfg_access_point_t *access_point,
    const ncfg_hostapd_local_t *local, const char *roaming_key)
{
	char              domain[NCFG_MOBILITY_DOMAIN_TEXT_MAX];
	char              holder[48];
	char              r0kh[96];
	char              r1kh[128];
	char              key[NCFG_SHA256_HEX_SIZE];
	size_t            at;
	size_t            used;
	const int         logins = ncfg_access_point_roams_logins(access_point);
	const int         handed = logins ||
	    strstr(ncfg_access_point_key_mgmt(access_point), "FT-SAE") != NULL;
	int               ok;

	ncfg_access_point_mobility_domain(access_point, domain);
	if (!handed) {
		(void)snprintf(holder, sizeof(holder), "netcfgd-%s", domain);
		return add_line(lines, "mobility_domain", domain, 0) &&
		    add_line(lines, "nas_identifier", holder, 0) &&
		    add_line(lines, "ft_psk_generate_local", "1", 0) &&
		    add_line(lines, "ft_over_ds", "0", 0);
	}

	used = (size_t)snprintf(holder, sizeof(holder), "netcfgd-%s-", domain);
	for (at = 0u; local->address[at] != '\0' && used + 1u < sizeof(holder); at++) {
		if (isxdigit((unsigned char)local->address[at])) {
			holder[used++] = (char)tolower((unsigned char)local->address[at]);
		}
	}
	holder[used] = '\0';
	ncfg_sha256_hex(roaming_key, strlen(roaming_key), key);
	(void)snprintf(r0kh, sizeof(r0kh), "ff:ff:ff:ff:ff:ff * %s", key);
	(void)snprintf(r1kh, sizeof(r1kh), "00:00:00:00:00:00 00:00:00:00:00:00 %s", key);
	ok = add_line(lines, "mobility_domain", domain, 0) &&
	    add_line(lines, "nas_identifier", holder, 0) &&
	    /* For the WPA2 clients of transition mode, which still roam by
	     * deriving locally. A login has nothing to derive from, and its keys
	     * are let go after the twelve hours hostapd keeps a login for anyway,
	     * not its fourteen days: the server is who says somebody is out. */
	    (logins ? add_line(lines, "ft_r0_key_lifetime", "43200", 0) :
	        add_line(lines, "ft_psk_generate_local", "1", 0)) &&
	    add_line(lines, "ft_over_ds", "0", 0) &&
	    add_line(lines, "r0kh", r0kh, 1) &&
	    add_line(lines, "r1kh", r1kh, 1);
	explicit_bzero(key, sizeof(key));
	explicit_bzero(r0kh, sizeof(r0kh));
	explicit_bzero(r1kh, sizeof(r1kh));
	return ok;
}

static const char SIX_SECURITY[] = "6 GHz has no open network and no WPA2: give it a `psk`, which is "
    "WPA3 there, `owe = true`, or logins";

int ncfg_hostapd_config(const ncfg_access_point_t *access_point,
    const ncfg_hostapd_local_t *local, const char *ctrl_dir, const char *passphrase,
    const char *roaming_key, ncfg_hostapd_lines_t *out, ncfg_hostapd_unsupported_t *why,
    char *err, size_t err_size)
{
	static const ncfg_hostapd_local_t nothing_local = { NULL, NULL, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
	const char                       *bridge;
	static const char hex[] = "0123456789abcdef";
	const char       *band = BAND_24;
	int               six;
	char              ssid[NCFG_SSID_MAX_LEN * 2u + 1u];
	char              channel[24];
	char              acl_file[NCFG_HOSTAPD_PATH_MAX];
	char              port[24];
	size_t            at;

	if (why) {
		*why = NCFG_HOSTAPD_OK;
	}
	if (!out || !access_point || !ctrl_dir) {
		ncfg_error_set(err, err_size, "an access point was rendered with nothing to render it "
		                  "from");
		return 0;
	}
	memset(out, 0, sizeof(*out));
	if (!local) {
		local = &nothing_local;
	}
	bridge = local->bridge;
	if (!band_of(access_point, &band, why, err, err_size)) {
		return 0;
	}
	six = strcmp(band, BAND_6) == 0;
	/* Before anything is rendered, for the reason the passphrase is refused:
	 * an access point up and offering FT-SAE it cannot complete fails every
	 * WPA3 roam with nothing to say why. */
	if (access_point->fast_roaming && (ncfg_access_point_roams_logins(access_point) ||
	    strstr(ncfg_access_point_key_mgmt(access_point) ?
	    ncfg_access_point_key_mgmt(access_point) : "", "FT-SAE"))) {
		if (!roaming_key) {
			return refuse(NCFG_HOSTAPD_MISSING_ROAMING_KEY, why, err, err_size,
			    "this access point hands its clients' keys on to roam fast and no `roaming_key` was "
			    "resolved");
		}
		if (!local->address) {
			return refuse(NCFG_HOSTAPD_MISSING_ADDRESS, why, err, err_size,
			    "this access point hands its clients' keys on, which names it by its radio's "
			    "address, and the address was not known");
		}
	}

	/* `ssid2` rather than `ssid`, because an SSID is 0..32 arbitrary octets
	 * (section 2.1) and `ssid=` is text. `ssid2=` takes bare hex, which is
	 * exactly what the model already holds -- verified against hostapd 2.10,
	 * which decodes the hex and then rejects 33 octets as an invalid SSID. */
	for (at = 0u; at < access_point->ssid.length && at < NCFG_SSID_MAX_LEN; at++) {
		ssid[at * 2u] = hex[access_point->ssid.bytes[at] >> 4];
		ssid[at * 2u + 1u] = hex[access_point->ssid.bytes[at] & 0x0fu];
	}
	ssid[at * 2u] = '\0';

	/* **Channel 0 is not a channel**; it asks hostapd to survey the band and
	 * pick one. That is what "absent means the implementation chooses" means
	 * here, and it beats naming a default that would put every netcfgd access
	 * point in the country on the same channel. */
	(void)snprintf(channel, sizeof(channel), "%lld",
	    (long long)ncfg_access_point_channel(access_point));

	if (!add_line(out, "interface", access_point->device ? access_point->device : "", 0) ||
	    !add_line(out, "driver", "nl80211", 0) || !add_line(out, "ctrl_interface", ctrl_dir, 0) ||
	    !add_line(out, "ssid2", ssid, 0) || !add_line(out, "hw_mode", hw_mode_of(band), 0) ||
	    !add_line(out, "channel", channel, 0)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering `%s`",
		    access_point->id ? access_point->id : "");
		return 0;
	}

	if (access_point->regdom) {
		char upper[8];

		if (strlen(access_point->regdom) != 2u ||
		    !isalpha((unsigned char)access_point->regdom[0]) ||
		    !isalpha((unsigned char)access_point->regdom[1])) {
			if (why) {
				*why = NCFG_HOSTAPD_MALFORMED_REGDOM;
			}
			ncfg_error_set(err, err_size,
			    "`%s` is not a regulatory domain; it is an ISO 3166-1 alpha-2 country "
			    "code, such as \"SE\"",
			    access_point->regdom);
			ncfg_hostapd_lines_free(out);
			return 0;
		}
		upper[0] = (char)toupper((unsigned char)access_point->regdom[0]);
		upper[1] = (char)toupper((unsigned char)access_point->regdom[1]);
		upper[2] = '\0';
		/* Without `ieee80211d` the country code is recorded and not advertised,
		 * so clients never learn which regulatory domain they are in; hostapd
		 * accepts the one without the other and it is not useful.
		 *
		 * **And radar detection, without which half of 5 GHz cannot be used**
		 * (0232). hostapd documents DFS support as "required on outdoor 5 GHz
		 * channels in most countries of the world" and defaults it off; the
		 * radio on the reporting machine marks fifteen of its channels as
		 * needing it. Written in this branch and not unconditionally, because
		 * hostapd says `ieee80211h` "can be used only with ieee80211d=1" -- so
		 * the pair travels together or not at all. */
		if (!add_line(out, "country_code", upper, 0) ||
		    !add_line(out, "ieee80211d", "1", 0) || !add_line(out, "ieee80211h", "1", 0)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering the regulatory domain");
			return 0;
		}
	}

	/*
	 * 802.11n where the radio has it (10.596). Without it hostapd runs the
	 * access point at 802.11a/g rates -- 54 Mbit/s at best -- on hardware
	 * that has carried HT since 2009. No `ht_capab`, so HT20 with none of
	 * the optional features: every HT radio can do that, and the features a
	 * radio has are a further reading this build does not take yet. WMM,
	 * which HT requires, follows by hostapd's own default.
	 */
	if (local->high_throughput && !six && !add_line(out, "ieee80211n", "1", 0)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering 802.11n");
		return 0;
	}
	/* The width the radio, the band and the channel allow (10.597,
	 * 10.598), and nothing else in `ht_capab` or `vht_capab`: the direction
	 * and the block are the only parts of them this build reads the radio
	 * for. */
	if (six) {
		/* 6 GHz (10.959): 802.11ax alone, the band and the width in the
		 * operating class. Measured: without the class hostapd takes the
		 * number for a 5 GHz channel, and 40 MHz runs as 20 without its
		 * centre. Written whatever the radio answered, since there is nothing
		 * older to fall back to; the plan says where it cannot run. */
		ncfg_channel_plan_t plan;
		char                number[12];
		int                 ok;

		ncfg_access_point_channel_plan(access_point, &local->widths, &plan, NULL);
		(void)snprintf(number, sizeof(number), "%d", plan.op_class);
		ok = add_line(out, "op_class", number, 0) && add_line(out, "ieee80211ax", "1", 0);
		if (ok && plan.width >= 80) {
			ok = add_line(out, "he_oper_chwidth", plan.width == 160 ? "2" : "1", 0);
		}
		if (ok && plan.width >= 40) {
			(void)snprintf(number, sizeof(number), "%d", plan.centre);
			ok = add_line(out, "he_oper_centr_freq_seg0_idx", number, 0);
		}
		if (!ok) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering the 6 GHz channel");
			return 0;
		}
	} else if (local->high_throughput) {
		ncfg_channel_plan_t plan;
		char                centre[8];
		int                 ok = 1;

		ncfg_access_point_channel_plan(access_point, &local->widths, &plan, NULL);
		if (plan.secondary) {
			ok = add_line(out, "ht_capab", plan.secondary > 0 ? "[HT40+]" : "[HT40-]", 0);
		}
		if (ok && plan.vht) {
			ok = add_line(out, "ieee80211ac", "1", 0);
		}
		/* `[VHT160]` is what makes hostapd run 160: measured, without it the
		 * same file ran at 80 MHz and said nothing (10.599). */
		if (ok && plan.width == 160) {
			ok = add_line(out, "vht_capab", "[VHT160]", 0);
		}
		if (ok && plan.width >= 80) {
			ok = add_line(out, "vht_oper_chwidth", plan.width == 160 ? "2" : "1", 0);
			/* Absent for automatic selection, which fills it in: measured. */
			if (ok && plan.centre) {
				(void)snprintf(centre, sizeof(centre), "%d", plan.centre);
				ok = add_line(out, "vht_oper_centr_freq_seg0_idx", centre, 0);
			}
		}
		/* 802.11ax, and its width said in its own words as hostapd's
		 * documentation asks -- the same values as 802.11ac's. hwsim ran HE
		 * at 80 MHz with or without them, so they are written as the
		 * documentation asks rather than as the vm could tell (10.600). */
		if (ok && plan.he) {
			ok = add_line(out, "ieee80211ax", "1", 0);
			if (ok && plan.width >= 80) {
				ok = add_line(out, "he_oper_chwidth", plan.width == 160 ? "2" : "1", 0);
			}
			if (ok && plan.width >= 80 && plan.centre) {
				ok = add_line(out, "he_oper_centr_freq_seg0_idx", centre, 0);
			}
		}
		if (!ok) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering the channel width");
			return 0;
		}
	}

	if (access_point->hidden) {
		/* 1 rather than 2: the beacon carries an empty SSID field. Mode 2 sends
		 * a beacon whose SSID is the right length and all zeroes, which some
		 * clients handle worse and which hides nothing extra. */
		if (!add_line(out, "ignore_broadcast_ssid", "1", 0)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering a hidden network");
			return 0;
		}
	}

	if (access_point->access_control) {
		/* The list goes in its own file rather than inline, because hostapd has
		 * no inline form -- `macaddr_acl` selects which file to read. The two
		 * files are alternatives, so naming both would leave one of them
		 * silently unread. */
		int         allow = access_point->access_control->policy == NCFG_ACL_POLICY_ALLOW;
		const char *key = allow ? "accept_mac_file" : "deny_mac_file";

		(void)snprintf(acl_file, sizeof(acl_file), "%s/%s.acl", ctrl_dir,
		    access_point->device ? access_point->device : "");
		if (!add_line(out, "macaddr_acl", allow ? "1" : "0", 0) ||
		    !add_line(out, key, acl_file, 0)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering the access control list");
			return 0;
		}
	}

	switch (access_point->security.kind) {
	case NCFG_SECURITY_OPEN:
		if (six) {
			ncfg_hostapd_lines_free(out);
			return refuse(NCFG_HOSTAPD_SIX_GIGAHERTZ, why, err, err_size, SIX_SECURITY);
		}
		break;
	case NCFG_SECURITY_PSK:
		if (six && access_point->security.psk.proto == NCFG_PSK_PROTO_WPA2) {
			ncfg_hostapd_lines_free(out);
			return refuse(NCFG_HOSTAPD_SIX_GIGAHERTZ, why, err, err_size, SIX_SECURITY);
		}
		if (!passphrase) {
			ncfg_hostapd_lines_free(out);
			return refuse(NCFG_HOSTAPD_MISSING_PASSPHRASE, why, err, err_size,
			    "this access point needs a passphrase and none was resolved");
		}
		if (!psk_lines(out, six ? NCFG_PSK_PROTO_WPA3 : access_point->security.psk.proto,
		    ncfg_access_point_key_mgmt(access_point), passphrase, why, err, err_size)) {
			ncfg_hostapd_lines_free(out);
			return 0;
		}
		/* 6 GHz takes SAE by hash-to-element alone (10.959). */
		if (six && !add_line(out, "sae_pwe", "1", 0)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering SAE");
			return 0;
		}
		/* The network's own passwords (10.935), in a file of their own beside
		 * the list's, which `ncfg_hostapd_write_keys` writes first. */
		if (access_point->key_count) {
			char keys_file[NCFG_HOSTAPD_PATH_MAX];

			(void)snprintf(keys_file, sizeof(keys_file), "%s/%s.psk", ctrl_dir,
			    access_point->device ? access_point->device : "");
			if (!add_line(out, "wpa_psk_file", keys_file, 0)) {
				ncfg_hostapd_lines_free(out);
				ncfg_error_set(err, err_size, "out of memory rendering the keys' file");
				return 0;
			}
		}
		break;
	case NCFG_SECURITY_OWE:
		if (!add_line(out, "wpa", "2", 0) || !add_line(out, "wpa_key_mgmt",
		    ncfg_security_key_mgmt(&access_point->security), 0) ||
		    !add_line(out, "rsn_pairwise", "CCMP", 0) || !add_line(out, "ieee80211w", "2", 0)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering an OWE network");
			return 0;
		}
		break;
	case NCFG_SECURITY_RADIUS:
	case NCFG_SECURITY_LOGIN:
		/* WPA2/WPA3-Enterprise (10.947): hostapd is the authenticator only,
		 * relaying each station's EAP to the server, which holds the users
		 * and the certificate -- `eap_server` stays at its default, off.
		 * `passphrase` carries the shared secret here, resolved where a
		 * PSK network's passphrase is. */
		if (!passphrase || !*passphrase) {
			ncfg_hostapd_lines_free(out);
			return refuse(NCFG_HOSTAPD_MISSING_PASSPHRASE, why, err, err_size,
			    "this access point asks a RADIUS server and no shared secret was resolved");
		}
		if (!is_writable(passphrase)) {
			ncfg_hostapd_lines_free(out);
			return refuse(NCFG_HOSTAPD_PASSPHRASE_NOT_WRITABLE, why, err, err_size,
			    "the RADIUS secret contains a newline or NUL, which cannot go in a hostapd "
			    "configuration file -- the file is one key per line");
		}
		/* A `login`'s server is the FreeRADIUS beside this hostapd, on the
		 * radio's own loopback port, and `passphrase` the secret the two
		 * were given at start (10.954). */
		if (access_point->security.kind == NCFG_SECURITY_LOGIN) {
			(void)snprintf(port, sizeof(port), "%u", ncfg_login_port(access_point->device));
		} else {
			(void)snprintf(port, sizeof(port), "%lld",
			    (long long)(access_point->security.radius.port.has ?
			        access_point->security.radius.port.value : NCFG_RADIUS_PORT));
		}
		/* Management frame protection offered, not required: WPA-EAP-SHA256
		 * is WPA3-Enterprise's, and needs it, while a WPA2 station that has
		 * none still joins by WPA-EAP. */
		if (!add_line(out, "ieee8021x", "1", 0) || !add_line(out, "wpa", "2", 0) ||
		    !add_line(out, "wpa_key_mgmt", ncfg_access_point_key_mgmt(access_point), 0) ||
		    !add_line(out, "rsn_pairwise", "CCMP", 0) ||
		    !add_line(out, "ieee80211w", six ? "2" : "1", 0) ||
		    !add_line(out, "auth_server_addr",
		        access_point->security.kind == NCFG_SECURITY_LOGIN ? "127.0.0.1" :
		        access_point->security.radius.server ? access_point->security.radius.server :
		        "", 0) ||
		    !add_line(out, "auth_server_port", port, 0) ||
		    !add_line(out, "auth_server_shared_secret", passphrase, 1)) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering a RADIUS network");
			return 0;
		}
		/* A login taken away has to stop working (10.954). hostapd keeps the
		 * key of a station's last login for twelve hours and lets it back by
		 * that alone, asking nobody -- measured: a removed login rejoined with
		 * no login made. FreeRADIUS is on this host, so a login per join
		 * costs little. One still connected is asked again at the period,
		 * hostapd's own default, for what the daemon cannot see go: a changed
		 * password. A removal it puts off at once (10.958).
		 * A `radius` server says both itself, by its Session-Timeout. */
		if (access_point->security.kind == NCFG_SECURITY_LOGIN &&
		    (!add_line(out, "disable_pmksa_caching", "1", 0) ||
		        !add_line(out, "eap_reauth_period", "3600", 0))) {
			ncfg_hostapd_lines_free(out);
			ncfg_error_set(err, err_size, "out of memory rendering a login network");
			return 0;
		}
		/* VLANs from the server (10.949): optional, so a station the server
		 * gives none stays on the radio, and the file mapping each to its
		 * bridge, which `ncfg_hostapd_write_vlans` writes first. Measured:
		 * with `dynamic_vlan=1` hostapd puts the station on `wlan0.10` in the
		 * VLAN's bridge; with 0 it ignores the VLAN. */
		if (access_point->security.radius.vlan_count) {
			char vlan_file[NCFG_HOSTAPD_PATH_MAX];

			if (!ncfg_hostapd_vlans_path(ctrl_dir, access_point->device, vlan_file,
			        sizeof(vlan_file)) ||
			    !add_line(out, "dynamic_vlan", "1", 0) ||
			    !add_line(out, "vlan_file", vlan_file, 0)) {
				ncfg_hostapd_lines_free(out);
				ncfg_error_set(err, err_size, "out of memory rendering the VLANs");
				return 0;
			}
		}
		break;
	case NCFG_SECURITY_EAP:
	default:
		ncfg_hostapd_lines_free(out);
		return refuse(NCFG_HOSTAPD_ENTERPRISE_NEEDS_RADIUS, why, err, err_size,
		    "an `eap` block on an `access_point` describes a client's credentials, which is "
		    "the wrong end of the exchange: an access point checks logins by asking a RADIUS "
		    "server, `radius { server = \"192.0.2.5\"; secret = \"@secret:NAME\" }` in its "
		    "`wifi` block");
	}
	/* The radio's bridge, which hostapd joins it to once the radio is an
	 * access point -- the kernel refuses to bridge it before (10.587 item 4,
	 * `make hull-wds`), so the planner leaves the enslave to this line. */
	if (bridge && !add_line(out, "bridge", bridge, 0)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering the radio's bridge");
		return 0;
	}
	/* Four-address stations, each given an interface hostapd puts in the
	 * radio's bridge -- without `wds_bridge` it joins none and nothing
	 * crosses, which a vm measured before this was written. */
	if (access_point->wds && (!add_line(out, "wds_sta", "1", 0) ||
	    (bridge && !add_line(out, "wds_bridge", bridge, 0)))) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering four-address stations");
		return 0;
	}
	/* 802.11k (10.595): measured in a vm, `rrm_neighbor_report` is what makes
	 * hostapd hold its own entry and answer a station's request; the beacon
	 * report lets a station say what it hears, which steering reads. The
	 * neighbours themselves are not in the file -- hostapd has no key for
	 * them -- and are given over the control socket. */
	/* A guest network (10.648): hostapd relays nothing from one station to
	 * another. A bridged access point stays isolated too, since a bridge does
	 * not send a frame back out of the port it came in on. */
	if (access_point->isolate_stations && !add_line(out, "ap_isolate", "1", 0)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering station isolation");
		return 0;
	}
	/* Joining by the button (10.1183). `ap_setup_locked` refuses a PIN from outside, which is
	 * what made WPS unsafe: eight digits checked in two halves. The device is given the
	 * network's own passphrase, by hostapd's own EAP server, which serves nothing else here. */
	if (access_point->join_button && (!add_line(out, "wps_state", "2", 0) ||
	    !add_line(out, "eap_server", "1", 0) || !add_line(out, "ap_setup_locked", "1", 0) ||
	    !add_line(out, "config_methods", "push_button virtual_push_button", 0) ||
	    !add_line(out, "device_name", "netcfgd", 0))) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering the join button");
		return 0;
	}
	if (access_point->neighbour_reports && (!add_line(out, "rrm_neighbor_report", "1", 0) ||
	    !add_line(out, "rrm_beacon_report", "1", 0))) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering neighbour reports");
		return 0;
	}
	if (access_point->fast_roaming && !roaming_lines(out, access_point, local, roaming_key)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering fast roaming");
		return 0;
	}
	/* 802.11v, once: fast roaming tells a station it may be steered, and so
	 * do neighbour reports, so that the daemon's steering (10.595 item 2)
	 * needs nothing in this file and turning it on restarts nothing. */
	if ((access_point->fast_roaming || access_point->neighbour_reports) &&
	    !add_line(out, "bss_transition", "1", 0)) {
		ncfg_hostapd_lines_free(out);
		ncfg_error_set(err, err_size, "out of memory rendering BSS transition");
		return 0;
	}
	return 1;
}

static char *render(const char *id, const ncfg_hostapd_lines_t *lines, int redact, char *err,
    size_t err_size)
{
	ncfg_buf_t buf;
	size_t     at;
	char      *out;

	ncfg_buf_init(&buf, HOSTAPD_FILE_MAX);
	ncfg_buf_addf(&buf,
	    "# hostapd configuration for the `%s` access point.\n"
	    "# Written by netcfgd from /etc/netcfgd. Regenerated on every apply, so\n"
	    "# editing it changes nothing that survives.\n",
	    id ? id : "");
	for (at = 0u; lines && at < lines->count; at++) {
		ncfg_buf_addf(&buf, "%s=%s\n", lines->at[at].key,
		    (redact && lines->at[at].sensitive) ? ncfg_secret_redacted()
		                    : lines->at[at].value);
	}
	if (ncfg_buf_failed(&buf)) {
		ncfg_error_set(err, err_size,
		    "the hostapd configuration for `%s` is larger than this build will render",
		    id ? id : "");
		ncfg_buf_free(&buf);
		return NULL;
	}
	out = ncfg_buf_take(&buf, NULL);
	if (!out) {
		ncfg_error_set(err, err_size, "out of memory rendering the hostapd configuration");
	}
	ncfg_buf_free(&buf);
	return out;
}

char *ncfg_hostapd_to_file(const char *id, const ncfg_hostapd_lines_t *lines, char *err,
    size_t err_size)
{
	return render(id, lines, 0, err, err_size);
}

char *ncfg_hostapd_to_redacted(const char *id, const ncfg_hostapd_lines_t *lines, char *err,
    size_t err_size)
{
	return render(id, lines, 1, err, err_size);
}

char *ncfg_hostapd_acl_contents(const ncfg_access_control_t *access_control, char *err,
    size_t err_size)
{
	ncfg_buf_t buf;
	size_t     at;
	char      *out;

	if (!access_control) {
		ncfg_error_set(err, err_size, "a station list was rendered with no access control "
		                  "block");
		return NULL;
	}
	ncfg_buf_init(&buf, HOSTAPD_FILE_MAX);
	ncfg_buf_addf(&buf, "%s%s\n", POLICY_MARKER,
	    access_control->policy == NCFG_ACL_POLICY_ALLOW ? "allow" : "deny");
	for (at = 0u; at < access_control->station_count; at++) {
		ncfg_buf_addf(&buf, "%s\n", access_control->stations[at]);
	}
	if (ncfg_buf_failed(&buf)) {
		ncfg_error_set(err, err_size, "the station list is larger than this build will render");
		ncfg_buf_free(&buf);
		return NULL;
	}
	out = ncfg_buf_take(&buf, NULL);
	if (!out) {
		ncfg_error_set(err, err_size, "out of memory rendering the station list");
	}
	ncfg_buf_free(&buf);
	return out;
}

int ncfg_hostapd_policy_in(const char *contents, int *policy_out)
{
	size_t marker = sizeof(POLICY_MARKER) - 1u;

	while (contents != NULL && *contents != '\0') {
		const char *end = strchr(contents, '\n');
		size_t      length = end ? (size_t)(end - contents) : strlen(contents);

		/* The marker must start at byte zero of the line: an indented one is
		 * not a comment to hostapd either, since it checks byte zero, so a file
		 * like that is not one netcfgd wrote. */
		if (length > marker && strncmp(contents, POLICY_MARKER, marker) == 0) {
			const char *value = contents + marker;
			size_t      value_length = length - marker;

			while (value_length > 0u && isspace((unsigned char)value[value_length - 1u])) {
				value_length--;
			}
			while (value_length > 0u && isspace((unsigned char)value[0])) {
				value++;
				value_length--;
			}
			if (value_length == 4u && strncmp(value, "deny", 4u) == 0) {
				if (policy_out) {
					*policy_out = NCFG_ACL_POLICY_DENY;
				}
				return 1;
			}
			if (value_length == 5u && strncmp(value, "allow", 5u) == 0) {
				if (policy_out) {
					*policy_out = NCFG_ACL_POLICY_ALLOW;
				}
				return 1;
			}
			/* A marker with something else after it claims no policy. Guessing
			 * here would be guessing which list a running hostapd reads, and
			 * getting that wrong opens a network. */
			return 0;
		}
		contents = end ? end + 1u : NULL;
	}
	return 0;
}
