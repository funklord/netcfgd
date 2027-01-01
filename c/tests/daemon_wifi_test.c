/*
 * daemon_wifi_test.c -- the daemon's wifi half, against a radio that is not
 * one.
 *
 * WHAT IT MAY NOT TOUCH
 *   This is the developer's own workstation, its wifi is live, and the real
 *   netcfgd is managing it. Nothing here goes near `/run/wpa_supplicant`,
 *   `/etc/netcfgd`, `/run/netcfgd` or the running supplicant: every path is
 *   under one `mkdtemp` directory, the interfaces are called `wlan0` and
 *   `wlan1` and exist only as directories in a fake `/sys/class/net`, and
 *   `ncfg_wifi_where_t` has no defaults to fall back to.
 *
 * THE FAKES ARE THE REPOSITORY'S
 *   `tests/live/fake_supplicant.py` and `tests/live/fake_hostapd.py`, run as
 *   they are. Their first paragraphs carry the rule this depends on -- **the
 *   one thing this repository cannot produce on demand is a radio, so the
 *   hardware is faked and the wire format is the real one** -- and a second
 *   copy of either would be a second place for the format to drift. They are
 *   also the fakes `make live` drives, so a parser changing its mind about the
 *   format is something both suites notice.
 *
 * HOW A FAKE CANNOT OUTLIVE THIS
 *   Three things, because one is not enough for a child that binds a socket.
 *   Each is started under `timeout -k 2 60`, which ends it whatever happens to
 *   this process; each is put in **its own process group**, so the parent can
 *   take down `timeout` and the python it started together; and every pid is
 *   recorded and killed **by that pid**, never by name, path or pattern.
 *
 * WHICH HOOK SINK, AND WHY IT IS THE UNWRITTEN ONE
 *   Two checks below compile what `ncfg_wifi_radio_blocks` writes and ask the
 *   planner what it would do with the result. **The question is what this text
 *   means, not what to act on** -- the document is thrown away and there is
 *   nowhere to put a script -- so both pass `ncfg_hook_sink_unwritten()`, and
 *   each site says so. The Rust uses `NoHooks` at both, which is
 *   `ncfg_hook_sink_refusing()` here: not a live defect, because neither
 *   fixture has a hook in it, but the wrong sink for the question -- a fixture
 *   that gained one would fail with a sentence about hooks rather than about
 *   planning. 0258 and `project.md`'s `UnwrittenHooks` section.
 *
 * THE CANARY
 *   `secrets_test.c`'s proof, carried across a socket. One value is the
 *   passphrase of the network this joins and of the network it asks the daemon
 *   to write down, and three channels are read back for it at the end: every
 *   `err` buffer this file has filled, this process' whole standard error, and
 *   the fake supplicant's own log. The proof is checked for being vacuous: the
 *   join must have succeeded -- which cannot happen unless the credential
 *   resolved and reached the socket -- and the fake's log must carry the cut
 *   `SET_NETWORK 0` line that is what redacting one leaves behind.
 */
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/daemon.h"
#include "ncfg/document.h"
#include "ncfg/hooks.h"
#include "ncfg/lower.h"
#include "ncfg/observed.h"
#include "ncfg/plan.h"
#include "ncfg/proto.h"
#include "ncfg/secrets.h"
#include "ncfg/supplicant.h"

#include "fakewifi.h"
#include "testdir.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Distinctive enough that finding it in a buffer is never a coincidence, and a
 * legal WPA2 passphrase so that a length check is not what refuses it. */
#define CANARY "zq7-CANARY-passphrase-must-never-be-printed-4f1e"

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static void detail(const char *label, const char *body)
{
	printf("    %s: %s\n", label, body ? body : "(nothing)");
}

/*
 * A check on what the fake supplicant was told, which prints the log when it
 * fails.
 *
 * **`strstr` returning NULL says nothing about what WAS there**, and this file
 * had ten assertions over `heard` and no way to see past any of them. Two of
 * them then started failing and the output was `FAILED` and nothing else: no
 * way to tell a missing command from a command with different arguments, and
 * no way to tell which of a pair of `strstr` calls had come back empty. An
 * afternoon went on reasoning about a log that was sitting in a variable.
 *
 * The log goes through `detail`, which every other diagnostic here uses.
 */
static void check_heard(int condition, const char *what, const char *heard)
{
	check(condition, what);
	if (!condition) {
		detail("the fake heard", heard);
	}
}

/* Every `err` buffer this file has filled, end to end, swept at the end. */
static char   every_message[128u * 1024u];
static size_t every_message_length;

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

/* The fakes and the directories they read are `fakewifi.h`'s, shared with
 * `socket_witness_test`, which writes the frozen witness from what they
 * answer. */
/* ========================================================== the fixtures */

static char base[256];
static char ctrl_dir[320];
static char run_dir[320];
static char class_net[320];
static char config_dir[320];
static char factory_dir[320];
static char secrets_dir[320];
static char certs_dir[320];
static char hostapd_dir[384];
static char supplicant_log[384];

static ncfg_wifi_where_t where;

/* One configuration file's text, as the loader would hand it over. */
static int add_source(ncfg_config_sources_t *sources, const char *name, const char *text)
{
	ncfg_config_file_t *grown = realloc(sources->at, (sources->count + 1u) * sizeof(*grown));

	if (!grown) {
		return 0;
	}
	sources->at = grown;
	sources->capacity = sources->count + 1u;
	grown[sources->count].name = strdup(name);
	grown[sources->count].text = strdup(text);
	grown[sources->count].length = strlen(text);
	if (!grown[sources->count].name || !grown[sources->count].text) {
		return 0;
	}
	sources->count++;
	return 1;
}

/*
 * Compile one file's worth of configuration.
 *
 * **`ncfg_hook_sink_unwritten()`, because this compiles to read.** Every
 * fixture here is a question -- what does this text mean, what would the
 * planner do with it -- and the document is thrown away afterwards. The
 * refusing sink belongs to a caller producing a document to *act* on with
 * nowhere to put the scripts, which is nothing in this file.
 */
static ncfg_document_t *compiled(const char *name, const char *text)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	char                  err[NCFG_ERROR_MAX];

	if (add_source(&sources, name, text)) {
		document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err,
		    sizeof(err));
		if (!document) {
			detail("this fixture does not compile", err);
		}
	}
	ncfg_config_sources_free(&sources);
	return document;
}

/* An observation from JSON, which is how every other test in this port builds
 * one: the model's own reader, rather than a struct filled in by hand and
 * quietly missing whatever the model grows next. */
static ncfg_observed_t *observation(const char *text)
{
	char             err[NCFG_ERROR_MAX];
	ncfg_observed_t *observed = ncfg_observed_read(text, strlen(text), err, sizeof(err));

	if (!observed) {
		detail("this observation does not parse", err);
	}
	return observed;
}

#define TWO_RADIOS \
	"{\"links\":[" \
	"{\"name\":\"wlan0\",\"index\":2,\"kind\":\"\",\"wireless\":true,\"up\":true," \
	"\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\"," \
	"\"private_key_loaded\":false}," \
	"{\"name\":\"wlan1\",\"index\":3,\"kind\":\"\",\"wireless\":true,\"up\":false," \
	"\"carrier\":false,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\"," \
	"\"private_key_loaded\":false}," \
	"{\"name\":\"eth0\",\"index\":1,\"kind\":\"\",\"wireless\":false,\"up\":true," \
	"\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\"," \
	"\"private_key_loaded\":false}]}"

/* The same, with the kill switch on `wlan0` pressed. */
#define RADIO_SWITCHED_OFF \
	"{\"links\":[" \
	"{\"name\":\"wlan0\",\"index\":2,\"kind\":\"\",\"wireless\":true,\"up\":true," \
	"\"carrier\":true,\"mtu\":1500,\"offloads\":[],\"ownership\":\"unknown\"," \
	"\"private_key_loaded\":false," \
	"\"rfkill\":{\"switch\":\"phy0\",\"soft\":true,\"hard\":false}}]}"

/* `HomeFiber`, `Cafe` and `Office` as the octets they are. */
#define HOMEFIBER_HEX "486f6d654669626572"
#define CAFE_HEX "43616665"
/* `guest`, for the two blocks that share a name and differ in how they are
 * secured. */
#define GUEST_HEX "6775657374"
#define OFFICE_HEX "4f6666696365"

/*
 * What the fake has been told since a mark.
 *
 * **Read by offset rather than by emptying the file**, which is the shape the
 * first version got wrong: the fake holds the descriptor, so truncating the log
 * from here leaves its write offset where it was and the next line lands past a
 * hole of NULs -- where `strstr` stops, so every assertion about what was said
 * passed for a reason that had nothing to do with the command.
 */
static long log_mark(void)
{
	struct stat about;

	return stat(supplicant_log, &about) == 0 ? (long)about.st_size : 0;
}

static char *log_since(long mark)
{
	size_t length = 0;
	char  *whole = testdir_read(supplicant_log, &length);
	char  *tail;

	if (!whole) {
		return NULL;
	}
	if (mark < 0 || (size_t)mark > length) {
		return whole;
	}
	tail = strdup(whole + mark);
	free(whole);
	return tail;
}

/* ============================================ decoding what was encoded */

/*
 * Read back what one of these calls wrote.
 *
 * Through `ncfg_proto_response_read` rather than by looking for substrings:
 * the decoder is the other half of this protocol and it is strict about the
 * shapes, so a response that decodes is a response a client can use. The
 * witness in `doc/schema/socket.json` is what pins the spelling, and the
 * `radios` check below compares against it byte for byte.
 */
static int decoded(const ncfg_buf_t *object, ncfg_proto_message_t *out)
{
	char err[NCFG_ERROR_MAX];

	if (!ncfg_proto_response_read(ncfg_buf_text(object), object->length, out, err,
	        sizeof(err))) {
		detail("this response does not decode", kept(err));
		return 0;
	}
	return 1;
}

static int says(ncfg_proto_str_t text, const char *other)
{
	return ncfg_proto_str_equals(text, other);
}

/* ============================================================ the checks */

static void the_backend_is_refused_by_name(void)
{
	ncfg_document_t *iwd = compiled("iwd.conf",
	    "device wlan0 {\n\twifi {\n\t\tbackend = \"iwd\"\n\t}\n}\n");
	ncfg_document_t *supplicant = compiled("wpa.conf",
	    "device wlan0 {\n\twifi {\n\t\tbackend = \"wpa_supplicant\"\n\t}\n}\n");
	ncfg_document_t *plain = compiled("plain.conf",
	    "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n");
	char             err[NCFG_ERROR_MAX];

	printf("\n-- 0014: a supplicant netcfgd cannot drive is refused by name\n");
	err[0] = '\0';
	check(!ncfg_wifi_check_backend(iwd, "wlan0", err, sizeof(err)), "`iwd` is refused");
	check(strstr(kept(err), "iwd backend") != NULL &&
	    strstr(err, "backend = \\\"wpa_supplicant\\\"") == NULL &&
	    strstr(err, "doc/decision/0014") != NULL,
	    "  and the refusal says which decision and what to write instead");
	check(ncfg_wifi_check_backend(supplicant, "wlan0", err, sizeof(err)),
	    "`wpa_supplicant` is driven");
	check(ncfg_wifi_check_backend(plain, "wlan0", err, sizeof(err)),
	    "and so is a `wifi` block that names no backend");
	check(ncfg_wifi_check_backend(iwd, "wlan9", err, sizeof(err)),
	    "an interface the document says nothing about is not refused");
	check(ncfg_wifi_check_backend(NULL, "wlan0", err, sizeof(err)),
	    "and neither is anything when there is no document at all");
	ncfg_document_free(iwd);
	ncfg_document_free(supplicant);
	ncfg_document_free(plain);
}

static void the_address_answers_before_the_name(void)
{
	/*
	 * **0239.** Two blocks sharing an SSID and pinned to different access
	 * points compiles with no diagnostic, and taking the first block matching
	 * on *either* rule answered both with whichever sorted earlier -- so the
	 * station on the second was reported as being on the first and took the
	 * first one's `metric`.
	 */
	ncfg_document_t *document = compiled("two.conf",
	    "network \"aaa-first\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n"
	    "\tbssid = [\"00:11:22:33:44:55\"]\n\twifi { open = true }\n}\n"
	    "network \"zzz-second\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n"
	    "\tbssid = [\"66:77:88:99:AA:BB\"]\n\twifi { open = true }\n}\n"
	    /* `ssid = "@bssid"` is how the language spells "the name is whatever
	     * these access points call themselves". Required rather than inferred
	     * from `bssid` alone, because the label is a network's SSID by
	     * default. */
	    "network \"by-address-only\" {\n\tssid = \"@bssid\"\n"
	    "\tbssid = [\"cc:dd:ee:ff:00:11\"]\n\twifi { open = true }\n}\n"
	    "network \"by-name-only\" {\n\tssid = \"" CAFE_HEX "\"\n"
	    "\twifi { open = true }\n}\n");
	ncfg_ssid_t      home;
	ncfg_ssid_t      cafe;
	ncfg_ssid_t      other;
	const ncfg_wifi_network_t *found;

	printf("\n-- 0239: which `network` block an association is on\n");
	if (!document) {
		check(0, "the two-block fixture compiles");
		return;
	}
	memset(&home, 0, sizeof(home));
	memcpy(home.bytes, "HomeFiber", 9u);
	home.length = 9u;
	home.has = 1;
	memset(&cafe, 0, sizeof(cafe));
	memcpy(cafe.bytes, "Cafe", 4u);
	cafe.length = 4u;
	cafe.has = 1;
	memset(&other, 0, sizeof(other));
	memcpy(other.bytes, "Elsewhere", 9u);
	other.length = 9u;
	other.has = 1;

	found = ncfg_wifi_network_for(document->networks, document->network_count, &home,
	    "66:77:88:99:aa:bb", NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "zzz-second") == 0,
	    "the block naming this access point wins over the one that sorts first");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &home,
	    "00:11:22:33:44:55", NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "aaa-first") == 0,
	    "  and the other address answers the other block");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &home,
	    "de:ad:be:ef:00:00", NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "aaa-first") == 0,
	    "an address neither block names falls back to the ssid, in id order");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &other,
	    "cc:dd:ee:ff:00:11", NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "by-address-only") == 0,
	    "a block that states no ssid is matched on its addresses alone");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &cafe,
	    "00:11:22:33:44:55", NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "by-name-only") == 0,
	    "a block that states no address is matched on its name alone");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &other,
	    "de:ad:be:ef:00:00", NCFG_WIFI_SECURITY_UNSTATED);
	check(found == NULL, "and a network the configuration does not describe is not invented");
	ncfg_document_free(document);
}


/*
 * Two blocks, one SSID, no addresses -- and only the security tells them
 * apart.
 *
 * **Reported from the machine this is written on**: an open network beside a
 * WPA2 one of the same name, which is an ordinary arrangement in other
 * software and which the SSID rule above answers with whichever block sorts
 * first. The station on the open one was then credited to the WPA2 block and
 * would take its `metric` -- 0239's mismatch with the access points taken
 * away.
 *
 * The supplicant says which it is, in `key_mgmt`. The Rust has no such arm, so
 * this is where the two implementations answer differently (project.md
 * 10.266).
 */
static void the_security_separates_two_blocks_of_one_name(void)
{
	ncfg_document_t *document = compiled("shared.conf",
	    "network \"guest-open\" {\n\tssid = \"" GUEST_HEX "\"\n"
	    "\twifi { open = true }\n}\n"
	    "network \"guest-psk\" {\n\tssid = \"" GUEST_HEX "\"\n"
	    "\twifi { psk = \"@secret:guest\" }\n}\n");
	ncfg_ssid_t                guest;
	const ncfg_wifi_network_t *found;

	printf("\n-- one ssid, two blocks, told apart by what the radio is using\n");
	if (!document) {
		check(0, "the shared-name fixture compiles");
		return;
	}
	check(document->network_count == 2u,
	    "two networks of one name are a configuration, not a mistake");
	memset(&guest, 0, sizeof(guest));
	memcpy(guest.bytes, "guest", 5u);
	guest.length = 5u;
	guest.has = 1;

	found = ncfg_wifi_network_for(document->networks, document->network_count, &guest, "",
	    NCFG_SECURITY_PSK);
	check(found && found->id && strcmp(found->id, "guest-psk") == 0,
	    "a radio using a passphrase is on the block that states one");
	found = ncfg_wifi_network_for(document->networks, document->network_count, &guest, "",
	    NCFG_SECURITY_OPEN);
	check(found && found->id && strcmp(found->id, "guest-open") == 0,
	    "and one using nothing is on the open block, which sorts first anyway");

	/* The half that proves the check is not the id order: ask for the one that
	 * sorts second and get it. */
	found = ncfg_wifi_network_for(document->networks, document->network_count, &guest, "",
	    NCFG_WIFI_SECURITY_UNSTATED);
	check(found && found->id && strcmp(found->id, "guest-open") == 0,
	    "a caller that cannot tell gets the first block, exactly as before");

	/* And a security no block states falls back to the name rather than
	 * answering nothing: a block matching the ssid is still a better answer
	 * than none, which is what `daemon.h` says this arm may not do. */
	found = ncfg_wifi_network_for(document->networks, document->network_count, &guest, "",
	    NCFG_SECURITY_EAP);
	check(found && found->id && strcmp(found->id, "guest-open") == 0,
	    "and a security neither block states still answers on the name");
	ncfg_document_free(document);
}

/* What the supplicant's own vocabulary means, which is what the arm above is
 * asked with. */
static void what_key_mgmt_says(void)
{
	printf("\n-- `key_mgmt`, as a station reports it\n");
	check(ncfg_supplicant_key_mgmt_security("NONE") == NCFG_SECURITY_OPEN,
	    "`NONE` is an open network");
	check(ncfg_supplicant_key_mgmt_security("WPA2-PSK") == NCFG_SECURITY_PSK,
	    "`WPA2-PSK` is a passphrase");
	check(ncfg_supplicant_key_mgmt_security("WPA2-PSK+WPA-PSK") == NCFG_SECURITY_PSK,
	    "  and so is a pair of them, which is how a station reports two");
	check(ncfg_supplicant_key_mgmt_security("FT-PSK") == NCFG_SECURITY_PSK,
	    "  and a roaming one, whose name has the suffix in front");
	check(ncfg_supplicant_key_mgmt_security("SAE") == NCFG_SECURITY_PSK,
	    "WPA3's `SAE` is the same block in this document's vocabulary");
	check(ncfg_supplicant_key_mgmt_security("WPA2-EAP-SHA256") == NCFG_SECURITY_EAP,
	    "`WPA2-EAP-SHA256` is enterprise, suffix and all");
	check(ncfg_supplicant_key_mgmt_security("IEEE8021X") == NCFG_SECURITY_EAP,
	    "  and so is the wired spelling of it");
	check(ncfg_supplicant_key_mgmt_security("OWE") == NCFG_SECURITY_OWE,
	    "`OWE` is its own kind rather than an open network");
	check(ncfg_supplicant_key_mgmt_security("") == NCFG_WIFI_SECURITY_UNSTATED,
	    "an empty field is not an answer");
	check(ncfg_supplicant_key_mgmt_security(NULL) == NCFG_WIFI_SECURITY_UNSTATED,
	    "and neither is none at all");
	check(ncfg_supplicant_key_mgmt_security("SOMETHING-NEW") == NCFG_WIFI_SECURITY_UNSTATED,
	    "a word this build does not know is unstated rather than guessed");
}

static void why_there_is_no_supplicant(void)
{
	ncfg_document_t *managed = compiled("managed.conf",
	    "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "device wlan1 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "device wlan9 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n");
	ncfg_document_t *unmanaged = compiled("unmanaged.conf",
	    "device wlan0 {\n\tmanaged = false\n}\n");
	char             said[NCFG_ERROR_MAX];

	printf("\n-- the diagnosis the control socket's own message cannot give\n");
	check(!ncfg_wifi_why_no_supplicant(&where, managed, "eth0", said, sizeof(said)),
	    "an interface that is not a radio is not diagnosed here");
	check(ncfg_wifi_why_no_supplicant(&where, unmanaged, "wlan0", said, sizeof(said)) &&
	    strstr(kept(said), "managed = false") != NULL,
	    "`managed = false` is named as the documented way to hand it over");
	check(ncfg_wifi_why_no_supplicant(&where, NULL, "wlan0", said, sizeof(said)) &&
	    strstr(kept(said), "no `wifi` policy for it") != NULL &&
	    strstr(said, "autoconnect = true") != NULL,
	    "a radio with no policy is answered with the three lines that would fix it");
	check(!ncfg_wifi_why_no_supplicant(&where, managed, "wlan9", said, sizeof(said)),
	    "a configured radio with nothing bound is left to the caller's own message");
	/*
	 * **The case that produced no diagnosis at all.** A radio netcfgd manages,
	 * configured, with another daemon holding the control socket -- which is
	 * what an operator running `NetworkManager` meets. The first fix keyed on
	 * whether the socket *answers*, and was silent in exactly this case:
	 * NetworkManager drives its supplicant over D-Bus and it does not reply on
	 * the control interface, so the socket exists and stays mute.
	 */
	check(ncfg_wifi_why_no_supplicant(&where, managed, "wlan0", said, sizeof(said)) &&
	    strstr(kept(said), "another daemon is already running a supplicant") != NULL,
	    "a socket bound by a process netcfgd did not start names the cause");
	check(strstr(said, "systemctl stop NetworkManager") != NULL &&
	    strstr(said, "systemctl stop wpa_supplicant") != NULL,
	    "  and names BOTH units, since stopping one leaves the socket bound");
	/* `wlan1`'s fake was started with a pid file, so it carries netcfgd's own
	 * mark in its command line -- which is what `ncfg_process_pid_of` asks
	 * about, and what separates netcfgd's wedged supplicant from a stranger's
	 * working one. */
	check(ncfg_wifi_why_no_supplicant(&where, managed, "wlan1", said, sizeof(said)) &&
	    strstr(kept(said), "has a supplicant netcfgd started") != NULL &&
	    strstr(said, "--restart-wedged wlan1") != NULL,
	    "a supplicant netcfgd started is the wedged case, with the remedy");
	ncfg_document_free(managed);
	ncfg_document_free(unmanaged);
}

/* Whether a plan carries an op by name. */
static int plans(const ncfg_plan_t *plan, const char *op)
{
	size_t at;

	for (at = 0; at < plan->action_count; at++) {
		const char *name = ncfg_op_name(&plan->actions[at].op);

		if (name && strcmp(name, op) == 0) {
			return 1;
		}
	}
	return 0;
}

static void what_activation_writes_is_asked_of_the_planner(void)
{
	ncfg_buf_t            blocks;
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document;
	ncfg_observed_t      *observed;
	ncfg_plan_t          *plan;
	char                  name[NCFG_WIFI_DROP_IN_MAX];
	char                  err[NCFG_ERROR_MAX];

	printf("\n-- what activation writes, asked of the planner rather than of a string\n");
	check(ncfg_wifi_radio_drop_in("wlan0", name, sizeof(name), err, sizeof(err)) &&
	    strcmp(name, "radio-wlan0") == 0,
	    "the drop-in is named for its radio, so a second one does not rewrite it");
	check(!ncfg_wifi_radio_drop_in("", name, sizeof(name), err, sizeof(err)),
	    "and a drop-in with no interface to be named after is refused");
	(void)kept(err);

	ncfg_buf_init(&blocks, 0);
	check(ncfg_wifi_radio_blocks("wlan0", &blocks, err, sizeof(err)),
	    "the activation block is built");
	/*
	 * **The check the first version of this feature did not have, and the bug
	 * it would have caught.** Activation wrote a `device` block, reported
	 * success, and planned nothing -- because the planner walks the interfaces
	 * and a device nothing has an `interface` block for is never visited.
	 * Every layer passed: the request was well formed, the tier was right, the
	 * file was written, the pane redrew. The operator got "cannot reach the
	 * supplicant" and no reason.
	 *
	 * So this asserts the *outcome* rather than the text. Comparing the block
	 * against an expected string would have passed just as happily against the
	 * broken one.
	 *
	 * **The unwritten sink**, because the question is what this text means and
	 * not what to act on: the document is thrown away two lines later and
	 * there is nowhere here to put a script (0258).
	 */
	if (add_source(&sources, "radio-wlan0.conf", ncfg_buf_text(&blocks)) &&
	    add_source(&sources, "50-dns.conf",
	        "global { dns { mode = \"write_resolv_conf\" } }\n")) {
		document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err,
		    sizeof(err));
		check(document != NULL, "what activation writes compiles");
		/* A radio that exists, because the radio list asks the kernel's answer
		 * rather than the document's -- a `wifi { }` section is not a claim
		 * that the interface is one. And a lease that offered nameservers,
		 * which is what the dhcpcd hook reports. */
		observed = observation(
		    "{\"links\":[{\"name\":\"wlan0\",\"index\":2,\"kind\":\"\",\"wireless\":true,"
		    "\"up\":false,\"carrier\":true,\"mtu\":1500,\"offloads\":[],"
		    "\"ownership\":\"unknown\",\"private_key_loaded\":false}],"
		    "\"reports\":[{\"interface\":\"wlan0\",\"addresses\":[],\"gateways\":[],"
		    "\"nameservers\":[\"10.0.0.1\"],\"search\":[\"vibes.se\"],\"routes\":[]}]}");
		plan = document && observed
		    ? ncfg_plan_build(document, observed, NULL, err, sizeof(err))
		    : NULL;
		/*
		 * `link.up` rather than `backend.start`, and the substitution is the
		 * point rather than a weakening: it is emitted because the planner
		 * **visits the interface at all**, which is exactly what the
		 * `device`-only block did not make it do. Measured both ways -- with
		 * the interface block the plan has an action, without it the plan is
		 * empty -- so this fails against the file that reported success and
		 * changed nothing. It becomes `backend.start` when the planner's
		 * backend half lands.
		 */
		check(plan && plan->action_count > 0u && plans(plan, "link.up"),
		    "activating a radio plans something, where the `device` block alone planned "
		    "nothing");
		/*
		 * **And the op itself, which is what 0263 said this check would become
		 * the day the planner could emit one.** It asserted a warning for as
		 * long as no pass started a supplicant: that the planner named the
		 * half of the `wifi` block it was holding. `radio.c` starts one now, so
		 * the nearest expressible outcome has been replaced by the outcome --
		 * a radio the kernel reports and the document manages is what
		 * activation is *for*, and a plan that does not start its supplicant is
		 * the "cannot reach the supplicant" this whole case exists to prevent.
		 */
		check(plan && plans(plan, "backend.start"),
		    "  and the supplicant activation exists to start is started");
		/*
		 * **The other half of the outcome, and it was missing for as long as
		 * the block existed.** A lease's nameservers are offered to an
		 * interface and taken only where one asks, so a block with
		 * `config = "dhcp"` and no `dns { }` came up addressed, routed and
		 * unable to resolve anything -- on a machine whose global `dns` block
		 * said `write_resolv_conf`, which reads as though it had been asked
		 * for. Reported after a switch: "I had to write to resolv.conf".
		 */
		check(document && document->interface_count == 1u &&
		    document->interfaces[0].dns != NULL,
		    "  and the interface asks for the lease's nameservers, which is the other half");
		check(plan && plans(plan, "dns.apply"),
		    "  which the planner answers with `dns.apply`, the op 0263 said this would "
		    "become");
		ncfg_plan_free(plan);
		ncfg_observed_free(observed);
		ncfg_document_free(document);
	} else {
		check(0, "the activation fixture is built");
	}
	ncfg_config_sources_free(&sources);
	ncfg_buf_free(&blocks);
}

static void the_radio_list_comes_from_the_kernel(void)
{
	ncfg_document_t     *document = compiled("one.conf",
	    "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n"
	    "device wlan1 {\n\tmanaged = false\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n");
	ncfg_observed_t     *observed = observation(TWO_RADIOS);
	ncfg_buf_t           out;
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];

	printf("\n-- the radios, and the gap between activated and answering\n");
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_radios(&where, document, observed, &out, err, sizeof(err)),
	    "the radio list is written");
	/*
	 * Byte for byte against the spelling `doc/schema/socket.json` pins. A
	 * decode would accept a member in the wrong order or an omitted default;
	 * the witness is what says a client built against the Rust reads this.
	 */
	check(strcmp(ncfg_buf_text(&out),
	    "{\"response\":\"radios\",\"radios\":["
	    "{\"interface\":\"wlan0\",\"activated\":true,\"supplicant\":true},"
	    "{\"interface\":\"wlan1\",\"activated\":false,\"supplicant\":true}]}") == 0,
	    "and it is the witness' spelling, member for member");
	if (strcmp(ncfg_buf_text(&out), "") != 0 && failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	if (decoded(&out, &message)) {
		check(message.u.response.kind == NCFG_PROTO_RESP_RADIOS &&
		    message.u.response.u.radios.count == 2u,
		    "  the wired interface is not in it, because the kernel says it is not a radio");
		check(message.u.response.u.radios.items[1].activated == 0 &&
		    message.u.response.u.radios.items[1].supplicant == 1,
		    "  and a radio netcfgd is not managing is still listed, which is the point");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_observed_free(observed);
}

/* What `ncfg_wifi_set_radio` was asked to apply, and how often. */
static struct {
	char   interface[32];
	size_t calls;
	int    refuse;
} applied;

static int recording_apply(void *context, const char *interface, char *err, size_t err_size)
{
	(void)context;
	applied.calls++;
	(void)snprintf(applied.interface, sizeof(applied.interface), "%s", interface);
	if (applied.refuse) {
		ncfg_error_set(err, err_size,
		    "`%s` is netcfgd's in the configuration, and starting its supplicant failed: "
		    "another manager is still holding the radio", interface);
		return 0;
	}
	return 1;
}

static void taking_a_radio_on_and_handing_it_back(void)
{
	ncfg_daemon_state_t state;
	ncfg_observed_t    *observed = observation(TWO_RADIOS);
	ncfg_buf_t          out;
	char                path[448];
	char                err[NCFG_ERROR_MAX];

	printf("\n-- activation writes, reloads and applies, in that order\n");
	if (!ncfg_daemon_state_init(&state, factory_dir, config_dir, run_dir, err, sizeof(err))) {
		check(0, "the daemon state is set up");
		ncfg_observed_free(observed);
		return;
	}
	state.observed = observed;
	ncfg_buf_init(&out, 0);

	memset(&applied, 0, sizeof(applied));
	check(!ncfg_wifi_set_radio(&state, "eth0", 1, recording_apply, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "is not a radio on this machine") != NULL,
	    "activating something that is not a radio is a sentence, not a silent no-op");
	check(applied.calls == 0u, "  and nothing was applied for it");

	/*
	 * **Written is not running.** A caller with no way to apply would write a
	 * correct plan that nothing runs, which is what made activation report
	 * success and change nothing. Refused rather than skipped, because
	 * skipping it silently is what that looked like.
	 */
	check(!ncfg_wifi_set_radio(&state, "wlan0", 1, NULL, NULL, &out, err, sizeof(err)) &&
	    strstr(kept(err), "no way to start the radio's supplicant") != NULL,
	    "activating with no way to apply is refused rather than half done");
	(void)testdir_in(config_dir, "conf.d/radio-wlan0.conf", path, sizeof(path));
	check(!testdir_exists(path), "  and nothing was written for it");

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&applied, 0, sizeof(applied));
	check(ncfg_wifi_set_radio(&state, "wlan0", 1, recording_apply, NULL, &out, err,
	        sizeof(err)), "a radio is taken on");
	check(strcmp(ncfg_buf_text(&out), "{\"response\":\"ok\"}") == 0,
	    "  and the answer is `ok`, which is what a switch says");
	check(testdir_exists(path), "  the drop-in is on disk, named for the radio");
	check(applied.calls == 1u && strcmp(applied.interface, "wlan0") == 0,
	    "  the apply ran once, for that interface and no other");
	check(state.desired && state.desired->interface_count == 1u &&
	    state.desired->device_count == 1u,
	    "  and the reload picked up both blocks, which is what makes it plan anything");

	/* The same radio again: a switch turning on something already on is the
	 * state being asked for rather than a collision. */
	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&applied, 0, sizeof(applied));
	check(ncfg_wifi_set_radio(&state, "wlan0", 1, recording_apply, NULL, &out, err,
	        sizeof(err)), "taking on a radio that is already on is success, not a collision");

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&applied, 0, sizeof(applied));
	applied.refuse = 1;
	check(!ncfg_wifi_set_radio(&state, "wlan1", 1, recording_apply, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "starting its supplicant failed") != NULL,
	    "an apply that failed is reported in the executor's own words");
	applied.refuse = 0;

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&applied, 0, sizeof(applied));
	check(ncfg_wifi_set_radio(&state, "wlan0", 0, recording_apply, NULL, &out, err,
	        sizeof(err)), "a radio is handed back");
	check(!testdir_exists(path), "  the drop-in is gone");
	check(applied.calls == 0u,
	    "  and nothing was applied, because the reconcile takes the backend down");
	ncfg_buf_free(&out);
	/* `observed` is this test's, not the state's. */
	state.observed = NULL;
	ncfg_daemon_state_free(&state);
	ncfg_observed_free(observed);
}

/*
 * One scan row by its address.
 *
 * **Not by index**, which is what every assertion below used until the fake
 * learned two more networks (0282) and six checks failed over positions rather
 * than over anything netcfgd does. A row's position is decided by its signal,
 * which is the fake's data; what each check means is "this access point", and
 * the address is how the scan names one.
 */
static const ncfg_proto_scan_entry_t *scan_at(const ncfg_proto_scan_t *scan,
    const char *bssid)
{
	size_t at;

	for (at = 0; at < scan->access_point_count; at++) {
		if (says(scan->access_points[at].bssid, bssid)) {
			return &scan->access_points[at];
		}
	}
	return NULL;
}

static void the_scan_and_why_it_may_be_stale(void)
{
	ncfg_document_t     *document = compiled("known.conf",
	    "network \"home\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n\twifi { open = true }\n}\n");
	ncfg_observed_t     *observed = observation(TWO_RADIOS);
	ncfg_observed_t     *off = observation(RADIO_SWITCHED_OFF);
	ncfg_buf_t           out;
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];
	char                *heard;
	long                 mark;

	printf("\n-- 0194: a scan is two things, and the results say when they are old\n");
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_scan(&where, document, ncfg_wifi_blocked_switch(observed, "wlan0"), "wlan0", &out, err, sizeof(err)),
	    "a scan comes back");
	if (decoded(&out, &message)) {
		const ncfg_proto_scan_t *scan = &message.u.response.u.wifi_scan;

		const ncfg_proto_scan_entry_t *home = scan_at(scan, "00:11:22:33:44:55");
		const ncfg_proto_scan_entry_t *cafe = scan_at(scan, "66:77:88:99:aa:bb");
		const ncfg_proto_scan_entry_t *owe = scan_at(scan, "44:55:66:77:88:99");
		const ncfg_proto_scan_entry_t *hidden = scan_at(scan, "88:99:aa:bb:cc:dd");
		size_t                           at;
		int                              sorted = 1;

		check(message.u.response.kind == NCFG_PROTO_RESP_WIFI_SCAN &&
		    says(scan->interface, "wlan0") && scan->access_point_count == 6u,
		    "  with every access point the radio saw");
		/* **The ordering rather than the positions**, which is what this has
		 * always meant: a sort that quietly stopped sorting is the fault, and
		 * naming the signal each row should hold made the check a copy of the
		 * fake's table instead. */
		for (at = 1u; at < scan->access_point_count; at++) {
			if (scan->access_points[at].signal > scan->access_points[at - 1u].signal) {
				sorted = 0;
			}
		}
		check(sorted && scan->access_point_count > 1u,
		    "  strongest first, because that is the order the question is asked in");
		check(home && says(home->ssid, HOMEFIBER_HEX) && says(home->name, "HomeFiber"),
		    "  the name as hex and as text, which is what makes it identifiable");
		check(home && says(home->configured, "home") && cafe &&
		    !ncfg_proto_str_present(cafe->configured),
		    "  0013's boundary is visible: only a configured network is labelled");
		check(home && home->secured == 1 && home->enterprise == 0 && cafe &&
		    cafe->secured == 0 && cafe->owe == 0,
		    "  and what joining each one would need");
		/*
		 * The two the fake gained in 0282, and the reason it gained them: both
		 * shapes were in the frozen witness by hand and in nothing a program
		 * here produced.
		 *
		 * OWE is read off the flags alone, and this row reports no `WPA` --
		 * so it is the one access point that is encrypted and not `secured`,
		 * which is the pair a client has to render as "open, and private".
		 */
		check(owe && owe->owe == 1 && owe->secured == 0 && owe->enterprise == 0,
		    "  an OWE network is encrypted without being secured");
		/*
		 * And a hidden one arrives with nothing after the fourth tab, which is
		 * what hiding is: an address, a signal, and no name to show.
		 *
		 * **Written as empty and not omitted**, which is the distinction
		 * `ncfg_proto_str_t` exists for: a client that read a missing `ssid`
		 * as absent could not tell a hidden network from a row of some kind it
		 * does not know. This check asserted absence first and failed for
		 * saying the opposite of what the daemon does.
		 */
		check(hidden && ncfg_proto_str_present(hidden->ssid) &&
		    hidden->ssid.length == 0u && ncfg_proto_str_present(hidden->name) &&
		    hidden->name.length == 0u,
		    "  and one hiding its name carries the name as empty, not as absent");
		check(!ncfg_proto_str_present(scan->stale),
		    "  a fresh scan says nothing about being stale, because it is not");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	/*
	 * The comment this replaces said the results were "about to be fresh
	 * either way", which is exactly the fault: about to be is not are.
	 */
	ncfg_buf_init(&out, 0);
	check(tell_fake(ctrl_dir, "wlan0", "FAIL_NEXT_SCAN -16"), "the radio is told to refuse");
	check(ncfg_wifi_scan(&where, document, ncfg_wifi_blocked_switch(observed, "wlan0"), "wlan0", &out, err, sizeof(err)),
	    "a scan that did not finish still answers");
	if (decoded(&out, &message)) {
		const ncfg_proto_scan_t *scan = &message.u.response.u.wifi_scan;

		check(ncfg_proto_str_present(scan->stale) && scan->access_point_count == 6u,
		    "  with the previous results and the reason they are the previous ones");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	/*
	 * **A switched-off radio cannot scan, so it is not asked to.** Without
	 * this the scan is sent, the supplicant answers with a failure or nothing
	 * at all, and the report blames `ret=-100` -- a translation of ENETDOWN
	 * rather than the fact that somebody pressed the button.
	 */
	ncfg_buf_init(&out, 0);
	mark = log_mark();
	check(ncfg_wifi_scan(&where, document, ncfg_wifi_blocked_switch(off, "wlan0"), "wlan0", &out, err, sizeof(err)),
	    "a switched-off radio still answers with what it last saw");
	if (decoded(&out, &message)) {
		const ncfg_proto_scan_t *scan = &message.u.response.u.wifi_scan;

		check(ncfg_proto_str_present(scan->stale) &&
		    memmem(scan->stale.bytes, scan->stale.length, "ncfg wifi on", 12u) != NULL,
		    "  and says which switch is holding it off and what clears that one");
		check(scan->access_point_count == 6u, "  the cached results are worth more than none");
		ncfg_proto_message_free(&message);
	}
	heard = log_since(mark);
	check_heard(heard && strstr(heard, "SCAN_RESULTS") != NULL && strstr(heard, "\nSCAN\n") == NULL,
	    "  and no `SCAN` was ever sent, which is what stops the full patience being spent", heard);
	free(heard);
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_observed_free(observed);
	ncfg_observed_free(off);
}

static void joining_a_network_the_configuration_describes(void)
{
	ncfg_document_t     *document = compiled("join.conf",
	    "network \"home\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n"
	    "\twifi { psk = \"@secret:home\"; proto = \"wpa2\" }\n}\n"
	    "network \"office\" {\n\tssid = \"" OFFICE_HEX "\"\n\twifi { open = true }\n}\n");
	ncfg_document_t     *empty = compiled("nothing.conf", "global { }\n");
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                *heard;
	long                 mark;

	printf("\n-- 0197: a join is not over when the supplicant says OK\n");
	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_connect(&where, NULL, secrets_dir, certs_dir, "wlan0", "home", &out, err,
	        sizeof(err)) && strstr(kept(err), "no configuration is loaded") != NULL,
	    "with no configuration there is nothing to join");
	check(!ncfg_wifi_connect(&where, empty, secrets_dir, certs_dir, "wlan0", "nowhere", &out,
	        err, sizeof(err)) && strstr(kept(err), "Configured: none") != NULL,
	    "a machine with no networks says so rather than listing an empty list");
	check(!ncfg_wifi_connect(&where, document, secrets_dir, certs_dir, "wlan0", "nowhere",
	        &out, err, sizeof(err)) &&
	    strstr(kept(err), "no `network` block called `nowhere`") != NULL &&
	    strstr(err, "Configured: home, office") != NULL,
	    "and an unknown name is the name being unknown, with the known ones named");

	mark = log_mark();
	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_connect(&where, document, secrets_dir, certs_dir, "wlan0", "home", &out,
	        err, sizeof(err)), "a network the configuration describes is joined");
	check(strcmp(ncfg_buf_text(&out), "{\"response\":\"ok\"}") == 0,
	    "  and `ok` means it joined, not that the command was taken");
	heard = log_since(mark);
	check_heard(heard && strstr(heard, "ADD_NETWORK") != NULL &&
	    strstr(heard, "SELECT_NETWORK 0") != NULL,
	    "  the network was handed over and selected", heard);
	check_heard(heard && strstr(heard, "\nSET_NETWORK 0\n") != NULL,
	    "  and the credential crossed the socket, cut off at the keyword in the fake's log", heard);
	free(heard);
	ncfg_buf_free(&out);

	/*
	 * Already present? The supplicant was populated at apply time, so the
	 * usual case is selecting something that is already there. Adding a second
	 * copy would leave two entries for one network and make `LIST_NETWORKS`
	 * unreadable.
	 */
	ncfg_buf_init(&out, 0);
	check(tell_fake(ctrl_dir, "wlan0", "NO_WORD_OF_NEXT_JOIN") &&
	    ncfg_wifi_connect(&where, document, secrets_dir, certs_dir, "wlan0", "home", &out, err,
	        sizeof(err)),
	    "the network the radio is on is joined, though the supplicant says nothing of it");
	ncfg_buf_free(&out);
	check(tell_fake(ctrl_dir, "wlan0", "DISABLE [TEMP-DISABLED] Office"),
	    "the radio is given a network it has given up on");
	mark = log_mark();
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_connect(&where, document, secrets_dir, certs_dir, "wlan0", "office", &out,
	        err, sizeof(err)), "a network the supplicant already holds is joined");
	heard = log_since(mark);
	check_heard(heard && strstr(heard, "ADD_NETWORK") == NULL,
	    "  without a second copy of it, which would make LIST_NETWORKS unreadable", heard);
	check_heard(heard && strstr(heard, "SET_NETWORK") != NULL &&
	    strstr(heard, "SET_NETWORK") < strstr(heard, "SELECT_NETWORK"),
	    "  and with its settings sent first, whose password may be new since (10.1201)", heard);
	/*
	 * `SELECT_NETWORK` rather than `ENABLE_NETWORK`: it disables the others,
	 * which is what "join this one" means. `ENABLE` would leave the supplicant
	 * free to pick a different network it also knows about, and the operator
	 * would have asked for one thing and got another. Checked here rather than
	 * on the path above, where `ncfg_supplicant_add_network` legitimately
	 * enables the network it has just handed over.
	 */
	check_heard(heard && strstr(heard, "SELECT_NETWORK") != NULL &&
	    strstr(heard, "ENABLE_NETWORK") == NULL,
	    "  and by selecting it, which is what leaves the supplicant no other choice", heard);
	free(heard);
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(tell_fake(ctrl_dir, "wlan0", "FAIL_NEXT_JOIN WRONG_KEY"),
	    "the access point is told to refuse this station");
	check(!ncfg_wifi_connect(&where, document, secrets_dir, certs_dir, "wlan0", "office",
	        &out, err, sizeof(err)) &&
	    strstr(kept(err), "did not join on `wlan0`: the password is not this network's") != NULL,
	    "a join that failed is reported as a join that failed");
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_connect(&where, document, NULL, certs_dir, "wlan0", "home", &out, err,
	        sizeof(err)) && strstr(kept(err), "neither has a default here") != NULL,
	    "and neither the secrets directory nor the certificate one is invented");
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_document_free(empty);
}

/*
 * **Where netcfgd's own station holds the radio there is no supplicant**, and the
 * status was "cannot reach the supplicant" for a radio on a network. Asked of
 * `wlan9`, where nothing listens, so that an answer can only be the station's.
 */
static void the_status_where_its_own_station_holds_the_radio(void)
{
	ncfg_document_t     *document = compiled("own.conf",
	    "network \"home\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n\twifi { psk = \"@secret:home\" }\n}\n");
	ncfg_observed_t     *up = observation("{\"links\":[],\"backends\":[{\"kind\":\"station\","
	    "\"interface\":\"wlan9\",\"running\":true,\"said\":\"up 02:00:00:00:01:00 " HOMEFIBER_HEX "\"}]}");
	ncfg_observed_t     *refused = observation("{\"links\":[],\"backends\":[{\"kind\":\"station\","
	    "\"interface\":\"wlan9\",\"running\":true,\"said\":\"ended no-keys: the four-way handshake\"}]}");
	ncfg_observed_t     *stopped = observation("{\"links\":[],\"backends\":[{\"kind\":\"station\","
	    "\"interface\":\"wlan9\",\"running\":false,\"said\":\"stopped\"}]}");
	ncfg_buf_t           out;
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];

	printf("\n-- what a radio is doing where netcfgd's own station holds it\n");
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_status(&where, document, up, "wlan9", &out, err, sizeof(err)),
	    "the status comes back with no supplicant on the radio");
	if (decoded(&out, &message)) {
		const ncfg_proto_wifi_status_t *state = &message.u.response.u.wifi_status;

		check(says(state->state, "COMPLETED") && says(state->name, "HomeFiber") &&
		    says(state->ssid, HOMEFIBER_HEX) && says(state->bssid, "02:00:00:00:01:00"),
		    "  joined, in the supplicant's word, with the network and the access point");
		check(says(state->network, "home"), "  resolved back to its `network` block");
		check(ncfg_proto_str_present(state->own_station) &&
		    memmem(state->own_station.bytes, state->own_station.length, "joined `HomeFiber`", 18u) != NULL,
		    "  and saying it is netcfgd's own station that holds it");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_status(&where, document, refused, "wlan9", &out, err, sizeof(err)),
	    "a station whose keys were refused answers too");
	if (decoded(&out, &message)) {
		const ncfg_proto_wifi_status_t *state = &message.u.response.u.wifi_status;

		check(says(state->state, "DISCONNECTED") && !ncfg_proto_str_present(state->ssid),
		    "  not joined, and on no network");
		check(ncfg_proto_str_present(state->own_station) &&
		    memmem(state->own_station.bytes, state->own_station.length, "another passphrase", 18u) != NULL,
		    "  with the likely cause, which no state name says");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	/* The pass's copy is as old as the pass: the state file, where there is one, is now. */
	{
		char  path[sizeof(run_dir) + 32u];
		FILE *file;

		(void)snprintf(path, sizeof(path), "%s/station", run_dir);
		(void)mkdir(path, 0700);
		(void)snprintf(path, sizeof(path), "%s/station/wlan9.state", run_dir);
		file = fopen(path, "w");
		if (file) {
			(void)fputs("up 02:00:00:00:01:00 " HOMEFIBER_HEX "\n", file);
			(void)fclose(file);
		}
		ncfg_buf_init(&out, 0);
		check(ncfg_wifi_status(&where, document, refused, "wlan9", &out, err, sizeof(err)),
		    "a station that has joined since the pass answers");
		if (decoded(&out, &message)) {
			check(says(message.u.response.u.wifi_status.state, "COMPLETED"),
			    "  joined, as its state file says now, and not as the pass last read it");
			ncfg_proto_message_free(&message);
		}
		ncfg_buf_free(&out);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/station", run_dir);
		(void)rmdir(path);
	}

	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_status(&where, document, stopped, "wlan9", &out, err, sizeof(err)) &&
	    strstr(kept(err), "cannot reach the supplicant") != NULL,
	    "a station that is not running answers nothing for the radio, and the supplicant is asked");
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_observed_free(up);
	ncfg_observed_free(refused);
	ncfg_observed_free(stopped);
}

static void the_status_and_what_it_has_given_up_on(void)
{
	ncfg_document_t     *document = compiled("status.conf",
	    "network \"home\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n\twifi { open = true }\n}\n");
	ncfg_document_t     *iwd = compiled("iwd.conf",
	    "device wlan0 {\n\twifi {\n\t\tbackend = \"iwd\"\n\t}\n}\n");
	ncfg_observed_t     *observed = observation(TWO_RADIOS);
	ncfg_observed_t     *off = observation(RADIO_SWITCHED_OFF);
	ncfg_buf_t           out;
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];

	printf("\n-- what one radio is doing, and what it has stopped trying\n");
	check(tell_fake(ctrl_dir, "wlan0", "DISABLE [DISABLED] Lab"),
	    "the radio is given a network somebody turned off");
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_status(&where, document, observed, "wlan0", &out, err, sizeof(err)),
	    "the status comes back");
	if (decoded(&out, &message)) {
		const ncfg_proto_wifi_status_t *state = &message.u.response.u.wifi_status;

		check(says(state->interface, "wlan0") && says(state->state, "COMPLETED"),
		    "  with the supplicant's own state name");
		check(says(state->ssid, HOMEFIBER_HEX) && says(state->name, "HomeFiber") &&
		    says(state->bssid, "00:11:22:33:44:55"),
		    "  the network as hex, as text, and the access point serving it");
		check(says(state->network, "home"),
		    "  resolved back to the `network` block that describes it");
		check(!ncfg_proto_str_present(state->blocked),
		    "  and nothing about a kill switch, because this one is not pressed");
		/*
		 * **`STATUS` cannot answer this and never could.** It describes the
		 * one association the interface has, so an interface with none reads
		 * `SCANNING` whether the supplicant is scanning hopefully or has given
		 * up on every network it was given. One check covers both flags
		 * because `[TEMP-DISABLED]` contains `DISABLED`, which is why they are
		 * passed through rather than translated.
		 */
		check(state->not_trying_count == 2u,
		    "  and the networks it is not trying, which `STATUS` never carried");
		check(state->not_trying_count == 2u &&
		    says(state->not_trying[0].flags, "[TEMP-DISABLED]") &&
		    says(state->not_trying[1].flags, "[DISABLED]"),
		    "  with the supplicant's own flags, since the two mean different things");
		check(state->not_trying_count == 2u && says(state->not_trying[0].name, "Office") &&
		    says(state->not_trying[0].ssid, OFFICE_HEX),
		    "  named the way a scan row is named");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	/*
	 * **Asked here because this is the command somebody runs when wifi is not
	 * working**, and a kill switch is one keystroke away on any laptop. The
	 * supplicant reports `INACTIVE` or `SCANNING` either way, so without this
	 * the answer to "why is there no network" looks identical whether the
	 * hardware is switched off or the network simply is not there (0199).
	 */
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_status(&where, document, off, "wlan0", &out, err, sizeof(err)),
	    "a switched-off radio still answers");
	if (decoded(&out, &message)) {
		const ncfg_proto_wifi_status_t *state = &message.u.response.u.wifi_status;

		check(ncfg_proto_str_present(state->blocked) &&
		    memmem(state->blocked.bytes, state->blocked.length, "ncfg wifi on", 12u) !=
		        NULL,
		    "  saying which switch is holding it off, which no state name can");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_status(&where, document, observed, "wlan9", &out, err, sizeof(err)) &&
	    strstr(kept(err), "cannot reach the supplicant") != NULL,
	    "an interface with nothing listening is told so");
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_status(&where, iwd, observed, "wlan0", &out, err, sizeof(err)),
	    "and `status` answers for an `iwd` device, which is the defect this port reports");
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_document_free(iwd);
	ncfg_observed_free(observed);
	ncfg_observed_free(off);
}

static void leaving_without_forgetting(void)
{
	ncfg_document_t *document = compiled("leave.conf",
	    "device wlan0 {\n\twifi {\n\t\tautoconnect = true\n\t}\n}\n");
	ncfg_document_t *iwd = compiled("iwd.conf",
	    "device wlan0 {\n\twifi {\n\t\tbackend = \"iwd\"\n\t}\n}\n");
	ncfg_buf_t       out;
	char             err[NCFG_ERROR_MAX];
	char            *heard;
	long             mark;

	printf("\n-- leaving a network without forgetting it\n");
	mark = log_mark();
	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_disconnect(&where, document, "wlan0", &out, err, sizeof(err)) &&
	    strcmp(ncfg_buf_text(&out), "{\"response\":\"ok\"}") == 0, "the radio disconnects");
	heard = log_since(mark);
	check_heard(heard && strstr(heard, "DISCONNECT") != NULL &&
	    strstr(heard, "REMOVE_NETWORK") == NULL,
	    "  and the network stays configured, so reconnecting resolves nothing again", heard);
	free(heard);
	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_disconnect(&where, iwd, "wlan0", &out, err, sizeof(err)) &&
	    strstr(kept(err), "iwd backend") != NULL,
	    "a device pointed at a supplicant netcfgd cannot drive is refused here too");
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_document_free(iwd);
}

/*
 * One station by address, because a position is not what these assert.
 *
 * **They were written by index and the index moved.** hostapd answers the walk
 * in its own hash order; this report is sorted by address, and when that sort
 * landed, two checks about `aa:bb:cc:dd:ee:ff` and `66:77:88:99:aa:bb` quietly
 * re-aimed at each other's station. Both still read as sentences about "the
 * one with no statistics" and "the one that has not authenticated", and
 * neither was about that station any more.
 *
 * NULL where the address is not in the report, which every caller checks --
 * an assertion over a station that is not there would otherwise pass by
 * dereferencing nothing.
 */
static const ncfg_proto_station_t *station_at(const ncfg_proto_stations_t *report,
    const char *address)
{
	size_t at;

	for (at = 0; at < report->station_count; at++) {
		if (says(report->stations[at].address, address)) {
			return &report->stations[at];
		}
	}
	return NULL;
}

/* One press, or question, and the state it is answered with; "" where it is refused. */
static const char *button(const ncfg_document_t *document, int press, char *err, size_t err_size)
{
	static char          state[32];
	ncfg_buf_t           out;
	ncfg_proto_message_t message;

	state[0] = '\0';
	ncfg_buf_init(&out, 0);
	if (ncfg_wifi_button(&where, document, "wlan0", press, &out, err, err_size) &&
	    decoded(&out, &message)) {
		(void)snprintf(state, sizeof(state), "%.*s",
		    (int)message.u.response.u.wifi_button.state.length,
		    message.u.response.u.wifi_button.state.bytes);
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);
	return state;
}

static void a_device_joins_by_its_button(void)
{
	ncfg_document_t *off = compiled("nobutton.conf",
	    "access_point \"guest\" {\n\tdevice = \"wlan0\"\n\twifi { psk = \"@secret:guest\" }\n}\n");
	ncfg_document_t *document = compiled("button.conf",
	    "access_point \"guest\" {\n\tdevice = \"wlan0\"\n\tjoin_button = true\n"
	    "\twifi { psk = \"@secret:guest\" }\n}\n");
	char             err[NCFG_ERROR_MAX] = "";

	printf("\n-- 10.1183: a device joins by its button\n");
	check(button(off, 1, err, sizeof(err))[0] == '\0' &&
	        strstr(kept(err), "join_button = true") != NULL,
	    "a block that does not say it is refused, with the key");
	check(strcmp(button(document, 0, err, sizeof(err)), "joined") == 0,
	    "asked, it says what came of the last press, and nothing is pressed");
	check(strcmp(button(document, 1, err, sizeof(err)), "waiting") == 0, "pressed, it waits");
	check(strcmp(button(document, 1, err, sizeof(err)), "overlap") == 0,
	    "refused for two devices at once, it says that and not that hostapd would not");
	ncfg_document_free(off);
	ncfg_document_free(document);
}

static void who_is_associated_with_an_access_point(void)
{
	ncfg_document_t     *document = compiled("ap.conf",
	    "access_point \"guest\" {\n\tdevice = \"wlan0\"\n\tchannel = 11\n"
	    "\twifi { psk = \"@secret:guest\"; proto = \"wpa2\" }\n"
	    "\taccess_control { deny = [\"00:11:22:33:44:55\"] }\n}\n");
	ncfg_document_t     *none = compiled("noap.conf", "global { }\n");
	ncfg_buf_t           out;
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];

	printf("\n-- 0040: who is associated, and what the document says about them\n");
	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_ap_stations(&where, none, "wlan0", &out, err, sizeof(err)) &&
	    strstr(kept(err), "runs no access point") != NULL,
	    "an interface with no access point is told that, not told about a socket");
	ncfg_buf_free(&out);

	ncfg_buf_init(&out, 0);
	check(ncfg_wifi_ap_stations(&where, document, "wlan0", &out, err, sizeof(err)),
	    "the stations come back");
	if (decoded(&out, &message)) {
		const ncfg_proto_stations_t *report = &message.u.response.u.ap_stations;

		check(says(report->interface, "wlan0") && says(report->access_point, "guest"),
		    "  naming the block they belong to");
		check(says(report->access_control, "deny"),
		    "  and which way the list reads, since `listed` means opposite things");
		check(report->station_count == 3u, "  every station hostapd knows about");
		/*
		 * **Sorted by address**, which is what makes two runs of `ncfg wifi
		 * clients` agree: hostapd's walk order is its hash order. The fake
		 * answers `00:11`, `aa:bb`, `66:77` in that order deliberately, so a
		 * report that echoed the walk would fail here.
		 */
		check(report->station_count == 3u &&
		        says(report->stations[0].address, "00:11:22:33:44:55") &&
		        says(report->stations[1].address, "66:77:88:99:aa:bb") &&
		        says(report->stations[2].address, "aa:bb:cc:dd:ee:ff"),
		    "  sorted by address rather than in the order hostapd walks them");
		check(station_at(report, "00:11:22:33:44:55") &&
		        station_at(report, "00:11:22:33:44:55")->listed == 1 &&
		        station_at(report, "66:77:88:99:aa:bb") &&
		        station_at(report, "66:77:88:99:aa:bb")->listed == 0,
		    "  a station on the deny list that is still connected is marked");
		check(station_at(report, "00:11:22:33:44:55") &&
		        station_at(report, "00:11:22:33:44:55")->signal.present &&
		        station_at(report, "00:11:22:33:44:55")->signal.value == -52,
		    "  the statistics where the driver answered");
		/*
		 * **hostapd genuinely omits them.** `hostapd_get_sta_info` writes
		 * nothing at all when the driver read fails, so a station with no
		 * `signal=` is a normal reply and not a malformed one -- a reader that
		 * required it would drop a client that is really there.
		 */
		check(station_at(report, "aa:bb:cc:dd:ee:ff") &&
		        !station_at(report, "aa:bb:cc:dd:ee:ff")->signal.present &&
		        !station_at(report, "aa:bb:cc:dd:ee:ff")->rx_bytes.present,
		    "  and none of them where it did not, rather than zeroes nobody measured");
		/* 10.948: who logged in, from hostapd's 802.1X block, and nobody
		 * where nobody did. */
		check(station_at(report, "aa:bb:cc:dd:ee:ff") &&
		        says(station_at(report, "aa:bb:cc:dd:ee:ff")->user, "alice@example.org") &&
		        station_at(report, "00:11:22:33:44:55") &&
		        !ncfg_proto_str_present(station_at(report, "00:11:22:33:44:55")->user),
		    "  a station that logged in through RADIUS says who, and one that did not "
		    "names nobody");
		check(station_at(report, "66:77:88:99:aa:bb") &&
		        !ncfg_proto_str_present(station_at(report, "66:77:88:99:aa:bb")->user),
		    "  and one that gave a name and is not authorized is not named by it");
		check(station_at(report, "66:77:88:99:aa:bb") &&
		        station_at(report, "66:77:88:99:aa:bb")->authorized == 0,
		    "  a station that has not finished authenticating is shown differently");
		ncfg_proto_message_free(&message);
	}
	ncfg_buf_free(&out);
	ncfg_document_free(document);
	ncfg_document_free(none);
}

/* What reached the installer, and the credential's length rather than a copy
 * of it. */
static struct {
	size_t calls;
	char   id[128];
	char   ssid_hex[NCFG_SUPPLICANT_SSID_HEX_SIZE];
	char   ca_cert[192];
	char   method[32];
	int    security;
	int    hidden;
	int    has_metric;
	long long metric;
	size_t credential_length;
	int    credential_is_canary;
} installed;

static int recording_install(void *context, const ncfg_wifi_profile_t *profile,
    const char *credential, size_t credential_length, char *err, size_t err_size)
{
	static const char digits[] = "0123456789abcdef";
	size_t            at;

	(void)context;
	(void)err;
	(void)err_size;
	installed.calls++;
	(void)snprintf(installed.id, sizeof(installed.id), "%s", profile->id ? profile->id : "");
	for (at = 0; at < profile->ssid.length; at++) {
		installed.ssid_hex[at * 2u] = digits[profile->ssid.bytes[at] >> 4];
		installed.ssid_hex[at * 2u + 1u] = digits[profile->ssid.bytes[at] & 0x0fu];
	}
	installed.ssid_hex[profile->ssid.length * 2u] = '\0';
	(void)snprintf(installed.ca_cert, sizeof(installed.ca_cert), "%s",
	    profile->ca_cert ? profile->ca_cert : "");
	(void)snprintf(installed.method, sizeof(installed.method), "%s",
	    profile->method ? profile->method : "");
	installed.security = (int)profile->security;
	installed.hidden = profile->hidden;
	installed.has_metric = profile->metric.has;
	installed.metric = (long long)profile->metric.value;
	installed.credential_length = credential_length;
	installed.credential_is_canary = credential && credential_length == strlen(CANARY) &&
	    memcmp(credential, CANARY, credential_length) == 0;
	return 1;
}

/* A `wifi_add` built by hand, which is what a request a caller builds is. */
static void wanted_reset(ncfg_proto_wifi_add_t *wanted)
{
	memset(wanted, 0, sizeof(*wanted));
	wanted->ssid = ncfg_proto_str(HOMEFIBER_HEX);
	wanted->id = ncfg_proto_str_none();
	wanted->passphrase = ncfg_proto_str_none();
	wanted->proto = ncfg_proto_str_none();
}

static void adding_a_network_is_bounded_by_its_shape(void)
{
	ncfg_document_t      *document = compiled("existing.conf",
	    "network \"HomeFiber\" {\n\tssid = \"" HOMEFIBER_HEX "\"\n\twifi { open = true }\n}\n");
	ncfg_proto_wifi_add_t wanted;
	ncfg_buf_t            out;
	char                  err[NCFG_ERROR_MAX];

	printf("\n-- 0117: what a `wifi_add` may say, and what it cannot\n");
	ncfg_buf_init(&out, 0);
	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	check(!ncfg_wifi_configure_network(document, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "already configured") != NULL,
	    "a second block with a label one already has is refused before anything is written");
	check(installed.calls == 0u, "  and nothing reached the installer");

	wanted_reset(&wanted);
	wanted.ssid = ncfg_proto_str("48656c6C6f");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "lowercase hex") != NULL,
	    "uppercase hex is refused, because two spellings of one ssid is two networks");

	wanted_reset(&wanted);
	wanted.ssid = ncfg_proto_str("ff00ff");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "not text, so it cannot be used as a name") !=
	        NULL,
	    "an ssid that is not text needs an `id`, because a label is a filename");

	/*
	 * **An ssid that is text and still not a name.** A label becomes a C
	 * string and a filename, so an embedded NUL would be silently dropped
	 * along with everything after it -- the Rust refuses the same value a
	 * layer down, in `usable_id`, as a control character.
	 */
	wanted_reset(&wanted);
	wanted.ssid = ncfg_proto_str("48690068");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "not text, so it cannot be used as a name") !=
	        NULL,
	    "an ssid with a NUL in it is not a name either, so no shorter one is invented");

	/* The same value sent as an `id`, where it is a counted string rather than
	 * octets: refused by name rather than copied up to the NUL. */
	wanted_reset(&wanted);
	{
		static const char with_a_nul[] = "office\0shadow";
		ncfg_proto_str_t  id;

		id.bytes = with_a_nul;
		id.length = sizeof(with_a_nul) - 1u;
		wanted.id = id;
	}
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "NUL in the middle of it") != NULL,
	    "and neither is an `id` carrying one, which would otherwise be silently cut");

	wanted_reset(&wanted);
	wanted.ssid = ncfg_proto_str("ff00ff");
	wanted.id = ncfg_proto_str("the-odd-one");
	check(ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)), "  and is accepted once one is given");
	check(installed.calls == 1u && strcmp(installed.id, "the-odd-one") == 0 &&
	    strcmp(installed.ssid_hex, "ff00ff") == 0,
	    "  with the ssid kept exactly, as octets, beside the label");
	check(installed.security == NCFG_WIFI_SECURITY_OPEN && installed.credential_length == 0u,
	    "  an open network stores nothing");

	/* OWE is the third state 0227 found the request could not say: encrypted,
	 * and with no credential to store. */
	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	wanted.owe = 1;
	check(ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && installed.security == NCFG_WIFI_SECURITY_OWE &&
	    installed.credential_length == 0u,
	    "an OWE network is written as one, and stores nothing");
	wanted_reset(&wanted);
	wanted.owe = 1;
	wanted.passphrase = ncfg_proto_str("NOT-A-REAL-SECRET");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "no credential at all") != NULL,
	    "  and OWE with a passphrase is two networks at once, refused");
	wanted_reset(&wanted);
	wanted.owe = 1;
	wanted.proto = ncfg_proto_str("wpa3");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)), "  as is OWE with a generation");

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	check(ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strcmp(installed.id, "HomeFiber") == 0,
	    "the label defaults to the ssid read as text, which is what people mean by the name");
	check(strcmp(ncfg_buf_text(&out), "{\"response\":\"ok\"}") == 0,
	    "  and the answer is `ok`");

	wanted_reset(&wanted);
	wanted.proto = ncfg_proto_str("wpa2");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "no passphrase") != NULL,
	    "a generation with nothing to pin is refused rather than quietly dropped");

	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.proto = ncfg_proto_str("wpa4");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "is not a generation this understands") != NULL,
	    "and a generation nobody has heard of is named rather than written down");

	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.hidden = 1;
	wanted.metric.present = 1;
	wanted.metric.value = 10;
	check(ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && installed.security == NCFG_WIFI_SECURITY_PSK,
	    "a passphrase makes it a PSK network");
	check(installed.hidden == 1 && installed.has_metric && installed.metric == 10,
	    "  carrying the two fields that are not defaults");
	/*
	 * **The credential is handed over by count and never copied.** A
	 * `ncfg_proto_str_t` points into the decoded line, so the passphrase exists
	 * in exactly one place for exactly as long as that line does -- which is
	 * the difference from the Rust, where a resolved value sits in a `Vec` for
	 * as long as the network takes to configure.
	 */
	check(installed.credential_is_canary &&
	    installed.credential_length == strlen(CANARY),
	    "  and the credential arrives by count, from the request's own bytes");

	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.metric.present = 1;
	wanted.metric.value = -1;
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "0 to 4294967295") != NULL,
	    "a metric outside a route metric's range is refused here, where serde refuses it there");

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.proto = ncfg_proto_str("wpa2");
	wanted.eap.present = 1;
	wanted.eap.method = ncfg_proto_str("peap");
	wanted.eap.identity = ncfg_proto_str("you@corp.example");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "`proto` was given with an `eap` block") != NULL,
	    "an enterprise network negotiates its own generation, so `proto` beside it is refused");

	/*
	 * **A name is a name and never a provider.** A reference is
	 * `@secret:PROVIDER:NAME` or `@secret:NAME`, so a name carrying a colon is
	 * read as a provider -- and `exec` runs its name as a command, as root.
	 * Both routes a `wifi_add` has to one were open: the network's id becomes
	 * its passphrase's reference, and a certificate's name becomes `ca_cert`.
	 * A `wifi`-tier caller could have the daemon run a program (10.764). The
	 * id is the installer's to check and `wifi_profile_test.c` holds it; this
	 * recording installer stands in for that one, so the certificate is the
	 * route this file can see.
	 */
	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.eap.present = 1;
	wanted.eap.method = ncfg_proto_str("peap");
	wanted.eap.identity = ncfg_proto_str("you@corp.example");
	wanted.eap.ca_cert = ncfg_proto_str("exec:reboot");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "colon") != NULL && installed.calls == 0u,
	    "a certificate name that would read as a secret provider is refused, unwritten");

	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.eap.present = 1;
	wanted.eap.method = ncfg_proto_str("eap-fast");
	wanted.eap.identity = ncfg_proto_str("you@corp.example");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "is not an EAP method netcfgd implements") !=
	        NULL,
	    "a method netcfgd does not implement is named, not left for the supplicant's log");

	wanted_reset(&wanted);
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.eap.present = 1;
	wanted.eap.method = ncfg_proto_str("peap");
	wanted.eap.identity = ncfg_proto_str("   ");
	check(!ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && strstr(kept(err), "needs an `identity`") != NULL,
	    "and an enterprise network with nobody to be is refused");

	memset(&installed, 0, sizeof(installed));
	wanted_reset(&wanted);
	wanted.ssid = ncfg_proto_str("656475726f616d");
	wanted.passphrase = ncfg_proto_str(CANARY);
	wanted.eap.present = 1;
	wanted.eap.method = ncfg_proto_str("peap");
	wanted.eap.identity = ncfg_proto_str("you@corp.example");
	wanted.eap.ca_cert = ncfg_proto_str("corp-ca");
	check(ncfg_wifi_configure_network(NULL, &wanted, recording_install, NULL, &out, err,
	        sizeof(err)) && installed.security == NCFG_WIFI_SECURITY_EAP &&
	    strcmp(installed.method, "peap") == 0, "an enterprise network is accepted");
	/*
	 * **The one place the socket's names turn into configuration**, and the
	 * only form they can take: a request carries a *name*, and what is written
	 * says `@secret:<name>`, which the compiler lowers to a stored source and
	 * never to a path. There is no field here a path could be written in.
	 */
	check(strcmp(installed.ca_cert, "@secret:corp-ca") == 0,
	    "  and a certificate is a stored name, never a path to open as root");

	ncfg_buf_free(&out);
	ncfg_buf_init(&out, 0);
	wanted_reset(&wanted);
	check(!ncfg_wifi_configure_network(NULL, &wanted, NULL, NULL, &out, err, sizeof(err)) &&
	    strstr(kept(err), "no way to write a `network` block") != NULL,
	    "a caller with no installer is told so rather than answered `ok` for nothing");
	ncfg_buf_free(&out);
	ncfg_document_free(document);
}

static void nothing_here_has_a_default(void)
{
	ncfg_wifi_where_t nowhere;
	ncfg_buf_t        out;
	char              err[NCFG_ERROR_MAX];

	printf("\n-- the real netcfgd runs on this machine, so nothing falls back to its paths\n");
	memset(&nowhere, 0, sizeof(nowhere));
	ncfg_buf_init(&out, 0);
	check(!ncfg_wifi_radios(&nowhere, NULL, NULL, &out, err, sizeof(err)) &&
	    strstr(kept(err), "none of the three has a default here") != NULL,
	    "a wifi call with no directories refuses rather than reading the machine's");
	check(!ncfg_wifi_scan(&nowhere, NULL, NULL, "wlan0", &out, err, sizeof(err)),
	    "  and so does a scan");
	check(!ncfg_wifi_status(&nowhere, NULL, NULL, "wlan0", &out, err, sizeof(err)),
	    "  and a status");
	check(!ncfg_wifi_ap_stations(&nowhere, NULL, "wlan0", &out, err, sizeof(err)),
	    "  and a station list");
	check(strcmp(NCFG_SUPPLICANT_CTRL_DIR, "/run/wpa_supplicant") == 0,
	    "the real control directory is asserted by reading the constant, never by writing");
	ncfg_buf_free(&out);
}

static void no_credential_reaches_a_message(void)
{
	char       *heard = testdir_read(supplicant_log, NULL);
	const char *found;

	printf("\n-- the canary, swept through every channel a value could leak by\n");
	/* Non-vacuity first: a join that succeeded is a credential that resolved
	 * and reached the socket, and the cut `SET_NETWORK 0` line is what the
	 * fake's redaction leaves where the value was. */
	check_heard(installed.calls > 0u || heard != NULL, "the fake kept a log to sweep", heard);
	found = strstr(every_message, CANARY);
	check(found == NULL, "no `err` buffer this file filled carries the passphrase");
	if (found) {
		detail("in", found - 200 > every_message ? found - 200 : every_message);
	}
	check_heard(!heard || strstr(heard, CANARY) == NULL,
	    "and neither does the fake supplicant's own log", heard);
	free(heard);
}

/* ================================================================== main */

int main(int argc, char **argv)
{
	const char *fakes = (argc > 1) ? argv[1] : "../tests/live";
	char        supplicant_script[384];
	char        hostapd_script[384];
	char        pidfile[448];
	char        socket_path[448];
	char        hostapd_log[384];
	const char *argument[5];
	char       *sweep;
	int         canary_in_stderr;
	int         stderr_copy;
	char        stderr_path[384];

	(void)testdir_make("daemon-wifi");
	(void)snprintf(base, sizeof(base), "%s", testdir_path);
	(void)snprintf(ctrl_dir, sizeof(ctrl_dir), "%s/ctrl", base);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", base);
	(void)snprintf(class_net, sizeof(class_net), "%s/sys", base);
	(void)snprintf(config_dir, sizeof(config_dir), "%s/etc", base);
	(void)snprintf(factory_dir, sizeof(factory_dir), "%s/factory", base);
	(void)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets", base);
	(void)snprintf(certs_dir, sizeof(certs_dir), "%s/certs", base);
	(void)snprintf(hostapd_dir, sizeof(hostapd_dir), "%s/hostapd", run_dir);
	(void)snprintf(supplicant_log, sizeof(supplicant_log), "%s/supplicant.log", base);
	(void)snprintf(hostapd_log, sizeof(hostapd_log), "%s/hostapd.log", base);
	(void)snprintf(stderr_path, sizeof(stderr_path), "%s/stderr.log", base);
	make_directory(ctrl_dir);
	make_directory(run_dir);
	make_directory(class_net);
	make_directory(config_dir);
	make_directory(factory_dir);
	make_directory(secrets_dir);
	make_directory(certs_dir);
	make_directory(hostapd_dir);
	make_radio(class_net, "wlan0", 1);
	make_radio(class_net, "wlan1", 1);
	make_radio(class_net, "wlan9", 1);
	make_radio(class_net, "eth0", 0);

	where.ctrl_dir = ctrl_dir;
	where.class_net = class_net;
	where.run_dir = run_dir;

	/* The credential every secret path here uses. 0600, because the `file`
	 * provider refuses one anybody else could read. */
	{
		char path[384];
		int  fd;

		(void)snprintf(path, sizeof(path), "%s/home", secrets_dir);
		fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd >= 0) {
			(void)write(fd, CANARY "\n", strlen(CANARY) + 1u);
			(void)close(fd);
		}
	}

	(void)snprintf(supplicant_script, sizeof(supplicant_script), "%s/fake_supplicant.py",
	    fakes);
	(void)snprintf(hostapd_script, sizeof(hostapd_script), "%s/fake_hostapd.py", fakes);
	if (!testdir_exists(supplicant_script) || !testdir_exists(hostapd_script)) {
		/* Not skipped. A suite that carried on here would report success for
		 * a run that checked the wire format against nothing at all. */
		printf("the repository's fakes are not at `%s`; pass their directory as "
		    "the first argument\n", fakes);
		testdir_remove(testdir_path);
		return 1;
	}

	/* `wlan0`: a socket bound by a process netcfgd did not start, which is
	 * what an operator running NetworkManager has. */
	argument[0] = ctrl_dir;
	argument[1] = "wlan0";
	(void)snprintf(socket_path, sizeof(socket_path), "%s/wlan0", ctrl_dir);
	if (!start_fake(supplicant_script, argument, 2u, socket_path, supplicant_log)) {
		printf("the fake supplicant for wlan0 never bound its socket\n");
		stop_fakes();
		testdir_remove(testdir_path);
		return 1;
	}
	/* `wlan1`: netcfgd's own, which it knows by the pid file appearing in the
	 * process' command line (0140) and not by the file alone. */
	(void)snprintf(pidfile, sizeof(pidfile), "%s/supplicant/wlan1.pid", run_dir);
	argument[0] = ctrl_dir;
	argument[1] = "wlan1";
	argument[2] = pidfile;
	(void)snprintf(socket_path, sizeof(socket_path), "%s/wlan1", ctrl_dir);
	if (!start_fake(supplicant_script, argument, 3u, socket_path, hostapd_log)) {
		printf("the fake supplicant for wlan1 never bound its socket\n");
		stop_fakes();
		testdir_remove(testdir_path);
		return 1;
	}
	argument[0] = hostapd_dir;
	argument[1] = "wlan0";
	argument[2] = "--deny";
	argument[3] = "00:11:22:33:44:55";
	(void)snprintf(socket_path, sizeof(socket_path), "%s/wlan0", hostapd_dir);
	if (!start_fake(hostapd_script, argument, 4u, socket_path, hostapd_log)) {
		printf("the fake hostapd never bound its socket\n");
		stop_fakes();
		testdir_remove(testdir_path);
		return 1;
	}

	/* Everything this process writes to standard error, kept so the canary
	 * sweep can read it back. Restored before anything is printed about it. */
	stderr_copy = dup(STDERR_FILENO);
	{
		int redirected = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

		if (redirected >= 0) {
			(void)dup2(redirected, STDERR_FILENO);
			(void)close(redirected);
		}
	}

	the_backend_is_refused_by_name();
	the_address_answers_before_the_name();
	the_security_separates_two_blocks_of_one_name();
	what_key_mgmt_says();
	why_there_is_no_supplicant();
	what_activation_writes_is_asked_of_the_planner();
	the_radio_list_comes_from_the_kernel();
	taking_a_radio_on_and_handing_it_back();
	the_scan_and_why_it_may_be_stale();
	joining_a_network_the_configuration_describes();
	the_status_and_what_it_has_given_up_on();
	the_status_where_its_own_station_holds_the_radio();
	leaving_without_forgetting();
	who_is_associated_with_an_access_point();
	a_device_joins_by_its_button();
	adding_a_network_is_bounded_by_its_shape();
	nothing_here_has_a_default();

	(void)fflush(stderr);
	sweep = testdir_read(stderr_path, NULL);
	canary_in_stderr = sweep && strstr(sweep, CANARY) != NULL;
	free(sweep);
	if (stderr_copy >= 0) {
		(void)dup2(stderr_copy, STDERR_FILENO);
		(void)close(stderr_copy);
	}
	check(!canary_in_stderr, "nothing this process wrote to standard error carries it");
	no_credential_reaches_a_message();

	stop_fakes();
	testdir_remove(testdir_path);
	if (failures) {
		printf("\n%d check(s) failed\n", failures);
		return 1;
	}
	printf("\nthe daemon's wifi half: every check passed\n");
	return 0;
}
