/*
 * unifi_test.c -- netcfgd and a UniFi controller (project.md 10.1114),
 * against bytes and against a controller made up here.
 *
 * WHAT IS CHECKED, AND AGAINST WHAT
 *   * The HTTP response reader, against heads and bodies written here: a
 *     length, chunks, neither, and each refusal.
 *   * The `unifi` block, compiled, refused where it should be, and written
 *     back by the renderer as something that compiles to the same document.
 *   * The bodies sent, against the Integration API's own OpenAPI documents
 *     (10.1.84 and 11.1.65): the members each create requires are there, the
 *     members a controller answers and does not take back are not, and an
 *     update keeps what the block does not manage.
 *   * The planner, from observations written as JSON: what is made, changed,
 *     left alone and taken away, and in which order.
 *   * Observe, plan, apply and observe again, against `fake_controller`
 *     below. **The fake is this file's model of a controller, not a
 *     controller**: it keeps what it is given, as the API's documents say a
 *     controller does, and refuses a body with a member the API's documents
 *     say it does not take. What a real controller makes of the bodies is
 *     tests/hull/unifi's question, not this file's.
 *   * The private API's rows, read only (10.1115), against fixtures in
 *     tests/fixture/unifi-private: what the test rig's Network 10.6.109
 *     answered (`*-rig*.json`, captured 2026-12-25: no device adopted, so an
 *     empty list, its networks, its refusals), and devices and port
 *     profiles made by hand in the shape private.c's header cites its
 *     sources for (`*-hand.json`), and the same reshaped (`*-reshaped.json`):
 *     a member missing or of another type is not given, never read. That no
 *     request to these paths but a GET of the three fixed ones is ever made
 *     is checked by recording every request an observation sends, here and
 *     against the rig, and by reading private.c.
 */
#include "ncfg/unifi.h"
#include "ncfg/unifi_private.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/config.h"
#include "ncfg/document.h"
#include "ncfg/lower.h"
#include "ncfg/observe.h"
#include "ncfg/observed.h"
#include "ncfg/parse.h"
#include "ncfg/plan.h"
#include "ncfg/secrets.h"
#include "ncfg_json.h"
#include "planfix.h"

#include "../src/apply/kernel_internal.h"
#include "../src/backend/unifi/unifi_internal.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NCFG_COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

static int failures;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static void detail(const char *what, const char *value)
{
	printf("  %s: %s\n", what, value ? value : "(none)");
}

/* ------------------------------------------------------------------------ *
 * HTTP
 * ------------------------------------------------------------------------ */

static int parse_whole(const char *text, int *status, ncfg_buf_t *body, char *err, size_t size)
{
	size_t consumed = 0;

	ncfg_buf_init(body, 0);
	return ncfg_http_response_parse(text, strlen(text), status, body, &consumed, err, size);
}

static void http_reader(void)
{
	ncfg_buf_t body;
	char       err[NCFG_ERROR_MAX];
	int        status = 0;
	int        got;
	char       big[64];

	got = parse_whole("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: x\r\n\r\nhelloEXTRA",
	    &status, &body, err, sizeof(err));
	check(got == 1 && status == 200 && body.length == 5u && memcmp(body.data, "hello", 5) == 0,
	    "a body by its length, and no more of it");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n"
	                  "4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: y\r\n\r\n",
	    &status, &body, err, sizeof(err));
	check(got == 1 && status == 201 && body.length == 9u && memcmp(body.data, "Wikipedia", 9) == 0,
	    "a chunked body, with an extension and a trailer");
	ncfg_buf_free(&body);

	/* The connection reads again from the start of what it holds each time
	 * more comes, into the same body: a chunked answer cut after its first
	 * chunk must leave nothing of it behind, or the body holds it twice. */
	{
		static const char whole[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
		                            "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
		size_t            consumed = 0;
		int               first;

		ncfg_buf_init(&body, 0);
		first = ncfg_http_response_parse(whole, sizeof(whole) - 1u - 12u, &status, &body, &consumed,
		    err, sizeof(err));
		got = ncfg_http_response_parse(whole, sizeof(whole) - 1u, &status, &body, &consumed, err,
		    sizeof(err));
		check(first == 0 && got == 1 && body.length == 9u && memcmp(body.data, "Wikipedia", 9) == 0,
		    "a chunked answer read again as more of it comes holds each chunk once");
		if (body.length != 9u) {
			detail("body", ncfg_buf_text(&body));
		}
		ncfg_buf_free(&body);
	}

	got = parse_whole("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", &status, &body, err,
	    sizeof(err));
	check(got == 0, "a body shorter than its length is not yet whole");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
	    &status, &body, err, sizeof(err));
	check(got < 0 && strstr(err, "both"), "a length and chunks together are refused");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
	    &status, &body, err, sizeof(err));
	check(got < 0 && strstr(err, "two"), "two lengths that differ are refused");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", &status, &body, err,
	    sizeof(err));
	check(got < 0 && strstr(err, "gzip"), "a transfer coding not chunked is refused, by name");
	ncfg_buf_free(&body);

	(void)snprintf(big, sizeof(big), "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n",
	    NCFG_HTTP_BODY_MAX + 1u);
	got = parse_whole(big, &status, &body, err, sizeof(err));
	check(got < 0, "a length past the ceiling is refused before anything is held");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n123456789\r\n", &status,
	    &body, err, sizeof(err));
	check(got < 0, "a chunk size of nine digits is refused");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 204 No Content\r\n\r\n", &status, &body, err, sizeof(err));
	check(got == 1 && status == 204 && body.length == 0u, "204 has no body");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.0 200 OK\r\n\r\nall of it", &status, &body, err, sizeof(err));
	check(got == 1 && body.length == 9u, "neither length nor chunks: the body is the rest");
	ncfg_buf_free(&body);

	got = parse_whole("SSH-2.0-OpenSSH\r\n\r\n", &status, &body, err, sizeof(err));
	check(got < 0, "something that is not HTTP is refused");
	ncfg_buf_free(&body);

	got = parse_whole("HTTP/1.1 200 OK\r\nX-Bad: a\x01b\r\n\r\n", &status, &body, err, sizeof(err));
	check(got < 0, "a header with a control byte is refused");
	ncfg_buf_free(&body);

	{
		ncfg_http_head_t head;

		check(ncfg_http_head_parse("HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\n\r\n", 51,
		          &head, err, sizeof(err)) == 1 && head.closes,
		    "Connection: close among other tokens is read");
		check(ncfg_http_head_parse("HTTP/1.1 200 OK\r\nConte", 22, &head, err, sizeof(err)) == 0,
		    "a head cut short is not yet whole");
	}
}

static void versions(void)
{
	int major = 0;
	int minor = 0;
	int patch = 0;

	check(ncfg_unifi_version_parse("10.1.84", &major, &minor, &patch) && major == 10 &&
	          minor == 1 && patch == 84,
	    "a Network version is read");
	check(ncfg_unifi_version_parse("11.0", &major, &minor, NULL) && major == 11 && minor == 0,
	    "  and one of two parts");
	check(!ncfg_unifi_version_parse("v10", &major, &minor, NULL) &&
	          !ncfg_unifi_version_parse("10", &major, &minor, NULL),
	    "  and what is not one is refused");
}

/* ------------------------------------------------------------------------ *
 * The block
 * ------------------------------------------------------------------------ */

#define PIN "sha256:3b1f00112233445566778899aabbccddeeff00112233445566778899aabbccdd"

static char said[8192];

static ncfg_document_t *compile_text(const char *text)
{
	ncfg_source_t      source;
	ncfg_ast_file_t   *tree = NULL;
	ncfg_diags_t       parse_diags = { 0 };
	ncfg_lower_diags_t diags = { 0 };
	ncfg_document_t   *document;
	char               err[NCFG_ERROR_MAX];
	size_t             at;
	size_t             used = 0;

	said[0] = '\0';
	if (!ncfg_parse(text, strlen(text), &tree, &parse_diags, err, sizeof(err))) {
		(void)snprintf(said, sizeof(said), "%s", err);
		ncfg_diags_free(&parse_diags);
		return NULL;
	}
	ncfg_diags_free(&parse_diags);
	source.name = "netcfgd.conf";
	source.file = tree;
	document = ncfg_compile(&source, 1u, NULL, &diags, err, sizeof(err));
	for (at = 0; at < diags.count; at++) {
		char line[NCFG_ERROR_MAX + 64];

		ncfg_lower_diag_render(&diags.at[at], line, sizeof(line));
		used += (size_t)snprintf(said + used, sizeof(said) - used, "%s\n", line);
		if (used >= sizeof(said)) {
			break;
		}
	}
	if (!document && !diags.count) {
		(void)snprintf(said, sizeof(said), "%s", err);
	}
	ncfg_lower_diags_free(&diags);
	ncfg_ast_file_free(tree);
	return document;
}

static const char *const BLOCK =
    "unifi \"office\" {\n"
    "\turl         = \"https://192.168.1.1:11443\"\n"
    "\tapi_key     = \"@secret:unifi-key\"\n"
    "\tcertificate = \"SHA256:3B:1F:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44"
    ":55:66:77:88:99:aa:bb:cc:dd\"\n"
    "\tvlan \"staff\" { id = 10 }\n"
    "\tvlan \"guest\" { id = 20; enabled = false }\n"
    "\taccess_point \"Office\" {\n"
    "\t\tvlan = \"staff\"\n"
    "\t\tbands = [\"5\", \"2.4\"]\n"
    "\t\tfast_roaming = true\n"
    "\t\twifi { psk = \"@secret:office-psk\"; proto = \"wpa2\" }\n"
    "\t}\n"
    "\taccess_point \"Guest\" {\n"
    "\t\tvlan = \"guest\"\n"
    "\t\twifi { open = true }\n"
    "\t}\n"
    "}\n";

static void refused(const char *text, const char *fragment, const char *what)
{
	ncfg_document_t *document = compile_text(text);

	check(!document && strstr(said, fragment) != NULL, what);
	if (document || !strstr(said, fragment)) {
		detail("said", said);
	}
	ncfg_document_free(document);
}

static void the_block(void)
{
	ncfg_document_t *document = compile_text(BLOCK);
	char             err[NCFG_ERROR_MAX];

	if (!check(document != NULL && document->unifi_count == 1u, "a unifi block compiles")) {
		detail("said", said);
		return;
	}
	{
		const ncfg_unifi_t *u = &document->unifis[0];

		check(strcmp(u->certificate, PIN) == 0, "  its pin is lowercase hex with no colons");
		check(strcmp(u->site, "default") == 0, "  its site is \"default\" when it names none");
		check(u->vlan_count == 2u && strcmp(u->vlans[0].name, "guest") == 0 &&
		          u->vlans[0].enabled.has && !u->vlans[0].enabled.value && !u->vlans[1].enabled.has,
		    "  its VLANs are sorted by name, `enabled` a choice or nothing");
		check(u->access_point_count == 2u && strcmp(u->access_points[1].name, "Office") == 0 &&
		          u->access_points[1].band_count == 2u &&
		          strcmp(u->access_points[1].bands[0], "2.4") == 0 &&
		          u->access_points[1].security.kind == NCFG_SECURITY_PSK &&
		          u->access_points[1].security.psk.proto == NCFG_PSK_PROTO_WPA2 &&
		          u->access_points[1].fast_roaming.has && !u->access_points[1].hidden.has,
		    "  an access point's bands are a sorted set, its switches choices");
	}
	err[0] = '\0';
	check(ncfg_config_round_trips(document, err, sizeof(err)),
	    "  and the renderer writes it back as the same document");
	if (err[0]) {
		detail("round trip", err);
	}
	ncfg_document_free(document);

	refused("unifi \"x\" { url = \"http://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\" }\n", "not https", "an http:// controller is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1/proxy\"; api_key = \"@secret:k\"; certificate = \""
	        PIN "\" }\n", "path", "  and one with a path");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\" }\n",
	    "certificate", "a controller with no certificate is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = "
	        "\"sha256:abcd\" }\n", "64 hex", "  and one whose pin is short");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"plain\"; certificate = \"" PIN
	        "\" }\n", "secret", "a key written as a value is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\"\n vlan \"one\" { id = 1 } }\n", "default network", "VLAN 1 is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\"\n access_point \"A\" { } }\n", "says no security",
	    "an access point with no `wifi` block is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\"\n access_point \"A\" { vlan = \"nope\"; wifi { open = true } } }\n", "no `vlan` block",
	    "an access point on a VLAN the block has not is refused");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\"\n access_point \"A\" { wifi { eap = \"peap\"; identity = \"me\" } } }\n",
	    "RADIUS", "an EAP access point is refused, saying whose it is");
	refused("unifi \"x\" { url = \"https://10.0.0.1\"; api_key = \"@secret:k\"; certificate = \"" PIN
	        "\"\n vlan \"a\" { id = 10 }\n vlan \"b\" { id = 10 } }\n", "both",
	    "one VLAN given to two blocks is refused");
}

/* ------------------------------------------------------------------------ *
 * Bodies, against the API's documents
 * ------------------------------------------------------------------------ */

/* Every name in `names` is a member of the object `json`. */
static int has_members(const char *json, const char *const *names, size_t count,
    const char **missing)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(json, strlen(json), NULL, 0);
	size_t           at;
	int              all = doc != NULL;

	for (at = 0; doc && at < count; at++) {
		if (ncfg_json_member(doc, ncfg_json_root(doc), names[at]) == NCFG_JSON_NONE) {
			*missing = names[at];
			all = 0;
			break;
		}
	}
	ncfg_json_free(doc);
	return all;
}

/* Whether JSON is one object, as a body sent to the controller must be. */
static int is_object(const char *json)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(json, strlen(json), NULL, 0);
	int              object = doc && ncfg_json_type(doc, ncfg_json_root(doc)) == NCFG_JSON_OBJECT;

	ncfg_json_free(doc);
	return object;
}

static int lacks(const char *json, const char *name)
{
	ncfg_json_doc_t *doc = ncfg_json_parse(json, strlen(json), NULL, 0);
	int              absent = doc && ncfg_json_member(doc, ncfg_json_root(doc), name) == NCFG_JSON_NONE;

	ncfg_json_free(doc);
	return absent;
}

static void bodies(void)
{
	/* Read out of the OpenAPI documents (integration.json, 10.1.84 and
	 * 11.1.65): IntegrationStandardWifiBroadcastCreateUpdateDto's
	 * `required`, and IntegrationUnmanagedNetworkCreateUpdateDto's. */
	static const char *const network_required[] = { "enabled", "management", "name", "vlanId" };
	static const char *const wifi_required_10_1[] = { "advertiseDeviceName", "arpProxyEnabled",
		"broadcastingFrequenciesGHz", "bssTransitionEnabled", "clientIsolationEnabled", "enabled",
		"hideName", "multicastToUnicastConversionEnabled", "name", "securityConfiguration", "type",
		"uapsdEnabled" };
	static const char *const wifi_required_10_4[] = { "channel2gLockedTo6",
		"dtimPeriod2gLockedTo3" };
	ncfg_document_t *document = compile_text(BLOCK);
	ncfg_buf_t       out;
	char             err[NCFG_ERROR_MAX];
	const char      *missing = "";
	int              got_body;

	if (!document) {
		check(0, "the block for the bodies compiles");
		return;
	}
	{
		const ncfg_unifi_vlan_t *staff = &document->unifis[0].vlans[1];

		ncfg_buf_init(&out, 0);
		check(ncfg_unifi_vlan_body(staff, NULL, &out, err, sizeof(err)) &&
		          has_members(ncfg_buf_text(&out), network_required, NCFG_COUNT_OF(network_required),
		              &missing) &&
		          strstr(ncfg_buf_text(&out), "\"management\":\"UNMANAGED\"") &&
		          strstr(ncfg_buf_text(&out), "\"vlanId\":10") &&
		          strstr(ncfg_buf_text(&out), "\"enabled\":true"),
		    "a new network has every member the API's create requires, unmanaged and on");
		detail("body", ncfg_buf_text(&out));
		ncfg_buf_free(&out);

		ncfg_buf_init(&out, 0);
		check(ncfg_unifi_vlan_body(staff,
		          "{\"id\":\"n1\",\"metadata\":{\"origin\":\"USER_DEFINED\"},\"default\":false,"
		          "\"management\":\"GATEWAY\",\"name\":\"staff\",\"vlanId\":11,\"enabled\":false,"
		          "\"dhcpGuarding\":{\"trustedDhcpServerIpAddresses\":[\"10.0.0.1\"]},"
		          "\"zoneId\":\"z9\",\"ipv4Configuration\":{\"hostIpAddress\":\"10.0.10.1\"}}",
		          &out, err, sizeof(err)) &&
		          lacks(ncfg_buf_text(&out), "id") && lacks(ncfg_buf_text(&out), "metadata") &&
		          lacks(ncfg_buf_text(&out), "default") &&
		          strstr(ncfg_buf_text(&out), "\"management\":\"GATEWAY\"") &&
		          strstr(ncfg_buf_text(&out), "\"vlanId\":10") &&
		          strstr(ncfg_buf_text(&out), "\"enabled\":false") &&
		          strstr(ncfg_buf_text(&out), "10.0.10.1") && strstr(ncfg_buf_text(&out), "z9"),
		    "an update keeps what the block does not manage, and sends back nothing read-only");
		detail("body", ncfg_buf_text(&out));
		ncfg_buf_free(&out);
	}
	{
		const ncfg_unifi_access_point_t *office = &document->unifis[0].access_points[1];
		const ncfg_unifi_access_point_t *guest = &document->unifis[0].access_points[0];

		ncfg_buf_init(&out, 0);
		check(ncfg_unifi_access_point_body(office, "net-1", "correct horse", 10, 1, NULL, &out, err,
		          sizeof(err)) &&
		          has_members(ncfg_buf_text(&out), wifi_required_10_1,
		              NCFG_COUNT_OF(wifi_required_10_1), &missing) &&
		          lacks(ncfg_buf_text(&out), "channel2gLockedTo6"),
		    "a new WiFi network on 10.1 has what 10.1 requires and nothing 10.1 lacks");
		if (missing[0]) {
			detail("missing", missing);
		}
		check(strstr(ncfg_buf_text(&out), "\"broadcastingFrequenciesGHz\":[2.4,5]") &&
		          strstr(ncfg_buf_text(&out), "\"type\":\"WPA2_PERSONAL\"") &&
		          strstr(ncfg_buf_text(&out), "\"fastRoamingEnabled\":true") &&
		          strstr(ncfg_buf_text(&out), "\"networkId\":\"net-1\""),
		    "  its bands are numbers, its security WPA2 with fast roaming, on its network");
		detail("body", ncfg_buf_text(&out));
		ncfg_buf_free(&out);

		ncfg_buf_init(&out, 0);
		missing = "";
		check(ncfg_unifi_access_point_body(office, NULL, "correct horse", 11, 1, NULL, &out, err,
		          sizeof(err)) &&
		          has_members(ncfg_buf_text(&out), wifi_required_10_4,
		              NCFG_COUNT_OF(wifi_required_10_4), &missing) &&
		          strstr(ncfg_buf_text(&out), "\"type\":\"NATIVE\""),
		    "  and on 11.1 what 10.4 began to require, on the native network without one");
		ncfg_buf_free(&out);

		ncfg_buf_init(&out, 0);
		check(ncfg_unifi_access_point_body(guest, "net-2", NULL, 11, 1,
		          "{\"id\":\"w1\",\"metadata\":{\"origin\":\"USER_DEFINED\"},\"type\":\"STANDARD\","
		          "\"name\":\"Guest\",\"enabled\":true,\"hideName\":true,\"uapsdEnabled\":true,"
		          "\"blackoutScheduleConfiguration\":{\"days\":[]},"
		          "\"broadcastingFrequenciesGHz\":[5,6],"
		          "\"securityConfiguration\":{\"type\":\"WPA2_PERSONAL\",\"passphrase\":\"old secret\"}}",
		          &out, err, sizeof(err)) &&
		          lacks(ncfg_buf_text(&out), "id") && lacks(ncfg_buf_text(&out), "metadata") &&
		          strstr(ncfg_buf_text(&out), "blackoutScheduleConfiguration") &&
		          strstr(ncfg_buf_text(&out), "\"hideName\":true") &&
		          strstr(ncfg_buf_text(&out), "\"uapsdEnabled\":true") &&
		          strstr(ncfg_buf_text(&out), "[5,6]") &&
		          strstr(ncfg_buf_text(&out), "\"securityConfiguration\":{\"type\":\"OPEN\"}") &&
		          !strstr(ncfg_buf_text(&out), "old secret"),
		    "an update to open keeps the controller's own members and drops the passphrase");
		detail("body", ncfg_buf_text(&out));
		ncfg_buf_free(&out);

		ncfg_buf_init(&out, 0);
		check(ncfg_unifi_access_point_body(office, "net-1", NULL, 11, 1,
		          "{\"type\":\"STANDARD\",\"name\":\"Office\",\"securityConfiguration\":"
		          "{\"type\":\"WPA2_PERSONAL\",\"passphrase\":\"kept one\",\"pmfMode\":\"REQUIRED\"}}",
		          &out, err, sizeof(err)) &&
		          strstr(ncfg_buf_text(&out), "\"passphrase\":\"kept one\"") &&
		          strstr(ncfg_buf_text(&out), "\"pmfMode\":\"REQUIRED\""),
		    "a body with no passphrase keeps the controller's, and its PMF, as a revert does");
		ncfg_buf_free(&out);

		/* The block not naming fast roaming: the controller's word is kept,
		 * under its own name. It was once written as a bare value inside the
		 * object, and the body refused (10.1132; fuzz/unifi_body replays it). */
		{
			ncfg_unifi_access_point_t unnamed = *office;

			unnamed.fast_roaming.has = 0;
			ncfg_buf_init(&out, 0);
			got_body = ncfg_unifi_access_point_body(&unnamed, "net-1", NULL, 11, 1,
			    "{\"type\":\"STANDARD\",\"name\":\"Office\",\"securityConfiguration\":"
			    "{\"type\":\"WPA2_PERSONAL\",\"passphrase\":\"kept one\",\"fastRoamingEnabled\":true}}",
			    &out, err, sizeof(err));
			check(got_body && is_object(ncfg_buf_text(&out)) &&
			          strstr(ncfg_buf_text(&out), "\"fastRoamingEnabled\":true"),
			    "fast roaming the block does not name is the controller's, kept by its name");
			detail("body", got_body ? ncfg_buf_text(&out) : err);
			ncfg_buf_free(&out);
		}
	}
	ncfg_document_free(document);
}

/* ------------------------------------------------------------------------ *
 * Plans from observations
 * ------------------------------------------------------------------------ */

#define DOC_UNIFI                                                                                  \
	",\"unifi\":[{\"name\":\"office\",\"url\":\"https://10.0.0.5\",\"api_key\":{\"provider\":"     \
	"\"file\",\"name\":\"k\"},\"certificate\":\"" PIN "\",\"site\":\"default\",\"vlans\":["      \
	"{\"name\":\"staff\",\"id\":10}],\"access_points\":[{\"name\":\"Office\",\"vlan\":\"staff\"," \
	"\"hidden\":false,\"security\":{\"type\":\"psk\",\"passphrase\":{\"provider\":\"file\","      \
	"\"name\":\"p\"},\"proto\":\"wpa2\"}}]}]"

static ncfg_plan_t *plan_with(const char *observed_unifi, ncfg_document_t **document,
    ncfg_observed_t **observed)
{
	char observation[4096];

	(void)snprintf(observation, sizeof(observation), "\"links\":[],\"unifi\":[%s]", observed_unifi);
	return planfix_plan("", "", "", DOC_UNIFI, observation, document, observed);
}

static void plans(void)
{
	ncfg_document_t     *document;
	ncfg_observed_t     *observed;
	ncfg_plan_t         *plan;
	const ncfg_action_t *vlan;
	const ncfg_action_t *point;
	char                 names[1024];

	plan = plan_with("{\"name\":\"office\",\"reached\":true}", &document, &observed);
	vlan = plan ? planfix_for_field(plan, "unifi.set", "unifi office vlan staff") : NULL;
	point = plan ? planfix_for_field(plan, "unifi.set", "unifi office access_point Office") : NULL;
	check(vlan && point && planfix_depends_on(point, vlan->id),
	    "an empty controller is given the VLAN, then the WiFi network on it");
	check(vlan && vlan->has_inverse && vlan->inverse.kind == NCFG_OP_UNIFI_DELETE,
	    "  and a revert takes the VLAN away again");
	if (plan) {
		planfix_names(plan, names, sizeof(names));
		detail("plan", names);
	}
	planfix_release(plan, document, observed);

	plan = plan_with("{\"name\":\"office\",\"reached\":true,\"vlans\":[{\"name\":\"staff\","
	                 "\"id\":\"n1\",\"vlan_id\":10,\"enabled\":true,\"management\":\"UNMANAGED\"}],"
	                 "\"access_points\":[{\"name\":\"Office\",\"id\":\"w1\",\"enabled\":true,"
	                 "\"hidden\":false,\"steering\":true,\"security\":\"WPA2_PERSONAL\","
	                 "\"passphrase_matches\":1,\"vlan\":\"staff\",\"bands\":[\"2.4\",\"5\"]}],"
	                 "\"owned\":[\"vlan staff\",\"access_point Office\"]}",
	    &document, &observed);
	check(plan && plan->action_count == 0u && plan->warning_count == 0u,
	    "a controller as the block says plans nothing and warns of nothing");
	planfix_release(plan, document, observed);

	plan = plan_with("{\"name\":\"office\",\"reached\":true,\"vlans\":[{\"name\":\"staff\","
	                 "\"id\":\"n1\",\"vlan_id\":12,\"enabled\":true}],"
	                 "\"access_points\":[{\"name\":\"Office\",\"id\":\"w1\",\"enabled\":true,"
	                 "\"hidden\":true,\"security\":\"WPA2_PERSONAL\",\"passphrase_matches\":0,"
	                 "\"vlan\":\"staff\"}]}",
	    &document, &observed);
	vlan = plan ? planfix_for_field(plan, "unifi.set", "unifi office vlan staff") : NULL;
	point = plan ? planfix_for_field(plan, "unifi.set", "unifi office access_point Office") : NULL;
	check(vlan && vlan->has_inverse && vlan->inverse.u.unifi.fields &&
	          strstr(vlan->inverse.u.unifi.fields, "\"id\":12"),
	    "a VLAN of another number is changed, and a revert puts the old one back");
	check(point && !point->has_inverse &&
	          planfix_warned(plan, "a revert cannot put the old one back"),
	    "a changed passphrase is set, said to be beyond a revert, and has no inverse");
	check(plan && planfix_warned(plan, "was not made by netcfgd"),
	    "  and both are said to be changed though netcfgd did not make them");
	planfix_release(plan, document, observed);

	plan = plan_with("{\"name\":\"office\",\"reached\":true,\"vlans\":[{\"name\":\"staff\","
	                 "\"id\":\"n1\",\"vlan_id\":10,\"enabled\":true},{\"name\":\"old\",\"id\":\"n2\","
	                 "\"vlan_id\":30,\"enabled\":true},{\"name\":\"theirs\",\"id\":\"n3\",\"vlan_id\":40,"
	                 "\"enabled\":true}],\"access_points\":[{\"name\":\"Office\",\"id\":\"w1\","
	                 "\"enabled\":true,\"security\":\"WPA2_PERSONAL\",\"passphrase_matches\":1,"
	                 "\"vlan\":\"staff\"},{\"name\":\"Lab\",\"id\":\"w2\",\"enabled\":true,"
	                 "\"security\":\"OPEN\",\"passphrase_matches\":-1,\"vlan\":\"old\"}],"
	                 "\"owned\":[\"vlan staff\",\"vlan old\",\"access_point Lab\"]}",
	    &document, &observed);
	{
		const ncfg_action_t *lab = plan ? planfix_for_field(plan, "unifi.delete",
		                                       "unifi office access_point Lab") : NULL;
		const ncfg_action_t *old = plan ? planfix_for_field(plan, "unifi.delete",
		                                       "unifi office vlan old") : NULL;

		check(lab && old && planfix_depends_on(old, lab->id) && planfix_count(plan,
		          "unifi.delete") == 2u,
		    "what netcfgd made and the block no longer names is taken away, WiFi first");
		check(lab && lab->has_inverse && old && old->has_inverse,
		    "  each with a revert, an open network being one netcfgd can make again");
		check(plan && !planfix_for_field(plan, "unifi.delete", "unifi office vlan theirs"),
		    "  and a network nobody's record holds is left alone");
	}
	planfix_release(plan, document, observed);

	plan = plan_with("{\"name\":\"office\",\"reached\":true,\"vlans\":[{\"name\":\"printers\","
	                 "\"id\":\"n9\",\"vlan_id\":10,\"enabled\":true}]}",
	    &document, &observed);
	check(plan && planfix_warned(plan, "VLAN 10 is the controller's network `printers`") &&
	          !planfix_for_field(plan, "unifi.set", "unifi office vlan staff"),
	    "a VLAN another network already has is said, and not asked for");
	check(plan && planfix_warned(plan, "so it is not set either") &&
	          !planfix_for_field(plan, "unifi.set", "unifi office access_point Office"),
	    "  nor the WiFi network on it, which would fail without it");
	planfix_release(plan, document, observed);

	plan = plan_with("{\"name\":\"office\",\"reached\":false,\"problem\":\"unifi office: the "
	                 "controller at https://10.0.0.5 could not be reached: no answer in time\"}",
	    &document, &observed);
	check(plan && plan->action_count == 0u && planfix_warned(plan, "no answer in time") &&
	          planfix_warned(plan, "nothing is planned for it"),
	    "a controller not reached plans nothing and says why");
	planfix_release(plan, document, observed);
}

/* ------------------------------------------------------------------------ *
 * A controller made up here
 * ------------------------------------------------------------------------ */


#define FAKE_KEY "the-api-key"

typedef struct {
	char *id;
	char *json; /* the object as the controller holds it, id and metadata included */
} fake_object_t;

typedef struct {
	fake_object_t networks[32];
	size_t        network_count;
	fake_object_t wifi[32];
	size_t        wifi_count;
	fake_object_t devices[4];
	size_t        device_count;
	int           no_devices;   /* the devices list answers 404 */
	int           no_api;       /* every path does, as Network 8.2.93's own server */
	int           not_pinned;   /* open refuses, as a handshake shown another certificate */
	const char   *presented;    /* what `presented` says the handshake was shown */
	int           next;
	int           refused_read_only; /* a body with id, metadata or default came */
	int           requests;
	char          version[16];
	char         *stat_device;   /* the private API's answers, fixtures */
	char         *networkconf;
	char         *portconf;
	int           private_gets;  /* GETs of the private API's three paths */
	int           private_other; /* anything else to them: never, ever */
	unsigned      private_asked; /* which of the three, a bit each */
} fake_controller_t;

static fake_controller_t fake;
static int               fake_connection = 1;

/* Which of the private API's three fixed paths PATH is, under any site: a
 * bit each, or 0 for any other path. */
static unsigned private_path(const char *path)
{
	static const char *const known[] = { "/stat/device", "/rest/networkconf",
		"/rest/portconf" };
	const char              *site = path + strlen(NCFG_UNIFI_PRIVATE_BASE);
	const char              *rest = strchr(site, '/');

	if (strncmp(path, NCFG_UNIFI_PRIVATE_BASE, strlen(NCFG_UNIFI_PRIVATE_BASE)) != 0 || !rest ||
	    rest == site) {
		return 0u;
	}
	for (unsigned at = 0; at < sizeof(known) / sizeof(known[0]); at++) {
		if (strcmp(rest, known[at]) == 0) {
			return 1u << at;
		}
	}
	return 0u;
}

/* A file of tests/fixture/unifi-private, whole, or NULL. */
static char *fixture(const char *name)
{
	char       path[256];
	char       chunk[4096];
	ncfg_buf_t text;
	FILE      *in;
	size_t     got;

	(void)snprintf(path, sizeof(path), "tests/fixture/unifi-private/%s", name);
	in = fopen(path, "re");
	if (!in) {
		detail("no fixture", path);
		return NULL;
	}
	ncfg_buf_init(&text, 0);
	while ((got = fread(chunk, 1u, sizeof(chunk), in)) > 0u) {
		ncfg_buf_add(&text, chunk, got);
	}
	(void)fclose(in);
	return ncfg_buf_take(&text, NULL);
}

static void *fake_open(void *context, const char *url, const char *certificate, char *err,
    size_t err_size)
{
	(void)context;
	(void)url;
	if (fake.not_pinned || !certificate || strcmp(certificate, PIN) != 0) {
		ncfg_error_set(err, err_size, "the fake is not the controller pinned");
		return NULL;
	}
	return &fake_connection;
}

static void fake_close(void *connection)
{
	(void)connection;
}

/* `{"data":[...],"count":N,"totalCount":N,...}` of a collection. */
static void fake_page(const fake_object_t *objects, size_t count, ncfg_buf_t *out)
{
	size_t at;

	ncfg_buf_add_text(out, "{\"offset\":0,\"limit\":200,\"data\":[");
	for (at = 0; at < count; at++) {
		ncfg_buf_addf(out, "%s%s", at ? "," : "", objects[at].json);
	}
	ncfg_buf_addf(out, "],\"count\":%zu,\"totalCount\":%zu}", count, count);
}

/* The body with the controller's own id and metadata added. */
static char *fake_keep(const char *id, const char *body)
{
	ncfg_buf_t text;

	ncfg_buf_init(&text, 0);
	ncfg_buf_addf(&text, "{\"id\":\"%s\",\"metadata\":{\"origin\":\"USER_DEFINED\"}%s%s", id,
	    strcmp(body, "{}") ? "," : "", body + 1);
	return ncfg_buf_take(&text, NULL);
}

static int fake_collection(const char *rest, fake_object_t **objects, size_t **count,
    const char **after)
{
	if (strncmp(rest, "networks", 8) == 0) {
		*objects = fake.networks;
		*count = &fake.network_count;
		*after = rest + 8;
		return 1;
	}
	if (strncmp(rest, "wifi/broadcasts", 15) == 0) {
		*objects = fake.wifi;
		*count = &fake.wifi_count;
		*after = rest + 15;
		return 1;
	}
	if (strncmp(rest, "devices", 7) == 0 && !fake.no_devices) {
		*objects = fake.devices;
		*count = &fake.device_count;
		*after = rest + 7;
		return 1;
	}
	return 0;
}

/* The certificate the last handshake was shown, where the test says one. */
static int fake_presented(void *context, const char *url, char out[NCFG_UNIFI_PIN_SIZE])
{
	(void)context;
	(void)url;
	if (!fake.presented) {
		return 0;
	}
	(void)snprintf(out, NCFG_UNIFI_PIN_SIZE, "%s", fake.presented);
	return 1;
}

static int fake_request(void *connection, const char *method, const char *path,
    const char *api_key, const char *body, size_t body_length, int *status, ncfg_buf_t *response,
    char *err, size_t err_size)
{
	const char     prefix[] = NCFG_UNIFI_API_BASE "/v1/";
	const char    *rest;
	fake_object_t *objects;
	size_t        *count;
	const char    *after;
	size_t         at;

	(void)connection;
	(void)err;
	(void)err_size;
	(void)body_length;
	fake.requests++;
	ncfg_buf_free(response);
	ncfg_buf_init(response, 0);
	if (!api_key || strcmp(api_key, FAKE_KEY) != 0) {
		*status = 401;
		ncfg_buf_add_text(response, "{\"message\":\"Missing credentials\"}");
		return 1;
	}
	if (strncmp(path, NCFG_UNIFI_PRIVATE_BASE, strlen(NCFG_UNIFI_PRIVATE_BASE)) == 0) {
		const char *site = path + strlen(NCFG_UNIFI_PRIVATE_BASE);

		if (strcmp(method, "GET") != 0 || body || !private_path(path)) {
			fake.private_other++;
			*status = 405;
			return 1;
		}
		fake.private_gets++;
		fake.private_asked |= private_path(path);
		*status = 200;
		if (strcmp(site, "default/stat/device") == 0) {
			ncfg_buf_add_text(response, fake.stat_device ? fake.stat_device
			                                             : "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}");
		} else if (strcmp(site, "default/rest/networkconf") == 0 && fake.networkconf) {
			ncfg_buf_add_text(response, fake.networkconf);
		} else if (strcmp(site, "default/rest/portconf") == 0 && fake.portconf) {
			ncfg_buf_add_text(response, fake.portconf);
		} else {
			/* As the rig answers a site it does not have. */
			*status = 401;
			ncfg_buf_add_text(response, "{\"meta\":{\"rc\":\"error\",\"msg\":"
			                            "\"api.err.NoSiteContext\"},\"data\":[]}");
		}
		return 1;
	}
	if (fake.no_api || strncmp(path, prefix, sizeof(prefix) - 1u) != 0) {
		if (fake.no_api) {
			ncfg_buf_add_text(response, "<!doctype html><title>HTTP Status 404</title>");
		}
		*status = 404;
		return 1;
	}
	rest = path + sizeof(prefix) - 1u;
	if (strcmp(rest, "info") == 0) {
		*status = 200;
		ncfg_buf_addf(response, "{\"applicationVersion\":\"%s\"}", fake.version);
		return 1;
	}
	if (strncmp(rest, "sites?", 6) == 0) {
		*status = 200;
		ncfg_buf_add_text(response, "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,"
		                            "\"data\":[{\"id\":\"site-1\",\"internalReference\":\"default\","
		                            "\"name\":\"Default\"}]}");
		return 1;
	}
	if (strncmp(rest, "sites/site-1/", 13) != 0 ||
	    !fake_collection(rest + 13, &objects, &count, &after)) {
		*status = 404;
		return 1;
	}
	if (body && (strstr(body, "\"id\":") == body + 1 || strstr(body, "\"metadata\"") ||
	                strstr(body, "\"default\""))) {
		fake.refused_read_only = 1;
		*status = 400;
		ncfg_buf_add_text(response, "{\"message\":\"read-only member\"}");
		return 1;
	}
	if (strcmp(method, "GET") == 0 && after[0] == '?') {
		*status = 200;
		fake_page(objects, *count, response);
		return 1;
	}
	if (strcmp(method, "POST") == 0 && after[0] == '\0') {
		char id[32];

		(void)snprintf(id, sizeof(id), "obj-%d", ++fake.next);
		objects[*count].id = strdup(id);
		objects[*count].json = fake_keep(id, body);
		(*count)++;
		*status = 201;
		ncfg_buf_add_text(response, objects[*count - 1u].json);
		return 1;
	}
	if (after[0] != '/') {
		*status = 404;
		return 1;
	}
	for (at = 0; at < *count; at++) {
		if (strcmp(objects[at].id, after + 1) != 0) {
			continue;
		}
		if (strcmp(method, "GET") == 0) {
			*status = 200;
			ncfg_buf_add_text(response, objects[at].json);
		} else if (strcmp(method, "PUT") == 0) {
			free(objects[at].json);
			objects[at].json = fake_keep(objects[at].id, body);
			*status = 200;
			ncfg_buf_add_text(response, objects[at].json);
		} else if (strcmp(method, "DELETE") == 0) {
			free(objects[at].id);
			free(objects[at].json);
			objects[at] = objects[*count - 1u];
			(*count)--;
			*status = 200;
		} else {
			*status = 405;
		}
		return 1;
	}
	*status = 404;
	return 1;
}

static const ncfg_unifi_transport_t fake_transport = { fake_open, fake_request, fake_close, NULL,
	fake_presented };

static void fake_reset(const char *version)
{
	size_t at;

	for (at = 0; at < fake.network_count; at++) {
		free(fake.networks[at].id);
		free(fake.networks[at].json);
	}
	for (at = 0; at < fake.wifi_count; at++) {
		free(fake.wifi[at].id);
		free(fake.wifi[at].json);
	}
	for (at = 0; at < fake.device_count; at++) {
		free(fake.devices[at].id);
		free(fake.devices[at].json);
	}
	free(fake.stat_device);
	free(fake.networkconf);
	free(fake.portconf);
	memset(&fake, 0, sizeof(fake));
	fake.stat_device = fixture("stat-device-hand.json");
	fake.networkconf = fixture("networkconf-hand.json");
	fake.portconf = fixture("portconf-hand.json");
	(void)snprintf(fake.version, sizeof(fake.version), "%s", version);
	/* One access point, as Network 10.1.84's devices list gives it. */
	fake.devices[0].id = strdup("dev-1");
	fake.devices[0].json = strdup("{\"id\":\"dev-1\",\"name\":\"Office AP\",\"model\":\"U7 Pro\","
	                              "\"macAddress\":\"02:00:00:00:00:a1\",\"ipAddress\":\"192.0.2.31\","
	                              "\"state\":\"ONLINE\",\"supported\":true,"
	                              "\"firmwareVersion\":\"8.0.19\",\"firmwareUpdatable\":true,"
	                              "\"features\":[\"accessPoint\"],\"interfaces\":[\"radios\"]}");
	fake.device_count = 1u;
}

static int write_secret(const char *dir, const char *name, const char *value)
{
	char path[600];
	int  fd;
	int  ok;

	(void)snprintf(path, sizeof(path), "%s/%s", dir, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		return 0;
	}
	ok = write(fd, value, strlen(value)) == (ssize_t)strlen(value);
	return close(fd) == 0 && ok;
}

/* Observe, through the fake. */
static ncfg_observed_t *observe(const ncfg_document_t *document,
    const ncfg_secret_resolver_t *secrets, const char *run_dir)
{
	char             err[NCFG_ERROR_MAX];
	ncfg_observed_t *observed = ncfg_observed_new(err, sizeof(err));

	ncfg_observe_unifi_forget(NULL);
	if (observed && !ncfg_observe_unifi(observed, document, secrets, run_dir, err, sizeof(err))) {
		detail("observe", err);
		ncfg_observed_free(observed);
		return NULL;
	}
	return observed;
}

/* Carry out each action of a plan through the executor, in order. */
static int apply_plan(const ncfg_plan_t *plan, const ncfg_document_t *document,
    const ncfg_secret_resolver_t *secrets, const char *run_dir)
{
	ncfg_kernel_world_t world;
	size_t              at;
	int                 ok = 1;

	memset(&world, 0, sizeof(world));
	world.document = document;
	world.secrets = secrets;
	world.run_dir = run_dir;
	for (at = 0; at < plan->action_count; at++) {
		char err[NCFG_ERROR_MAX];

		err[0] = '\0';
		if (!ncfg_kernel_unifi_op(&world, &plan->actions[at].op, err, sizeof(err))) {
			detail(ncfg_op_name(&plan->actions[at].op), err);
			ok = 0;
		}
	}
	return ok;
}

static int observed_json_holds(const ncfg_observed_t *observed, const char *text)
{
	ncfg_buf_t out;
	char       err[NCFG_ERROR_MAX];
	int        found;

	ncfg_buf_init(&out, 0);
	if (!ncfg_observed_write(observed, &out, err, sizeof(err))) {
		ncfg_buf_free(&out);
		return -1;
	}
	found = strstr(ncfg_buf_text(&out), text) != NULL;
	ncfg_buf_free(&out);
	return found;
}

/* ------------------------------------------------------------------------ *
 * The private API's rows (10.1115)
 * ------------------------------------------------------------------------ */

/* Parse three fixtures into a fresh observation; the result, or -2 where a
 * fixture is missing. */
static int parse_fixtures(const char *devices, const char *networks, const char *profiles,
    ncfg_observed_unifi_t *seen, char *err, size_t err_size)
{
	char *d = fixture(devices);
	char *n = networks ? fixture(networks) : NULL;
	char *c = profiles ? fixture(profiles) : NULL;
	int   got = -2;

	memset(seen, 0, sizeof(*seen));
	seen->name = strdup("office");
	if (d && (!networks || n) && (!profiles || c)) {
		got = ncfg_unifi_private_parse(d, strlen(d), n, n ? strlen(n) : 0u, c,
		    c ? strlen(c) : 0u, seen, err, err_size);
	}
	free(d);
	free(n);
	free(c);
	return got;
}

static int same(const char *a, const char *b)
{
	return a && b && strcmp(a, b) == 0;
}

static void private_rows(void)
{
	ncfg_observed_unifi_t seen;
	char                  err[NCFG_ERROR_MAX];

	check(!ncfg_unifi_private_reads(9, 5) && !ncfg_unifi_private_reads(10, 0) &&
	          ncfg_unifi_private_reads(10, 1) && ncfg_unifi_private_reads(10, 6) &&
	          ncfg_unifi_private_reads(10, 99) && !ncfg_unifi_private_reads(11, 0) &&
	          !ncfg_unifi_private_reads(11, 1),
	    "the private API is read on Network 10.1 up to 11.0 and on no other");

	/* What the rig answered: no device adopted. */
	err[0] = '\0';
	check(parse_fixtures("stat-device-rig.json", "networkconf-rig.json", "portconf-rig.json",
	          &seen, err, sizeof(err)) == 1 && seen.radio_count == 0u && seen.bssid_count == 0u &&
	          seen.port_count == 0u,
	    "the rig's answer, 10.6.109 with no device adopted: read, and no rows");
	ncfg_observed_unifi_release(&seen);
	check(parse_fixtures("stat-device-rig-no-site.json", NULL, NULL, &seen, err, sizeof(err)) == 0 &&
	          seen.radio_count == 0u && strstr(err, "not {"),
	    "the rig's refusal of a site it has not is not read as an empty site");
	ncfg_observed_unifi_release(&seen);
	check(parse_fixtures("stat-device-rig-wrong-key.json", NULL, NULL, &seen, err, sizeof(err)) == 0,
	    "  nor its refusal of a wrong key");
	ncfg_observed_unifi_release(&seen);
	check(ncfg_unifi_private_parse("<!doctype html><html>", 21u, NULL, 0u, NULL, 0u, &seen, err,
	          sizeof(err)) == 0,
	    "  nor the console's page, which it answers while Network starts");
	ncfg_observed_unifi_release(&seen);

	/* An access point and a switch, by hand. */
	check(parse_fixtures("stat-device-hand.json", "networkconf-hand.json", "portconf-hand.json",
	          &seen, err, sizeof(err)) == 1 && seen.radio_count == 2u && seen.bssid_count == 3u &&
	          seen.port_count == 5u,
	    "an access point and a switch: two radios, three BSSIDs, five ports");
	if (seen.radio_count == 2u) {
		const ncfg_observed_unifi_radio_t *r = seen.radios;

		check(same(r[0].device, "02:00:00:00:00:a1") && same(r[0].device_name, "Office AP") &&
		          same(r[0].radio, "ng") && same(r[0].band, "2.4") && r[0].channel == 6 &&
		          r[0].clients == 3 && r[0].utilisation == 41,
		    "  a radio's band, channel, clients and utilisation");
		check(same(r[1].band, "5") && r[1].channel == 36 && r[1].clients == 7 &&
		          r[1].utilisation == 12,
		    "  numbers the controller wrote as strings of digits are read");
	}
	if (seen.bssid_count == 3u) {
		const ncfg_observed_unifi_bssid_t *v = seen.bssids;

		check(same(v[0].bssid, "02:00:00:00:a1:10") && same(v[0].essid, "home") &&
		          same(v[0].band, "2.4") && v[0].clients == 3 && same(v[1].essid, "home") &&
		          same(v[1].band, "5") && same(v[2].essid, "guest") && v[2].clients == 0 &&
		          same(v[2].device_name, "Office AP"),
		    "  which BSSID is which ESSID on which radio, and its clients");
	}
	if (seen.port_count == 5u) {
		const ncfg_observed_unifi_port_t *p = seen.ports;

		check(same(p[0].device_name, "Rack switch") && p[0].port == 1 && same(p[0].name, "Port 1") &&
		          p[0].link == 1 && p[0].speed == 1000 && p[0].poe_capable == 1 &&
		          same(p[0].poe_mode, "auto") && same(p[0].poe_watts, "4.32"),
		    "  a port's link, speed, PoE mode and draw");
		check(same(p[0].native, "Default") && same(p[0].tagging, "custom") &&
		          p[0].tagged_count == 1u && same(p[0].tagged[0], "iot") &&
		          p[0].excluded_count == 1u && same(p[0].excluded[0], "guest") &&
		          same(p[0].networks_from, "override"),
		    "  its native, tagged and excluded networks, by name, from its override, which "
		    "wins over the profile its port_table entry names");
		check(p[1].link == 0 && p[1].speed == 0 && same(p[1].poe_mode, "off") &&
		          same(p[1].native, "iot") && same(p[1].tagging, "block_all"),
		    "  a port with no link and its PoE off");
		check(p[2].port == 8 && p[2].poe_capable == 0 && !p[2].poe_mode && !p[2].poe_watts &&
		          same(p[2].networks_from, "Uplink trunk") && same(p[2].native, "Default") &&
		          same(p[2].tagging, "auto") && p[2].tagged_count == 0u &&
		          p[2].excluded_count == 1u && same(p[2].excluded[0], "guest"),
		    "  a port with no override follows its profile: its networks, and the profile named");
		check(p[3].port == 9 && same(p[3].networks_from, "IoT only") && same(p[3].native, "iot") &&
		          same(p[3].tagging, "block_all") && p[3].excluded_count == 0u,
		    "  an override naming only a profile: that profile, not the one port_table names");
		check(p[4].port == 10 && !p[4].networks_from && !p[4].native && !p[4].tagging &&
		          p[4].tagged_count == 0u && p[4].excluded_count == 0u,
		    "  a port with neither an override nor a profile says nothing of its networks");
	}
	ncfg_observed_unifi_release(&seen);

	/* Without the networks, a port's networks are not named, not guessed. */
	check(parse_fixtures("stat-device-hand.json", NULL, "portconf-hand.json", &seen, err,
	          sizeof(err)) == 1 &&
	          seen.port_count == 5u && !seen.ports[0].native && seen.ports[0].tagged_count == 0u &&
	          same(seen.ports[0].tagging, "custom") && !seen.ports[2].native &&
	          seen.ports[2].excluded_count == 0u && same(seen.ports[2].tagging, "auto") &&
	          same(seen.ports[2].networks_from, "Uplink trunk"),
	    "without the site's networks a port's networks are not given");
	ncfg_observed_unifi_release(&seen);

	/* Without the profiles, a port that follows one has no networks given. */
	check(parse_fixtures("stat-device-hand.json", "networkconf-hand.json", NULL, &seen, err,
	          sizeof(err)) == 1 &&
	          seen.port_count == 5u && same(seen.ports[0].native, "Default") &&
	          !seen.ports[2].networks_from && !seen.ports[2].native && !seen.ports[2].tagging &&
	          !seen.ports[3].networks_from && !seen.ports[3].native,
	    "without the site's port profiles a port that follows one has no networks given");
	ncfg_observed_unifi_release(&seen);

	/* The same members reshaped: each not given, nothing misread. */
	check(parse_fixtures("stat-device-reshaped.json", "networkconf-hand.json",
	          "portconf-reshaped.json", &seen, err, sizeof(err)) == 1 && seen.radio_count == 2u &&
	          seen.bssid_count == 1u && seen.port_count == 5u,
	    "a reshaped answer: rows where there are objects, and nothing else");
	if (seen.radio_count == 2u) {
		const ncfg_observed_unifi_radio_t *r = seen.radios;

		check(same(r[0].device, "02:00:00:00:00:c1") && !r[0].device_name &&
		          r[0].channel == -1 && r[0].clients == -1 && r[0].utilisation == -1,
		    "  a fraction, a word and an object for numbers are not given");
		check(same(r[1].radio, "zz") && !r[1].band && r[1].channel == -1 &&
		          r[1].clients == -1 && r[1].utilisation == -1,
		    "  nor a radio word this does not know, a negative or a per cent past 100");
	}
	if (seen.bssid_count == 1u) {
		check(!seen.bssids[0].bssid && !seen.bssids[0].essid && seen.bssids[0].channel == -1 &&
		          seen.bssids[0].clients == -1,
		    "  a BSSID that is a number, a null ESSID, \"36a\", true for a count: not given");
	}
	if (seen.port_count == 5u) {
		const ncfg_observed_unifi_port_t *p = seen.ports;

		check(p[0].port == 3 && !p[0].name && p[0].link == -1 && p[0].speed == -1 &&
		          p[0].poe_capable == 1 && !p[0].poe_mode && !p[0].poe_watts,
		    "  a port's \"maybe\", \"fast\", a number for a word and \"4.3.2\" watts: not given");
		check(!p[0].native && !p[0].tagging && p[0].tagged_count == 0u &&
		          p[0].excluded_count == 0u,
		    "  a network id the site has not, a tagging word this does not know: not given");
		check(p[1].port == 4 && p[1].link == 0 && p[1].speed == 100 && p[1].poe_capable == -1 &&
		          !p[1].native,
		    "  \"yes\" for a boolean is not given, 0 is false");
		check(same(p[0].networks_from, "override") && same(p[1].networks_from, "override"),
		    "  an override carrying network members of another shape is still the override");
		check(p[2].port == 5 && !p[2].networks_from && p[3].port == 6 && !p[3].networks_from &&
		          !p[3].native,
		    "  a profile id that is a number, or one the site has not: no profile, not given");
		check(p[4].port == 7 && same(p[4].networks_from, "a profile with no name") &&
		          !p[4].native && !p[4].tagging && p[4].tagged_count == 0u &&
		          p[4].excluded_count == 0u,
		    "  a profile whose name, networks and tagging are of other shapes: none read");
	}
	ncfg_observed_unifi_release(&seen);
}

/*
 * The module has no write path, and this keeps it so: private.c names no
 * method but GET and never calls `ncfg_unifi_call`, which takes one. The
 * fake and the rig's recorder below check what is actually sent.
 */
static void no_write_path(void)
{
	char       *source = NULL;
	FILE       *in = fopen("src/backend/unifi/private.c", "re");
	ncfg_buf_t  text;
	char        chunk[4096];
	size_t      got;
	static const char *const never[] = { "\"POST\"", "\"PUT\"", "\"PATCH\"", "\"DELETE\"",
		"ncfg_unifi_call(", "ncfg_unifi_list(" };
	int         clean = 1;

	if (!check(in != NULL, "private.c is there to be read")) {
		return;
	}
	ncfg_buf_init(&text, 0);
	while ((got = fread(chunk, 1u, sizeof(chunk), in)) > 0u) {
		ncfg_buf_add(&text, chunk, got);
	}
	(void)fclose(in);
	source = ncfg_buf_take(&text, NULL);
	for (size_t at = 0; source && at < sizeof(never) / sizeof(never[0]); at++) {
		if (strstr(source, never[at])) {
			detail("private.c names", never[at]);
			clean = 0;
		}
	}
	check(source && clean && strstr(source, "\"GET\""),
	    "private.c sends GET and names no other method, nor a call that takes one");
	check(source && strstr(source, "paths[] = { \"stat/device\", \"rest/networkconf\", "
	                               "\"rest/portconf\" };"),
	    "  and asks only its three fixed paths");
	free(source);
}

static void round_through_a_controller(void)
{
	char                   dir[] = "/tmp/ncfg-unifi-test.XXXXXX";
	char                   secrets_dir[600];
	char                   run_dir[600];
	char                   err[NCFG_ERROR_MAX];
	ncfg_secret_resolver_t secrets;
	ncfg_document_t       *document;
	ncfg_observed_t       *observed;
	ncfg_plan_t           *plan;
	char                   config[4096];

	if (!mkdtemp(dir)) {
		check(0, "a scratch directory for the controller round");
		return;
	}
	(void)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets", dir);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	(void)mkdir(secrets_dir, 0700);
	(void)mkdir(run_dir, 0755);
	check(write_secret(secrets_dir, "unifi-key", FAKE_KEY) &&
	          write_secret(secrets_dir, "office-psk", "correct horse battery"),
	    "the key and the passphrase are in a store");
	memset(&secrets, 0, sizeof(secrets));
	secrets.secrets_dir = secrets_dir;
	/* The block spells its pin as a browser shows a fingerprint, and the
	 * fake recognises only the canonical text, which the compiler makes. */
	(void)snprintf(config, sizeof(config), "%s", BLOCK);
	document = compile_text(config);
	if (!check(document != NULL, "the block compiles for the controller round")) {
		return;
	}
	ncfg_unifi_transport_install(&fake_transport);
	fake_reset("10.1.84");

	observed = observe(document, &secrets, run_dir);
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && planfix_count(plan, "unifi.set") == 4u, "an empty controller: four objects to make");
	check(plan && apply_plan(plan, document, &secrets, run_dir) && fake.network_count == 2u &&
	          fake.wifi_count == 2u && !fake.refused_read_only,
	    "  made, with no read-only member in any body");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);

	observed = observe(document, &secrets, run_dir);
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && plan->action_count == 0u, "observed again, the plan is empty");
	check(observed && observed->unifi_count == 1u && observed->unifis[0].owned_count == 4u,
	    "  and the record holds the four netcfgd made");
	check(observed && observed->unifi_count == 1u && observed->unifis[0].access_point_count == 2u &&
	          ((observed->unifis[0].access_points[0].passphrase_matches == 1 &&
	              strcmp(observed->unifis[0].access_points[0].name, "Office") == 0) ||
	              observed->unifis[0].access_points[1].passphrase_matches == 1),
	    "  the passphrase the controller holds is the store's");
	check(observed && observed_json_holds(observed, "correct horse") == 0 &&
	          observed_json_holds(observed, FAKE_KEY) == 0,
	    "  and neither it nor the key is anywhere in the observation");
	check(observed && observed->unifi_count == 1u && observed->unifis[0].device_count == 1u &&
	          strcmp(observed->unifis[0].devices[0].name, "Office AP") == 0 &&
	          strcmp(observed->unifis[0].devices[0].model, "U7 Pro") == 0 &&
	          strcmp(observed->unifis[0].devices[0].state, "ONLINE") == 0 &&
	          strcmp(observed->unifis[0].devices[0].firmware, "8.0.19") == 0 &&
	          observed->unifis[0].devices[0].firmware_updatable &&
	          !observed->unifis[0].devices_problem,
	    "  the site's devices are listed, name, model, state and firmware (10.1123)");
	check(observed && observed->unifi_count == 1u && observed->unifis[0].certificate_matches == 1,
	    "  and the certificate is the one pinned");
	check(observed && observed->unifi_count == 1u && observed->unifis[0].private_read &&
	          !observed->unifis[0].private_note && observed->unifis[0].radio_count == 2u &&
	          observed->unifis[0].bssid_count == 3u && observed->unifis[0].port_count == 5u &&
	          observed_json_holds(observed, "\"essid\":\"guest\"") == 1 &&
	          observed_json_holds(observed, "\"tagged\":[\"iot\"]") == 1 &&
	          observed_json_holds(observed, "\"networks_from\":\"Uplink trunk\"") == 1,
	    "  the private API's rows are in the observation on Network 10.1.84 (10.1115)");
	check(fake.private_gets > 0 && fake.private_other == 0 && fake.private_asked == 7u,
	    "  read by GET of its three fixed paths, and nothing else was ever sent to them");
	if (plan) {
		char names[512];

		planfix_names(plan, names, sizeof(names));
		detail("plan", names);
	}
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);

	/* Somebody gives staff VLAN 11 in the controller's pages and makes a
	 * network of their own: the first is put back, the second left. */
	{
		size_t at;

		for (at = 0; at < fake.network_count; at++) {
			char *number = strstr(fake.networks[at].json, "\"vlanId\":10");

			if (number && strstr(fake.networks[at].json, "\"name\":\"staff\"")) {
				number[10] = '1';
			}
		}
		fake.networks[fake.network_count].id = strdup("theirs-1");
		fake.networks[fake.network_count].json = strdup("{\"id\":\"theirs-1\",\"name\":\"cameras\","
		                                                "\"vlanId\":55,\"enabled\":true,"
		                                                "\"management\":\"UNMANAGED\"}");
		fake.network_count++;
	}
	observed = observe(document, &secrets, run_dir);
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && plan->action_count == 1u &&
	          planfix_for_field(plan, "unifi.set", "unifi office vlan staff") &&
	          !planfix_count(plan, "unifi.delete"),
	    "a VLAN changed in the controller's pages is put back; their own network is left");
	check(plan && apply_plan(plan, document, &secrets, run_dir), "  and put back");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);

	/* The guest network leaves the block: taken away, and its VLAN with it. */
	ncfg_document_free(document);
	{
		char *cut = strstr(config, "\taccess_point \"Guest\"");
		char *vlan = strstr(config, "\tvlan \"guest\" { id = 20; enabled = false }\n");

		if (cut) {
			char *end = strstr(cut, "\t}\n");

			if (end) {
				memmove(cut, end + 3, strlen(end + 3) + 1u);
			}
		}
		vlan = strstr(config, "\tvlan \"guest\" { id = 20; enabled = false }\n");
		if (vlan) {
			const size_t length = strlen("\tvlan \"guest\" { id = 20; enabled = false }\n");

			memmove(vlan, vlan + length, strlen(vlan + length) + 1u);
		}
	}
	document = compile_text(config);
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && planfix_count(plan, "unifi.delete") == 2u && planfix_count(plan, "unifi.set") == 0u,
	    "a WiFi network and a VLAN that left the block are taken away");
	check(plan && apply_plan(plan, document, &secrets, run_dir) && fake.network_count == 2u &&
	          fake.wifi_count == 1u,
	    "  and only they: the controller keeps staff, Office and their own");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].owned_count == 2u,
	    "  and the record forgets them");
	ncfg_observed_free(observed);

	/* A devices list refused leaves the controller reached, and says why. */
	fake.no_devices = 1;
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].reached &&
	          observed->unifis[0].device_count == 0u && observed->unifis[0].devices_problem &&
	          plan && plan->action_count == 0u,
	    "a devices list refused is a sentence, and the controller is still planned for");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	fake.no_devices = 0;

	/* The port profiles refused: the rows stand, and the note says why a
	 * port that follows its profile has no networks. */
	free(fake.portconf);
	fake.portconf = NULL;
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].private_read &&
	          observed->unifis[0].port_count == 5u && observed->unifis[0].private_note &&
	          strstr(observed->unifis[0].private_note, "port profiles were not") &&
	          !observed->unifis[0].ports[2].networks_from &&
	          observed->unifis[0].ports[0].networks_from &&
	          strcmp(observed->unifis[0].ports[0].networks_from, "override") == 0,
	    "rest/portconf refused: the rows stand, a port's override still read, and the note says so");
	ncfg_observed_free(observed);
	fake.portconf = fixture("portconf-hand.json");

	/* Another certificate at the address: not reached, and which one said. */
	fake.not_pinned = 1;
	fake.presented = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && !observed->unifis[0].reached &&
	          observed->unifis[0].certificate_matches == 0 && observed->unifis[0].presented &&
	          strcmp(observed->unifis[0].presented, fake.presented) == 0,
	    "a controller showing another certificate: no match, and the one it showed is said");
	ncfg_observed_free(observed);
	fake.presented = NULL;
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].certificate_matches == -1 &&
	          !observed->unifis[0].presented,
	    "  and one no handshake reached cannot say");
	ncfg_observed_free(observed);
	fake.not_pinned = 0;

	/* An older Network is refused by name. */
	fake_reset("9.5.21");
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && !observed->unifis[0].reached &&
	          observed->unifis[0].problem && strstr(observed->unifis[0].problem, "9.5.21"),
	    "a controller below Network 10.1 is not used, and its version is said");
	ncfg_observed_free(observed);

	/* One with no such API at all: what it lacks, not a bare 404. */
	fake_reset("8.2.93");
	fake.no_api = 1;
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && !observed->unifis[0].reached &&
	          observed->unifis[0].problem &&
	          strstr(observed->unifis[0].problem, "no Integration API (404)") &&
	          strstr(observed->unifis[0].problem, "UniFi OS with Network 10.1"),
	    "  and one without the API is told what it lacks");
	ncfg_observed_free(observed);
	fake.no_api = 0;

	/* A Network the private API is not read on: said, nothing asked. */
	fake_reset("11.1.65");
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].reached &&
	          !observed->unifis[0].private_read && observed->unifis[0].radio_count == 0u &&
	          observed->unifis[0].port_count == 0u && observed->unifis[0].private_note &&
	          strstr(observed->unifis[0].private_note,
	              "not read: Network 11.1.65 is not one this reads") &&
	          fake.private_gets == 0 && fake.private_other == 0,
	    "Network 11.1.65: the private API is not asked, and the note says why");
	ncfg_observed_free(observed);

	/* An answer of another shape there: a note, no rows, still reached. */
	fake_reset("10.6.109");
	free(fake.stat_device);
	fake.stat_device = strdup("{\"meta\":{\"rc\":\"error\",\"msg\":\"api.err.Invalid\"},"
	                          "\"data\":[]}");
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].reached &&
	          !observed->unifis[0].private_read && observed->unifis[0].radio_count == 0u &&
	          observed->unifis[0].private_note &&
	          strncmp(observed->unifis[0].private_note, "not read: ", 10) == 0,
	    "an answer that is not the shape this reads is not read, and the rest still is");
	ncfg_observed_free(observed);

	/* A key the controller does not take. */
	fake_reset("11.1.65");
	check(write_secret(secrets_dir, "unifi-key", "a wrong key"), "the key is changed in the store");
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && !observed->unifis[0].reached &&
	          observed->unifis[0].problem && strstr(observed->unifis[0].problem, "401") &&
	          !strstr(observed->unifis[0].problem, "a wrong key"),
	    "a key refused is said with the controller's status, never with the key");
	ncfg_observed_free(observed);

	fake_reset("11.1.65");
	ncfg_unifi_transport_install(NULL);
	ncfg_document_free(document);
	{
		char path[700];

		(void)snprintf(path, sizeof(path), "%s/unifi-key", secrets_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/office-psk", secrets_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/state/unifi/office", run_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/state/unifi", run_dir);
		(void)rmdir(path);
		(void)snprintf(path, sizeof(path), "%s/state", run_dir);
		(void)rmdir(path);
		check(rmdir(secrets_dir) == 0 && rmdir(run_dir) == 0 && rmdir(dir) == 0,
		    "the scratch directory is left empty and removed");
	}
}

/*
 * The same round against a real controller, where NCFG_UNIFI_RIG_URL names one
 * -- tests/hull/unifi's, by `make hull-unifi-check` -- with its key in the file
 * NCFG_UNIFI_RIG_KEY_FILE and its pin in NCFG_UNIFI_RIG_PIN. A VLAN and two
 * WiFi networks of names this run draws are made, found as made, and taken
 * away again; nothing else on the controller is touched. Skipped, and said,
 * where no controller is named.
 */
/* The real transport with every request to the private API's paths
 * counted by its method: what proves, against a real controller, that
 * nothing but GET went there. */
static const ncfg_unifi_transport_t *rig_real;
static int                           rig_private_gets;
static int                           rig_private_other;
static unsigned                      rig_private_asked;

static void *rig_open(void *context, const char *url, const char *certificate, char *err,
    size_t err_size)
{
	return rig_real->open(context, url, certificate, err, err_size);
}

static int rig_request(void *connection, const char *method, const char *path,
    const char *api_key, const char *body, size_t body_length, int *status, ncfg_buf_t *response,
    char *err, size_t err_size)
{
	if (strncmp(path, NCFG_UNIFI_PRIVATE_BASE, strlen(NCFG_UNIFI_PRIVATE_BASE)) == 0) {
		if (strcmp(method, "GET") == 0 && !body && private_path(path)) {
			rig_private_gets++;
			rig_private_asked |= private_path(path);
		} else {
			/* Never sent: counted and refused here, before the wire. */
			rig_private_other++;
			ncfg_error_set(err, err_size, "the test refused %s %s", method, path);
			return 0;
		}
	}
	return rig_real->request(connection, method, path, api_key, body, body_length, status,
	    response, err, err_size);
}

static void rig_close(void *connection)
{
	rig_real->close(connection);
}

static int rig_presented(void *context, const char *url, char out[NCFG_UNIFI_PIN_SIZE])
{
	return rig_real->presented && rig_real->presented(context, url, out);
}

static ncfg_unifi_transport_t rig_recorder = { rig_open, rig_request, rig_close, NULL,
	rig_presented };

static void round_through_a_real_controller(void)
{
	const char            *url = getenv("NCFG_UNIFI_RIG_URL");
	const char            *key_file = getenv("NCFG_UNIFI_RIG_KEY_FILE");
	const char            *pin = getenv("NCFG_UNIFI_RIG_PIN");
	char                   dir[] = "/tmp/ncfg-unifi-rig.XXXXXX";
	char                   secrets_dir[600];
	char                   run_dir[600];
	char                   config[4096];
	char                   key[256];
	char                   err[NCFG_ERROR_MAX];
	ncfg_secret_resolver_t secrets;
	ncfg_document_t       *document;
	ncfg_observed_t       *observed;
	ncfg_plan_t           *plan;
	FILE                  *in;
	const unsigned         tag = (unsigned)getpid() % 900u;

	if (!url || !key_file || !pin) {
		printf("the real controller round: skipped, no NCFG_UNIFI_RIG_URL\n");
		return;
	}
	in = fopen(key_file, "re");
	key[0] = '\0';
	if (!in || !fgets(key, sizeof(key), in)) {
		check(0, "the rig's key is read");
		if (in) {
			(void)fclose(in);
		}
		return;
	}
	(void)fclose(in);
	key[strcspn(key, "\r\n")] = '\0';
	if (!mkdtemp(dir)) {
		check(0, "a scratch directory for the real controller");
		return;
	}
	(void)snprintf(secrets_dir, sizeof(secrets_dir), "%s/secrets", dir);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	(void)mkdir(secrets_dir, 0700);
	(void)mkdir(run_dir, 0755);
	check(write_secret(secrets_dir, "rig-key", key) &&
	          write_secret(secrets_dir, "rig-psk", "netcfgd checks this one"),
	    "the rig's key and a passphrase are in a store");
	explicit_bzero(key, sizeof(key));
	memset(&secrets, 0, sizeof(secrets));
	secrets.secrets_dir = secrets_dir;
	(void)snprintf(config, sizeof(config),
	    "unifi \"rig\" {\n\turl = \"%s\"\n\tapi_key = \"@secret:rig-key\"\n"
	    "\tcertificate = \"sha256:%s\"\n"
	    "\tvlan \"netcfgd-%u\" { id = %u }\n"
	    "\taccess_point \"netcfgd-%u\" {\n\t\tvlan = \"netcfgd-%u\"\n"
	    "\t\twifi { psk = \"@secret:rig-psk\"; proto = \"wpa2\" }\n\t}\n"
	    "\taccess_point \"netcfgd-open-%u\" { wifi { open = true } }\n}\n",
	    url, pin, tag, 3000u + tag, tag, tag, tag);
	ncfg_unifi_transport_install(NULL);
	rig_real = ncfg_unifi_transport();
	rig_recorder.context = rig_real->context;
	ncfg_unifi_transport_install(&rig_recorder);
	document = compile_text(config);
	if (!check(document != NULL, "the rig's block compiles")) {
		detail("said", said);
		return;
	}
	observed = observe(document, &secrets, run_dir);
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	if (observed && observed->unifi_count == 1u && observed->unifis[0].problem) {
		detail("the controller", observed->unifis[0].problem);
	}
	check(plan && planfix_count(plan, "unifi.set") == 3u,
	    "the real controller: a VLAN and two WiFi networks to make");
	if (observed && observed->unifi_count == 1u) {
		const ncfg_observed_unifi_t *rig = &observed->unifis[0];
		char                         rows[160];

		(void)snprintf(rows, sizeof(rows), "Network %s: read %d, %zu radio(s), %zu BSSID(s), "
		    "%zu port(s), note %s", rig->version ? rig->version : "?", rig->private_read,
		    rig->radio_count, rig->bssid_count, rig->port_count,
		    rig->private_note ? rig->private_note : "none");
		detail("the private API", rows);
		/* What the rig is: 10.6.109 reads, anything else must say it does not. */
		check(rig->version && (strcmp(rig->version, "10.6.109") == 0
		                           ? rig->private_read && !rig->private_note
		                           : !rig->private_read && rig->private_note),
		    "  its private API's rows are read on 10.6.109 by the key and the pin (10.1115)");
	}
	check(plan && apply_plan(plan, document, &secrets, run_dir), "  made on it");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	observed = observe(document, &secrets, run_dir);
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && plan->action_count == 0u, "  observed again, its plan is empty");
	if (plan && plan->action_count) {
		char names[512];

		planfix_names(plan, names, sizeof(names));
		detail("plan", names);
	}
	check(observed && observed->unifi_count == 1u && observed->unifis[0].access_point_count == 2u &&
	          (observed->unifis[0].access_points[0].passphrase_matches == 1 ||
	              observed->unifis[0].access_points[1].passphrase_matches == 1),
	    "  and its WPA network's passphrase is the store's");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	(void)snprintf(config, sizeof(config),
	    "unifi \"rig\" {\n\turl = \"%s\"\n\tapi_key = \"@secret:rig-key\"\n"
	    "\tcertificate = \"sha256:%s\"\n}\n", url, pin);
	document = compile_text(config);
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	plan = observed ? ncfg_plan_build(document, observed, NULL, err, sizeof(err)) : NULL;
	check(plan && planfix_count(plan, "unifi.delete") == 3u, "  what it made, taken away again");
	check(plan && apply_plan(plan, document, &secrets, run_dir), "  and gone");
	ncfg_plan_free(plan);
	ncfg_observed_free(observed);
	observed = document ? observe(document, &secrets, run_dir) : NULL;
	check(observed && observed->unifi_count == 1u && observed->unifis[0].reached &&
	          observed->unifis[0].owned_count == 0u,
	    "  and the record holds nothing");
	{
		char shown[NCFG_UNIFI_PIN_SIZE + 8];

		(void)snprintf(shown, sizeof(shown), "sha256:%s", pin);
		check(observed && observed->unifi_count == 1u &&
		          observed->unifis[0].certificate_matches == 1 && observed->unifis[0].presented &&
		          strcmp(observed->unifis[0].presented, shown) == 0 &&
		          !observed->unifis[0].devices_problem,
		    "  the pin matches what it presented, and its devices list answers (10.1123)");
		ncfg_observed_free(observed);
		ncfg_document_free(document);
		(void)snprintf(config, sizeof(config),
		    "unifi \"rig\" {\n\turl = \"%s\"\n\tapi_key = \"@secret:rig-key\"\n"
		    "\tcertificate = \"sha256:%064d\"\n}\n", url, 0);
		document = compile_text(config);
		observed = document ? observe(document, &secrets, run_dir) : NULL;
		check(observed && observed->unifi_count == 1u && !observed->unifis[0].reached &&
		          observed->unifis[0].certificate_matches == 0 && observed->unifis[0].presented &&
		          strcmp(observed->unifis[0].presented, shown) == 0,
		    "  pinned to another, it is not the one, and what it showed is said");
	}
	check(rig_private_gets > 0 && rig_private_other == 0 && rig_private_asked == 7u,
	    "  and every request to its private API was a GET of its three paths, nothing sent");
	ncfg_unifi_transport_install(NULL);
	ncfg_observed_free(observed);
	ncfg_document_free(document);
	{
		char path[700];

		(void)snprintf(path, sizeof(path), "%s/rig-key", secrets_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/rig-psk", secrets_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/state/unifi/rig", run_dir);
		(void)unlink(path);
		(void)snprintf(path, sizeof(path), "%s/state/unifi", run_dir);
		(void)rmdir(path);
		(void)snprintf(path, sizeof(path), "%s/state", run_dir);
		(void)rmdir(path);
		(void)rmdir(secrets_dir);
		(void)rmdir(run_dir);
		(void)rmdir(dir);
	}
}

int main(void)
{
	http_reader();
	versions();
	the_block();
	bodies();
	plans();
	private_rows();
	no_write_path();
	round_through_a_controller();
	round_through_a_real_controller();
	printf("%s\n", failures ? "unifi_test: FAILED" : "unifi_test: all checks passed");
	return failures ? 1 : 0;
}
