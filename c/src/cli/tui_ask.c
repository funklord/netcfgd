/*
 * tui_ask.c -- what `ncfg tui` asks before it adds a wireless network.
 *
 * **Pure, as `tui.c` is**: a key goes in and a state comes out, the question is
 * lines in a buffer, and the request is a value `tui_term.c` sends. So what a
 * person sees while typing a passphrase, and that it is nowhere it should not
 * be, are assertions.
 *
 * IT IS `ncfg wifi add`'S REQUEST AND ITS CHECKS
 *   `ncfg_cli_wifi_add_request` and `ncfg_cli_passphrase_usable` are
 *   `wifi_write.c`'s, and the name goes through the rule the daemon files it
 *   by. What this does not offer -- a certificate, an inner method, a pinned
 *   generation -- is what that command's flags are for, and the enterprise
 *   question names it.
 *
 * WHERE WHAT WAS TYPED IS
 *   In `tui->ask.secret` alone, wiped by `ncfg_tui_ask_end`. It is drawn as one
 *   `*` a character until Tab, and never goes to the status line or the events:
 *   no sentence here takes it as an argument.
 */
#include "cli_internal.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/wifi_profile.h"

#include <stdio.h>
#include <string.h>

/* The control keys a question takes. */
#define KEY_INTERRUPT 0x03
#define KEY_BACKSPACE 0x08
#define KEY_TAB       0x09
#define KEY_LINE_FEED 0x0a
#define KEY_RETURN    0x0d
#define KEY_KILL      0x15
#define KEY_ESCAPE    0x1b
#define KEY_DELETE    0x7f

int ncfg_tui_asking(const ncfg_tui_t *tui)
{
	return tui && tui->ask.step != NCFG_TUI_ASK_NONE && tui->ask.step != NCFG_TUI_ASK_READY;
}

const char *ncfg_tui_ask_keys(void)
{
	return "Enter goes on  Esc gives up  Tab shows it  ^U clears it";
}

void ncfg_tui_ask_end(ncfg_tui_t *tui)
{
	if (tui) {
		explicit_bzero(&tui->ask, sizeof(tui->ask));
	}
}

static void say(ncfg_tui_t *tui, const char *text)
{
	(void)snprintf(tui->message, sizeof(tui->message), "%s", text);
}

/* The question after `step`, which is what the network's kind needs. */
static ncfg_tui_ask_step_t after(const ncfg_tui_ask_t *ask, ncfg_tui_ask_step_t step)
{
	if (step == NCFG_TUI_ASK_NONE && ask->id[0] == '\0') {
		return NCFG_TUI_ASK_NAME;
	}
	if (step < NCFG_TUI_ASK_IDENTITY && ask->enterprise) {
		return NCFG_TUI_ASK_IDENTITY;
	}
	if (step == NCFG_TUI_ASK_IDENTITY) {
		return NCFG_TUI_ASK_PASSWORD;
	}
	if (step < NCFG_TUI_ASK_IDENTITY && ask->secured) {
		return NCFG_TUI_ASK_PASSPHRASE;
	}
	return NCFG_TUI_ASK_READY;
}

/* Where the current question's answer goes. */
static char *field(ncfg_tui_ask_t *ask)
{
	switch (ask->step) {
	case NCFG_TUI_ASK_NAME:
		return ask->id;
	case NCFG_TUI_ASK_IDENTITY:
		return ask->identity;
	case NCFG_TUI_ASK_PASSWORD:
	case NCFG_TUI_ASK_PASSPHRASE:
		return ask->secret;
	case NCFG_TUI_ASK_NONE:
	case NCFG_TUI_ASK_READY:
	default:
		return NULL;
	}
}

static int is_secret(const ncfg_tui_ask_t *ask)
{
	return ask->step == NCFG_TUI_ASK_PASSWORD || ask->step == NCFG_TUI_ASK_PASSPHRASE;
}

int ncfg_tui_ask_begin(ncfg_tui_t *tui, int again, char *err, size_t err_size)
{
	const ncfg_proto_scan_entry_t *entry;
	ncfg_tui_use_t                 chosen;
	ncfg_tui_ask_t                 ask;
	char                           ignored[NCFG_ERROR_MAX];

	if (!ncfg_tui_use(tui, &chosen, err, err_size)) {
		return 0;
	}
	if (chosen.kind != (again ? NCFG_TUI_USE_NETWORK : NCFG_TUI_USE_ADD)) {
		ncfg_error_set(err, err_size, again
		    ? "`C` types the passphrase of a network marked `c` again; `c` adds this one"
		    : "there is no network here to add");
		return 0;
	}
	/* `ncfg_tui_use` found this entry in this scan a moment ago. */
	entry = &tui->scan.message.u.response.u.wifi_scan.access_points[chosen.entry];
	if (again && (!entry->secured || entry->enterprise)) {
		ncfg_error_set(err, err_size, "only a passphrase can be typed again here; `ncfg wifi "
		    "forget %s` and then `c` begins this network anew", chosen.network);
		return 0;
	}
	memset(&ask, 0, sizeof(ask));
	if (entry->ssid.length >= sizeof(ask.ssid)) {
		ncfg_error_set(err, err_size, "that network's name is longer than a network's can be");
		return 0;
	}
	(void)ncfg_cli_text(entry->ssid, ask.ssid, sizeof(ask.ssid));
	(void)snprintf(ask.interface, sizeof(ask.interface), "%s", chosen.interface);
	(void)ncfg_cli_access_point_name(ncfg_proto_str_present(entry->name)
	    ? ncfg_cli_text(entry->name, ask.id, sizeof(ask.id)) : NULL, ask.ssid, ask.shown_name,
	    sizeof(ask.shown_name));
	ask.enterprise = entry->enterprise;
	ask.secured = entry->secured;
	ask.owe = entry->owe;
	if (again) {
		(void)snprintf(ask.id, sizeof(ask.id), "%s", chosen.network);
	} else if (!ncfg_proto_str_present(entry->name) ||
	    !ncfg_wifi_profile_usable_id(ask.id, ignored, sizeof(ignored))) {
		/* A block's name is a file's, and not every SSID can be one. */
		ask.id[0] = '\0';
	}
	ncfg_tui_ask_end(tui);
	tui->ask = ask;
	tui->ask.step = after(&ask, NCFG_TUI_ASK_NONE);
	tui->message[0] = '\0';
	return 1;
}

/* Enter: this answer checked, and the next question or none. */
static ncfg_tui_action_t answered(ncfg_tui_t *tui)
{
	ncfg_tui_ask_t *ask = &tui->ask;
	char            err[NCFG_ERROR_MAX];

	err[0] = '\0';
	switch (ask->step) {
	case NCFG_TUI_ASK_NAME:
		if (!ncfg_wifi_profile_usable_id(ask->id, err, sizeof(err))) {
			say(tui, err);
			return NCFG_TUI_ACT_NONE;
		}
		break;
	case NCFG_TUI_ASK_IDENTITY:
		if (ask->identity[strspn(ask->identity, " ")] == '\0') {
			say(tui, "an enterprise network needs to be told who you are");
			return NCFG_TUI_ACT_NONE;
		}
		break;
	case NCFG_TUI_ASK_PASSWORD:
		if (ask->secret[0] == '\0') {
			say(tui, "no password was typed; Esc gives up");
			return NCFG_TUI_ACT_NONE;
		}
		break;
	case NCFG_TUI_ASK_PASSPHRASE:
		if (!ncfg_cli_passphrase_usable(ask->secret, err, sizeof(err))) {
			say(tui, err);
			return NCFG_TUI_ACT_NONE;
		}
		break;
	case NCFG_TUI_ASK_NONE:
	case NCFG_TUI_ASK_READY:
	default:
		return NCFG_TUI_ACT_NONE;
	}
	/* The last step is kept while the request is out, so that a refusal has
	 * a question to go back to. */
	if (after(ask, ask->step) == NCFG_TUI_ASK_READY) {
		return NCFG_TUI_ACT_ADD;
	}
	ask->step = after(ask, ask->step);
	tui->message[0] = '\0';
	return NCFG_TUI_ACT_NONE;
}

ncfg_tui_action_t ncfg_tui_ask_key(ncfg_tui_t *tui, int key)
{
	char  *text;
	size_t length;

	if (!ncfg_tui_asking(tui)) {
		return NCFG_TUI_ACT_NONE;
	}
	text = field(&tui->ask);
	length = strlen(text);
	switch (key) {
	case KEY_INTERRUPT:
		/* What it does on every pane; `q` cannot, being a letter. */
		ncfg_tui_ask_end(tui);
		return NCFG_TUI_ACT_QUIT;
	case KEY_ESCAPE:
		ncfg_tui_ask_end(tui);
		say(tui, "nothing was added");
		return NCFG_TUI_ACT_NONE;
	case KEY_RETURN:
	case KEY_LINE_FEED:
		return answered(tui);
	case KEY_TAB:
		tui->ask.shown = is_secret(&tui->ask) && !tui->ask.shown;
		return NCFG_TUI_ACT_NONE;
	case KEY_KILL:
		explicit_bzero(text, NCFG_TUI_FIELD_MAX);
		return NCFG_TUI_ACT_NONE;
	case KEY_BACKSPACE:
	case KEY_DELETE:
		/* A whole character: the bytes after the first of a UTF-8 one go
		 * with it. */
		while (length > 0 && ((unsigned char)text[length - 1u] & 0xc0u) == 0x80u) {
			text[--length] = '\0';
		}
		if (length > 0) {
			text[length - 1u] = '\0';
		}
		return NCFG_TUI_ACT_NONE;
	default:
		break;
	}
	/* An arrow or another sequence is above 0xff, and a control character is
	 * no part of an answer. */
	if (key < 0x20 || key > 0xff) {
		return NCFG_TUI_ACT_NONE;
	}
	if (length + 1u >= NCFG_TUI_FIELD_MAX) {
		say(tui, "that is as long as an answer can be");
		return NCFG_TUI_ACT_NONE;
	}
	text[length] = (char)key;
	text[length + 1u] = '\0';
	return NCFG_TUI_ACT_NONE;
}

/*
 * What was typed, as `> text_`, its end kept where it is wider than the
 * window: the end is where the typing is.
 */
static void draw_field(const ncfg_tui_ask_t *ask, const char *text, size_t width,
    ncfg_tui_lines_t *out)
{
	char   line[NCFG_TUI_FIELD_MAX + 8u];
	size_t characters = 0;
	size_t skip;
	size_t used = 2;
	size_t at;
	size_t room = width > 3u ? width - 3u : 1u;

	for (at = 0; text[at] != '\0'; at++) {
		characters += ((unsigned char)text[at] & 0xc0u) != 0x80u ? 1u : 0u;
	}
	skip = characters > room ? characters - room : 0;
	line[0] = '>';
	line[1] = ' ';
	characters = 0;
	for (at = 0; text[at] != '\0'; at++) {
		int first = ((unsigned char)text[at] & 0xc0u) != 0x80u;

		characters += first ? 1u : 0u;
		if (characters <= skip) {
			continue;
		}
		if (!is_secret(ask) || ask->shown) {
			line[used++] = text[at];
		} else if (first) {
			line[used++] = '*';
		}
	}
	line[used++] = '_';
	line[used] = '\0';
	ncfg_tui_line_add(out, line, width);
	explicit_bzero(line, sizeof(line));
}

void ncfg_tui_ask_body(const ncfg_tui_t *tui, size_t width, ncfg_tui_lines_t *out)
{
	const ncfg_tui_ask_t *ask = &tui->ask;
	char                  line[NCFG_TUI_WIDTH_MAX];

	switch (ask->step) {
	case NCFG_TUI_ASK_NAME:
		(void)snprintf(line, sizeof(line), "a name to keep `%s` under", ask->shown_name);
		ncfg_tui_line_add(out, line, width);
		draw_field(ask, ask->id, width, out);
		ncfg_tui_line_add(out, "", width);
		ncfg_tui_line_add(out, "Its own cannot be a file's name. The network is still", width);
		ncfg_tui_line_add(out, "found by its own.", width);
		return;
	case NCFG_TUI_ASK_IDENTITY:
		(void)snprintf(line, sizeof(line), "who you are to `%s`", ask->shown_name);
		ncfg_tui_line_add(out, line, width);
		draw_field(ask, ask->identity, width, out);
		ncfg_tui_line_add(out, "", width);
		ncfg_tui_line_add(out, "Often a username with a realm: you@example.org", width);
		return;
	case NCFG_TUI_ASK_PASSWORD:
		(void)snprintf(line, sizeof(line), "the password for `%s`", ask->shown_name);
		ncfg_tui_line_add(out, line, width);
		draw_field(ask, ask->secret, width, out);
		ncfg_tui_line_add(out, "", width);
		/* `ncfg wifi add` without --ca-cert, whose warning is the compiler's
		 * and would be read after the password had been sent. */
		ncfg_tui_line_add(out, "It is joined by PEAP, and nothing checks that the server", width);
		ncfg_tui_line_add(out, "asking is the network's own, so another could learn the", width);
		ncfg_tui_line_add(out, "password. `ncfg wifi add --eap` takes a certificate to", width);
		ncfg_tui_line_add(out, "check it by, and the other methods.", width);
		return;
	case NCFG_TUI_ASK_PASSPHRASE:
		(void)snprintf(line, sizeof(line), "the passphrase for `%s`", ask->shown_name);
		ncfg_tui_line_add(out, line, width);
		draw_field(ask, ask->secret, width, out);
		ncfg_tui_line_add(out, "", width);
		ncfg_tui_line_add(out, "8 to 63 characters.", width);
		return;
	case NCFG_TUI_ASK_NONE:
	case NCFG_TUI_ASK_READY:
	default:
		return;
	}
}

int ncfg_tui_ask_request(const ncfg_tui_t *tui, ncfg_proto_request_t *out, char *err,
    size_t err_size)
{
	/* The hex is the scan's own, so the request points at that rather than
	 * at a second rendering of it. */
	const ncfg_tui_ask_t *ask;
	ncfg_wifi_profile_t   profile;
	char                  hex[NCFG_SSID_MAX_LEN * 2u + 1u];

	if (!tui || !out) {
		ncfg_error_set(err, err_size, "there is no network to add");
		return 0;
	}
	ask = &tui->ask;
	memset(&profile, 0, sizeof(profile));
	if (!ncfg_ssid_parse_hex(ask->ssid, strlen(ask->ssid), &profile.ssid, err, err_size)) {
		return 0;
	}
	profile.id = ask->id;
	if (ask->enterprise) {
		profile.security = NCFG_WIFI_SECURITY_EAP;
		profile.method = "peap";
		profile.identity = ask->identity;
	} else if (ask->secured) {
		profile.security = NCFG_WIFI_SECURITY_PSK;
	} else if (ask->owe) {
		profile.security = NCFG_WIFI_SECURITY_OWE;
	} else {
		profile.security = NCFG_WIFI_SECURITY_OPEN;
	}
	if (!ncfg_cli_wifi_add_request(&profile, ask->secret[0] ? ask->secret : NULL, hex, sizeof(hex),
	        out, err, err_size)) {
		return 0;
	}
	out->u.wifi_add.ssid = ncfg_proto_str(ask->ssid);
	return 1;
}

static void say_joining(ncfg_tui_t *tui)
{
	(void)snprintf(tui->message, sizeof(tui->message), "joining %s%s", tui->join.network,
	    tui->join.open ? ": it is open, so anybody near can read what is sent" : "");
}

void ncfg_tui_ask_added(ncfg_tui_t *tui)
{
	if (!tui) {
		return;
	}
	(void)snprintf(tui->join.interface, sizeof(tui->join.interface), "%s", tui->ask.interface);
	(void)snprintf(tui->join.network, sizeof(tui->join.network), "%s", tui->ask.id);
	tui->join.tries = 0;
	tui->join.open = !tui->ask.secured && !tui->ask.enterprise && !tui->ask.owe;
	say_joining(tui);
	ncfg_tui_ask_end(tui);
}

void ncfg_tui_ask_refused(ncfg_tui_t *tui, const char *why)
{
	if (!tui) {
		return;
	}
	if (!ncfg_tui_asking(tui)) {
		ncfg_tui_ask_end(tui);
	} else {
		explicit_bzero(tui->ask.secret, sizeof(tui->ask.secret));
		tui->ask.shown = 0;
	}
	say(tui, why ? why : "netcfgd did not add it");
}

void ncfg_tui_join_tried(ncfg_tui_t *tui, int joined, const char *why)
{
	if (!tui || tui->join.network[0] == '\0') {
		return;
	}
	if (joined) {
		say_joining(tui);
	} else if (++tui->join.tries < NCFG_TUI_JOIN_TRIES) {
		return;
	} else {
		(void)snprintf(tui->message, sizeof(tui->message), "%s was added and not joined: %s",
		    tui->join.network, why ? why : "netcfgd did not say why");
	}
	memset(&tui->join, 0, sizeof(tui->join));
}
