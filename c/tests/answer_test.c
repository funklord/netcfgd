/*
 * answer_test.c -- the request dispatcher, against a machine this file made.
 *
 * NOTHING HERE TOUCHES THE MACHINE THIS IS BUILT ON
 *   The dispatcher writes drop-ins, secrets and profiles, and it reloads a
 *   configuration directory. Every one of those paths is under a directory
 *   `mkdtemp` made; none of them has a default and `ncfg_daemon_state_init`
 *   takes all three, so a test that forgot one would not compile rather than
 *   edit the developer's `/etc/netcfgd`. No socket is bound, no supplicant is
 *   asked anything, and no executor is opened.
 *
 * WHAT IS WORTH CHECKING IN A DISPATCHER
 *   Not that one request works -- that is the case every version of this has,
 *   including the wrong ones. What separates them:
 *
 *     * **every one of the thirty-two request kinds is either answered or
 *       refused with a sentence naming it**, walked as a set rather than as
 *       the handful somebody remembered. A daemon that answers a bare `error`
 *       is the thing `daemon_main.c` refused to start over, because an
 *       operator reads it as a request that was not recognised;
 *     * the two lists that can drift -- what the table says is unported and
 *       what the switch has an arm for -- are checked against each other,
 *       since a kind in neither would be a bug reported as a refusal;
 *     * a field carrying a NUL, a field that is absent, and a field past its
 *       ceiling, each refused by name rather than taken as the part that fits.
 */
#include "../src/host/config_internal.h"
#include "../src/main/loop_internal.h"

#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/daemon.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/observed.h"
#include "ncfg/proto.h"
#include "ncfg/secrets.h"

#include "testdir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static void detail(const char *label, const char *text)
{
	printf("       %s: %s\n", label, text ? text : "(none)");
}

/* ------------------------------------------------------------------------ *
 * A daemon's state, over directories this file made
 * ------------------------------------------------------------------------ */

static char                base[256];
static char                config_dir[512];
static char                factory_dir[512];
static char                run_dir[512];
static ncfg_daemon_state_t state;
static ncfg_main_desk_t    desk;

static void make_dir(const char *path)
{
	(void)mkdir(path, 0700);
}

/*
 * Ask the dispatcher one request.
 *
 * The peer and the arrival are handed over because the seam takes them, and
 * the dispatcher reads neither -- the request has already been through
 * `ncfg_authz_permitted`, and an arm here consulting the peer would be the
 * second implementation of "may I" that 0092 forbids.
 */
static int ask(const ncfg_proto_request_t *request, ncfg_buf_t *out, char *err, size_t err_size)
{
	ncfg_peer_t peer;

	memset(&peer, 0, sizeof(peer));
	err[0] = '\0';
	ncfg_buf_init(out, NCFG_PROTO_MAX_LINE);
	return ncfg_main_answer(&desk, request, &peer, NCFG_ARRIVED_LOCAL, out, err, err_size);
}

/* A copy this file owns, for a document member that has to be replaced. */
static char *duplicate_text(const char *text)
{
	size_t size = strlen(text) + 1u;
	char  *copy = malloc(size);

	if (copy) {
		memcpy(copy, text, size);
	}
	return copy;
}

/* A document from the members a case cares about, the rest being the empty
 * defaults. JSON rather than the configuration language, because what is being
 * driven here is the dispatcher and not the compiler. */
static ncfg_document_t *document_of(const char *body)
{
	char             text[2048];
	char             err[NCFG_ERROR_MAX];
	ncfg_document_t *document;

	/* The body carries `networks` where a case cares about one; otherwise the
	 * empty list is appended, because the reader refuses a member stated
	 * twice and a document with none is not the same as one with an empty
	 * list. */
	(void)snprintf(text, sizeof(text),
	    "{\"schema_version\":{\"major\":1,\"minor\":1},\"generated_by\":\"answer_test\","
	    "\"globals\":{},%s%s}", body,
	    strstr(body, "\"networks\"") ? "" : ",\"networks\":[]");
	err[0] = '\0';
	document = ncfg_document_read(text, strlen(text), err, sizeof(err));
	if (!document) {
		detail("the document fixture did not read", err);
	}
	return document;
}

/* Whether what came back is the `ok` object, read by the client's decoder
 * rather than compared as text. */
static int is_ok(ncfg_buf_t *out)
{
	ncfg_proto_message_t message;
	char                 err[NCFG_ERROR_MAX];
	int                  answered;

	memset(&message, 0, sizeof(message));
	err[0] = '\0';
	if (!ncfg_proto_response_read(ncfg_buf_text(out), out->length, &message, err,
	    sizeof(err))) {
		detail("the answer did not decode", err);
		return 0;
	}
	answered = message.u.response.kind == NCFG_PROTO_RESP_OK;
	ncfg_proto_message_free(&message);
	return answered;
}

/* ------------------------------------------------------------------------ *
 * The set of kinds, walked rather than sampled
 * ------------------------------------------------------------------------ */

/*
 * Every kind is either answered or refused **by name**.
 *
 * The whole argument for starting this daemon at all rests on this: with no
 * dispatcher it would bind the control socket, let a client through and answer
 * `error` to everything, which an operator reads as a request the daemon did
 * not recognise. A refusal that names the request and says what is missing
 * cannot be read that way, and this is the check that the naming happens for
 * all thirty-two rather than for the ones somebody wrote out.
 */
static void every_request_is_answered_or_refused_by_name(void)
{
	unsigned answered = 0;
	unsigned refused = 0;
	int      kind;

	for (kind = 0; kind < NCFG_PROTO_REQ_COUNT; kind++) {
		const char *why = ncfg_main_answer_unported((ncfg_proto_request_kind_t)kind);
		const char *name = ncfg_proto_request_name((int)kind);

		if (!name) {
			detail("a request kind with no tag", NULL);
			check(0, "every request kind has a name");
			continue;
		}
		if (!why) {
			answered++;
			continue;
		}
		refused++;
		if (strlen(why) < 20u) {
			detail("a refusal too short to say anything", name);
			check(0, "a refusal says what is missing");
		}
	}
	check(answered + refused == (unsigned)NCFG_PROTO_REQ_COUNT,
	    "every request kind has a row, and the walk was not vacuous");
	check(answered >= 10u, "a useful number of them are answered rather than refused");
	check(refused > 0u, "and the ones that are not are named rather than silently missing");
}

/*
 * The refusal an unported kind actually produces carries the request's name.
 *
 * Separate from the table above, because the table could be perfect and the
 * dispatcher could still hand back a sentence with nothing in it -- which is
 * exactly the shape that reads as "unrecognised request".
 */
static void a_refusal_names_the_request_it_refused(void)
{
	unsigned checked = 0;
	int      kind;

	for (kind = 0; kind < NCFG_PROTO_REQ_COUNT; kind++) {
		ncfg_proto_request_t request;
		ncfg_buf_t           out;
		char                 err[NCFG_ERROR_MAX];
		const char          *name;

		if (!ncfg_main_answer_unported((ncfg_proto_request_kind_t)kind)) {
			continue;
		}
		name = ncfg_proto_request_name((int)kind);
		memset(&request, 0, sizeof(request));
		request.kind = (ncfg_proto_request_kind_t)kind;
		if (ask(&request, &out, err, sizeof(err))) {
			detail("answered a kind the table says is unported", name);
			check(0, "the table and the dispatch agree");
			ncfg_buf_free(&out);
			continue;
		}
		ncfg_buf_free(&out);
		if (!name || strstr(err, name) == NULL) {
			detail("a refusal that does not name its request", err);
			check(0, "a refusal names the request");
			continue;
		}
		if (strstr(err, "bug rather than a refusal") != NULL) {
			detail("reached the arm that should be unreachable", name);
			check(0, "the table answered before the switch did");
			continue;
		}
		checked++;
	}
	/*
	 * **A floor rather than a figure**, and it has moved twice: once when
	 * `status` and `show` stopped being refused, and again when `apply`,
	 * `confirm` and `revert` did. What this guards against is the walk finding
	 * nothing -- a loop whose body never runs passes every check inside it --
	 * so it is the count that has to stay above zero rather than the count
	 * that has to match.
	 *
	 * Thirty of the thirty-two kinds are answered now. The two this walks are
	 * `hello` and `monitor`, which the server answers before this table is
	 * asked -- neither reaches the seam at all, and both are named in the
	 * table so that the walk is over all thirty-two rather than over the
	 * kinds somebody remembered.
	 */
	check(checked >= 2u, "every unported kind refuses with its own name in the sentence");
}

/*
 * And a kind the table says is answered really has an arm.
 *
 * The other direction, and the one that would rot in silence: a row moved from
 * "unported" to "answered" without an arm being written falls through the
 * switch to the sentence that says it is a bug, and the walk above skips
 * exactly that kind because the table told it to. So every answered kind is
 * asked here, with an empty request. Most refuse -- a `wifi_scan` with no
 * interface is a refusal and should be -- and what may not appear is the arm
 * that admits there is no arm.
 */
static void a_kind_the_table_answers_has_an_arm(void)
{
	unsigned checked = 0;
	int      kind;

	for (kind = 0; kind < NCFG_PROTO_REQ_COUNT; kind++) {
		ncfg_proto_request_t request;
		ncfg_buf_t           out;
		char                 err[NCFG_ERROR_MAX];

		if (ncfg_main_answer_unported((ncfg_proto_request_kind_t)kind)) {
			continue;
		}
		memset(&request, 0, sizeof(request));
		request.kind = (ncfg_proto_request_kind_t)kind;
		(void)ask(&request, &out, err, sizeof(err));
		ncfg_buf_free(&out);
		if (strstr(err, "bug rather than a refusal") != NULL) {
			detail("the table says this is answered and nothing answers it",
			    ncfg_proto_request_name((int)kind));
			check(0, "a kind the table answers has an arm");
			continue;
		}
		checked++;
	}
	check(checked >= 10u, "every kind the table says is answered has an arm to answer it");
}

/* ------------------------------------------------------------------------ *
 * The arms that write something
 * ------------------------------------------------------------------------ */

/* How many times the daemon asked to observe, and what it was given. */
static unsigned observations;

static int counting_observer(void *context, const ncfg_document_t *desired,
    ncfg_observed_t **out, char *err, size_t err_size)
{
	(void)context;
	(void)desired;
	observations++;
	*out = ncfg_observed_read("{}", 2u, err, err_size);
	return *out != NULL;
}

/*
 * **A write is answered with the machine observed after it** (10.768).
 *
 * The inventory -- every link the document names, present or not -- lives in
 * the observation, and a reload leaves that alone until the next pass. So a
 * client that wrote two `interface` blocks and asked at once saw neither when
 * the pass the write woke had not yet come round: `live_linkset` did, once in
 * four runs, under load. A live script cannot hold that window open, since
 * the pass lands milliseconds after the write on an idle machine; here there
 * is no loop at all, so the answer is the only thing that can observe.
 */
static void a_write_is_answered_with_the_machine_observed_after_it(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	ncfg_daemon_observe_fn kept = state.observe;
	unsigned             before;

	state.observe = counting_observer;
	observations = 0u;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str("eleven-ghost");
	request.u.put.text = ncfg_proto_str("interface ghost0 {\n\tconfig = \"null\"\n}\n");
	before = observations;
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out), "a write is answered");
	ncfg_buf_free(&out);
	check(observations == before + 1u,
	    "  and the machine is observed again before the answer, not at the next pass");

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_DELETE;
	request.u.name = ncfg_proto_str("eleven-ghost");
	(void)ask(&request, &out, err, sizeof(err));
	ncfg_buf_free(&out);
	state.observe = kept;
}

static void a_drop_in_is_written_and_taken_away(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[640];

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str("ten-office");
	request.u.put.text = ncfg_proto_str("interface eth1 {\n\tconfig = \"dhcp\"\n}\n");
	if (!ask(&request, &out, err, sizeof(err))) {
		detail("config_put refused", err);
		check(0, "a `config_put` writes a drop-in");
	} else {
		check(is_ok(&out), "a `config_put` answers `ok`");
	}
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/conf.d/ten-office.conf", config_dir);
	check(testdir_exists(path), "and the file is where a drop-in goes");

	/* The same name again is refused unless `replace`, which is the store's
	 * rule rather than this file's -- checked because a dispatcher that
	 * dropped the flag would overwrite somebody's file in silence. */
	if (ask(&request, &out, err, sizeof(err))) {
		check(0, "a second `config_put` under one name is refused");
	} else {
		check(1, "a second `config_put` under one name is refused");
	}
	ncfg_buf_free(&out);
	request.u.put.replace = 1;
	check(ask(&request, &out, err, sizeof(err)), "and taken where the request says replace");
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_DELETE;
	request.u.name = ncfg_proto_str("ten-office");
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "a `config_delete` takes it away and answers `ok`");
	ncfg_buf_free(&out);
	check(!testdir_exists(path), "and the file is gone");

	/* Absent is success, which is what `ncfg config rm` reporting "is not in"
	 * on the success path got wrong the other way round. */
	check(ask(&request, &out, err, sizeof(err)),
	    "and removing one that is not there is success rather than a failure");
	ncfg_buf_free(&out);
}


/*
 * A settings write over the socket takes the machine off its profile.
 *
 * **0151, on the half of 0117 that had it and the half that did not.** A
 * client that may write `conf.d` itself came off its profile, because the CLI
 * folded before writing; one that had to ask the daemon kept the profile *and*
 * the edit -- and a profile overrides `conf.d`, so the next reload put the
 * edit back the way the profile said. The two halves are one call now.
 *
 * What makes this checkable is that folding is not a label change: the
 * profile's files are written into `conf.d` in the same step, so the compiled
 * document is the same afterwards but for the selection. The fixture is
 * therefore a profile that actually changes something.
 */
static void a_write_takes_the_machine_off_its_profile(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 profile_dir[640];
	char                 path[720];
	char                *text;
	size_t               at;

	printf("\n-- 0151: a settings write folds the profile in\n");

	/* A profile that says something, so a fold that dropped it would show.
	 * `make_dir` is one `mkdir`, so the parent is made first rather than
	 * assumed -- the failure otherwise is the fixture, reported as the
	 * feature. */
	(void)snprintf(profile_dir, sizeof(profile_dir), "%s/profile", config_dir);
	make_dir(profile_dir);
	(void)snprintf(profile_dir, sizeof(profile_dir), "%s/profile/office", config_dir);
	make_dir(profile_dir);
	(void)snprintf(path, sizeof(path), "%s/10-office.conf", profile_dir);
	{
		static const char body[] = "device eth9 {\n\tmtu = 1400\n}\n";

		if (!testdir_write(path, body, strlen(body))) {
			check(0, "a profile with a setting in it");
			return;
		}
	}
	err[0] = '\0';
	check(ncfg_profile_set(config_dir, factory_dir, "office", NULL, NULL, err, sizeof(err)),
	    "the machine is on a profile");
	detail("if not", err);
	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, NCFG_PROFILE_DROP_IN);
	check(testdir_exists(path), "  which is a drop-in naming it");

	/* Now an ordinary settings write, through the socket. */
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str("by-hand");
	request.u.put.text = ncfg_proto_str("interface eth8 {\n\tconfig = \"dhcp\"\n}\n");
	if (!ask(&request, &out, err, sizeof(err))) {
		detail("config_put refused", err);
		check(0, "a `config_put` while a profile is chosen is written");
	} else {
		check(is_ok(&out), "a `config_put` while a profile is chosen answers `ok`");
	}
	ncfg_buf_free(&out);

	check(!testdir_exists(path),
	    "and the machine is no longer claiming to be on the profile");
	/* **The name is the module's, not this file's.** There are two possible
	 * positions and the fold tries them in order, because where the generated
	 * file sorts decides whether it still layers the way the profile did --
	 * so a test that spelled one of them would be asserting the answer rather
	 * than the property. */
	{
		int found = 0;

		for (at = 0; at < (size_t)NCFG_FOLDED_PREFIX_COUNT && !found; at++) {
			(void)snprintf(path, sizeof(path), "%s/conf.d/%soffice.conf", config_dir,
			    ncfg_config_folded_prefixes[at]);
			found = testdir_exists(path);
		}
		check(found, "  because the profile was folded into conf.d instead");
	}
	text = testdir_read(path, NULL);
	check(text != NULL && strstr(text, "mtu = 1400") != NULL,
	    "  carrying what it was running, so nothing moved");
	if (text) {
		free(text);
	}

	/* And the write itself happened, which is the half a fold must not eat. */
	(void)snprintf(path, sizeof(path), "%s/conf.d/by-hand.conf", config_dir);
	check(testdir_exists(path), "and the edit that caused it is on disk");

	/*
	 * **And the one write that is not a settings change.** Choosing a profile
	 * is done by writing `90-profile` itself, so a fold there would take the
	 * machine off the profile one line after putting it on -- which is why
	 * `ncfg_profile_fold_for_write` has that name and that exception rather
	 * than being a call to `ncfg_profile_adopt`.
	 *
	 * Checked because a sabotage that removed the exception passed: the rule
	 * had moved into one function and nothing anywhere asked whether it still
	 * held.
	 */
	/* The fold above left the profile's settings in `conf.d` under their own
	 * name, so choosing the profile again would be the same `device eth9`
	 * twice and refused for that -- which is the fold working. Take the copy
	 * away first, by name, and the machine can be put back on it. */
	for (at = 0; at < (size_t)NCFG_FOLDED_PREFIX_COUNT; at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%soffice.conf", config_dir,
		    ncfg_config_folded_prefixes[at]);
		(void)unlink(path);
	}
	err[0] = '\0';
	check(ncfg_profile_set(config_dir, factory_dir, "office", NULL, NULL, err, sizeof(err)),
	    "the machine is put back on the profile");
	detail("if not", err);
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str(NCFG_PROFILE_DROP_IN);
	request.u.put.text = ncfg_proto_str("global {\n\tprofile = \"office\"\n}\n");
	request.u.put.replace = 1;
	if (!ask(&request, &out, err, sizeof(err))) {
		detail("writing the selection refused", err);
		check(0, "writing the selection drop-in is answered");
	} else {
		check(is_ok(&out), "writing the selection drop-in is answered `ok`");
	}
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/conf.d/%s.conf", config_dir, NCFG_PROFILE_DROP_IN);
	check(testdir_exists(path),
	    "  and the machine is still on the profile it has just chosen");

	/*
	 * **Put back, by name.** The cases in this file share one configuration
	 * directory and the listings below assert what is in it -- so a case that
	 * leaves four files behind is a case that breaks the next one, which is
	 * what this did on its first run. Named rather than swept, which is the
	 * rule for anything that removes.
	 */
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/conf.d/by-hand.conf", config_dir);
	(void)unlink(path);
	for (at = 0; at < (size_t)NCFG_FOLDED_PREFIX_COUNT; at++) {
		(void)snprintf(path, sizeof(path), "%s/conf.d/%soffice.conf", config_dir,
		    ncfg_config_folded_prefixes[at]);
		(void)unlink(path);
	}
	(void)snprintf(path, sizeof(path), "%s/profile/office/10-office.conf", config_dir);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/profile/office", config_dir);
	(void)rmdir(path);
	(void)snprintf(path, sizeof(path), "%s/profile", config_dir);
	(void)rmdir(path);
}

static void a_secret_is_stored_and_removed(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_PUT;
	request.u.secret_put.name = ncfg_proto_str("office-psk");
	request.u.secret_put.value = ncfg_proto_str("correct horse battery staple");
	if (!ask(&request, &out, err, sizeof(err))) {
		detail("secret_put refused", err);
		check(0, "a `secret_put` stores a credential");
	} else {
		check(is_ok(&out), "a `secret_put` answers `ok`");
	}
	ncfg_buf_free(&out);

	/* Shown back whole to the tier that may see it (0328), through the
	 * resolver a backend reads it with. */
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_GET;
	request.u.name = ncfg_proto_str("office-psk");
	if (!ask(&request, &out, err, sizeof(err))) {
		detail("secret_get refused", err);
		check(0, "a `secret_get` shows the credential stored");
	} else {
		check(strcmp(ncfg_buf_text(&out),
		          "{\"response\":\"secret\",\"name\":\"office-psk\","
		          "\"value\":\"correct horse battery staple\"}") == 0,
		    "a `secret_get` shows the credential stored, and its name");
	}
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_DELETE;
	request.u.name = ncfg_proto_str("office-psk");
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "and a `secret_delete` takes it away");
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_GET;
	request.u.name = ncfg_proto_str("office-psk");
	check(!ask(&request, &out, err, sizeof(err)),
	    "and a `secret_get` of one that is gone is refused");
	ncfg_buf_free(&out);
}

/*
 * A field with a NUL in it is refused rather than taken as the part before it.
 *
 * `ncfg_proto_str_t` is bytes and a length, so a request can carry one; every
 * call below it reads a C string. Taken as the prefix, `office\0anything`
 * writes the secret `office` -- a credential quietly under a name nobody
 * chose, which is the `NCFG_EXPLAIN_SUBJECT_MAX` refusal pointed at a store.
 */
static void a_field_carrying_a_nul_is_refused(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	static const char    bytes[] = "office\0extra";

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_PUT;
	request.u.secret_put.name.bytes = bytes;
	request.u.secret_put.name.length = sizeof(bytes) - 1u;
	request.u.secret_put.value = ncfg_proto_str("x");
	check(!ask(&request, &out, err, sizeof(err)), "a name carrying a NUL is refused");
	check(strstr(err, "NUL") != NULL, "and the refusal says what was wrong with it");
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str("with-nul");
	request.u.put.text.bytes = bytes;
	request.u.put.text.length = sizeof(bytes) - 1u;
	check(!ask(&request, &out, err, sizeof(err)),
	    "and so is configuration text carrying one");
	ncfg_buf_free(&out);
}

static void an_absent_field_is_refused_rather_than_defaulted(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.text = ncfg_proto_str("interface eth1 {\n}\n");
	check(!ask(&request, &out, err, sizeof(err)), "a `config_put` with no name is refused");
	check(strstr(err, "drop-in name") != NULL, "and names the field it wanted");
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_SCAN;
	check(!ask(&request, &out, err, sizeof(err)), "a `wifi_scan` with no interface is refused");
	check(strstr(err, "interface") != NULL, "and says which field");
	ncfg_buf_free(&out);
}

static void a_credential_past_its_ceiling_names_the_ceiling(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                *huge = malloc(70u * 1024u);

	if (!huge) {
		check(0, "the oversize fixture can be allocated");
		return;
	}
	memset(huge, 'x', 70u * 1024u);
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_PUT;
	request.u.secret_put.name = ncfg_proto_str("big");
	request.u.secret_put.value.bytes = huge;
	request.u.secret_put.value.length = 70u * 1024u;
	check(!ask(&request, &out, err, sizeof(err)),
	    "a credential past its ceiling is refused rather than truncated");
	check(strstr(err, "65536") != NULL,
	    "and the refusal names the ceiling, which is what an operator acts on");
	ncfg_buf_free(&out);
	free(huge);
}

/*
 * A reload answers `ok` and tells whoever is watching, either way.
 *
 * The second half is the part that would rot silently: a client watching a
 * machine learns that the configuration did not compile only from the
 * `reloaded` event's diagnostics, and a dispatcher that answered `ok` without
 * announcing would leave a window showing a configuration that is not in
 * force.
 */
static void a_reload_answers_and_announces(void)
{
	ncfg_main_subscribers_t subscribers;
	ncfg_proto_request_t    request;
	ncfg_buf_t              out;
	char                    err[NCFG_ERROR_MAX];
	char                    seen[1024];
	char                    path[640];
	int                     ends[2];
	ssize_t                 got;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0) {
		check(0, "a socket pair could be made");
		return;
	}
	ncfg_main_subscribers_init(&subscribers);
	err[0] = '\0';
	if (!ncfg_main_subscribers_add(&subscribers, ends[1], err, sizeof(err))) {
		check(0, "a subscriber could be taken");
		return;
	}
	desk.subscribers = &subscribers;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_RELOAD;
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "a `reload` over a directory that compiles answers `ok`");
	ncfg_buf_free(&out);
	got = recv(ends[0], seen, sizeof(seen) - 1u, MSG_DONTWAIT);
	seen[got > 0 ? (size_t)got : 0u] = '\0';
	check(got > 0 && strstr(seen, "\"event\":\"reloaded\"") != NULL,
	    "and whoever is watching is told it happened");
	check(strstr(seen, "\"ok\":true") != NULL, "with the fact that it compiled");

	/* And a directory that does not compile: the refusal is an answer, and
	 * the event carries the diagnostics. */
	(void)snprintf(path, sizeof(path), "%s/conf.d/broken.conf", config_dir);
	check(testdir_write(path, "interface {{{\n", 14u), "a broken drop-in is written");
	check(!ask(&request, &out, err, sizeof(err)),
	    "a `reload` over a directory that does not compile refuses");
	ncfg_buf_free(&out);
	got = recv(ends[0], seen, sizeof(seen) - 1u, MSG_DONTWAIT);
	seen[got > 0 ? (size_t)got : 0u] = '\0';
	check(got > 0 && strstr(seen, "\"ok\":false") != NULL,
	    "and the watcher is told that too, rather than hearing nothing");
	check(strstr(seen, "diagnostics") != NULL,
	    "with the diagnostics, which is the only place a client learns why");
	(void)unlink(path);

	desk.subscribers = NULL;
	ncfg_main_subscribers_close(&subscribers);
	(void)close(ends[0]);
}

/*
 * Handing a radio back is answered; taking one on is refused by name.
 *
 * `ncfg_wifi_set_radio` requires a way to apply when activating and refuses
 * where there is none, rather than skipping it -- a caller with no way to
 * apply would reproduce the defect the synchronous step closed, silently: a
 * correct file written and the operator told the radio is netcfgd's, followed
 * by "cannot reach the supplicant" from the very next scan. This build has no
 * apply seam to give it, because `backend.start` is one of the ops its
 * executor refuses.
 */
static void taking_a_radio_on_is_refused_rather_than_half_done(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];

	static const char machine[] =
	    "{\"links\":[{\"name\":\"wlan0\",\"index\":3,\"mtu\":1500,\"up\":true,"
	    "\"carrier\":true,\"wireless\":true,\"ownership\":\"unknown\"}]}";

	/* The kernel has to call it a radio, or the refusal is about the name
	 * rather than about the apply -- which would leave this check passing
	 * against an answer that says nothing about the seam.
	 *
	 * **Whatever is there is freed first**: since a write re-observes before
	 * it answers (dadbdae5) the test before this one leaves an observation
	 * here, and assigning over it leaked one -- `make c-san` caught it. */
	ncfg_observed_free(state.observed);
	state.observed = ncfg_observed_read(machine, strlen(machine), err, sizeof(err));
	if (!state.observed) {
		detail("the radio fixture did not read", err);
		check(0, "the radio fixture reads");
		return;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_RADIO_SET;
	request.u.radio_set.interface = ncfg_proto_str("wlan0");
	request.u.radio_set.activate = 1;
	check(!ask(&request, &out, err, sizeof(err)),
	    "activating a radio with no way to apply is refused");
	check(strstr(err, "no way to start") != NULL,
	    "and the refusal is about the missing apply rather than about the name");
	detail("what it says", err);
	ncfg_buf_free(&out);
}

/*
 * The two responses that are a model and an envelope, byte for byte.
 *
 * **Compared against `doc/schema/socket.json` rather than decoded**, which is
 * `daemon_wifi_test.c`'s rule and the reason the witness exists: a decode
 * accepts a member in the wrong order or an omitted default, and what is being
 * asserted is that a client built against the Rust reads this. The two lines
 * here are the witness' own, copied.
 *
 * The flattening is the part worth pinning. `Response::Status(Box<Observed>)`
 * puts the observation's members in the envelope rather than under a key, so
 * an encoder that wrapped them -- the obvious thing to write -- produces
 * something every existing client ignores.
 */
static void the_status_and_the_document_are_the_witness_shape(void)
{
	static const char *const status_witness =
	    "{\"response\":\"status\",\"links\":[],\"addresses\":[],\"routes\":[],"
	    "\"backends\":[],\"dns\":[],\"rules\":[],\"bridge_vlans\":[],\"delegations\":[],"
	    "\"reports\":[],\"qdisc_applied\":[],\"ingress_applied\":[],"
	    "\"privacy_applied\":[],\"backend_restarts\":[],\"accept_ra_applied\":[],"
	    "\"forwarding_applied\":[],\"nat\":[],\"nat_conflicts\":[],\"hook_state\":[],"
	    "\"address_proto_supported\":false}";
	static const char *const document_witness =
	    "{\"response\":\"document\",\"schema_version\":{\"major\":1,\"minor\":1},"
	    "\"globals\":{\"dns\":{\"mode\":\"none\",\"servers\":[],\"search\":[],"
	    "\"domains\":[],\"options\":[]},"
	    "\"confirm_default\":null,\"networking\":\"on\",\"hostname_policy\":\"none\","
	    "\"control\":{\"view\":{\"group\":\"netcfgd\"},\"laptop\":{\"group\":\"netcfgd\"},"
	    "\"root\":\"root\"},"
	    "\"remote\":{\"view\":false,\"laptop\":false,\"root\":false,"
	    "\"agent\":\"root\"}},\"devices\":[],\"interfaces\":[],\"networks\":[],"
	    "\"rules\":[],\"access_points\":[]}";
	static char          said[] = "netcfgd.conf:3: `mtu` wants a number";
	ncfg_observed_t     *kept_observed = state.observed;
	ncfg_document_t     *kept_desired = state.desired;
	char                *kept_diagnostics = state.diagnostics;
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];

	err[0] = '\0';
	state.observed = ncfg_observed_read("{}", 2u, err, sizeof(err));
	state.desired = ncfg_document_new(err, sizeof(err));
	state.diagnostics = NULL;
	if (!state.observed || !state.desired) {
		detail("the empty fixtures did not build", err);
		check(0, "an empty observation and an empty document");
	} else {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_STATUS;
		check(ask(&request, &out, err, sizeof(err)), "`status` is answered");
		check(strcmp(ncfg_buf_text(&out), status_witness) == 0,
		    "  and it is the witness' spelling, the observation flattened into the "
		    "envelope");
		if (strcmp(ncfg_buf_text(&out), status_witness) != 0) {
			detail("what was written", ncfg_buf_text(&out));
		}
		ncfg_buf_free(&out);

		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_SHOW;
		check(ask(&request, &out, err, sizeof(err)), "`show` is answered");
		check(strcmp(ncfg_buf_text(&out), document_witness) == 0,
		    "  and it is the witness' spelling too, member for member");
		if (strcmp(ncfg_buf_text(&out), document_witness) != 0) {
			detail("what was written", ncfg_buf_text(&out));
		}
		ncfg_buf_free(&out);
	}

	/*
	 * And what each refuses, which is the judgement rather than the shape. An
	 * observation with no links is a machine with nothing on it and a daemon
	 * that has not looked is not, so the second may not be answered as the
	 * first -- and the caller asking to see a configuration that did not
	 * compile wants the reason rather than a sentence about there being none.
	 */
	ncfg_observed_free(state.observed);
	ncfg_document_free(state.desired);
	state.observed = NULL;
	state.desired = NULL;
	/* This file's own storage, never freed by the state: `state.diagnostics`
	 * is owned, and the pointer is put back below before anything frees it. */
	state.diagnostics = said;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_STATUS;
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "not managed to observe") &&
	        strstr(err, "nothing on it") != NULL,
	    "a daemon that has not observed the machine says so rather than reporting an "
	    "empty one");
	ncfg_buf_free(&out);
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SHOW;
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "wants a number") != NULL,
	    "and one whose configuration does not compile answers with the reason it did not");
	ncfg_buf_free(&out);

	state.observed = kept_observed;
	state.desired = kept_desired;
	state.diagnostics = kept_diagnostics;
}

/*
 * The plan a client is served, and the warnings that are only in this one.
 *
 * The shape is the witness'. The contention warning is the part that was
 * missing from every client but `ncfg plan`: the daemon works contention out
 * for its own log and the plan it serves said nothing about it, so a GUI
 * showing a radio had no way to say why its scans fail every other attempt.
 *
 * `NetworkManager`'s state file is written here rather than the machine's
 * being read, and the desk is pointed at this test's own root -- the daemon
 * reads `/run`, and a test that did would be reading whatever the workstation
 * it was built on happens to be running.
 */
static void the_served_plan_says_who_else_manages_an_interface(void)
{
	static const char *const witness =
	    "{\"response\":\"plan\",\"actions\":[],\"warnings\":[],\"refusals\":[],"
	    "\"stranded\":[]}";
	static const char *const machine =
	    "{\"links\":[{\"name\":\"wlan0\",\"index\":3,\"mtu\":1500,\"up\":true,"
	    "\"carrier\":true,\"wireless\":true,\"ownership\":\"unknown\"}]}";
	ncfg_observed_t     *kept_observed = state.observed;
	ncfg_document_t     *kept_desired = state.desired;
	char                *kept_diagnostics = state.diagnostics;
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[640];
	static char          proc_root[640];

	err[0] = '\0';
	state.observed = ncfg_observed_read("{}", 2u, err, sizeof(err));
	state.desired = ncfg_document_new(err, sizeof(err));
	state.diagnostics = NULL;
	if (!state.observed || !state.desired) {
		detail("the empty fixtures did not build", err);
		check(0, "an empty observation and an empty document");
	} else {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_PLAN;
		check(ask(&request, &out, err, sizeof(err)), "`plan` is answered");
		check(strcmp(ncfg_buf_text(&out), witness) == 0,
		    "  and an empty one is the witness' spelling, flattened into the envelope");
		if (strcmp(ncfg_buf_text(&out), witness) != 0) {
			detail("what was written", ncfg_buf_text(&out));
		}
		ncfg_buf_free(&out);
	}
	/*
	 * **A plan that failed while it was being built is not sent.** Driven at
	 * the encoder, because the only way through the dispatcher is an
	 * allocation that fails -- and a client cannot tell a plan with no
	 * actions from a plan that ran out of memory before it had any, which is
	 * the whole reason the flag is checked rather than the count.
	 */
	if (state.observed && state.desired) {
		ncfg_plan_t *half = ncfg_plan_build(state.desired, state.observed, NULL, err,
		    sizeof(err));

		if (half) {
			half->failed = 1;
			ncfg_buf_init(&out, 0);
			check(!ncfg_daemon_plan_encode(half, &out, err, sizeof(err)) &&
			        strstr(err, "could not be built") != NULL,
			    "  and a plan that failed while it was built is refused rather than "
			    "sent as an empty one");
			ncfg_buf_free(&out);
			ncfg_plan_free(half);
		} else {
			check(0, "a plan to spoil");
		}
	}
	ncfg_observed_free(state.observed);
	ncfg_document_free(state.desired);

	/*
	 * And the same request against a machine another daemon is managing. The
	 * document claims `wlan0`, the kernel gives it index 3, and
	 * `NetworkManager` has a file saying it manages index 3.
	 */
	(void)snprintf(path, sizeof(path), "%s/NetworkManager", run_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/NetworkManager/devices", run_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/NetworkManager/devices/3", run_dir);
	(void)testdir_write(path, "[device]\nmanaged=true\nconnection-uuid=abc\n",
	    strlen("[device]\nmanaged=true\nconnection-uuid=abc\n"));
	/* And a `/proc` saying it is running: the check asks both, because a
	 * state file left behind by a daemon that has stopped claims nothing. */
	(void)snprintf(path, sizeof(path), "%s/proc", base);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/proc/100", base);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/proc/100/comm", base);
	(void)testdir_write(path, "NetworkManager\n", strlen("NetworkManager\n"));
	(void)snprintf(proc_root, sizeof(proc_root), "%s/proc", base);
	desk.contention.run_root = run_dir;
	desk.contention.proc_root = proc_root;
	desk.contention.run_root_is_the_machines = 0;
	err[0] = '\0';
	state.observed = ncfg_observed_read(machine, strlen(machine), err, sizeof(err));
	state.desired = document_of(
	    "\"devices\":[{\"name\":\"wlan0\",\"kind\":{\"kind\":\"physical\"}}],"
	    "\"interfaces\":[{\"name\":\"wlan0\"}]");
	if (!state.observed || !state.desired) {
		detail("the contended fixture did not build", err);
		check(0, "a contended machine reads");
	} else {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_PLAN;
		check(ask(&request, &out, err, sizeof(err)), "a plan over a contended radio is "
		    "answered rather than refused");
		check(strstr(ncfg_buf_text(&out), "NetworkManager") != NULL,
		    "  and it names the daemon that also manages the interface");
		check(strstr(ncfg_buf_text(&out), "\"interface\":\"wlan0\"") != NULL,
		    "  against the interface it is about, so a client can filter by the one it "
		    "is showing");
		if (failures) {
			detail("what was written", ncfg_buf_text(&out));
		}
		ncfg_buf_free(&out);
	}
	ncfg_observed_free(state.observed);
	ncfg_document_free(state.desired);
	desk.contention.run_root = NULL;

	/* And what it answers with no configuration at all, which is the reason
	 * the configuration did not compile rather than a plan for the last one
	 * that did. */
	state.observed = NULL;
	state.desired = NULL;
	state.diagnostics = NULL;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_PLAN;
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "no configuration") != NULL,
	    "a daemon with no compiled configuration says so rather than planning against "
	    "nothing");
	ncfg_buf_free(&out);

	state.observed = kept_observed;
	state.desired = kept_desired;
	state.diagnostics = kept_diagnostics;
}

/*
 * The two lists whose producers were already here.
 *
 * `ncfg_secret_list` and `ncfg_profile_list` are `secrets.h`'s and
 * `config.h`'s, tested where they live; what was missing was the envelope, so
 * what is checked here is the envelope -- member for member, in the spelling
 * `doc/schema/socket.json` uses, because a decode would accept a member in the
 * wrong order or an omitted default and the point is that a client built
 * against the Rust reads this.
 *
 * **The two omissions are the subject.** `used_by` is absent rather than empty
 * for a credential nothing refers to, and `chosen` is absent where no profile
 * is selected: in both cases an empty value would be a claim -- "nothing wants
 * this" and "a profile called nothing" -- where the truth is "there is nothing
 * to say".
 */
static void the_two_lists_are_the_envelope_the_witness_spells(void)
{
	ncfg_observed_t     *kept_observed = state.observed;
	ncfg_document_t     *kept_desired = state.desired;
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];

	/* Two stored credentials, one of which nothing refers to, and one
	 * referenced name with no file -- `secrets.h` says the interesting faults
	 * are those two ways round. */
	err[0] = '\0';
	if (!ncfg_secret_store_put(config_dir, "cafe", "hunter2", 1, NULL, err, sizeof(err)) ||
	    !ncfg_secret_store_put(config_dir, "old-vpn", "hunter2", 1, NULL, err, sizeof(err))) {
		detail("the store fixture did not write", err);
		check(0, "a credential store to list");
		return;
	}
	state.desired = document_of("\"devices\":[],\"interfaces\":[],\"networks\":["
	    "{\"id\":\"Cafe\",\"security\":{\"type\":\"psk\","
	    "\"passphrase\":{\"provider\":\"file\",\"name\":\"cafe\"}}},"
	    "{\"id\":\"Campus\",\"security\":{\"type\":\"psk\","
	    "\"passphrase\":{\"provider\":\"file\",\"name\":\"campus\"}}}]");
	if (!state.desired) {
		check(0, "a document naming two networks");
		state.desired = kept_desired;
		return;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_SECRET_LIST;
	check(ask(&request, &out, err, sizeof(err)), "`secret list` is answered");
	check(strcmp(ncfg_buf_text(&out),
	    "{\"response\":\"secrets\",\"secrets\":["
	    "{\"name\":\"cafe\",\"stored\":true,\"used_by\":[\"network Cafe\"]},"
	    "{\"name\":\"campus\",\"stored\":false,\"used_by\":[\"network Campus\"]},"
	    "{\"name\":\"old-vpn\",\"stored\":true}]}") == 0,
	    "  in the witness' spelling, with `used_by` absent where nothing refers to it");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);
	ncfg_document_free(state.desired);
	state.desired = NULL;

	/* And the profiles: one shipped, one the operator's, and the one in force
	 * taken from the compiled document rather than from the directory. */
	(void)snprintf(path, sizeof(path), "%s/profile", factory_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/profile/offline", factory_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/profile/offline/10-offline.conf", factory_dir);
	(void)testdir_write(path, "global { }\n", strlen("global { }\n"));
	(void)snprintf(path, sizeof(path), "%s/profile", config_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/profile/office", config_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/profile/office/10-office.conf", config_dir);
	(void)testdir_write(path, "global { }\n", strlen("global { }\n"));

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_PROFILE_LIST;
	check(ask(&request, &out, err, sizeof(err)),
	    "`profile list` is answered with no profile chosen");
	check(strstr(ncfg_buf_text(&out), "\"chosen\"") == NULL,
	    "  and `chosen` is absent rather than empty, which is what none means");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);

	state.desired = document_of("\"devices\":[],\"interfaces\":[],\"networks\":[]");
	if (state.desired) {
		free(state.desired->globals.profile);
		state.desired->globals.profile = duplicate_text("office");
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_PROFILE_LIST;
	check(ask(&request, &out, err, sizeof(err)), "and answered with one chosen");
	/*
	 * The members and their spelling are the witness'; the *order of the
	 * array* is `ncfg_profile_list`'s, which puts the operator's first so
	 * that a name in both layers reads as theirs. The witness line lists them
	 * the other way round, and that is its fixture rather than a promise --
	 * pinning a sample's array order here would make this red the first time
	 * somebody added a profile to it.
	 */
	check(strcmp(ncfg_buf_text(&out),
	    "{\"response\":\"profiles\",\"profiles\":["
	    "{\"name\":\"office\",\"shipped\":false},"
	    "{\"name\":\"offline\",\"shipped\":true}],\"chosen\":\"office\"}") == 0,
	    "  in the witness' spelling, with the profile the document names");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);
	ncfg_document_free(state.desired);

	state.observed = kept_observed;
	state.desired = kept_desired;
}

/*
 * The configuration files a client may edit, and the hooks it may read.
 *
 * **The two listings answer opposite questions and their rules are opposite.**
 * A configuration file that cannot be read is left out, because the listing
 * *is* the file and a client writing an empty text back would truncate one it
 * was never shown. A hook that cannot be read is listed with `readable: false`,
 * because there the listing is the document's *claim* about a file -- and a
 * client that never saw the row would write the interface back without the
 * hook, which is to say delete it because netcfgd could not open it.
 */
static void the_file_listings_answer_opposite_questions(void)
{
	ncfg_document_t     *kept_desired = state.desired;
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];
	char                 hook[640];

	/* The base file and one drop-in, which is the pair the witness shows. */
	(void)snprintf(path, sizeof(path), "%s/netcfgd.conf", config_dir);
	(void)testdir_write(path, "global { }\n", strlen("global { }\n"));
	(void)snprintf(path, sizeof(path), "%s/conf.d/wifi-home.conf", config_dir);
	(void)testdir_write(path, "network \"home\" { }\n", strlen("network \"home\" { }\n"));

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_LIST;
	check(ask(&request, &out, err, sizeof(err)), "`config list` is answered");
	/* The drop-in below is an open network with no `wifi { open = true }`,
	 * which the compiler refuses -- deliberate, because a listing describes
	 * files rather than a compile, and it is removed at the end of this case
	 * so that the next one can reload the same directory. */
	check(strcmp(ncfg_buf_text(&out),
	    "{\"response\":\"configs\",\"configs\":["
	    "{\"file\":\"netcfgd.conf\",\"removable\":false,\"text\":\"global { }\\n\"},"
	    "{\"name\":\"wifi-home\",\"file\":\"conf.d/wifi-home.conf\",\"removable\":true,"
	    "\"text\":\"network \\\"home\\\" { }\\n\"}]}") == 0,
	    "  in the witness' spelling, the base file first and with no name to delete it by");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/conf.d/wifi-home.conf", config_dir);
	(void)unlink(path);

	/* Two hooks: one whose script is on disk and one whose is not. */
	(void)snprintf(hook, sizeof(hook), "%s/hooks", run_dir);
	make_dir(hook);
	(void)snprintf(hook, sizeof(hook), "%s/hooks/eth0.post_up.0", run_dir);
	(void)testdir_write(hook, "#!/bin/sh\nlogger up\n", strlen("#!/bin/sh\nlogger up\n"));
	{
		char body[2048];

		(void)snprintf(body, sizeof(body),
		    "\"devices\":[],\"interfaces\":["
		    "{\"name\":\"eth0\",\"hooks\":[{\"phase\":\"post_up\",\"path\":\"%s\","
		    "\"sha256\":\"%064d\"}]},"
		    "{\"name\":\"eth1\",\"hooks\":[{\"phase\":\"drift\","
		    "\"path\":\"%s/hooks/eth1.drift.1\",\"sha256\":\"%064d\"}]}]",
		    hook, 0, run_dir, 0);
		state.desired = document_of(body);
	}
	if (!state.desired) {
		check(0, "a document naming two hooks");
		state.desired = kept_desired;
		return;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_HOOK_LIST;
	check(ask(&request, &out, err, sizeof(err)), "`hook list` is answered");
	check(strstr(ncfg_buf_text(&out), "\"text\":\"#!/bin/sh\\nlogger up\\n\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "\"readable\":true") != NULL,
	    "  with the same bytes the runner would execute");
	check(strstr(ncfg_buf_text(&out), "\"phase\":\"drift\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "\"readable\":false") != NULL,
	    "  and a hook whose script is missing is listed as itself rather than dropped");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);
	ncfg_document_free(state.desired);

	/* And a daemon with no compiled configuration declares no hooks, which is
	 * an empty list rather than a refusal: nothing is wrong with the machine.
	 */
	state.desired = NULL;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_HOOK_LIST;
	check(ask(&request, &out, err, sizeof(err)) &&
	        strcmp(ncfg_buf_text(&out), "{\"response\":\"hooks\",\"hooks\":[]}") == 0,
	    "a daemon with no configuration declares no hooks, which is an empty list");
	ncfg_buf_free(&out);

	state.desired = kept_desired;
}

/*
 * Why something is the way it is, over the socket, naming the file.
 *
 * **The positions come out of the run directory, and the reload is what put
 * them there.** So this drives a real reload first: that is the path a daemon
 * takes, and a test that wrote `provenance.json` itself would prove a file
 * format rather than the thing that keeps it current.
 *
 * The daemon's `explain` and `ncfg explain` therefore name the same line by
 * construction rather than by agreement -- both read what the last successful
 * compile wrote.
 */
static void an_explanation_names_the_file_the_reload_recorded(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];

	(void)snprintf(path, sizeof(path), "%s/conf.d/50-explain.conf", config_dir);
	(void)testdir_write(path, "interface eth-explain {\n\tconfig = \"192.0.2.10/24\"\n}\n",
	    strlen("interface eth-explain {\n\tconfig = \"192.0.2.10/24\"\n}\n"));
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_RELOAD;
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "a reload over a directory that compiles is the thing that records the positions");
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/provenance.json", run_dir);
	check(testdir_exists(path), "  and it wrote them under the run directory");

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_EXPLAIN;
	request.u.explain.kind = NCFG_PROTO_SUBJECT_INTERFACE;
	request.u.explain.name = ncfg_proto_str("eth-explain");
	check(ask(&request, &out, err, sizeof(err)), "`explain` is answered");
	check(strstr(ncfg_buf_text(&out), "\"response\":\"explanation\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "\"subject\":\"interface eth-explain\"") != NULL,
	    "  about the subject that was asked about");
	check(strstr(ncfg_buf_text(&out), "\"source\":\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "50-explain.conf:1:1") != NULL,
	    "  naming the file and line the reload recorded, which is the whole of the verb");
	/* And the notice is gone by itself: it appears only where nothing could be
	 * located, so its absence is the positive half of the check above. */
	check(strstr(ncfg_buf_text(&out), "table of file positions") == NULL,
	    "  so the caveat about having no positions does not appear");
	/*
	 * And the other half of that member: a fact that came from nowhere
	 * nameable carries no `source` at all. Every explanation has some --
	 * `observed` and `next` are derived -- so an encoder writing `""` would
	 * be naming a file called nothing in most of its output.
	 *
	 * **Before the buffer is freed**, which is not a detail: written after it
	 * this read the empty string every time and passed whatever the encoder
	 * did.
	 */
	check(strstr(ncfg_buf_text(&out), "\"source\":\"\"") == NULL,
	    "  and a fact that came from nowhere nameable carries no source at all");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);

	/* Cleaned up by name, because the next case compiles this directory too. */
	(void)snprintf(path, sizeof(path), "%s/conf.d/50-explain.conf", config_dir);
	(void)unlink(path);
}

/*
 * What the wire says when the bound bit.
 *
 * Driven at the encoder with a hand-built explanation, because what is being
 * checked is the encoder's own rule rather than the bound: `explain_test.c`
 * already proves `ncfg_explain` stops at `NCFG_EXPLAIN_FACTS_MAX` and counts
 * past it, and reproducing its six-hundred-address fixture here would test
 * that again on the way to testing this.
 *
 * The rule is the C's own. The Rust has no bound, so its `Explanation` carries
 * a subject and facts and nothing else -- adding a member would be a response
 * a client built against it refuses to decode, and saying nothing would be an
 * answer silently missing most of itself.
 */
static void a_truncated_explanation_says_so_in_a_fact(void)
{
	ncfg_explain_fact_t one;
	ncfg_explanation_t  explanation;
	ncfg_buf_t          out;
	char                err[NCFG_ERROR_MAX];

	memset(&one, 0, sizeof(one));
	one.topic = (char *)(uintptr_t) "desired";
	one.detail = (char *)(uintptr_t) "static 192.0.2.1/24";
	memset(&explanation, 0, sizeof(explanation));
	explanation.subject = (char *)(uintptr_t) "interface eth0";
	explanation.facts = &one;
	explanation.count = 1u;
	explanation.total = 5u;

	ncfg_buf_init(&out, 0);
	err[0] = '\0';
	check(ncfg_daemon_explanation_encode(&explanation, &out, err, sizeof(err)),
	    "an explanation that hit the bound is still an answer");
	check(strcmp(ncfg_buf_text(&out),
	    "{\"response\":\"explanation\",\"subject\":\"interface eth0\",\"facts\":["
	    "{\"topic\":\"desired\",\"detail\":\"static 192.0.2.1/24\"},"
	    "{\"topic\":\"explanation\",\"detail\":\"4 more fact(s) were found and are not "
	    "in this answer\"}]}") == 0,
	    "  and the last fact is the one that says how many are missing");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);

	/* And an explanation that fitted says nothing of the sort, or every answer
	 * would end with a caveat about a bound it never met. */
	explanation.total = 1u;
	ncfg_buf_init(&out, 0);
	(void)ncfg_daemon_explanation_encode(&explanation, &out, err, sizeof(err));
	check(strstr(ncfg_buf_text(&out), "not in this answer") == NULL,
	    "and one that fitted carries no such fact");
	ncfg_buf_free(&out);
}

/*
 * The probe scripts and the modems, and what each one leaves out.
 *
 * **The probe listing's rule is the runner's**: a name in the operator's
 * directory hides the shipped one of that name, because that is which script
 * executes. A listing showing both would offer an editor for a file that never
 * runs.
 *
 * **The modem listing's rule is that four members are absences.** A modem with
 * no `apn`, no pending cycle and no card reported is the ordinary state of
 * every modem on the machine, and writing `false` and `[]` and `""` for it
 * would make the ordinary case look like an answer about something.
 */
static void the_probe_and_modem_listings_leave_out_what_is_not_there(void)
{
	ncfg_document_t     *kept_desired = state.desired;
	const ncfg_sims_t   *kept_sims = desk.sims;
	ncfg_sims_t         *sims;
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];

	/* The same name in both layers, and one only the package ships. */
	(void)snprintf(path, sizeof(path), "%s/probe", config_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/probe/default", config_dir);
	(void)testdir_write(path, "#!/bin/sh\nexit 0\n", strlen("#!/bin/sh\nexit 0\n"));
	(void)snprintf(path, sizeof(path), "%s/probe", factory_dir);
	make_dir(path);
	(void)snprintf(path, sizeof(path), "%s/probe/default", factory_dir);
	(void)testdir_write(path, "#!/bin/sh\nexit 9\n", strlen("#!/bin/sh\nexit 9\n"));
	(void)snprintf(path, sizeof(path), "%s/probe/shipped", factory_dir);
	(void)testdir_write(path, "#!/bin/sh\nexit 1\n", strlen("#!/bin/sh\nexit 1\n"));

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_PROBE_LIST;
	check(ask(&request, &out, err, sizeof(err)), "`probe list` is answered");
	check(strstr(ncfg_buf_text(&out), "\"name\":\"default\",\"directory\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "exit 0") != NULL &&
	        strstr(ncfg_buf_text(&out), "exit 9") == NULL,
	    "  and the operator's copy of a name is the one listed, which is the one that "
	    "runs");
	check(strstr(ncfg_buf_text(&out), "\"name\":\"shipped\"") != NULL &&
	        strstr(ncfg_buf_text(&out), "\"editable\":false") != NULL,
	    "  while a shipped script with no local copy is listed and marked unwritable");
	if (failures) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);

	/* A modem the document names, with nothing having happened to it yet. */
	sims = ncfg_sims_new(err, sizeof(err));
	state.desired = document_of("\"devices\":[{\"name\":\"wwan0\","
	    "\"kind\":{\"kind\":\"physical\"},\"modem\":{\"sim\":[\"esim\",\"socket\"]}}],"
	    "\"interfaces\":[]");
	desk.sims = sims;
	if (!sims || !state.desired) {
		check(0, "a modem fixture");
	} else {
		memset(&request, 0, sizeof(request));
		request.kind = NCFG_PROTO_REQ_MODEM_LIST;
		check(ask(&request, &out, err, sizeof(err)), "`modem list` is answered");
		check(strcmp(ncfg_buf_text(&out),
		    "{\"response\":\"modems\",\"modems\":[{\"device\":\"wwan0\","
		    "\"sim\":[\"esim\",\"socket\"],\"selected\":\"esim\"}]}") == 0,
		    "  with no apn, no cycle and no card, because none of the three happened");
		if (failures) {
			detail("what was written", ncfg_buf_text(&out));
		}
		ncfg_buf_free(&out);
	}

	/* And a desk with no selection refuses by name rather than answering from
	 * the document, which would describe a machine on its first SIM whatever
	 * had happened since. */
	desk.sims = NULL;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_MODEM_LIST;
	check(!ask(&request, &out, err, sizeof(err)) &&
	        strstr(err, "which source each modem is on") != NULL,
	    "a daemon with no SIM selection says so rather than answering from the document");
	ncfg_buf_free(&out);

	ncfg_sims_free(sims);
	ncfg_document_free(state.desired);
	state.desired = kept_desired;
	desk.sims = kept_sims;
}

/*
 * Writing a link-detection script, which is the most dangerous file netcfgd
 * writes.
 *
 * **The privilege half is not here and is not missing.**
 * `ncfg_authz_check_content` refuses this request from anyone but local root
 * before the dispatcher sees it, and `authorize_test.c` is where that is
 * driven. What this case is about is what the write itself refuses: a name
 * that would choose the directory, a script that would say the link is up for
 * ever, and an overwrite nobody asked for.
 *
 * The refusal that used to stand here said the writer that renders a `probe`
 * block was not ported. Two things were wrong with it: this request writes a
 * *script* and no block at all, and `render_link.c` renders one anyway
 * (doc/journal.md 10.246).
 */
static void a_probe_script_is_written_and_guarded(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[700];
	char                *back;
	size_t               length = 0;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_PROBE_PUT;
	request.u.put.name = ncfg_proto_str("office");
	request.u.put.text = ncfg_proto_str("#!/bin/sh\nping -c1 10.0.0.1\n");
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "`probe put` writes the script and answers `ok`");
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/probe/office", config_dir);
	back = testdir_read(path, &length);
	check(back && strstr(back, "ping -c1 10.0.0.1") != NULL,
	    "  with the bytes that were sent");
	free(back);
	check((testdir_mode(path) & 0111) == 0111,
	    "  and executable, because the runner runs it rather than reads it");

	/* The same name again, which is the operator's own script by now. */
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "already exists") != NULL,
	    "and a second write of one name is refused rather than silently replacing it");
	ncfg_buf_free(&out);
	request.u.put.replace = 1;
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "  unless replacing is what was asked for");
	ncfg_buf_free(&out);
	request.u.put.replace = 0;

	/*
	 * An empty script is not a probe that does nothing: it exits zero, and
	 * zero is what netcfgd reads as the link being up. So it is refused, and
	 * the refusal says that rather than "empty".
	 */
	request.u.put.name = ncfg_proto_str("silent");
	request.u.put.text = ncfg_proto_str("  \n\t\n");
	check(!ask(&request, &out, err, sizeof(err)) &&
	        strstr(err, "the link being up, for ever") != NULL,
	    "a script with nothing in it is refused, and the refusal says what it would mean");
	ncfg_buf_free(&out);

	/* And the name, which is the one guard that belongs to the writer: a
	 * separator would let a caller pick the directory instead of netcfgd. */
	request.u.put.name = ncfg_proto_str("../../etc/cron.d/x");
	request.u.put.text = ncfg_proto_str("#!/bin/sh\nexit 0\n");
	check(!ask(&request, &out, err, sizeof(err)), "a name that would choose the directory "
	    "is refused");
	(void)snprintf(path, sizeof(path), "%s/probe/../../etc/cron.d/x", config_dir);
	check(!testdir_exists(path), "  and nothing was written under it");
	ncfg_buf_free(&out);
}

static void a_dispatcher_with_nothing_behind_it_refuses(void)
{
	ncfg_proto_request_t request;
	ncfg_peer_t          peer;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];

	memset(&request, 0, sizeof(request));
	memset(&peer, 0, sizeof(peer));
	request.kind = NCFG_PROTO_REQ_RELOAD;
	ncfg_buf_init(&out, NCFG_PROTO_MAX_LINE);
	err[0] = '\0';
	check(!ncfg_main_answer(NULL, &request, &peer, NCFG_ARRIVED_LOCAL, &out, err, sizeof(err)),
	    "a dispatcher with no state refuses rather than reading through a null");
	check(err[0] != '\0', "and says so");
	ncfg_buf_free(&out);
}

/* ------------------------------------------------------------------------ *
 * Writing a `network` block for a client that may not
 * ------------------------------------------------------------------------ */

/*
 * 0117's path, which was refused with a sentence that had stopped being true.
 *
 * The daemon's arm said "the profile writer is a seam with no implementation
 * in the C port" long after `wifi_profile.h` had landed -- so a client with no
 * permission to write the file itself, which is what that path exists for, was
 * being told netcfgd could not do something it could.
 */
static void a_network_block_is_written_for_a_client_that_may_not(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[640];
	char                *written;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_ADD;
	/* Hex, as an SSID is everywhere in this model: 0..32 arbitrary octets and
	 * never guaranteed text. `63616665` is `cafe`, which is also what the
	 * block gets named when the request sends no `id`. */
	request.u.wifi_add.ssid.bytes = "63616665";
	request.u.wifi_add.ssid.length = 8u;
	request.u.wifi_add.passphrase.bytes = "a-passphrase-of-some-length";
	request.u.wifi_add.passphrase.length = 27u;
	err[0] = '\0';
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "a `wifi add` over the socket is answered rather than refused");
	detail("it said", err);
	ncfg_buf_free(&out);

	/*
	 * **Written where the document is read from**, which is the whole of what
	 * the client could not do for itself. Checked on disk rather than by the
	 * reply, because an `ok` for a file nobody wrote is exactly the shape this
	 * path must not have.
	 */
	/* `wifi-<id>`, which is `ncfg_wifi_profile_drop_in`'s naming -- and the
	 * loader's own `conf.d`, so a fixture cannot look where nothing was
	 * written. */
	(void)snprintf(path, sizeof(path), "%s/conf.d/wifi-cafe.conf", config_dir);
	written = testdir_read(path, NULL);
	check(written != NULL, "  and the `network` block is on disk where the document reads");
	/* And the credential is not in it: the block carries an `@secret:`
	 * reference and the passphrase went to the store, which is what keeps a
	 * document free of secret material whichever caller asked. */
	check(written && strstr(written, "a-passphrase-of-some-length") == NULL,
	    "  carrying no passphrase, only a reference to one");
	free(written);
}

static void a_network_block_is_taken_away_again(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	char                 path[640];

	/* The document has to hold it before it can be forgotten, which is a
	 * reload away: the arm refuses a network the document does not have. */
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_RELOAD;
	err[0] = '\0';
	(void)ask(&request, &out, err, sizeof(err));
	ncfg_buf_free(&out);

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_FORGET;
	request.u.id.bytes = "cafe";
	request.u.id.length = 4u;
	err[0] = '\0';
	check(ask(&request, &out, err, sizeof(err)) && is_ok(&out),
	    "a `wifi forget` over the socket is answered rather than refused");
	detail("it said", err);
	ncfg_buf_free(&out);
	/* `wifi-<id>`, which is `ncfg_wifi_profile_drop_in`'s naming -- and the
	 * loader's own `conf.d`, so a fixture cannot look where nothing was
	 * written. */
	(void)snprintf(path, sizeof(path), "%s/conf.d/wifi-cafe.conf", config_dir);
	check(!testdir_exists(path), "  and the block is gone from where the document reads");
}

static void writing_is_refused_where_this_daemon_was_told_nowhere(void)
{
	ncfg_proto_request_t request;
	ncfg_buf_t           out;
	char                 err[NCFG_ERROR_MAX];
	const char          *kept = desk.config_dir;

	/*
	 * **No default, which is `ncfg_wifi_where_t`'s rule one field along.** A
	 * daemon pointed at a scratch tree must not fall back to the machine's own
	 * configuration directory, so being told nowhere is a refusal by name
	 * rather than a write somewhere nobody asked for.
	 */
	desk.config_dir = NULL;
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_WIFI_ADD;
	request.u.wifi_add.ssid.bytes = "63616665";
	request.u.wifi_add.ssid.length = 8u;
	err[0] = '\0';
	check(!ask(&request, &out, err, sizeof(err)) &&
	    strstr(err, "where configuration is written") != NULL,
	    "a daemon told nowhere to write refuses by name rather than choosing");
	ncfg_buf_free(&out);
	desk.config_dir = kept;
}

/*
 * The journal response, byte for byte against the witness.
 *
 * `doc/schema/socket.json` line 52 is what a client built against the Rust
 * reads, and this is that line: the journal's records flattened into the
 * envelope rather than put under a key, the reason carried beside the outcome,
 * and `error` absent rather than null on an action that stood.
 */
static void a_journal_is_the_witness_shape(void)
{
	static const char *const witness =
	    "{\"response\":\"journal\",\"records\":[{\"id\":1,\"op\":\"addr.add\","
	    "\"interface\":\"eth0\",\"reason\":{\"interface\":\"eth0\","
	    "\"field\":\"addressing[0]\",\"desired\":\"192.0.2.1/24\","
	    "\"observed\":\"<absent>\"},\"outcome\":\"done\"}]}";
	ncfg_journal_t journal;
	ncfg_record_t  record;
	ncfg_buf_t     out;
	char           err[NCFG_ERROR_MAX];

	ncfg_journal_init(&journal);
	memset(&record, 0, sizeof(record));
	record.id = 1u;
	record.op = "addr.add";
	record.interface = "eth0";
	record.reason.interface = "eth0";
	record.reason.field = "addressing[0]";
	record.reason.desired = "192.0.2.1/24";
	record.reason.observed = "<absent>";
	record.outcome = NCFG_OUTCOME_DONE;
	ncfg_journal_push(&journal, &record);

	ncfg_buf_init(&out, 0);
	err[0] = '\0';
	check(ncfg_daemon_journal_encode(&journal, &out, err, sizeof(err)),
	    "a journal is answered with");
	detail("if not", err);
	check(strcmp(ncfg_buf_text(&out), witness) == 0,
	    "  and it is the witness' spelling, the records flattened into the envelope");
	if (strcmp(ncfg_buf_text(&out), witness) != 0) {
		detail("what was written", ncfg_buf_text(&out));
	}
	ncfg_buf_free(&out);

	/*
	 * And the one journal that is not sent. A client cannot tell a journal
	 * with one record from a journal that ran out of memory after one, and
	 * the difference is whether the actions it does not mention ran.
	 */
	journal.failed = 1;
	ncfg_buf_init(&out, 0);
	err[0] = '\0';
	check(!ncfg_daemon_journal_encode(&journal, &out, err, sizeof(err)) &&
	        strstr(err, "ran out of memory") != NULL,
	    "  and a journal that ran out of memory is refused rather than sent short");
	ncfg_buf_free(&out);
	ncfg_journal_free(&journal);
}

/*
 * The three that change the machine need a loop, and say so by name.
 *
 * This desk has none -- `loop_internal.h` gives it no default for the reason
 * `testdir.h` gives about paths, one step further out: the loop is what
 * carries the way to the machine, and a desk that invented one would be this
 * test reconfiguring the workstation it is running on. So what is checked here
 * is the refusal, and that it is about the missing loop rather than about the
 * request being unknown.
 */
static void the_three_that_change_the_machine_need_a_loop(void)
{
	static const ncfg_proto_request_kind_t kinds[] = { NCFG_PROTO_REQ_APPLY,
		NCFG_PROTO_REQ_CONFIRM, NCFG_PROTO_REQ_REVERT };
	size_t at;

	for (at = 0; at < sizeof(kinds) / sizeof(kinds[0]); at++) {
		ncfg_proto_request_t request;
		ncfg_buf_t           out;
		char                 err[NCFG_ERROR_MAX];

		memset(&request, 0, sizeof(request));
		request.kind = kinds[at];
		check(!ask(&request, &out, err, sizeof(err)),
		    "a desk with no loop changes nothing");
		check(strstr(err, "no way to change the machine") != NULL,
		    "  and the refusal is about the missing loop");
		detail("what it says", err);
		ncfg_buf_free(&out);
	}
}

/*
 * **An apply from off this machine carries its window on the remote socket too**
 * (project.md 10.1146). fuzznet's `ask` refused one without a window before the
 * dispatcher (0312); the socket the estate's agent reaches, by the same
 * dispatcher, let it through, so the rule held on one path to `apply` and not on
 * its pair. With no loop here, an apply that reaches the dispatcher is refused
 * for that, which tells reaching it from being stopped before.
 */
static void an_apply_from_off_this_machine_needs_its_window(void)
{
	static const struct {
		const char *request;
		const char *says;
	} cases[] = {
		{ "{\"request\":\"apply\"}", "needs a confirm window" },
		{ "{\"request\":\"apply\",\"confirm\":0}", "needs a confirm window" },
		{ "{\"request\":\"apply\",\"confirm\":60,\"no_rollback\":\"x\"}", "has to be 0" },
		{ "{\"request\":\"apply\",\"confirm\":60}", "no way to change the machine" },
		{ "{\"request\":\"apply\",\"confirm\":0,\"no_rollback\":\"flashed\"}",
		    "no way to change the machine" },
	};
	ncfg_document_t *was = state.desired;
	ncfg_document_t *open = document_of("\"devices\":[],\"interfaces\":[],\"networks\":[]");
	ncfg_peer_t      agent;
	size_t           at;

	if (!open) {
		check(0, "a document opening the remote socket could be made");
		return;
	}
	open->globals.remote.root = 1;
	state.desired = open;
	memset(&agent, 0, sizeof(agent));
	agent.uid = 4242;
	for (at = 0; at < sizeof(cases) / sizeof(cases[0]); at++) {
		ncfg_proto_message_t message;
		ncfg_buf_t           out;
		char                 err[NCFG_ERROR_MAX];

		memset(&message, 0, sizeof(message));
		err[0] = '\0';
		if (!ncfg_proto_request_read(cases[at].request, strlen(cases[at].request), &message, err,
		        sizeof(err))) {
			check(0, "the apply fixture reads");
			detail("why", err);
			continue;
		}
		ncfg_buf_init(&out, NCFG_PROTO_MAX_LINE);
		err[0] = '\0';
		check(!ncfg_main_answer_again_permitted(&desk, &message.u.request, &agent,
		          NCFG_ARRIVED_REMOTE, &out, err, sizeof(err)) &&
		        strstr(err, cases[at].says) != NULL,
		    at < 3u ? "a remote socket's apply with no real window is refused"
		            : "  and one with a window, or a reason, reaches the dispatcher");
		detail(cases[at].request, err);
		ncfg_buf_free(&out);
		ncfg_proto_message_free(&message);
	}
	state.desired = was;
	ncfg_document_free(open);
}

/* Wi-Fi on and off (10.1196), over a file in the switch's place. */
static void wifi_is_switched_by_who_asks(void)
{
	ncfg_observed_t        seen;
	ncfg_observed_link_t   link;
	ncfg_observed_rfkill_t radio;
	ncfg_connectivity_t    way;
	ncfg_primary_t         primary;
	ncfg_observed_t       *held = state.observed;
	ncfg_proto_request_t   request;
	ncfg_peer_t            peer;
	ncfg_buf_t             out;
	char                   path[640];
	char                   err[NCFG_ERROR_MAX] = "";

	memset(&seen, 0, sizeof(seen));
	memset(&link, 0, sizeof(link));
	memset(&radio, 0, sizeof(radio));
	memset(&way, 0, sizeof(way));
	memset(&primary, 0, sizeof(primary));
	memset(&peer, 0, sizeof(peer));
	memset(&request, 0, sizeof(request));
	link.name = primary.interface = (char *)(uintptr_t)"wlan0";
	link.rfkill = &radio;
	primary.wireless = 1;
	way.primary = &primary;
	seen.links = &link;
	seen.link_count = 1;
	seen.connectivity = &way;
	state.observed = &seen;
	request.kind = NCFG_PROTO_REQ_WIFI_SWITCH;
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "was not told where the switch"),
	    "a desk with no switch flips nothing, and says so");
	ncfg_buf_free(&out);
	(void)snprintf(path, sizeof(path), "%s/rfkill", base);
	(void)testdir_write(path, "", 0u);
	desk.rfkill_device = path;
	ncfg_buf_init(&out, NCFG_PROTO_MAX_LINE);
	check(!ncfg_main_answer(&desk, &request, &peer, NCFG_ARRIVED_REMOTE, &out, err, sizeof(err)) &&
	        strstr(err, "do it on the machine itself"),
	    "Wi-Fi is not turned off from elsewhere on a machine reached by it");
	primary.wireless = 0;
	check(ncfg_main_answer(&desk, &request, &peer, NCFG_ARRIVED_REMOTE, &out, err, sizeof(err)),
	    "  and is on one with a cable");
	ncfg_buf_free(&out);
	primary.wireless = 1;
	check(ask(&request, &out, err, sizeof(err)), "it is turned off by who is there");
	ncfg_buf_free(&out);
	request.u.wifi_on = 1;
	check(ask(&request, &out, err, sizeof(err)), "  and on again");
	ncfg_buf_free(&out);
	radio.hard = 1;
	check(!ask(&request, &out, err, sizeof(err)) && strstr(err, "a switch or key on the machine itself"),
	    "  but not past a switch on the machine, which is said");
	ncfg_buf_free(&out);
	desk.rfkill_device = NULL;
	state.observed = held;
}

int main(void)
{
	const char *made;
	char        err[NCFG_ERROR_MAX];

	ncfg_log_accept(NCFG_LOG_CRITICAL);

	made = testdir_make("answer");
	(void)snprintf(base, sizeof(base), "%s", made);
	(void)snprintf(config_dir, sizeof(config_dir), "%s/etc", base);
	(void)snprintf(factory_dir, sizeof(factory_dir), "%s/factory", base);
	(void)snprintf(run_dir, sizeof(run_dir), "%s/run", base);
	make_dir(config_dir);
	make_dir(factory_dir);
	make_dir(run_dir);
	{
		char conf_d[640];

		(void)snprintf(conf_d, sizeof(conf_d), "%s/conf.d", config_dir);
		make_dir(conf_d);
	}
	printf("== answer_test in %s\n", base);

	err[0] = '\0';
	if (!ncfg_daemon_state_init(&state, factory_dir, config_dir, run_dir, err, sizeof(err))) {
		printf("could not hold a daemon state: %s\n", err);
		testdir_remove(made);
		return 1;
	}
	memset(&desk, 0, sizeof(desk));
	desk.state = &state;
	/* Three directories that do not exist, on purpose: a wifi request must
	 * reach a refusal about a control socket rather than the machine's own
	 * supplicant, and none of these has a default for exactly that reason. */
	desk.where.ctrl_dir = base;
	desk.where.class_net = base;
	desk.where.run_dir = run_dir;
	desk.secrets_dir = config_dir;
	desk.certs_dir = run_dir;
	desk.config_dir = config_dir;
	desk.factory_dir = factory_dir;
	wifi_is_switched_by_who_asks();

	every_request_is_answered_or_refused_by_name();
	a_refusal_names_the_request_it_refused();
	a_kind_the_table_answers_has_an_arm();
	a_drop_in_is_written_and_taken_away();
	a_write_is_answered_with_the_machine_observed_after_it();
	a_write_takes_the_machine_off_its_profile();
	a_secret_is_stored_and_removed();
	a_network_block_is_written_for_a_client_that_may_not();
	a_network_block_is_taken_away_again();
	writing_is_refused_where_this_daemon_was_told_nowhere();
	a_field_carrying_a_nul_is_refused();
	an_absent_field_is_refused_rather_than_defaulted();
	a_credential_past_its_ceiling_names_the_ceiling();
	a_reload_answers_and_announces();
	taking_a_radio_on_is_refused_rather_than_half_done();
	the_status_and_the_document_are_the_witness_shape();
	the_served_plan_says_who_else_manages_an_interface();
	the_two_lists_are_the_envelope_the_witness_spells();
	the_file_listings_answer_opposite_questions();
	an_explanation_names_the_file_the_reload_recorded();
	a_truncated_explanation_says_so_in_a_fact();
	the_probe_and_modem_listings_leave_out_what_is_not_there();
	a_probe_script_is_written_and_guarded();
	a_dispatcher_with_nothing_behind_it_refuses();
	a_journal_is_the_witness_shape();
	the_three_that_change_the_machine_need_a_loop();
	an_apply_from_off_this_machine_needs_its_window();

	ncfg_daemon_state_free(&state);
	testdir_remove(made);

	printf("answer_test: %d check(s)\n", checks);
	if (failures == 0) {
		printf("answer_test: all checks passed\n");
	} else {
		printf("answer_test: %d check(s) failed\n", failures);
	}
	return failures == 0 ? 0 : 1;
}
