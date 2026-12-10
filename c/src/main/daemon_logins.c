/*
 * Put off the stations of somebody whose login went (project.md 10.958).
 *
 * hostapd asks a station again once an hour, and until then one that is on
 * stays on, whatever fuzznet says since. So every few seconds the daemon
 * looks at who is on its `login` access points and who may still log in, and
 * puts off whoever may not. The station joins again by a login like any
 * other, so being wrong here costs it a moment and lets in nobody.
 *
 * **Which device, for one that logged in by certificate**: `ncfg login radius
 * certified` leaves the certificate's SHA-256 beside FreeRADIUS's
 * configuration under the station's address, so a lost phone goes alone.
 *
 * What it cannot see is a changed password: fuzznet says who has a login and
 * never anything of their password. That waits for the hour.
 */
#include "main_internal.h"
#include "loop_internal.h"

#include "ncfg/hostapd.h"
#include "ncfg/log.h"
#include "ncfg/login.h"
#include "ncfg/observe.h"
#include "ncfg/supplicant.h"
#include "ncfg_fuzznet.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* How often, in seconds: how late a removal is, once this host has heard. */
#define LOGINS_EVERY 5u
/*
 * Somebody this host has never seen listed is let be this long, in seconds.
 * The host that decided may have had a new login before this one did, and
 * putting that person off would be putting them off for arriving early.
 */
#define LOGINS_UNHEARD 300

int ncfg_main_login_gone(int listed, int was_listed, ncfg_optint_t connected)
{
	return !listed && (was_listed || (connected.has && connected.value >= LOGINS_UNHEARD));
}

static int has_login(const ncfg_login_t *logins, size_t count, const char *principal)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(logins[at].principal, principal) == 0) {
			return 1;
		}
	}
	return 0;
}

static int has_print(const ncfg_login_certificate_t *prints, size_t count, const char *print)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (strcmp(prints[at].print, print) == 0) {
			return 1;
		}
	}
	return 0;
}

/* The certificate `station` last logged in by, or "" for a password. */
static void print_by(const char *run_dir, const char *device, const char *station,
    char out[NCFG_LOGIN_PRINT_TEXT])
{
	char  directory[512];
	char  path[600];
	char  line[NCFG_LOGIN_ATTRIBUTES_MAX + 2u];
	FILE *kept;
	int   row;

	out[0] = '\0';
	if (!ncfg_login_dir(run_dir, device, directory, sizeof(directory)) ||
	    !ncfg_login_admitted_path(directory, station, path, sizeof(path)) ||
	    !(kept = fopen(path, "re"))) {
		return;
	}
	for (row = 0; row < 3; row++) {
		if (!fgets(line, sizeof(line), kept)) {
			line[0] = '\0';
			break;
		}
	}
	(void)fclose(kept);
	line[strcspn(line, "\n")] = '\0';
	if (strlen(line) == NCFG_LOGIN_PRINT_TEXT - 1u) {
		memcpy(out, line, NCFG_LOGIN_PRINT_TEXT);
	}
}

/* Who may log in, asked once a round and only where somebody is on. 0 where
 * fuzznet did not say, and then nobody is put off. */
typedef struct {
	int                       asked;
	int                       known;
	ncfg_login_t             *logins;
	size_t                    login_count;
	ncfg_login_certificate_t *prints;
	size_t                    print_count;
} allowed_t;

static int ask_allowed(allowed_t *allowed)
{
	char err[NCFG_ERROR_MAX] = "";

	if (!allowed->asked) {
		allowed->asked = 1;
		allowed->known = ncfg_login_list(NULL, &allowed->logins, &allowed->login_count, err,
		                     sizeof(err)) &&
		    ncfg_login_certificate_list(NULL, &allowed->prints, &allowed->print_count, err,
		        sizeof(err));
		if (!allowed->known) {
			ncfg_log_emitf("login", NCFG_LOG_DEBUG, "who may log in was not said: %.200s", err);
		}
	}
	return allowed->known;
}

static void look_at(const ncfg_main_logins_t *logins, allowed_t *allowed, const char *run_dir,
    const char *device)
{
	char                      directory[512];
	char                      err[NCFG_ERROR_MAX] = "";
	ncfg_supplicant_client_t *client;
	ncfg_hostapd_station_t   *stations = NULL;
	size_t                    count = 0;
	size_t                    at;
	int                       unread = 0;

	if (!ncfg_hostapd_ctrl_dir(run_dir, directory, sizeof(directory), err, sizeof(err))) {
		return;
	}
	client = ncfg_supplicant_connect_within(directory, device, NCFG_SUPPLICANT_IMPATIENT_MS, err,
	    sizeof(err));
	if (!client) {
		return; /* the observation says an access point is not answering */
	}
	if (!ncfg_observe_hostapd_stations(client, device, &stations, &count, &unread)) {
		count = 0;
	}
	for (at = 0; at < count; at++) {
		const ncfg_hostapd_station_t *one = &stations[at];
		char                          principal[NCFG_LOGIN_PRINCIPAL_MAX + 1u];
		char                          print[NCFG_LOGIN_PRINT_TEXT];
		char                          command[64];
		const char                   *why = NULL;

		/* This estate's own only: any other source may admit somebody with
		 * no row here, a fuzznet chain or an outside directory. */
		if (!one->authorized || !one->user[0] ||
		    !ncfg_login_principal(one->user, principal, sizeof(principal)) ||
		    strncmp(principal, "login:", 6u) != 0) {
			continue;
		}
		if (!ask_allowed(allowed)) {
			break;
		}
		if (ncfg_main_login_gone(has_login(allowed->logins, allowed->login_count, principal),
		        has_login(logins->logins, logins->login_count, principal),
		        one->connected_seconds)) {
			why = "may no longer log in";
		} else {
			print_by(run_dir, device, one->address, print);
			if (print[0] &&
			    ncfg_main_login_gone(has_print(allowed->prints, allowed->print_count, print),
			        has_print(logins->prints, logins->print_count, print),
			        one->connected_seconds)) {
				why = "had that device's certificate taken away";
			}
		}
		if (!why) {
			continue;
		}
		(void)snprintf(command, sizeof(command), "DEAUTHENTICATE %s", one->address);
		if (ncfg_supplicant_command(client, command, err, sizeof(err))) {
			ncfg_log_emitf("login", NCFG_LOG_INFO, "%s is put off %s: %s %s", one->address,
			    device, principal, why);
		} else {
			ncfg_log_emitf("login", NCFG_LOG_WARNING, "%s, whose %s %s, could not be put off %s: "
			    "%.200s", one->address, principal, why, device, err);
		}
	}
	free(stations);
	ncfg_supplicant_client_free(client);
}

/*
 * Let `network` logins be proved by MSCHAPv2 (10.962), which is all PEAP has.
 *
 * fuzznet keeps what that takes only for somebody who may log in where it is
 * taken, so this says that here is such a place. **Only where nothing is
 * said**: an estate that set the method to something else, or to nothing,
 * decided. And only with a `login` access point to want it. A host that may not
 * set the estate's settings leaves it to one that may, and looks again.
 */
#define LOGINS_PROVING_EVERY 600u

static void let_prove(ncfg_main_logins_t *logins, uint64_t now)
{
	char err[NCFG_ERROR_MAX] = "";
	int  let;

	if (logins->proving && now - logins->proving < LOGINS_PROVING_EVERY) {
		return;
	}
	logins->proving = now ? now : 1u;
	let = ncfg_login_let_prove(NULL, err, sizeof(err));
	if (let > 0) {
		ncfg_log_emitf("login", NCFG_LOG_INFO, "logins to this estate's networks may be proved by "
		    "MSCHAPv2 (`auth/method/network`), which PEAP needs; a password set before this is "
		    "set once more for it");
	} else if (let < 0) {
		ncfg_log_emitf("login", NCFG_LOG_NOTE, "PEAP will not work until a host that may set the "
		    "estate's settings runs `fuzznet set setting estate auth/method/network mschap`: "
		    "%.160s", err);
	}
}

/*
 * Say when there is nobody to ask about a password (10.963).
 *
 * Only an authority has what it takes to check one, and an access point that is
 * none asks one, so with the one there is switched off every password here is
 * refused -- which looks to whoever is at the door like a wrong one. Said when
 * it comes to be so and when it no longer is, not each time it is looked at.
 */
#define LOGINS_COUNTED_EVERY 60u

enum { LOGINS_ASKED_OF_MANY, LOGINS_ASKED_OF_ONE, LOGINS_ASKED_OF_NONE };

static void count_authorities(ncfg_main_logins_t *logins, uint64_t now)
{
	ncfg_login_authority_t *found;
	size_t                  count;
	size_t                  counted;
	char                    err[NCFG_ERROR_MAX] = "";
	int                     state;

	if (logins->counted && now - logins->counted < LOGINS_COUNTED_EVERY) {
		return;
	}
	logins->counted = now ? now : 1u;
	if (!ncfg_login_authorities(NULL, &found, &count, &counted, err, sizeof(err))) {
		ncfg_log_emitf("login", NCFG_LOG_DEBUG, "who may check a password was not said: %.200s",
		    err);
		return;
	}
	/* This host as the only one is the ordinary single machine, and says
	 * nothing worth reading. */
	state = !ncfg_login_authority_at_hand(found, count) ? LOGINS_ASKED_OF_NONE
	    : counted == 1u && strcmp(found[0].how, "here") != 0 ? LOGINS_ASKED_OF_ONE
	    : LOGINS_ASKED_OF_MANY;
	free(found);
	if (state == logins->deserted) {
		return;
	}
	if (state == LOGINS_ASKED_OF_NONE) {
		ncfg_log_emitf("login", NCFG_LOG_WARNING, "no host that may check a password answers, so "
		    "nobody can log in to this host's access points by one; certificates still work. `ncfg "
		    "login authority list` says which there are");
	} else if (state == LOGINS_ASKED_OF_ONE) {
		ncfg_log_emitf("login", NCFG_LOG_NOTE, "one other host checks every password for this "
		    "host's access points: while it is off, nobody logs in by one. `ncfg login authority "
		    "add HOST`, on the estate's root, names another");
	} else if (logins->deserted == LOGINS_ASKED_OF_NONE) {
		ncfg_log_emitf("login", NCFG_LOG_INFO, "passwords can be checked again");
	}
	logins->deserted = state;
}

void ncfg_main_logins_look(ncfg_main_logins_t *logins, const char *run_dir,
    const ncfg_document_t *desired, uint64_t now)
{
	allowed_t allowed;
	size_t    at;

	if (!desired || !run_dir || (logins->looked && now - logins->looked < LOGINS_EVERY)) {
		return;
	}
	logins->looked = now ? now : 1u;
	memset(&allowed, 0, sizeof(allowed));
	for (at = 0; at < desired->access_point_count; at++) {
		const ncfg_access_point_t *point = &desired->access_points[at];

		if (point->device && point->security.kind == NCFG_SECURITY_LOGIN) {
			let_prove(logins, now);
			count_authorities(logins, now);
			look_at(logins, &allowed, run_dir, point->device);
		}
	}
	if (allowed.known) {
		free(logins->logins);
		free(logins->prints);
		logins->logins = allowed.logins;
		logins->login_count = allowed.login_count;
		logins->prints = allowed.prints;
		logins->print_count = allowed.print_count;
	} else {
		free(allowed.logins);
		free(allowed.prints);
	}
}
