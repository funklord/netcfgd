/*
 * connect.c -- a `managed_switch` block's switch reached: its secrets
 * resolved, a session opened, the secrets dropped again (10.1117).
 *
 * The one place a switch's credentials exist as bytes, for as long as the
 * engine takes to copy them; secrets.h's rule that nothing of them reaches a
 * message holds, as only the references are ever named.
 */
#include "ncfg/managed_switch.h"

#include "ncfg/secrets.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int resolved(const ncfg_secret_resolver_t *secrets, const ncfg_secret_ref_t *reference,
    const char *switch_name, const char *what, ncfg_secret_t **out, char *err, size_t err_size)
{
	char why[NCFG_ERROR_MAX];

	*out = NULL;
	if (!reference) {
		ncfg_error_set(err, err_size, "switch `%s` names no %s secret", switch_name, what);
		return 0;
	}
	why[0] = '\0';
	*out = ncfg_secret_resolve(secrets, reference, NULL, why, sizeof(why));
	if (!*out) {
		ncfg_error_set(err, err_size, "switch `%s`: its %s secret `%s`: %s", switch_name, what,
		    reference->name ? reference->name : "", why);
		return 0;
	}
	return 1;
}

int ncfg_msw_key(const ncfg_managed_switch_t *sw, char *out, size_t out_size)
{
	int written = snprintf(out, out_size, "%s|%lld|%s|%s", sw->address ? sw->address : "",
	    sw->port.has ? (long long)sw->port.value : 161ll, sw->snmp_version ? sw->snmp_version : "3",
	    sw->snmp_user ? sw->snmp_user : "");

	return written > 0 && (size_t)written < out_size;
}

ncfg_snmp_session_t *ncfg_msw_connect(const ncfg_managed_switch_t *sw,
    const ncfg_secret_resolver_t *secrets, char *err, size_t err_size)
{
	ncfg_msw_target_t    target;
	ncfg_secret_t       *auth = NULL;
	ncfg_secret_t       *privacy = NULL;
	ncfg_secret_t       *community = NULL;
	ncfg_snmp_session_t *session = NULL;
	char                 why[NCFG_ERROR_MAX];

	memset(&target, 0, sizeof(target));
	target.name = sw->name;
	target.address = sw->address;
	target.port = (uint16_t)(sw->port.has ? sw->port.value : 0);
	target.version = sw->snmp_version && strcmp(sw->snmp_version, "2c") == 0 ? 2 : 3;
	if (target.version == 2) {
		if (!resolved(secrets, sw->community_secret, sw->name, "community", &community, err, err_size)) {
			goto done;
		}
		target.community = (const uint8_t *)ncfg_secret_expose(community);
		target.community_length = ncfg_secret_length(community);
	} else {
		const char *auth_name = sw->snmp_auth ? sw->snmp_auth : "sha256";

		target.user = sw->snmp_user;
		/* The document's words, as lower_managed_switch.c takes them, to
		 * the engine's. */
		target.auth = strcmp(auth_name, "sha") == 0      ? NCFG_SNMP_AUTH_SHA1 :
		              strcmp(auth_name, "sha224") == 0   ? NCFG_SNMP_AUTH_SHA224 :
		              strcmp(auth_name, "sha384") == 0   ? NCFG_SNMP_AUTH_SHA384 :
		              strcmp(auth_name, "sha512") == 0   ? NCFG_SNMP_AUTH_SHA512 :
		                                                   NCFG_SNMP_AUTH_SHA256;
		target.priv = sw->snmp_privacy && strcmp(sw->snmp_privacy, "none") == 0 ? NCFG_SNMP_PRIV_NONE :
		                                                                          NCFG_SNMP_PRIV_AES128;
		if (!resolved(secrets, sw->auth_secret, sw->name, "auth", &auth, err, err_size)) {
			goto done;
		}
		target.auth_password = (const uint8_t *)ncfg_secret_expose(auth);
		target.auth_password_length = ncfg_secret_length(auth);
		if (target.priv != NCFG_SNMP_PRIV_NONE) {
			if (!resolved(secrets, sw->privacy_secret, sw->name, "privacy", &privacy, err, err_size)) {
				goto done;
			}
			target.priv_password = (const uint8_t *)ncfg_secret_expose(privacy);
			target.priv_password_length = ncfg_secret_length(privacy);
		}
	}
	session = ncfg_msw_open(&target, why, sizeof(why));
	if (!session) {
		ncfg_error_set(err, err_size, "%s", why);
	}
done:
	ncfg_secret_free(auth);
	ncfg_secret_free(privacy);
	ncfg_secret_free(community);
	return session;
}
