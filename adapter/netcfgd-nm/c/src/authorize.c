/* authorize.c -- the caller from the bus, and the policy from the document. */
#include "nmc/authorize.h"

#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>

void nmc_principal_parse(const char *text, nmc_principal_t *out)
{
	memset(out, 0, sizeof(*out));
	out->kind = NMC_PRINCIPAL_UNKNOWN;
	if (!text || text[0] == '\0') {
		return;
	}
	if (strcmp(text, "root") == 0) {
		out->kind = NMC_PRINCIPAL_ROOT;
		return;
	}
	if (strcmp(text, "any") == 0) {
		out->kind = NMC_PRINCIPAL_ANY;
		return;
	}
	if (strncmp(text, "user:", 5u) == 0) {
		out->kind = NMC_PRINCIPAL_USER;
		(void)snprintf(out->name, sizeof(out->name), "%s", text + 5);
		return;
	}
	if (strncmp(text, "group:", 6u) == 0) {
		out->kind = NMC_PRINCIPAL_GROUP;
		(void)snprintf(out->name, sizeof(out->name), "%s", text + 6);
		return;
	}
	/* Left UNKNOWN on purpose. See the header. */
}

/* One entry of `GetConnectionCredentials`' answer, where it is one this reads. */
static void credential(DBusMessageIter *entry, nmc_caller_t *who, int *has_uid)
{
	DBusMessageIter pair;
	DBusMessageIter value;
	DBusMessageIter list;
	const char     *key = NULL;

	dbus_message_iter_recurse(entry, &pair);
	if (dbus_message_iter_get_arg_type(&pair) != DBUS_TYPE_STRING) {
		return;
	}
	dbus_message_iter_get_basic(&pair, &key);
	if (!dbus_message_iter_next(&pair) ||
	    dbus_message_iter_get_arg_type(&pair) != DBUS_TYPE_VARIANT) {
		return;
	}
	dbus_message_iter_recurse(&pair, &value);
	if (strcmp(key, "UnixUserID") == 0 &&
	    dbus_message_iter_get_arg_type(&value) == DBUS_TYPE_UINT32) {
		dbus_uint32_t uid = 0u;

		dbus_message_iter_get_basic(&value, &uid);
		who->uid = uid;
		*has_uid = 1;
	} else if (strcmp(key, "UnixGroupIDs") == 0 &&
	    dbus_message_iter_get_arg_type(&value) == DBUS_TYPE_ARRAY &&
	    dbus_message_iter_get_element_type(&value) == DBUS_TYPE_UINT32) {
		dbus_message_iter_recurse(&value, &list);
		who->knows_groups = 1;
		/* One with more groups than there is room for is in those read, and
		 * refused by the rest: the direction this may fail in. */
		while (dbus_message_iter_get_arg_type(&list) == DBUS_TYPE_UINT32 &&
		    who->group_count < sizeof(who->groups) / sizeof(who->groups[0])) {
			dbus_uint32_t gid = 0u;

			dbus_message_iter_get_basic(&list, &gid);
			who->groups[who->group_count++] = gid;
			(void)dbus_message_iter_next(&list);
		}
	}
}

int nmc_caller(DBusConnection *connection, DBusMessage *call, nmc_caller_t *who, char *err,
    size_t err_size)
{
	const char     *sender;
	DBusError       problem;
	DBusMessage    *ask;
	DBusMessage    *answer = NULL;
	DBusMessageIter top;
	DBusMessageIter entries;
	int             has_uid = 0;

	memset(who, 0, sizeof(*who));
	who->uid = (unsigned long)-1;
	if (!connection || !call) {
		(void)snprintf(err, err_size, "there is no connection to ask who is calling");
		return 0;
	}
	sender = dbus_message_get_sender(call);
	if (!sender) {
		/*
		 * No sender means a peer-to-peer connection with no bus to ask.
		 * **Refused rather than assumed**: this shim is only ever reached
		 * through a bus, so the absence is an arrangement nobody designed
		 * and is not an invitation to skip the check.
		 */
		(void)snprintf(err, err_size,
		    "the bus did not say who is calling, so this cannot decide whether they may "
		    "change the configuration");
		return 0;
	}
	/*
	 * **The bus is asked, not the message.** A sender name is whatever the
	 * client wrote; this is the bus reporting the credentials of the
	 * connection it accepted, which the client cannot choose.
	 */
	dbus_error_init(&problem);
	ask = dbus_message_new_method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS,
	    "GetConnectionCredentials");
	if (ask && dbus_message_append_args(ask, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID)) {
		answer = dbus_connection_send_with_reply_and_block(connection, ask, 5000, &problem);
	}
	if (ask) {
		dbus_message_unref(ask);
	}
	if (!answer) {
		(void)snprintf(err, err_size, "the bus would not say who %s is: %s", sender,
		    dbus_error_is_set(&problem) ? problem.message : "no memory to ask");
		dbus_error_free(&problem);
		return 0;
	}
	if (dbus_message_iter_init(answer, &top) &&
	    dbus_message_iter_get_arg_type(&top) == DBUS_TYPE_ARRAY) {
		dbus_message_iter_recurse(&top, &entries);
		while (dbus_message_iter_get_arg_type(&entries) == DBUS_TYPE_DICT_ENTRY) {
			credential(&entries, who, &has_uid);
			(void)dbus_message_iter_next(&entries);
		}
	}
	dbus_message_unref(answer);
	if (!has_uid) {
		(void)snprintf(err, err_size, "the bus did not say which user %s is", sender);
		return 0;
	}
	return 1;
}

static const char *tier_name(nmc_tier_t tier)
{
	return tier == NMC_TIER_LAPTOP ? "laptop" : "root";
}

int nmc_holds(const nmc_caller_t *who, nmc_tier_t tier, const nmc_principal_t *principal, char *err,
    size_t err_size)
{
	const struct passwd *user;
	const struct group  *group;
	const char          *name = tier_name(tier);
	size_t               at;

	/*
	 * Root may, whatever the document says. Not a shortcut: root can edit
	 * the file this would write, so refusing would be theatre.
	 */
	if (who->uid == 0u) {
		return 1;
	}
	switch (principal->kind) {
	case NMC_PRINCIPAL_ANY:
		return 1;
	case NMC_PRINCIPAL_USER:
		user = getpwnam(principal->name);
		if (user && (unsigned long)user->pw_uid == who->uid) {
			return 1;
		}
		(void)snprintf(err, err_size,
		    "not permitted: this needs netcfgd's `%s` tier, which this machine opens to "
		    "the user `%s`",
		    name, principal->name);
		return 0;
	case NMC_PRINCIPAL_ROOT:
		(void)snprintf(err, err_size,
		    "not permitted: this needs netcfgd's `%s` tier, which this machine keeps to "
		    "root. Open it in the `control` block, or edit the configuration directly",
		    name);
		return 0;
	case NMC_PRINCIPAL_GROUP:
		/*
		 * The groups of the process that is calling, as the bus took them
		 * from its socket. An older bus does not say them, and then they are
		 * not guessed: `/etc/group` would miss groups from every other
		 * source, and `getgrouplist` answers for a name rather than for the
		 * process that is asking.
		 */
		if (!who->knows_groups) {
			(void)snprintf(err, err_size,
			    "not permitted here: netcfgd's `%s` tier is open to the group `%s`, "
			    "and this message bus does not say which groups a caller is in, so "
			    "this cannot tell and will not guess. `ncfg` can do this",
			    name, principal->name);
			return 0;
		}
		group = getgrnam(principal->name);
		for (at = 0u; group && at < who->group_count; at++) {
			if (who->groups[at] == (unsigned int)group->gr_gid) {
				return 1;
			}
		}
		(void)snprintf(err, err_size,
		    "not permitted: this needs netcfgd's `%s` tier, which this machine opens to "
		    "the group `%s`, and you are not in it. Somebody just added to a group is in "
		    "it from their next login",
		    name, principal->name);
		return 0;
	case NMC_PRINCIPAL_UNKNOWN:
	default:
		(void)snprintf(err, err_size,
		    "not permitted: this build does not understand who netcfgd's `control` block "
		    "opens the `%s` tier to, and an unrecognised one is refused rather than "
		    "widened",
		    name);
		return 0;
	}
}

int nmc_permitted(DBusConnection *connection, DBusMessage *call, nmc_state_t *state,
    nmc_tier_t tier, char *err, size_t err_size)
{
	ncfg_client_t  *client = nmc_state_client(state);
	ncfg_globals_t  globals;
	nmc_caller_t    who;
	nmc_principal_t root;
	nmc_principal_t laptop;
	char            problem[256] = "";

	if (!nmc_caller(connection, call, &who, err, err_size)) {
		return 0;
	}
	nmc_principal_parse(NULL, &root);
	nmc_principal_parse(NULL, &laptop);
	memset(&globals, 0, sizeof(globals));
	if (client && ncfg_client_globals(client, &globals, problem, sizeof(problem))) {
		nmc_principal_parse(globals.control_root, &root);
		nmc_principal_parse(globals.control_laptop, &laptop);
		ncfg_globals_free(&globals);
	}
	if (tier == NMC_TIER_LAPTOP && nmc_holds(&who, tier, &laptop, err, err_size)) {
		return 1;
	}
	if (tier == NMC_TIER_ROOT) {
		return nmc_holds(&who, tier, &root, err, err_size);
	}
	/* The refusal stands as `laptop`'s own, which is the tier to open. */
	return nmc_holds(&who, NMC_TIER_ROOT, &root, problem, sizeof(problem));
}
