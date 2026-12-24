/*
 * snmp_probe -- the SNMP engine as a command, for tests/live/snmp_interop.sh.
 *
 *     snmp_probe -v 2c -c COMMUNITY HOST PORT get OID...
 *     snmp_probe -v 3 -u USER [-a AUTH -A FILE [-x AES -X FILE]] HOST PORT walk OID
 *     snmp_probe ... set OID TYPE VALUE [OID TYPE VALUE]...   (TYPE: s, i, o)
 *
 * Passwords are read from files, as the daemon will read them from its
 * secrets, never from the command line. Prints `OID = VALUE` a binding a line.
 * Exits 0 on an answer, 1 on an answer that is an errorStatus (printed as
 * `error: ...`), 2 where there was no answer to be had (printed likewise).
 */
#include "ncfg/snmp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t read_secret(const char *path, uint8_t *out, size_t out_size)
{
	FILE  *file = fopen(path, "rb");
	size_t length;

	if (!file) {
		fprintf(stderr, "snmp_probe: cannot read %s\n", path);
		exit(2);
	}
	length = fread(out, 1, out_size, file);
	fclose(file);
	while (length && (out[length - 1] == '\n' || out[length - 1] == '\r')) {
		length--;
	}
	return length;
}

static void print(const ncfg_snmp_varbind_t *one)
{
	char name[600];
	char value[NCFG_SNMP_VALUE_MAX * 2 + 32];

	ncfg_snmp_oid_format(&one->name, name, sizeof(name));
	ncfg_snmp_value_format(one, value, sizeof(value));
	printf("%s = %s\n", name, value);
}

static int each(void *context, const ncfg_snmp_varbind_t *one)
{
	(*(size_t *)context)++;
	print(one);
	return 1;
}

static ncfg_snmp_oid_t oid_of(const char *text)
{
	ncfg_snmp_oid_t out;
	char            err[200];

	if (!ncfg_snmp_oid_parse(text, &out, err, sizeof(err))) {
		fprintf(stderr, "snmp_probe: %s\n", err);
		exit(2);
	}
	return out;
}

int main(int argc, char **argv)
{
	static uint8_t       auth_password[256];
	static uint8_t       priv_password[256];
	ncfg_snmp_config_t   config;
	ncfg_snmp_session_t *session;
	ncfg_snmp_pdu_t     *answer = calloc(1, sizeof(*answer));
	char                 err[400];
	int                  at = 1;
	int                  status = 0;
	const char          *command;

	memset(&config, 0, sizeof(config));
	config.timeout_ms = 1000;
	config.retries = 1;
	while (at + 1 < argc && argv[at][0] == '-') {
		const char *flag = argv[at];
		const char *value = argv[at + 1];

		if (strcmp(flag, "-v") == 0) {
			config.version = strcmp(value, "3") == 0 ? 3 : 2;
		} else if (strcmp(flag, "-c") == 0) {
			config.community = (const uint8_t *)value;
			config.community_length = strlen(value);
		} else if (strcmp(flag, "-u") == 0) {
			config.user = value;
		} else if (strcmp(flag, "-a") == 0) {
			if (!ncfg_snmp_auth_parse(value, &config.auth, err, sizeof(err))) {
				printf("error: %s\n", err);
				return 2;
			}
		} else if (strcmp(flag, "-A") == 0) {
			config.auth_password = auth_password;
			config.auth_password_length = read_secret(value, auth_password, sizeof(auth_password));
		} else if (strcmp(flag, "-x") == 0) {
			if (!ncfg_snmp_priv_parse(value, &config.priv, err, sizeof(err))) {
				printf("error: %s\n", err);
				return 2;
			}
		} else if (strcmp(flag, "-X") == 0) {
			config.priv_password = priv_password;
			config.priv_password_length = read_secret(value, priv_password, sizeof(priv_password));
		} else if (strcmp(flag, "-t") == 0) {
			config.timeout_ms = atoi(value);
		} else {
			fprintf(stderr, "snmp_probe: unknown option %s\n", flag);
			return 2;
		}
		at += 2;
	}
	if (argc - at < 4 || !answer) {
		fprintf(stderr, "usage: snmp_probe OPTIONS HOST PORT get|walk|set ...\n");
		return 2;
	}
	config.host = argv[at];
	config.port = (uint16_t)atoi(argv[at + 1]);
	command = argv[at + 2];
	at += 3;
	session = ncfg_snmp_open(&config, err, sizeof(err));
	if (!session) {
		printf("error: %s\n", err);
		return 2;
	}
	if (strcmp(command, "get") == 0) {
		ncfg_snmp_oid_t names[NCFG_SNMP_VARBINDS_MAX];
		size_t          count = 0;

		for (; at < argc && count < NCFG_SNMP_VARBINDS_MAX; at++) {
			names[count++] = oid_of(argv[at]);
		}
		if (!ncfg_snmp_get(session, names, count, answer, err, sizeof(err))) {
			printf("error: %s\n", err);
			status = 2;
		} else if (ncfg_snmp_response_error(answer, err, sizeof(err))) {
			printf("error: %s\n", err);
			status = 1;
		} else {
			size_t one;

			for (one = 0; one < answer->varbind_count; one++) {
				print(&answer->varbinds[one]);
			}
		}
	} else if (strcmp(command, "walk") == 0) {
		ncfg_snmp_oid_t root = oid_of(argv[at]);
		size_t          found = 0;

		if (!ncfg_snmp_walk(session, &root, each, &found, err, sizeof(err))) {
			printf("error: %s\n", err);
			status = 2;
		} else {
			printf("walked: %zu\n", found);
		}
	} else if (strcmp(command, "set") == 0) {
		static ncfg_snmp_varbind_t bindings[NCFG_SNMP_VARBINDS_MAX];
		size_t                     count = 0;

		for (; at + 2 < argc + 0 && count < NCFG_SNMP_VARBINDS_MAX; at += 3) {
			ncfg_snmp_varbind_t *one = &bindings[count++];

			memset(one, 0, sizeof(*one));
			one->name = oid_of(argv[at]);
			if (strcmp(argv[at + 1], "i") == 0) {
				one->type = NCFG_SNMP_INTEGER;
				one->integer = atoll(argv[at + 2]);
			} else if (strcmp(argv[at + 1], "o") == 0) {
				one->type = NCFG_SNMP_OBJECT_ID;
				one->oid = oid_of(argv[at + 2]);
			} else {
				one->type = NCFG_SNMP_OCTET_STRING;
				one->bytes_length = strlen(argv[at + 2]);
				if (one->bytes_length > NCFG_SNMP_VALUE_MAX) {
					one->bytes_length = NCFG_SNMP_VALUE_MAX;
				}
				memcpy(one->bytes, argv[at + 2], one->bytes_length);
			}
		}
		if (!ncfg_snmp_set(session, bindings, count, answer, err, sizeof(err))) {
			printf("error: %s\n", err);
			status = 2;
		} else if (ncfg_snmp_response_error(answer, err, sizeof(err))) {
			printf("error: %s\n", err);
			status = 1;
		} else {
			size_t one;

			for (one = 0; one < answer->varbind_count; one++) {
				print(&answer->varbinds[one]);
			}
		}
	} else {
		fprintf(stderr, "snmp_probe: unknown command %s\n", command);
		status = 2;
	}
	ncfg_snmp_close(session);
	free(answer);
	return status;
}
