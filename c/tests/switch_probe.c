/*
 * switch_probe -- a managed switch read or set by managed_switch.c, as a
 * command, for tests/switch/switch_check.sh and for debugging the order of
 * steps against tests/switch/rig.sh without the daemon.
 *
 *     switch_probe -u USER -A FILE -X FILE HOST PORT show
 *     switch_probe ... HOST PORT set [-V "VID: PORTS"]... [-N "VID: NAME"]...
 *                  [-P "NAME E P =ALIAS"]...
 *
 * v3 with SHA-256 and AES-128, as the rig's first user; passwords from files.
 * Prints each VLAN as "VID: PORTS" and each bridge port's line. Exit 0, or 1
 * with the reason on stderr.
 */
#include "ncfg/managed_switch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t read_secret(const char *path, uint8_t *out, size_t out_size)
{
	FILE  *file = fopen(path, "rb");
	size_t length;

	if (!file) {
		fprintf(stderr, "switch_probe: cannot read %s\n", path);
		exit(1);
	}
	length = fread(out, 1, out_size, file);
	fclose(file);
	while (length && (out[length - 1] == '\n' || out[length - 1] == '\r')) {
		length--;
	}
	return length;
}

static void show(const ncfg_msw_state_t *state)
{
	ncfg_buf_t line;
	size_t     at;

	printf("object_id %s\nsystem_name %s\n", state->object_id, state->system_name);
	for (at = 0; at < state->vlan_count; at++) {
		ncfg_buf_init(&line, 0);
		ncfg_msw_vlan_text(state, &state->vlans[at], &line);
		printf("vlan %s name=%s\n", ncfg_buf_text(&line), state->vlans[at].name);
		ncfg_buf_free(&line);
	}
	for (at = 0; at < state->port_count; at++) {
		const ncfg_msw_port_t *port = &state->ports[at];

		if (port->bridge_port) {
			printf("port %s pvid=%u enabled=%d poe=%d alias=%s\n", port->name, port->pvid, port->enabled,
			    port->poe, port->alias);
		}
	}
}

int main(int argc, char **argv)
{
	static uint8_t      auth[256];
	static uint8_t      priv[256];
	ncfg_msw_target_t   target;
	ncfg_msw_state_t    state;
	ncfg_msw_want_t     want;
	ncfg_snmp_session_t *session;
	const char         *vlans[64];
	const char         *names[64];
	const char         *ports[64];
	char                err[NCFG_ERROR_MAX];
	int                 at = 1;

	memset(&target, 0, sizeof(target));
	memset(&want, 0, sizeof(want));
	target.name = "probe";
	target.version = 3;
	target.auth = NCFG_SNMP_AUTH_SHA256;
	target.priv = NCFG_SNMP_PRIV_AES128;
	while (at + 1 < argc && argv[at][0] == '-') {
		if (strcmp(argv[at], "-u") == 0) {
			target.user = argv[at + 1];
		} else if (strcmp(argv[at], "-A") == 0) {
			target.auth_password = auth;
			target.auth_password_length = read_secret(argv[at + 1], auth, sizeof(auth));
		} else if (strcmp(argv[at], "-X") == 0) {
			target.priv_password = priv;
			target.priv_password_length = read_secret(argv[at + 1], priv, sizeof(priv));
		} else {
			break;
		}
		at += 2;
	}
	if (at + 2 >= argc) {
		fprintf(stderr, "usage: switch_probe -u USER -A FILE -X FILE HOST PORT show|set ...\n");
		return 1;
	}
	target.address = argv[at];
	target.port = (uint16_t)atoi(argv[at + 1]);
	session = ncfg_msw_open(&target, err, sizeof(err));
	if (!session) {
		fprintf(stderr, "switch_probe: %s\n", err);
		return 1;
	}
	if (!ncfg_msw_read(session, "probe", &state, err, sizeof(err))) {
		fprintf(stderr, "switch_probe: %s\n", err);
		ncfg_snmp_close(session);
		return 1;
	}
	if (strcmp(argv[at + 2], "set") == 0) {
		int one;

		want.vlans = vlans;
		want.vlan_names = names;
		want.ports = ports;
		for (one = at + 3; one + 1 < argc; one += 2) {
			if (strcmp(argv[one], "-V") == 0 && want.vlan_count < 64u) {
				vlans[want.vlan_count++] = argv[one + 1];
			} else if (strcmp(argv[one], "-N") == 0 && want.vlan_name_count < 64u) {
				names[want.vlan_name_count++] = argv[one + 1];
			} else if (strcmp(argv[one], "-P") == 0 && want.port_count < 64u) {
				char *line = argv[one + 1];

				/* Spaces between the first three fields become tabs. */
				for (int field = 0; field < 3; field++) {
					char *space = strchr(line, ' ');

					if (space) {
						*space = '\t';
						line = space + 1;
					}
				}
				ports[want.port_count++] = argv[one + 1];
			}
		}
		if (!ncfg_msw_converge(session, "probe", &state, &want, err, sizeof(err))) {
			fprintf(stderr, "switch_probe: %s\n", err);
			ncfg_msw_state_free(&state);
			ncfg_snmp_close(session);
			return 1;
		}
	}
	show(&state);
	ncfg_msw_state_free(&state);
	ncfg_snmp_close(session);
	return 0;
}
