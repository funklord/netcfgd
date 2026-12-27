/*
 * ncfg_fuzznet_call.c -- another host's procedure called in binary, by
 * fuzznet's typed client (`fzn_rpc_procedure_at`, its secs 1901 and 2082).
 *
 * Apart from ncfg_fuzznet.c because it needs fuzznet's headers and its client
 * archive, which only `netcfgd` and the window link; ncfg_fuzznet.c names these
 * weakly and asks in text where they are absent (project.md 10.1137).
 */
#include "ncfg_fuzznet.h"

#include "local/rpc.h"
#include "local/rpc_err.h"
#include "hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The node asks the host within its 3 s, and a host from before is asked again
 * the old way within the same wait (fuzznet sec 2082); the text path waited 8. */
#define CALL_WAIT_MS 8000u

int ncfg_fuzznet_call_at(const char *socket, const char *host, const char *procedure,
    const char *args, size_t args_len, char *out, size_t cap, size_t *length, char *why,
    size_t why_size)
{
	/*
	 * **A handle of its own for each call** (fuzznet sec 2090): the client is
	 * safe from several threads on separate handles, and the window reads its
	 * panes on a pool of threads, so no lock is taken. On the heap: some 16
	 * KiB, too much for a pool thread's stack. It was one static handle under
	 * a process lock while the client built and read in static room (10.1137).
	 */
	fzn_rpc_t *client;
	uint8_t    key[32];
	size_t     got = 0;
	int        code;
	int        said;

	if (!socket || !host || !procedure || !out || !length || strlen(host) != 64u ||
	    fzn_hex_decode(host, key, sizeof(key)) != 0) {
		(void)snprintf(why, why_size, "a host is its key, 64 lower-case hex digits");
		return 0;
	}
	*length = 0;
	client = malloc(sizeof(*client));
	if (!client) {
		(void)snprintf(why, why_size, "no memory for a call of `%s`", procedure);
		return 0;
	}
	fzn_rpc_init(client);
	if (strlen(socket) >= sizeof(client->node_socket)) {
		free(client);
		return -1; /* the text path says what is wrong with the path */
	}
	memcpy(client->node_socket, socket, strlen(socket) + 1u);
	client->wait_ms = CALL_WAIT_MS;
	code = fzn_rpc_procedure_at(client, key, procedure, (const uint8_t *)args, args_len,
	    (uint8_t *)out, cap, &got);
	/*
	 * Ask in text instead where the binary call is not the way: a node from
	 * before it, a host this user is logged in at (asked in text, fuzznet sec
	 * 1835), or a procedure that host does not know -- whose text refusal is
	 * what the caller reads (`askview` at a host from before it, 10.1023). And
	 * where the node was waiting on a peer, the text verb waits for it.
	 */
	if (code == FZN_RPC_ERR_UNKNOWN_MSG_TYPE ||
	    (code != FZN_RPC_OK && strstr(client->error, "ask again"))) {
		said = -1;
	} else if (code == FZN_RPC_OK) {
		*length = got;
		said = 1;
	} else {
		/* The refusal as the text path words it: `denied` it explains. */
		(void)snprintf(why, why_size, "%s",
		    code == FZN_RPC_ERR_NOT_AUTHORIZED ? "denied" : client->error);
		said = 0;
	}
	free(client);
	return said;
}
