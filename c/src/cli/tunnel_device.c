/*
 * tunnel_device.c -- `ncfg tunnel device IFACE NAME [ENDPOINT]`: a phone, or any
 * other device, let onto a WireGuard tunnel this machine serves (project.md
 * 10.1158). What the two halves are is `client/ncfg_wgadd.c`'s, which the window
 * shares; here is where this machine's half goes and where the other is shown.
 *
 * The other device's private key is made here and printed once. It is in no
 * request, no file and no log line, so losing the output means adding the device
 * again.
 *
 * At the `root` tier, being `config_put`'s: the peer is written before the file is
 * shown, so a caller refused the one never sees the other.
 */
#include "ncfg/cli.h"

#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/json_write.h"
#include "ncfg/log.h"
#include "ncfg/node.h"
#include "ncfg/observed.h"
#include "ncfg/state.h"
#include "subcommand_internal.h"

#include "../../../client/ncfg_wgadd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* What this machine is on the tunnel, out of the configuration and the record. */
typedef struct {
	char       key[64];
	ncfg_buf_t addresses;
	ncfg_buf_t taken;
	ncfg_buf_t everywhere; /* every address of the machine */
	int        port;
} here_t;

static void add_word(ncfg_buf_t *to, const char *word)
{
	ncfg_buf_add_text(to, " ");
	ncfg_buf_add_text(to, word);
}

static const ncfg_device_t *tunnel_called(const ncfg_document_t *document, const char *name)
{
	size_t at;

	for (at = 0; at < document->device_count; at++) {
		if (document->devices[at].name && strcmp(document->devices[at].name, name) == 0 &&
		    document->devices[at].kind.kind == NCFG_KIND_WIREGUARD) {
			return &document->devices[at];
		}
	}
	return NULL;
}

/* 0 where NAME is a peer's already; else HERE filled with what is known, and what
 * is not left empty for `ncfg_wgadd_make` to say. */
static int look(const ncfg_device_t *device, const char *name, const char *run_dir, here_t *here,
    char *err, size_t err_size)
{
	const ncfg_wireguard_config_t *config = &device->kind.wireguard;
	ncfg_observed_t               *observed = ncfg_cli_observed_record(run_dir);
	size_t                         at;
	size_t                         one;

	for (at = 0; at < config->peer_count; at++) {
		if (config->peers[at].name && strcmp(config->peers[at].name, name) == 0) {
			ncfg_error_set(err, err_size, "%s has a device called `%s` already", device->name, name);
			ncfg_observed_free(observed);
			return 0;
		}
		for (one = 0; one < config->peers[at].allowed_ip_count; one++) {
			add_word(&here->taken, config->peers[at].allowed_ips[one]);
		}
	}
	here->port = config->listen_port.has ? (int)config->listen_port.value : 0;
	for (at = 0; observed && at < observed->address_count; at++) {
		add_word(&here->everywhere, observed->addresses[at].address);
		if (strcmp(observed->addresses[at].interface, device->name) == 0) {
			add_word(&here->addresses, observed->addresses[at].address);
		}
	}
	for (at = 0; observed && at < observed->link_count; at++) {
		const ncfg_observed_wireguard_t *wireguard = observed->links[at].wireguard;

		if (wireguard && wireguard->public_key.has &&
		    strcmp(observed->links[at].name, device->name) == 0) {
			(void)ncfg_key_render(wireguard->public_key.bytes, here->key, sizeof(here->key), NULL, 0);
		}
	}
	ncfg_observed_free(observed);
	return 1;
}

/* PEER into whichever file has the tunnel, through the daemon. */
static int write_peer(const char *socket_path, const char *device, const char *name, const char *peer,
    char *err, size_t err_size)
{
	ncfg_proto_request_t request;
	ncfg_proto_message_t message;
	char                 file[128] = "";
	char                *text = NULL;
	size_t               at;
	int                  ok;

	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_LIST;
	if (!ncfg_cli_ask(socket_path, &request, &message, err, err_size)) {
		return 0;
	}
	if (message.u.response.kind != NCFG_PROTO_RESP_CONFIGS) {
		(void)ncfg_cli_describe_answer(&message.u.response, err, err_size);
		ncfg_proto_message_free(&message);
		return 0;
	}
	for (at = 0; !text && at < message.u.response.u.configs.count; at++) {
		const ncfg_proto_config_file_t *one = &message.u.response.u.configs.items[at];
		char                           *copy = strndup(one->text.bytes ? one->text.bytes : "",
		    one->text.length);

		text = copy ? ncfg_wgadd_into(copy, device, name, peer, NULL, 0) : NULL;
		free(copy);
		(void)snprintf(file, sizeof(file), "%.*s", (int)one->name.length,
		    one->name.bytes ? one->name.bytes : "");
	}
	ncfg_proto_message_free(&message);
	if (!text || !file[0]) {
		ncfg_log_emitf("cli", NCFG_LOG_VERBOSE, "%s is in %s, so its new peer is the operator's to "
		    "write", device, text ? "netcfgd.conf" : "no file the daemon lists");
		ncfg_error_set(err, err_size, "%s is not in a file under conf.d, and netcfgd.conf is written "
		    "by hand. Nothing was changed; move the `device %s` block to a file of its own there and "
		    "ask again", device, device);
		free(text);
		return 0;
	}
	memset(&request, 0, sizeof(request));
	request.kind = NCFG_PROTO_REQ_CONFIG_PUT;
	request.u.put.name = ncfg_proto_str(file);
	request.u.put.text = ncfg_proto_str(text);
	request.u.put.replace = 1u;
	ok = ncfg_cli_ask_ok(socket_path, &request, err, err_size);
	ncfg_log_emitf("cli", NCFG_LOG_VERBOSE, "the device `%s` on %s: its peer %s in conf.d/%s.conf",
	    name, device, ok ? "written" : "refused", file);
	free(text);
	return ok;
}

static int show(const ncfg_wgadd_t *made, const char *device, const char *name,
    const ncfg_cli_options_t *options, char *err, size_t err_size)
{
	static uint8_t     modules[32768];
	ncfg_json_writer_t writer;
	ncfg_buf_t         out;
	size_t             size = 0;
	int                ok;

	if (options->json) {
		ncfg_buf_init(&out, 0);
		ncfg_json_write_init(&writer, &out);
		ncfg_json_write_object_begin(&writer);
		ncfg_json_write_member_string(&writer, "name", name);
		ncfg_json_write_member_string(&writer, "addresses", made->addresses);
		ncfg_json_write_member_string(&writer, "config", made->config);
		ncfg_json_write_object_end(&writer);
		ok = ncfg_cli_say_json(&writer, "the device's file", err, err_size);
		if (out.data) {
			explicit_bzero(out.data, out.capacity);
		}
		ncfg_buf_free(&out);
		return ok;
	}
	/* Its file alone where it is sent somewhere, so that `> phone.conf` is one. */
	ncfg_out_writef("%s", made->config);
	if (isatty(STDOUT_FILENO) == 1 && ncfg_node_qr(made->config, modules, sizeof(modules), &size)) {
		ncfg_out_writef("\n");
		ncfg_cli_pair_draw(stdout, modules, size);
		explicit_bzero(modules, sizeof(modules));
	}
	(void)fprintf(stderr, "\n`%s` is %s on %s, once `ncfg apply` has run here. This is its only copy: it "
	    "holds the\nkey that lets it in, which is kept nowhere. WireGuard's app scans the code, or "
	    "takes the\ntext as a file.\n", name, made->addresses, device);
	if (options->tunnel_everything) {
		(void)fprintf(stderr, "Everything it sends comes here, so this machine has to forward it and "
		    "translate its\naddress on the way out.\n");
	}
	return 1;
}

int ncfg_cli_tunnel_device(const ncfg_cli_options_t *options, const char **positional, size_t count,
    char *err, size_t err_size)
{
	unsigned char         secret[NCFG_WGADD_KEY];
	unsigned char         open[NCFG_WGADD_KEY];
	char                  run_dir[NCFG_CLI_PATH_MAX];
	char                  socket_path[NCFG_CLI_PATH_MAX];
	char                  reached[64] = "";
	const ncfg_device_t  *device;
	ncfg_document_t      *document;
	ncfg_wgadd_ask_t      ask;
	ncfg_wgadd_t          made;
	here_t                here;
	int                   ok;

	if (count < 2u || count > 3u) {
		ncfg_error_set(err, err_size, "usage: ncfg tunnel device IFACE NAME [ENDPOINT], where IFACE is "
		    "a `wireguard` device here, NAME what the new one is called, and ENDPOINT where this "
		    "machine is reached from outside");
		return 0;
	}
	(void)ncfg_state_resolve_dir(options->run_dir, run_dir, sizeof(run_dir));
	if (!ncfg_cli_daemon_socket(options, socket_path, sizeof(socket_path)) ||
	    !ncfg_cli_daemon_listening(socket_path)) {
		ncfg_error_set(err, err_size, "netcfgd is not running here, and a tunnel nobody runs is not one "
		    "to let a device onto");
		return 0;
	}
	document = ncfg_cli_compile_to_read(options, err, err_size);
	if (!document) {
		return 0;
	}
	device = tunnel_called(document, positional[0]);
	if (!device) {
		ncfg_error_set(err, err_size, "there is no `wireguard` device called `%s` in the configuration",
		    positional[0]);
		ncfg_document_free(document);
		return 0;
	}
	memset(&here, 0, sizeof(here));
	memset(&made, 0, sizeof(made));
	memset(&ask, 0, sizeof(ask));
	ncfg_buf_init(&here.addresses, 0);
	ncfg_buf_init(&here.taken, 0);
	ncfg_buf_init(&here.everywhere, 0);
	ok = look(device, positional[1], run_dir, &here, err, err_size);
	ask.name = positional[1];
	ask.public_key = here.key;
	ask.listen_port = here.port;
	ask.addresses = ncfg_buf_text(&here.addresses);
	ask.taken = ncfg_buf_text(&here.taken);
	ask.dns = options->tunnel_dns;
	ask.everything = options->tunnel_everything;
	ask.endpoint = count == 3u ? positional[2] :
	    ncfg_wgadd_public(ncfg_buf_text(&here.everywhere), reached, sizeof(reached)) ? reached : NULL;
	if (ok && !ask.endpoint) {
		ncfg_error_set(err, err_size, "this machine has no address of its own that is reached from "
		    "outside, so say what is: ncfg tunnel device %s NAME ENDPOINT, your router's name or "
		    "address with the port forwarded here", positional[0]);
		ok = 0;
	}
	if (ok && !ncfg_wgadd_key(secret, open)) {
		ncfg_error_set(err, err_size, "the kernel gave no random bytes to make a key of");
		ok = 0;
	}
	ok = ok && ncfg_wgadd_make(&ask, secret, open, &made, err, err_size);
	explicit_bzero(secret, sizeof(secret));
	ok = ok && write_peer(socket_path, positional[0], positional[1], made.peer, err, err_size) &&
	    show(&made, positional[0], positional[1], options, err, err_size);
	if (ok && count == 2u && !options->json) {
		(void)fprintf(stderr, "It reaches this machine at %s, the address found here; "
		    "where that is not the\none to use, change `Endpoint` in the file.\n", reached);
	}
	ncfg_wgadd_free(&made);
	ncfg_buf_free(&here.addresses);
	ncfg_buf_free(&here.taken);
	ncfg_buf_free(&here.everywhere);
	ncfg_document_free(document);
	return ok;
}
