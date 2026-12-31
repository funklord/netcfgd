/*
 * unifi.h -- a UniFi Network controller, spoken to over the Integration API
 * Ubiquiti documents (project.md 10.1114): the HTTPS it travels by, the
 * calls, and what the observation and the executor make of them.
 *
 * WHICH API, AND WHY ONLY THAT ONE
 *   The controller has two: its web pages' own, cookie-logged and changed
 *   between versions (Network 11.0 broke its stats reports), and the
 *   Integration API, `/proxy/network/integration/v1`, with an `X-API-KEY`
 *   header and a published OpenAPI document per version. Since Network 10.0
 *   the second creates and changes networks and WiFi broadcasts, and in every
 *   version from 9.0 to 11.1 nothing was taken out of it (measured by diffing
 *   the published documents, 2026-12-24) -- which answers the "moving target"
 *   the holder deferred this for (0339). netcfgd uses only it. What only the
 *   first has -- a switch port's VLANs and PoE, a radio's BSSIDs and load --
 *   is the holder's question, project.md 10.1115.
 *
 * NOTHING IS SENT TO A CONTROLLER THAT HAS NOT BEEN RECOGNISED
 *   A controller presents a certificate it signed itself. The connection
 *   compares the SHA-256 of the leaf certificate it was given with the pin
 *   the document carries, in constant time, inside the handshake -- before
 *   the request with the key in it exists -- and refuses on any difference.
 *   TLS 1.2 or later, from the vendored Mbed TLS: no primitive here.
 *
 * NEVER THE KEY OR A PASSPHRASE IN A LOG
 *   Requests are logged by method and path, answers by status. The key is
 *   handed to a request as exposed bytes, written into the header and wiped;
 *   a passphrase reaches only a request's body, which is never logged.
 */
#ifndef NCFG_UNIFI_H
#define NCFG_UNIFI_H

#include <stddef.h>
#include <stdint.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/secrets.h"

/* Where the Integration API is on a UniFi OS console or UniFi OS Server. */
#define NCFG_UNIFI_API_BASE "/proxy/network/integration"

/* The oldest Network that creates and changes networks and WiFi broadcasts
 * by this API with the fields used here: 10.1 (10.0 added the calls). */
#define NCFG_UNIFI_VERSION_MIN_MAJOR 10
#define NCFG_UNIFI_VERSION_MIN_MINOR 1

/* "sha256:" and 64 hex digits, and its terminator. */
#define NCFG_UNIFI_PIN_SIZE 72u

/* Bounds on a controller's answer: a head, and a body -- a site with a few
 * hundred devices lists in well under a megabyte. */
#define NCFG_HTTP_HEAD_MAX (16u * 1024u)
#define NCFG_HTTP_BODY_MAX (8u * 1024u * 1024u)

/* How long a connection and a request may take, in milliseconds. */
#define NCFG_UNIFI_CONNECT_MS 3000
#define NCFG_UNIFI_REQUEST_MS 10000

/* ------------------------------------------------------------------------ *
 * HTTP/1.1 responses, as bytes
 * ------------------------------------------------------------------------ */

typedef struct {
	int     status;         /* 100..599 */
	int     chunked;        /* Transfer-Encoding: chunked */
	int64_t content_length; /* -1 where none was given */
	int     closes;         /* Connection: close, or HTTP/1.0 without keep-alive */
	size_t  length;         /* the head's bytes, its blank line included */
} ncfg_http_head_t;

/*
 * A response's head out of the first `length` bytes: 1 with `head` filled
 * in, 0 where its blank line has not come yet, -1 with a sentence where it
 * is not one. Refused: a head over NCFG_HTTP_HEAD_MAX, a status line that is
 * not `HTTP/1.x NNN`, a header line with no colon or with a byte below 0x20
 * in it, two `Content-Length`s that differ, one with anything but digits or
 * past NCFG_HTTP_BODY_MAX, and a `Transfer-Encoding` that is not `chunked`.
 */
int ncfg_http_head_parse(const char *bytes, size_t length, ncfg_http_head_t *head, char *err,
    size_t err_size);

/*
 * A chunked body's bytes into `out`: 1 where the last chunk and the trailer
 * have come, with `*consumed` the bytes of `bytes` that were the body; 0
 * where more is needed; -1 with a sentence where it is not one. Each chunk's
 * size is hex, at most eight digits, and the whole held to
 * NCFG_HTTP_BODY_MAX.
 */
int ncfg_http_chunked_decode(const char *bytes, size_t length, ncfg_buf_t *out, size_t *consumed,
    char *err, size_t err_size);

/*
 * A whole response -- head, then a body by its length, by chunks, or to the
 * end where it said neither -- out of `length` bytes that are all there is:
 * 1 with `*status` and `body`, 0 where it is cut short, -1 where it is not a
 * response. What the fuzz target reads, and what the transport's reader is
 * built from.
 */
int ncfg_http_response_parse(const char *bytes, size_t length, int *status, ncfg_buf_t *body,
    size_t *consumed, char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * The connection
 * ------------------------------------------------------------------------ */

/*
 * How requests reach a controller. HTTPS over a pinned TLS connection unless
 * a test installs another: `open` connects (and checks the pin), `request`
 * sends one and reads its answer, `close` ends it. `api_key` is exposed
 * bytes, written into the request and nowhere else. `presented`, where a
 * transport has it, says which certificate the last handshake with URL was
 * shown -- "sha256:..." into OUT, 1 -- or 0 where none was (10.1123).
 */
typedef struct {
	void *(*open)(void *context, const char *url, const char *certificate, char *err,
	    size_t err_size);
	int (*request)(void *connection, const char *method, const char *path, const char *api_key,
	    const char *body, size_t body_length, int *status, ncfg_buf_t *response, char *err,
	    size_t err_size);
	void (*close)(void *connection);
	void *context;
	int (*presented)(void *context, const char *url, char out[NCFG_UNIFI_PIN_SIZE]);
} ncfg_unifi_transport_t;

/* Install a transport, or NULL for HTTPS again. The pointer is kept. */
void ncfg_unifi_transport_install(const ncfg_unifi_transport_t *transport);

/*
 * One GET over HTTPS of a server checked against `authorities`, certificates as
 * PEM with the terminating NUL counted: the chain and the name both, and nothing
 * is sent where either fails. `who` is what a sentence calls the server. Not a
 * controller's, and here because the connection is the same one (10.1168).
 */
int ncfg_https_get_public(const char *url, const char *authorities, size_t authorities_length,
    const char *who, int *status, ncfg_buf_t *body, char *err, size_t err_size);

/*
 * The SHA-256 of the leaf certificate the controller at `url` presents, as
 * "sha256:" and hex, for `ncfg unifi fingerprint`: a connection that is
 * closed as soon as the handshake has shown it, with nothing sent.
 */
int ncfg_unifi_fingerprint(const char *url, char out[NCFG_UNIFI_PIN_SIZE], char *err,
    size_t err_size);

/*
 * The certificate the last handshake with URL was shown, through the
 * installed transport: what a block's pin is compared with when the
 * controller was not recognised, so a window can say so (10.1123). 1 with
 * "sha256:..." in OUT, or 0 where no handshake got that far.
 */
int ncfg_unifi_presented(const char *url, char out[NCFG_UNIFI_PIN_SIZE]);

/* ------------------------------------------------------------------------ *
 * The API
 * ------------------------------------------------------------------------ */

/*
 * A controller reached: the connection, the key, the Network version it
 * said and the id of the block's site. Opened by `ncfg_unifi_connect` and
 * ended by `ncfg_unifi_disconnect`, which wipes the key.
 */
typedef struct {
	const ncfg_unifi_t           *block;
	void                         *connection;
	ncfg_secret_t                *key;
	char                          version[32];
	int                           major;
	int                           minor;
	char                          site_id[64];
	/* The site's `internalReference`, "default": the name the private API's
	 * paths take (10.1115). Empty where the controller gave none that is
	 * letters, digits, `-` and `_` only. */
	char                          site_reference[64];
} ncfg_unifi_client_t;

/*
 * Reach the controller a block names: its key from the store, the
 * connection, `GET /v1/info` and its version held to 10.1, and the site's id
 * by name. 0 with a sentence that names the controller and what failed.
 */
int ncfg_unifi_connect(const ncfg_unifi_t *block, const ncfg_secret_resolver_t *secrets,
    ncfg_unifi_client_t *client, char *err, size_t err_size);
void ncfg_unifi_disconnect(ncfg_unifi_client_t *client);

/*
 * One call, its path after `/v1/` and its JSON body or NULL: 1 with the
 * answer in `out` where the status was 2xx; 0 with a sentence holding the
 * status and the controller's own `message` otherwise.
 */
int ncfg_unifi_call(ncfg_unifi_client_t *client, const char *method, const char *path,
    const char *body, ncfg_buf_t *out, char *err, size_t err_size);

/*
 * Every element of a paged list, `GET /v1/PATH?offset=..&limit=200`, each
 * as compact JSON in `items`: at most NCFG_UNIFI_LIST_MAX, refused past it
 * rather than truncated, as a plan from half a list would delete the rest.
 */
#define NCFG_UNIFI_LIST_MAX 4096u
int ncfg_unifi_list(ncfg_unifi_client_t *client, const char *path, char ***items, size_t *count,
    char *err, size_t err_size);

/* "10.1.84" into its three numbers: 1, or 0 where it is not a version. */
int ncfg_unifi_version_parse(const char *text, int *major, int *minor, int *patch);

/* ------------------------------------------------------------------------ *
 * What netcfgd made there
 * ------------------------------------------------------------------------ */

/*
 * The record of what netcfgd created on a controller, KEPT_DIR/unifi/NAME:
 * each entry "vlan NAME" or "access_point NAME". A missing record is an
 * empty one; 0 only where memory ran out.
 */
int ncfg_unifi_owned_read(const char *run_dir, const char *controller, char ***lines,
    size_t *count);

/* Add the entry KIND NAME, or take it away: written atomically, 0600. */
int ncfg_unifi_owned_change(const char *run_dir, const char *controller, const char *kind,
    const char *name, int add, char *err, size_t err_size);

/* ------------------------------------------------------------------------ *
 * What is sent
 * ------------------------------------------------------------------------ */

/*
 * The body of a network's create, or of its update over `current` -- the
 * controller's own object as it answered, which every member the block does
 * not manage is copied from, so a PUT that replaces the whole object leaves
 * what somebody set in the controller's pages as it was. `id` and `metadata`
 * are the controller's and are not sent back.
 */
int ncfg_unifi_vlan_body(const ncfg_unifi_vlan_t *vlan, const char *current, ncfg_buf_t *out,
    char *err, size_t err_size);

/*
 * The same for a WiFi broadcast. `network_id` is the controller's id for the
 * block's `vlan`, or NULL for the native network; `passphrase` the exposed
 * bytes for a PSK network, or NULL for an open one. Version 10.4 and later
 * require `channel2gLockedTo6` and `dtimPeriod2gLockedTo3` of a new network,
 * and 10.1 to 10.3 do not know them, so `major` and `minor` say which.
 */
int ncfg_unifi_access_point_body(const ncfg_unifi_access_point_t *point, const char *network_id,
    const char *passphrase, int major, int minor, const char *current, ncfg_buf_t *out,
    char *err, size_t err_size);

/* The words the Integration API spells an access point's security with. */
const char *ncfg_unifi_security_word(const ncfg_security_t *security);

#endif /* NCFG_UNIFI_H */
