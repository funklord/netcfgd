/*
 * tls.c -- HTTPS to a UniFi controller, over a TLS connection whose leaf
 * certificate is pinned (project.md 10.1114).
 *
 * THE PIN IS CHECKED INSIDE THE HANDSHAKE
 *   Mbed TLS is told to verify optionally and given no CA, so its own verdict
 *   on a self-signed certificate is "untrusted" and is not what decides. The
 *   verify callback is: at depth 0, the leaf, it hashes the certificate's DER
 *   and compares it with the pin in constant time, and a difference is a
 *   fatal error that ends the handshake -- so a controller that is not the
 *   one recognised never receives the request the key is in. The handshake's
 *   key exchange is still checked against that leaf's key by Mbed TLS, which
 *   is what makes the pin mean the peer holds the certificate's private key.
 *
 * EVERY WAIT IS BOUNDED
 *   The socket is non-blocking and each read and write polls against a
 *   deadline: NCFG_UNIFI_CONNECT_MS to connect and NCFG_UNIFI_REQUEST_MS per
 *   request, which bounds what an observation on the daemon's loop can cost
 *   when a controller stops answering.
 *
 * OR THE SYSTEM'S AUTHORITIES (`ncfg_https_get_public`)
 *   The one other caller asks a server nobody configured, the page a network
 *   names for signing in (project.md 10.1168), and there is no pin for it: the
 *   chain and the name are checked against the authorities the system trusts.
 *
 * ONE CONNECTION FOR A PASS
 *   A pass asks several things in a row, so the connection is kept between
 *   requests and opened again where the controller said it would close it.
 *   A GET that finds a connection the controller closed while idle is sent
 *   again once on a new one; nothing else is, since a POST may have been
 *   carried out before the connection broke.
 */
#include "unifi_internal.h"

#include "ncfg/base.h"
#include "ncfg/log.h"
#include "ncfg/sha256.h"

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* What may be held of one answer, head and body. */
#define ANSWER_MAX (NCFG_HTTP_HEAD_MAX + NCFG_HTTP_BODY_MAX + 4096u)

/* And of a server's nobody chose: a few lines are all it is asked for. */
#define PUBLIC_BODY_MAX (32u * 1024u)

typedef struct {
	int                 fd;
	mbedtls_ssl_config  conf;
	mbedtls_ssl_context ssl;
	int                 ready;    /* conf and ssl initialised */
	int                 open;     /* the handshake is done and nothing closed it */
	int                 used;     /* a request has been answered on it */
	int64_t             deadline; /* monotonic ms */
	char                host[256];
	char                port[8];
	char                url[300];
	/* The pin, or empty to learn one; and what the leaf hashed to. */
	char                pin[NCFG_SHA256_HEX_SIZE];
	char                seen[NCFG_SHA256_HEX_SIZE];
	int                 matched;
	/* The authorities to check the chain by, for a server with no pin; not owned. */
	mbedtls_x509_crt   *authorities;
	const char         *who;  /* what a sentence calls the far side */
	size_t              most; /* what may be held of one answer */
	ncfg_buf_t          in;
} connection_t;

static int64_t now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int left_ms(const connection_t *c)
{
	const int64_t left = c->deadline - now_ms();

	return left <= 0 ? 0 : left > 60000 ? 60000 : (int)left;
}

static int random_bytes(void *context, unsigned char *out, size_t length)
{
	size_t had = 0;

	(void)context;
	while (had < length) {
		const ssize_t got = getrandom(out + had, length - had, 0);

		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			ncfg_log_emitf("unifi", NCFG_LOG_ERROR, "no random bytes from the kernel for TLS: %s",
			    strerror(errno));
			return -1;
		}
		had += (size_t)got;
	}
	return 0;
}

static int wait_for(const connection_t *c, short events)
{
	struct pollfd one;
	int           got;

	one.fd = c->fd;
	one.events = events;
	one.revents = 0;
	do {
		got = poll(&one, 1, left_ms(c));
	} while (got < 0 && errno == EINTR);
	return got;
}

static int tls_send(void *context, const unsigned char *bytes, size_t length)
{
	connection_t *c = context;
	ssize_t       sent;

	for (;;) {
		sent = send(c->fd, bytes, length, MSG_NOSIGNAL);
		if (sent >= 0) {
			return (int)sent;
		}
		if (errno == EINTR) {
			continue;
		}
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			return MBEDTLS_ERR_NET_SEND_FAILED;
		}
		if (wait_for(c, POLLOUT) <= 0) {
			return MBEDTLS_ERR_SSL_TIMEOUT;
		}
	}
}

static int tls_receive(void *context, unsigned char *bytes, size_t length)
{
	connection_t *c = context;
	ssize_t       got;

	for (;;) {
		got = recv(c->fd, bytes, length, 0);
		if (got >= 0) {
			return (int)got;
		}
		if (errno == EINTR) {
			continue;
		}
		if (errno == ECONNRESET) {
			return MBEDTLS_ERR_NET_CONN_RESET;
		}
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			return MBEDTLS_ERR_NET_RECV_FAILED;
		}
		if (wait_for(c, POLLIN) <= 0) {
			return MBEDTLS_ERR_SSL_TIMEOUT;
		}
	}
}

/* Two hex texts of one length, compared without stopping at the first
 * difference, so the time taken says nothing about how much matched. */
static int same_text(const char *a, const char *b, size_t length)
{
	unsigned char difference = 0;
	size_t        at;

	for (at = 0; at < length; at++) {
		difference |= (unsigned char)(a[at] ^ b[at]);
	}
	return difference == 0u;
}

static int verify(void *context, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
	connection_t *c = context;

	if (c->authorities) {
		if (depth == 0) {
			ncfg_sha256_hex(crt->raw.p, crt->raw.len, c->seen);
		}
		return 0; /* and `flags` as Mbed TLS found them, which decide */
	}
	/* What any certificate but the leaf says is not asked: the pin is the
	 * leaf's, and a chain of the controller's own making proves nothing. */
	*flags = 0;
	if (depth != 0) {
		return 0;
	}
	ncfg_sha256_hex(crt->raw.p, crt->raw.len, c->seen);
	if (!c->pin[0]) {
		return 0;
	}
	c->matched = same_text(c->seen, c->pin, NCFG_SHA256_HEX_SIZE - 1u);
	if (!c->matched) {
		/* Fatal: the handshake ends here, before anything is sent. */
		return MBEDTLS_ERR_X509_FATAL_ERROR;
	}
	return 0;
}

/* "https://HOST[:PORT]" into its host and port; the compiler has checked it. */
static int split_url(const char *url, connection_t *c, char *err, size_t err_size)
{
	const char *host;
	const char *end;
	size_t      length;

	if (!url || strncmp(url, "https://", 8) != 0) {
		ncfg_error_set(err, err_size, "`%s` is not an https:// address", url ? url : "");
		return 0;
	}
	host = url + 8;
	if (*host == '[') {
		end = strchr(host, ']');
		if (!end) {
			ncfg_error_set(err, err_size, "`%s` has an IPv6 address with no `]`", url);
			return 0;
		}
		length = (size_t)(end - host - 1);
		if (length == 0u || length >= sizeof(c->host)) {
			ncfg_error_set(err, err_size, "`%s` has no host", url);
			return 0;
		}
		memcpy(c->host, host + 1, length);
		c->host[length] = '\0';
		end++;
	} else {
		end = strchr(host, ':');
		length = end ? (size_t)(end - host) : strlen(host);
		if (length == 0u || length >= sizeof(c->host)) {
			ncfg_error_set(err, err_size, "`%s` has no host", url);
			return 0;
		}
		memcpy(c->host, host, length);
		c->host[length] = '\0';
		end = host + length;
	}
	(void)snprintf(c->port, sizeof(c->port), "%s", *end == ':' ? end + 1 : "443");
	(void)snprintf(c->url, sizeof(c->url), "%s", url);
	return 1;
}

/* A connected non-blocking socket, within the deadline. */
static int connect_socket(connection_t *c, char *err, size_t err_size)
{
	struct addrinfo  hints;
	struct addrinfo *found = NULL;
	struct addrinfo *one;
	char             last[NCFG_ERROR_MAX];
	int              got;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV;
	got = getaddrinfo(c->host, c->port, &hints, &found);
	if (got != 0) {
		ncfg_error_set(err, err_size, "%s at %s could not be found: %s", c->who, c->url,
		    gai_strerror(got));
		return 0;
	}
	(void)snprintf(last, sizeof(last), "no address");
	for (one = found; one; one = one->ai_next) {
		int       fd = socket(one->ai_family, one->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
		    one->ai_protocol);
		int       problem = 0;
		socklen_t size = sizeof(problem);

		if (fd < 0) {
			(void)snprintf(last, sizeof(last), "%s", strerror(errno));
			continue;
		}
		if (connect(fd, one->ai_addr, one->ai_addrlen) == 0 || errno == EINPROGRESS) {
			c->fd = fd;
			if (wait_for(c, POLLOUT) > 0 &&
			    getsockopt(fd, SOL_SOCKET, SO_ERROR, &problem, &size) == 0 && problem == 0) {
				freeaddrinfo(found);
				return 1;
			}
			(void)snprintf(last, sizeof(last), "%s",
			    problem ? strerror(problem) : "no answer in time");
		} else {
			(void)snprintf(last, sizeof(last), "%s", strerror(errno));
		}
		c->fd = -1;
		(void)close(fd);
	}
	freeaddrinfo(found);
	ncfg_error_set(err, err_size, "%s at %s could not be reached: %s", c->who, c->url,
	    last);
	return 0;
}

static void connection_end(connection_t *c)
{
	if (c->open) {
		(void)mbedtls_ssl_close_notify(&c->ssl);
	}
	if (c->ready) {
		mbedtls_ssl_free(&c->ssl);
		mbedtls_ssl_config_free(&c->conf);
		c->ready = 0;
	}
	if (c->fd >= 0) {
		(void)close(c->fd);
		c->fd = -1;
	}
	c->open = 0;
	c->used = 0;
	ncfg_buf_free(&c->in);
	ncfg_buf_init(&c->in, c->most);
}

/* A host that is an address takes no SNI (RFC 6066 3). */
static int is_address(const char *host)
{
	unsigned char bytes[16];

	return inet_pton(AF_INET, host, bytes) == 1 || inet_pton(AF_INET6, host, bytes) == 1;
}

/*
 * What each URL's last handshake was shown, so an observation whose
 * controller was not recognised can say which certificate it met (10.1123).
 * A handshake that showed nothing forgets the URL's. Few: a document names a
 * handful of controllers, and an evicted one is only "cannot say".
 */
#define PRESENTED_MAX 8u

static pthread_mutex_t presented_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	char url[300];
	char seen[NCFG_SHA256_HEX_SIZE];
} presented[PRESENTED_MAX];
static size_t presented_next;

static void presented_note(const char *url, const char *seen)
{
	size_t at;

	pthread_mutex_lock(&presented_lock);
	for (at = 0; at < PRESENTED_MAX; at++) {
		if (strcmp(presented[at].url, url) == 0) {
			break;
		}
	}
	if (at == PRESENTED_MAX && seen[0]) {
		at = presented_next;
		presented_next = (presented_next + 1u) % PRESENTED_MAX;
	}
	if (at < PRESENTED_MAX) {
		if (seen[0]) {
			(void)snprintf(presented[at].url, sizeof(presented[at].url), "%s", url);
			(void)snprintf(presented[at].seen, sizeof(presented[at].seen), "%s", seen);
		} else {
			memset(&presented[at], 0, sizeof(presented[at]));
		}
	}
	pthread_mutex_unlock(&presented_lock);
}

static int https_presented(void *context, const char *url, char out[NCFG_UNIFI_PIN_SIZE])
{
	size_t at;
	int    found = 0;

	(void)context;
	out[0] = '\0';
	pthread_mutex_lock(&presented_lock);
	for (at = 0; url && at < PRESENTED_MAX; at++) {
		if (presented[at].url[0] && strcmp(presented[at].url, url) == 0) {
			(void)snprintf(out, NCFG_UNIFI_PIN_SIZE, "sha256:%s", presented[at].seen);
			found = 1;
			break;
		}
	}
	pthread_mutex_unlock(&presented_lock);
	return found;
}

/* Connect and shake hands, holding to the pin; 0 with a sentence. */
static int connection_start(connection_t *c, char *err, size_t err_size)
{
	int result;

	c->deadline = now_ms() + NCFG_UNIFI_CONNECT_MS;
	c->matched = 0;
	c->seen[0] = '\0';
	if (!connect_socket(c, err, err_size)) {
		if (!c->authorities) {
			presented_note(c->url, "");
		}
		return 0;
	}
	mbedtls_ssl_config_init(&c->conf);
	mbedtls_ssl_init(&c->ssl);
	c->ready = 1;
	if ((result = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
	         MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
		ncfg_error_set(err, err_size, "TLS could not be set up (%d)", result);
		connection_end(c);
		return 0;
	}
	mbedtls_ssl_conf_min_tls_version(&c->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_authmode(&c->conf,
	    c->authorities ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_OPTIONAL);
	if (c->authorities) {
		mbedtls_ssl_conf_ca_chain(&c->conf, c->authorities, NULL);
	}
	mbedtls_ssl_conf_verify(&c->conf, verify, c);
	mbedtls_ssl_conf_rng(&c->conf, random_bytes, NULL);
	if ((result = mbedtls_ssl_setup(&c->ssl, &c->conf)) != 0) {
		ncfg_error_set(err, err_size, "TLS could not be set up (%d)", result);
		connection_end(c);
		return 0;
	}
	/* A name to check takes the host whatever it is: an address in a public
	 * certificate is compared too, and none given would check nothing. */
	(void)mbedtls_ssl_set_hostname(&c->ssl,
	    is_address(c->host) && !c->authorities ? NULL : c->host);
	mbedtls_ssl_set_bio(&c->ssl, c, tls_send, tls_receive, NULL);
	do {
		result = mbedtls_ssl_handshake(&c->ssl);
	} while (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE);
	if (!c->authorities) {
		presented_note(c->url, c->seen);
	}
	if (c->pin[0] && c->seen[0] && !c->matched) {
		ncfg_log_emitf("unifi", NCFG_LOG_ERROR, "the controller at %s presented a certificate "
		    "whose SHA-256 is %s, not the one its block pins; nothing was sent to it", c->url,
		    c->seen);
		ncfg_error_set(err, err_size, "the controller at %s is not the one recognised: its "
		    "certificate is sha256:%s, and the block's `certificate` says another -- a new "
		    "certificate, or another machine at that address", c->url, c->seen);
		connection_end(c);
		return 0;
	}
	if (result != 0) {
		ncfg_error_set(err, err_size, "TLS with %s at %s failed%s (%d)", c->who, c->url,
		    result == MBEDTLS_ERR_SSL_TIMEOUT ? ": no answer in time" : "", result);
		connection_end(c);
		return 0;
	}
	if (!c->seen[0] || (c->pin[0] && !c->matched)) {
		ncfg_error_set(err, err_size, "%s at %s presented no certificate", c->who, c->url);
		connection_end(c);
		return 0;
	}
	c->open = 1;
	ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "connected to %s with %s", c->url,
	    mbedtls_ssl_get_ciphersuite(&c->ssl));
	return 1;
}

static void *https_open(void *context, const char *url, const char *certificate, char *err,
    size_t err_size)
{
	connection_t *c;

	(void)context;
	if (!certificate || strncmp(certificate, "sha256:", 7) != 0 ||
	    strlen(certificate + 7) != NCFG_SHA256_HEX_SIZE - 1u) {
		ncfg_error_set(err, err_size, "the controller at %s has no certificate to be "
		    "recognised by", url ? url : "");
		return NULL;
	}
	c = calloc(1, sizeof(*c));
	if (!c) {
		ncfg_error_set(err, err_size, "out of memory connecting to a controller");
		return NULL;
	}
	c->fd = -1;
	c->who = "the controller";
	c->most = ANSWER_MAX;
	ncfg_buf_init(&c->in, c->most);
	(void)snprintf(c->pin, sizeof(c->pin), "%s", certificate + 7);
	if (!split_url(url, c, err, err_size) || !connection_start(c, err, err_size)) {
		connection_end(c);
		ncfg_buf_free(&c->in);
		free(c);
		return NULL;
	}
	return c;
}

static void https_close(void *connection)
{
	connection_t *c = connection;

	if (!c) {
		return;
	}
	connection_end(c);
	ncfg_buf_free(&c->in);
	free(c);
}

/* Whether a path is one this program wrote: a slash, then nothing a request
 * line could be broken by. */
static int path_valid(const char *path)
{
	size_t at;

	if (!path || path[0] != '/') {
		return 0;
	}
	for (at = 0; path[at]; at++) {
		const unsigned char one = (unsigned char)path[at];

		if (one <= 0x20u || one >= 0x7fu) {
			return 0;
		}
	}
	return 1;
}

/* Read until one whole answer is in `c->in`; 1, 0 with a sentence, or -1
 * where the connection was closed before a byte of it came. */
static int read_answer(connection_t *c, int *status, ncfg_buf_t *body, int *closes, char *err,
    size_t err_size)
{
	unsigned char    chunk[16384];
	ncfg_http_head_t head;
	int              eof = 0;

	for (;;) {
		size_t consumed = 0;
		int    got = 0;
		int    head_got;

		head_got = ncfg_http_head_parse(c->in.data ? c->in.data : "", c->in.length, &head, err,
		    err_size);
		if (head_got < 0) {
			return 0;
		}
		if (head_got > 0) {
			const int bodiless = (head.status >= 100 && head.status < 200) ||
			    head.status == 204 || head.status == 304;
			const int to_end = !bodiless && !head.chunked && head.content_length < 0;

			*closes = head.closes || to_end;
			if (!to_end || eof) {
				got = ncfg_http_response_parse(c->in.data, c->in.length, status, body,
				    &consumed, err, err_size);
				if (got < 0) {
					return 0;
				}
				if (got > 0) {
					return 1;
				}
			}
		}
		if (eof) {
			if (c->in.length == 0u) {
				return -1;
			}
			ncfg_error_set(err, err_size, "%s closed the connection in the middle "
			    "of its answer", c->who);
			return 0;
		}
		got = mbedtls_ssl_read(&c->ssl, chunk, sizeof(chunk));
		if (got == MBEDTLS_ERR_SSL_WANT_READ || got == MBEDTLS_ERR_SSL_WANT_WRITE) {
			continue;
		}
		if (got == 0 || got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ||
		    got == MBEDTLS_ERR_NET_CONN_RESET) {
			eof = 1;
			c->open = 0;
			continue;
		}
		if (got < 0) {
			ncfg_error_set(err, err_size, "reading what %s answered failed%s (%d)", c->who,
			    got == MBEDTLS_ERR_SSL_TIMEOUT ? ": no answer in time" : "", got);
			return 0;
		}
		ncfg_buf_add(&c->in, chunk, (size_t)got);
		if (ncfg_buf_failed(&c->in)) {
			ncfg_error_set(err, err_size, "what %s answered runs past %zu bytes", c->who,
			    c->most);
			return 0;
		}
	}
}

/* Write the whole request; 1, 0 with a sentence, -1 where the connection
 * had been closed under it. */
static int write_request(connection_t *c, const ncfg_buf_t *request, char *err, size_t err_size)
{
	size_t written = 0;

	while (written < request->length) {
		const int got = mbedtls_ssl_write(&c->ssl, (const unsigned char *)request->data + written,
		    request->length - written);

		if (got == MBEDTLS_ERR_SSL_WANT_READ || got == MBEDTLS_ERR_SSL_WANT_WRITE) {
			continue;
		}
		if (got == MBEDTLS_ERR_NET_CONN_RESET || got == MBEDTLS_ERR_NET_SEND_FAILED ||
		    got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
			return written == 0u ? -1 : 0;
		}
		if (got < 0) {
			ncfg_error_set(err, err_size, "sending to %s failed%s (%d)", c->who,
			    got == MBEDTLS_ERR_SSL_TIMEOUT ? ": no answer in time" : "", got);
			return 0;
		}
		written += (size_t)got;
	}
	return 1;
}

static int https_request(void *connection, const char *method, const char *path,
    const char *api_key, const char *body, size_t body_length, int *status, ncfg_buf_t *response,
    char *err, size_t err_size)
{
	connection_t *c = connection;
	ncfg_buf_t    request;
	int           attempt;
	int           idempotent = strcmp(method, "GET") == 0;

	if (!c || !path_valid(path) || (api_key && strpbrk(api_key, "\r\n")) ||
	    (!api_key && !c->authorities)) {
		ncfg_error_set(err, err_size, "a request to a controller that cannot be written");
		return 0;
	}
	ncfg_buf_init(&request, NCFG_HTTP_BODY_MAX + 4096u);
	ncfg_buf_addf(&request, "%s %s HTTP/1.1\r\nHost: %s%s%s%s%s\r\nUser-Agent: netcfgd\r\n"
	    "Accept: %s\r\n", method, path, strchr(c->host, ':') ? "[" : "",
	    c->host, strchr(c->host, ':') ? "]" : "", strcmp(c->port, "443") ? ":" : "",
	    strcmp(c->port, "443") ? c->port : "",
	    c->authorities ? "application/captive+json" : "application/json");
	if (api_key) {
		ncfg_buf_add_text(&request, "X-API-KEY: ");
		ncfg_buf_add_text(&request, api_key);
		ncfg_buf_add_text(&request, "\r\n");
	}
	if (body) {
		ncfg_buf_addf(&request, "Content-Type: application/json\r\nContent-Length: %zu\r\n",
		    body_length);
	}
	ncfg_buf_add_text(&request, "\r\n");
	if (body) {
		ncfg_buf_add(&request, body, body_length);
	}
	if (ncfg_buf_failed(&request)) {
		ncfg_error_set(err, err_size, "out of memory writing a request");
		ncfg_buf_free(&request);
		return 0;
	}
	for (attempt = 0; attempt < 2; attempt++) {
		const int reused = c->used;
		int       closes = 0;
		int       got;

		if (!c->open && !connection_start(c, err, err_size)) {
			break;
		}
		c->deadline = now_ms() + NCFG_UNIFI_REQUEST_MS;
		ncfg_buf_free(&c->in);
		ncfg_buf_init(&c->in, c->most);
		ncfg_buf_free(response);
		ncfg_buf_init(response, NCFG_HTTP_BODY_MAX);
		got = write_request(c, &request, err, err_size);
		if (got > 0) {
			got = read_answer(c, status, response, &closes, err, err_size);
		}
		if (got > 0) {
			c->used = 1;
			if (closes) {
				connection_end(c);
			}
			explicit_bzero(request.data, request.length);
			ncfg_buf_free(&request);
			return 1;
		}
		connection_end(c);
		/* Closed while idle, before the request was answered at all: once
		 * more on a new connection, for a request that may be repeated. */
		if (got < 0 && reused && idempotent && attempt == 0) {
			ncfg_log_emitf("unifi", NCFG_LOG_VERBOSE, "the controller at %s had closed an idle "
			    "connection; asking again on a new one", c->url);
			continue;
		}
		if (got < 0) {
			ncfg_error_set(err, err_size, "%s at %s closed the connection without "
			    "answering", c->who, c->url);
		}
		break;
	}
	explicit_bzero(request.data, request.length);
	ncfg_buf_free(&request);
	return 0;
}

static const ncfg_unifi_transport_t https = { https_open, https_request, https_close, NULL,
	https_presented };
static const ncfg_unifi_transport_t *installed = &https;

void ncfg_unifi_transport_install(const ncfg_unifi_transport_t *transport)
{
	installed = transport ? transport : &https;
}

const ncfg_unifi_transport_t *ncfg_unifi_transport(void)
{
	return installed;
}

int ncfg_unifi_presented(const char *url, char out[NCFG_UNIFI_PIN_SIZE])
{
	out[0] = '\0';
	return url && installed->presented && installed->presented(installed->context, url, out);
}

int ncfg_unifi_fingerprint(const char *url, char out[NCFG_UNIFI_PIN_SIZE], char *err,
    size_t err_size)
{
	connection_t c;
	int          ok;

	memset(&c, 0, sizeof(c));
	c.fd = -1;
	c.who = "the controller";
	c.most = ANSWER_MAX;
	ncfg_buf_init(&c.in, c.most);
	out[0] = '\0';
	ok = split_url(url, &c, err, err_size) && connection_start(&c, err, err_size);
	if (ok) {
		(void)snprintf(out, NCFG_UNIFI_PIN_SIZE, "sha256:%s", c.seen);
	}
	connection_end(&c);
	ncfg_buf_free(&c.in);
	return ok;
}

int ncfg_https_get_public(const char *url, const char *authorities, size_t authorities_length,
    const char *who, int *status, ncfg_buf_t *body, char *err, size_t err_size)
{
	connection_t     c;
	mbedtls_x509_crt chain;
	char             base[sizeof(c.url)];
	const char      *path;
	int              parsed;
	int              ok;

	*status = 0;
	path = url && strncmp(url, "https://", 8) == 0 ? strpbrk(url + 8, "/?#") : NULL;
	if (url && ((path && (size_t)(path - url) >= sizeof(base)) || (!path && strlen(url) >= sizeof(base)))) {
		ncfg_error_set(err, err_size, "the address names a host too long to connect to");
		return 0;
	}
	if (path && *path != '/') {
		ncfg_error_set(err, err_size, "the address has no path to ask for");
		return 0;
	}
	(void)snprintf(base, sizeof(base), "%.*s", path ? (int)(path - url) : (int)strlen(url ? url : ""),
	    url ? url : "");
	mbedtls_x509_crt_init(&chain);
	/* A bundle of every public authority holds a few made in ways this build does
	 * not read: above 0 is how many were passed over, and the rest are in. */
	parsed = authorities_length ? mbedtls_x509_crt_parse(&chain, (const unsigned char *)authorities,
	    authorities_length) : -1;
	if (parsed < 0 || !chain.raw.p) {
		ncfg_error_set(err, err_size, "no authority to check %s by could be read", who);
		mbedtls_x509_crt_free(&chain);
		return 0;
	}
	memset(&c, 0, sizeof(c));
	c.fd = -1;
	c.who = who;
	c.most = NCFG_HTTP_HEAD_MAX + PUBLIC_BODY_MAX;
	c.authorities = &chain;
	ncfg_buf_init(&c.in, c.most);
	ok = split_url(base, &c, err, err_size) &&
	    https_request(&c, "GET", path ? path : "/", NULL, NULL, 0u, status, body, err, err_size);
	connection_end(&c);
	ncfg_buf_free(&c.in);
	mbedtls_x509_crt_free(&chain);
	return ok;
}
