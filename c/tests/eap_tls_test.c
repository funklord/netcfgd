/*
 * EAP's TLS tunnel (`ncfg/eap_tls.h`, project.md 10.1105) against a TLS server that
 * is not ours: OpenSSL's `s_server`, over a loopback socket, with certificates
 * `openssl` makes for the test. The master secret is checked against the server's
 * own key log and the MSK against `openssl kdf TLS1-PRF`, so neither comparison is
 * this tree's code agreeing with itself. Skipped, and said, where no `openssl` is.
 *
 * Bounded: every server runs under `timeout 20` and accepts one connection, every
 * read waits at most 5 s, and the scratch directory is removed by name at the end.
 */
#include "ncfg/eap_tls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int     failures;
static char    dir[256];
/* Each side's random, as it crossed the wire: a hello's, after the record's five
 * bytes, the handshake's four and the version's two. */
static uint8_t client_random_seen[32];
static uint8_t server_random_seen[32];
static int     randoms_seen;

static int check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
	return condition;
}

static int run(const char *command)
{
	char line[2048];

	(void)snprintf(line, sizeof(line), "cd '%s' && { %s; } > /dev/null 2>&1", dir, command);
	return system(line) == 0;
}

static size_t slurp(const char *name, uint8_t *out, size_t cap)
{
	char   path[512];
	FILE  *file;
	size_t got;

	(void)snprintf(path, sizeof(path), "%s/%s", dir, name);
	file = fopen(path, "rb");
	if (!file) {
		return 0;
	}
	got = fread(out, 1, cap, file);
	(void)fclose(file);
	return got;
}

static int make_certificates(void)
{
	return run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
	           "-subj /CN=test-ca -keyout ca.key -out ca.pem") &&
	    run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
	        "-subj /CN=other-ca -keyout other.key -out other.pem") &&
	    run("openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "
	        "-subj /CN=radius -keyout server.key -out server.csr && "
	        "printf 'subjectAltName=DNS:radius.example.test\\n' > san.ext && "
	        "openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 "
	        "-extfile san.ext -out server.pem") &&
	    run("openssl req -newkey rsa:2048 -nodes -subj /CN=station -keyout client.key -out client.csr && "
	        "openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 "
	        "-out client.pem");
}

/* One s_server on PORT, in the background, with EXTRA options; its output to server.out. */
static void serve(int port, const char *extra)
{
	char command[1024];

	(void)snprintf(command, sizeof(command),
	    "cd '%s' && rm -f server.out keylog && (sleep 3 | timeout 20 openssl s_server -accept %d -naccept 1 "
	    "-tls1_2 -cert server.pem -key server.key -keylogfile keylog -quiet %s "
	    "> server.out 2>&1 &)",
	    dir, port, extra);
	(void)system(command);
}

static int connect_to(int port)
{
	struct sockaddr_in to;
	int                tries;

	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_port = htons((uint16_t)port);
	to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	for (tries = 0; tries < 50; tries++) {
		const int fd = socket(AF_INET, SOCK_STREAM, 0);

		if (fd >= 0 && connect(fd, (struct sockaddr *)&to, sizeof(to)) == 0) {
			return fd;
		}
		if (fd >= 0) {
			(void)close(fd);
		}
		(void)usleep(100000);
	}
	return -1;
}

/* The tunnel run over FD until it finishes or fails. */
static ncfg_eap_tunnel_step_t converse(ncfg_eap_tls_t *tls, int fd)
{
	static uint8_t         in[NCFG_EAP_MESSAGE_MAX];
	static uint8_t         out[NCFG_EAP_MESSAGE_MAX];
	ncfg_eap_tunnel_t      tunnel;
	ncfg_eap_tunnel_step_t step;
	size_t                 out_length = 0;
	ssize_t                got = 0;
	int                    rounds;

	ncfg_eap_tls_tunnel(tls, &tunnel);
	step = tunnel.step(tunnel.context, 0, NULL, 0, out, sizeof(out), &out_length);
	randoms_seen = 0;
	if (out_length >= 43u && out[0] == 0x16u && out[5] == 1u) {
		memcpy(client_random_seen, out + 11, 32u);
		randoms_seen = 1;
	}
	for (rounds = 0; rounds < 100; rounds++) {
		struct pollfd wait = { fd, POLLIN, 0 };

		if (out_length && write(fd, out, out_length) != (ssize_t)out_length) {
			return NCFG_EAP_TUNNEL_FAILED;
		}
		if (step != NCFG_EAP_TUNNEL_MORE) {
			return step;
		}
		if (poll(&wait, 1, 5000) != 1 || (got = read(fd, in, sizeof(in))) <= 0) {
			return NCFG_EAP_TUNNEL_FAILED;
		}
		if (randoms_seen == 1 && got >= 43 && in[0] == 0x16u && in[5] == 2u) {
			memcpy(server_random_seen, in + 11, 32u);
			randoms_seen = 2;
		}
		step = tunnel.step(tunnel.context, 0, in, (size_t)got, out, sizeof(out), &out_length);
	}
	return NCFG_EAP_TUNNEL_FAILED;
}

static void hex(const uint8_t *bytes, size_t length, char *out)
{
	size_t i;

	for (i = 0; i < length; i++) {
		(void)sprintf(out + 2u * i, "%02x", bytes[i]);
	}
	out[2u * length] = '\0';
}

typedef struct {
	const char *ca;
	const char *server_name;
	uint8_t     method;
	const char *server_extra;
} attempt_t;

static char last_why[200];

static ncfg_eap_tunnel_step_t attempt(const attempt_t *how, int port, ncfg_eap_tls_t **kept)
{
	static uint8_t          ca[16384];
	static uint8_t          cert[16384];
	static uint8_t          key[16384];
	ncfg_eap_tls_settings_t settings;
	ncfg_eap_tls_t         *tls;
	char                    why[200];
	ncfg_eap_tunnel_step_t  step;
	int                     fd;

	memset(&settings, 0, sizeof(settings));
	settings.method = how->method;
	settings.ca = ca;
	settings.ca_length = slurp(how->ca, ca, sizeof(ca));
	settings.server_name = how->server_name;
	settings.client_cert = cert;
	settings.client_cert_length = slurp("client.pem", cert, sizeof(cert));
	settings.private_key = key;
	settings.private_key_length = slurp("client.key", key, sizeof(key));
	settings.identity = "alice";
	settings.password = "correct horse";
	settings.password_length = 13u;
	tls = ncfg_eap_tls_new(&settings, why, sizeof(why));
	if (!tls) {
		printf("eap_tls_test: no tunnel: %s\n", why);
		return NCFG_EAP_TUNNEL_FAILED;
	}
	serve(port, how->server_extra);
	fd = connect_to(port);
	step = fd >= 0 ? converse(tls, fd) : NCFG_EAP_TUNNEL_FAILED;
	if (fd >= 0) {
		(void)usleep(200000);
		(void)close(fd);
	}
	(void)usleep(300000);
	(void)snprintf(last_why, sizeof(last_why), "%s", ncfg_eap_tls_why(tls));
	if (kept) {
		*kept = tls;
	} else {
		ncfg_eap_tls_free(tls);
	}
	return step;
}

static void keys_are_tls_own(ncfg_eap_tls_t *tls)
{
	ncfg_eap_tunnel_t tunnel;
	uint8_t           msk[NCFG_EAP_MSK_LEN];
	char              keylog[4096] = "";
	char              line[2048];
	char              client_random[65];
	char              master[97];
	uint8_t           expected[NCFG_EAP_MSK_LEN * 2u + 8u];
	size_t            have;
	char             *at;

	ncfg_eap_tls_tunnel(tls, &tunnel);
	have = slurp("keylog", (uint8_t *)keylog, sizeof(keylog) - 1u);
	keylog[have] = '\0';
	at = strstr(keylog, "CLIENT_RANDOM ");
	if (!check(at && sscanf(at, "CLIENT_RANDOM %64s %96s", client_random, master) == 2,
	        "  the server logged the session's master secret")) {
		return;
	}
	check(tunnel.msk(tunnel.context, msk), "  and the tunnel gives an MSK");
	/* The PRF by OpenSSL, over the master the server logged and the randoms as they
	 * crossed the wire. */
	{
		char server_hex[65];
		char seen_hex[65];

		if (!check(randoms_seen == 2, "  both hellos' randoms were read off the wire")) {
			return;
		}
		hex(client_random_seen, 32u, seen_hex);
		hex(server_random_seen, 32u, server_hex);
		check(strcmp(seen_hex, client_random) == 0, "  the server logged the client random we sent");
		(void)snprintf(line, sizeof(line),
		    "openssl kdf -keylen 64 -kdfopt digest:SHA256 -kdfopt hexsecret:%s "
		    "-kdfopt seed:'client EAP encryption' -kdfopt hexseed:%s -kdfopt hexseed:%s "
		    "-binary TLS1-PRF > msk.expected",
		    master, client_random, server_hex);
	}
	if (!check(run(line) && slurp("msk.expected", expected, sizeof(expected)) == NCFG_EAP_MSK_LEN,
	        "  OpenSSL derives the MSK from the server's master secret")) {
		return;
	}
	check(memcmp(expected, msk, NCFG_EAP_MSK_LEN) == 0,
	    "  and it is the tunnel's: the label, the randoms and the PRF are TLS's own");
}

int main(void)
{
	const int      port = 20000 + (int)(getpid() % 20000);
	ncfg_eap_tls_t *tls = NULL;
	char            why[200];
	ncfg_eap_tls_settings_t none;
	uint8_t         out[4096];
	size_t          have;
	const attempt_t eap_tls = { "ca.pem", "example.test", NCFG_EAP_TYPE_TLS, "-Verify 1 -CAfile ca.pem -cipher ECDHE-ECDSA-AES128-GCM-SHA256" };
	const attempt_t wrong_ca = { "other.pem", NULL, NCFG_EAP_TYPE_TLS, "" };
	const attempt_t wrong_name = { "ca.pem", "radius.example.org", NCFG_EAP_TYPE_TLS, "" };
	const attempt_t mid_label = { "ca.pem", "ample.test", NCFG_EAP_TYPE_TLS, "" };
	const attempt_t ttls = { "ca.pem", "radius.example.test", NCFG_EAP_TYPE_TTLS, "" };

	if (system("command -v openssl > /dev/null 2>&1") != 0) {
		printf("eap_tls_test: skipped: no openssl to be the server\n");
		return 0;
	}
	(void)snprintf(dir, sizeof(dir), "%s/ncfg-eap-tls-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || !check(make_certificates(), "openssl makes a CA, a server and a station certificate")) {
		return 1;
	}

	memset(&none, 0, sizeof(none));
	none.method = NCFG_EAP_TYPE_TLS;
	check(!ncfg_eap_tls_new(&none, why, sizeof(why)) && strstr(why, "no CA"),
	    "no tunnel is made without a CA to check the server by");

	check(attempt(&eap_tls, port, &tls) == NCFG_EAP_TUNNEL_DONE,
	    "EAP-TLS: the handshake with a certificate each finishes the method");
	if (tls) {
		keys_are_tls_own(tls);
		ncfg_eap_tls_free(tls);
		tls = NULL;
	}
	check(attempt(&wrong_ca, port + 1, NULL) == NCFG_EAP_TUNNEL_FAILED &&
	    strstr(last_why, "not signed by the CA"),
	    "a server whose certificate another CA signed is refused, and said why");
	check(attempt(&wrong_name, port + 2, NULL) == NCFG_EAP_TUNNEL_FAILED &&
	    strstr(last_why, "not the server named"),
	    "a server not carrying the name asked for is refused, and said why");
	check(attempt(&mid_label, port + 3, NULL) == NCFG_EAP_TUNNEL_FAILED &&
	    strstr(last_why, "not the server named"),
	    "  and a name that ends in the suffix inside a label is not the suffix");
	check(attempt(&ttls, port + 4, NULL) == NCFG_EAP_TUNNEL_DONE,
	    "TTLS: the handshake, then PAP's attributes into the tunnel");
	have = slurp("server.out", out, sizeof(out));
	if (have && !memmem(out, have, "alice", 5u)) {
		size_t i;

		printf("eap_tls_test: the server printed %zu bytes:", have);
		for (i = 0; i < have && i < 200u; i++) {
			printf(" %02x", out[i]);
		}
		printf("\n");
	}
	check(have >= 8u && memmem(out, have, "\x00\x00\x00\x01\x40\x00\x00\x0d" "alice", 13u) &&
	    memmem(out, have, "\x00\x00\x00\x02\x40\x00\x00\x18" "correct horse", 21u),
	    "  which arrive as User-Name and User-Password, the password padded to 16");

	{
		char cleanup[4096];

		(void)snprintf(cleanup, sizeof(cleanup), "rm -f -- '%s'/ca.key '%s'/ca.pem '%s'/ca.srl '%s'/other.key "
		    "'%s'/other.pem '%s'/server.key '%s'/server.csr '%s'/server.pem '%s'/san.ext",
		    dir, dir, dir, dir, dir, dir, dir, dir, dir);
		(void)system(cleanup);
		(void)snprintf(cleanup, sizeof(cleanup), "rm -f -- '%s'/client.key '%s'/client.csr '%s'/client.pem "
		    "'%s'/server.out '%s'/keylog '%s'/msk.expected && rmdir -- '%s'",
		    dir, dir, dir, dir, dir, dir, dir);
		check(system(cleanup) == 0, "the scratch directory is gone");
	}
	if (failures) {
		printf("eap_tls_test: %d check(s) FAILED\n", failures);
		return 1;
	}
	printf("eap_tls_test: all checks passed\n");
	return 0;
}
