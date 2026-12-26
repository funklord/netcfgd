/*
 * in_use_test.c -- what is using each link (project.md 10.1041).
 *
 * The holder's NAS and the ml350, as the kernel shows them: -01 serves NFSv3
 * over `br-storage` (eth2 and eth3 its ports) to 10.1.0.5, and the ml350 has
 * the share mounted from 10.1.0.1. The texts are `/proc/net/tcp`,
 * `/proc/net/tcp6` and `/proc/self/mounts` as those machines print them.
 */
#include "ncfg/observe.h"
#include "ncfg/observed.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

static void check(int condition, const char *what)
{
	checks++;
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static ncfg_observed_t *machine(const char *body)
{
	char             text[8192];
	char             message[256] = "";
	ncfg_observed_t *observed;

	(void)snprintf(text, sizeof(text), "{%s}", body);
	observed = ncfg_observed_read(text, strlen(text), message, sizeof(message));
	if (!observed) {
		printf("  fixture observation did not read: %s\n", message);
	}
	return observed;
}

static const ncfg_observed_link_t *link_of(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; observed && at < observed->link_count; at++) {
		if (strcmp(observed->links[at].name, name) == 0) {
			return &observed->links[at];
		}
	}
	return NULL;
}

static int says(const ncfg_observed_t *observed, const char *name, const char *use)
{
	const ncfg_observed_link_t *link = link_of(observed, name);
	size_t                      at;

	for (at = 0; link && at < link->in_use_count; at++) {
		if (strcmp(link->in_use[at], use) == 0) {
			return 1;
		}
	}
	return 0;
}

static size_t uses(const ncfg_observed_t *observed, const char *name)
{
	const ncfg_observed_link_t *link = link_of(observed, name);

	return link ? link->in_use_count : 0u;
}

#define LINK(name, index, master) \
	"{\"name\":\"" name "\",\"index\":" #index ",\"mtu\":9000,\"up\":true," \
	"\"carrier\":true,\"ownership\":\"unknown\"" master "}"

/* The NAS: br-storage over eth2 and eth3, eth0 on the LAN. */
static const char nas[] =
    "\"links\":[" LINK("br-storage", 5, "") "," LINK("eth0", 2, "") ","
    LINK("eth2", 3, ",\"master\":\"br-storage\"") "," LINK("eth3", 4, ",\"master\":\"br-storage\"") "],"
    "\"addresses\":["
    "{\"interface\":\"br-storage\",\"address\":\"10.1.0.1/24\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"address\":\"10.0.0.11/16\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"address\":\"fd00::11/64\",\"ownership\":\"ours\"}],"
    "\"routes\":["
    "{\"interface\":\"br-storage\",\"destination\":\"10.1.0.0/24\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"destination\":\"10.0.0.0/16\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"destination\":\"default\",\"via\":\"10.0.0.1\","
    "\"ownership\":\"ours\"}]";

/*
 * An address as /proc/net/tcp and tcp6 print it: each 32-bit word of it as
 * this machine holds it, `%08X`. Written out as text, the table was a
 * little-endian machine's and failed on MIPS (2026-12-22); made here, it is
 * whichever machine runs the test.
 */
static const char *kernel_hex(const char *text, char *out, size_t size)
{
	unsigned char bytes[16];
	const int     six = strchr(text, ':') != NULL;
	size_t        word;

	memset(bytes, 0, sizeof(bytes));
	out[0] = '\0';
	if (inet_pton(six ? AF_INET6 : AF_INET, text, bytes) != 1) {
		return out;
	}
	for (word = 0; word < (six ? 4u : 1u) && word * 8u + 9u <= size; word++) {
		uint32_t value;

		memcpy(&value, bytes + word * 4u, 4u);
		snprintf(out + word * 8u, size - word * 8u, "%08X", (unsigned)value);
	}
	return out;
}

/* -01's socket table: its NFS connection from the ml350 (10.1.0.5:897 to
 * 10.1.0.1:2049), the listener, and an ssh session on eth0. */
static char nas_tcp[512];

/* An NFS client over IPv6 on eth0: fd00::11 port 2049 from fd00::5. */
static char nas_tcp6[256];

static void tables(void)
{
	char a[40];
	char b[40];
	char c[40];
	char d[40];

	snprintf(nas_tcp, sizeof(nas_tcp),
	    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	    "   0: 00000000:0801 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
	    "   1: %s:0801 %s:0381 01 00000000:00000000 00:00000000 00000000     0        0 0 2\n"
	    "   2: %s:0016 %s:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n",
	    kernel_hex("10.1.0.1", a, sizeof(a)), kernel_hex("10.1.0.5", b, sizeof(b)),
	    kernel_hex("10.0.0.11", c, sizeof(c)), kernel_hex("10.0.0.3", d, sizeof(d)));
	snprintf(nas_tcp6, sizeof(nas_tcp6),
	    "  sl  local_address                         remote_address                        st\n"
	    "   0: %s:0801 %s:03FF 01 0 0\n",
	    kernel_hex("fd00::11", a, sizeof(a)), kernel_hex("fd00::5", b, sizeof(b)));
}

static void a_server_guards_the_link_its_clients_come_over(void)
{
	ncfg_observed_t *observed = machine(nas);
	char             message[128] = "";

	check(observed && ncfg_observe_in_use_from(observed, nas_tcp, NULL, NULL, message,
	                      sizeof(message)),
	    "the server's socket table reads");
	check(says(observed, "br-storage", "nfs server for 10.1.0.5"),
	    "a connection to port 2049 is a client on the link holding the address");
	check(says(observed, "eth2", "nfs server for 10.1.0.5") &&
	        says(observed, "eth3", "nfs server for 10.1.0.5"),
	    "and the bridge's ports carry it too");
	check(says(observed, "eth0", "ssh from 10.0.0.3") && uses(observed, "eth0") == 1u,
	    "an ssh session uses the link it came over, and the listener nothing");

	check(ncfg_observe_in_use_from(observed, NULL, nas_tcp6, NULL, message, sizeof(message)) &&
	        says(observed, "eth0", "nfs server for fd00::5") && uses(observed, "br-storage") == 0u,
	    "an IPv6 client is read, and a second reading forgets the first");
	ncfg_observed_free(observed);
}

/* The ml350: eth0 on the LAN, br-storage 10.1.0.5. */
static const char client[] =
    "\"links\":[" LINK("br-storage", 6, "") "," LINK("eth0", 2, "") ","
    LINK("eth3", 5, ",\"master\":\"br-storage\"") "],"
    "\"addresses\":["
    "{\"interface\":\"br-storage\",\"address\":\"10.1.0.5/24\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"address\":\"10.0.0.3/16\",\"ownership\":\"ours\"}],"
    "\"routes\":["
    "{\"interface\":\"br-storage\",\"destination\":\"10.1.0.0/24\",\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"destination\":\"10.0.0.0/16\",\"metric\":1002,\"ownership\":\"ours\"},"
    "{\"interface\":\"eth0\",\"destination\":\"default\",\"via\":\"10.0.0.1\",\"metric\":1002,"
    "\"ownership\":\"ours\"}]";

static const char client_mounts[] =
    "/dev/sda1 / ext4 rw,relatime 0 0\n"
    "dl180g6-01-ib:/home/funk /home/funk/nas nfs rw,nodev,noatime,vers=3,rsize=1048576,"
    "hard,proto=tcp,timeo=600,retrans=2,sec=sys,mountaddr=10.0.0.11,mountvers=3,"
    "mountport=635,mountproto=udp,local_lock=none,addr=10.1.0.1 0 0\n"
    "far:/srv /mnt/far nfs4 rw,vers=4.2,addr=192.0.2.7,clientaddr=10.0.0.3 0 0\n"
    "tmpfs /run tmpfs rw 0 0\n";

static void a_client_guards_the_link_its_share_is_mounted_over(void)
{
	ncfg_observed_t *observed = machine(client);
	char             message[128] = "";

	check(observed && ncfg_observe_in_use_from(observed, NULL, NULL, client_mounts, message,
	                      sizeof(message)),
	    "the client's mount table reads");
	check(says(observed, "br-storage", "nfs mount from 10.1.0.1") &&
	        says(observed, "eth3", "nfs mount from 10.1.0.1"),
	    "a share is on the link its server's address is routed by, with the bridge's port");
	check(!says(observed, "eth0", "nfs mount from 10.0.0.11"),
	    "`mountaddr=` is not taken for the server's address");
	check(says(observed, "eth0", "nfs mount from 192.0.2.7") && uses(observed, "eth0") == 1u,
	    "an nfs4 share from afar is on the default route's link");
	ncfg_observed_free(observed);
}

/* The estate's operators, as the daemon writes them into its run directory:
 * on the link that reaches each, its port and brackets left off. */
static void an_operator_of_the_estate_uses_the_link_they_reach_it_by(void)
{
	ncfg_observed_t *observed = machine(nas);
	char             message[128] = "";

	check(observed && ncfg_observe_in_use_with(observed, NULL, NULL, NULL,
	                      "10.0.0.3:48090 ml350g6-01\n10.1.0.5 storage-op\n"
	                      "[fd00::3]:48090 v6-op\nnot-an-address x\n"
	                      "10.0.0.4:48090 \xc3\x85sas telefon \xf0\x9f\x93\xb1\n",
	                      message, sizeof(message)),
	    "the operators' file reads");
	check(says(observed, "eth0", "estate operator ml350g6-01 from 10.0.0.3") &&
	        says(observed, "br-storage", "estate operator storage-op from 10.1.0.5") &&
	        says(observed, "eth0", "estate operator v6-op from fd00::3"),
	    "each operator is on the link that reaches them, IPv6 and a bare address too");
	check(says(observed, "eth0", "estate operator \xc3\x85sas telefon \xf0\x9f\x93\xb1 from 10.0.0.4"),
	    "  and a name past ASCII with spaces in it is said whole (10.1138)");
	check(uses(observed, "eth0") == 3u, "and a line that is no address is nothing");
	ncfg_observed_free(observed);
}

static void many_clients_are_counted_not_listed(void)
{
	ncfg_observed_t *observed = machine(nas);
	char             tcp[4096];
	char             message[128] = "";
	size_t           used = 0;
	int              n;
	const ncfg_observed_link_t *bridge;

	for (n = 1; n <= 11; n++) {
		char local[40];
		char remote[40];
		char text[20];

		snprintf(text, sizeof(text), "10.1.0.%d", n + 20);
		used += (size_t)snprintf(tcp + used, sizeof(tcp) - used, "   %d: %s:0801 %s:0381 01 0 0\n",
		    n, kernel_hex("10.1.0.1", local, sizeof(local)), kernel_hex(text, remote, sizeof(remote)));
	}
	check(observed && ncfg_observe_in_use_from(observed, tcp, NULL, NULL, message,
	                      sizeof(message)),
	    "eleven clients read");
	bridge = link_of(observed, "br-storage");
	check(bridge && bridge->in_use_count == 8u &&
	        strcmp(bridge->in_use[7], "and 4 more") == 0,
	    "seven are named and the other four counted");
	ncfg_observed_free(observed);
}

/* The files, as the daemon reads them, from a proc root of the test's. */
static void the_mounts_count_only_in_process_ones_namespace(void)
{
	char                 root[] = "/tmp/in_use_test.XXXXXX";
	char                 path[256];
	ncfg_observe_roots_t roots;
	ncfg_observed_t     *observed = machine(client);
	char                 message[128] = "";
	FILE                *file;

	if (!mkdtemp(root)) {
		check(0, "a proc root is made");
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/self", root);
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/self/ns", root);
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/1", root);
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/1/ns", root);
	(void)mkdir(path, 0700);
	(void)snprintf(path, sizeof(path), "%s/self/mounts", root);
	file = fopen(path, "w");
	if (file) {
		(void)fputs(client_mounts, file);
		(void)fclose(file);
	}
	memset(&roots, 0, sizeof(roots));
	(void)snprintf(roots.proc, sizeof(roots.proc), "%s", root);

	(void)snprintf(path, sizeof(path), "%s/self/ns/net", root);
	(void)symlink("net:[4026531840]", path);
	check(observed && ncfg_observe_in_use(observed, &roots, NULL, message, sizeof(message)) &&
	        uses(observed, "br-storage") == 0u,
	    "where process 1's namespace cannot be read, mounts are not counted");

	(void)snprintf(path, sizeof(path), "%s/1/ns/net", root);
	(void)symlink("net:[4026532000]", path);
	check(ncfg_observe_in_use(observed, &roots, NULL, message, sizeof(message)) &&
	        uses(observed, "br-storage") == 0u,
	    "nor in a namespace other than process 1's");

	(void)unlink(path);
	(void)symlink("net:[4026531840]", path);
	check(ncfg_observe_in_use(observed, &roots, NULL, message, sizeof(message)) &&
	        says(observed, "br-storage", "nfs mount from 10.1.0.1"),
	    "and in process 1's they are");

	memset(&roots, 0, sizeof(roots));
	check(ncfg_observe_in_use(observed, &roots, NULL, message, sizeof(message)) &&
	        says(observed, "br-storage", "nfs mount from 10.1.0.1"),
	    "an empty proc root asks nothing and changes nothing");
	ncfg_observed_free(observed);

	(void)snprintf(path, sizeof(path), "%s/1/ns/net", root);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/self/ns/net", root);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/self/mounts", root);
	(void)unlink(path);
	{
		static const char *const dirs[] = { "self/ns", "self", "1/ns", "1" };
		size_t                   at;
		int                      left = 0;

		for (at = 0; at < sizeof(dirs) / sizeof(dirs[0]); at++) {
			(void)snprintf(path, sizeof(path), "%s/%s", root, dirs[at]);
			left |= rmdir(path) != 0;
		}
		left |= rmdir(root) != 0;
		check(!left, "the proc root is removed whole");
	}
}

int main(void)
{
	tables();
	a_server_guards_the_link_its_clients_come_over();
	a_client_guards_the_link_its_share_is_mounted_over();
	an_operator_of_the_estate_uses_the_link_they_reach_it_by();
	many_clients_are_counted_not_listed();
	the_mounts_count_only_in_process_ones_namespace();
	printf("in_use_test: %d of %d checks failed\n", failures, checks);
	return failures ? 1 : 0;
}
