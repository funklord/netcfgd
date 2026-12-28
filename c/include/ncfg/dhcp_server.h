/*
 * dhcp_server.h -- a DHCPv4 server, which netcfgd configures and does not
 * run itself (decision 0297).
 *
 * WHAT THIS IS
 *   netcfgd decides what an interface hands out and gives that to dnsmasq,
 *   one instance per interface with its DNS side off -- the split ra.h makes
 *   for radvd, and for its reason: a program that answers other machines'
 *   requests has a parser and a timer loop facing the network.
 *
 * WHAT WAS MEASURED, dnsmasq 2.91
 *   With `port=0` it offers no DNS server unless `dhcp-option=6` names one,
 *   and offers its own address as the router. Two instances on two
 *   interfaces both serve, with `bind-interfaces`. `dhcp-authoritative`
 *   refuses at once a client asking for an address from another network.
 *
 * WHERE THE FILES GO
 *   `<run>/dhcp-server/<iface>.conf`, `.pid`, `.log` and `.leases`, for
 *   hostapd's reason. The lease file is the record of who has which address,
 *   and is kept across a restart, so a changed range does not cost every
 *   client its lease.
 */
#ifndef NCFG_DHCP_SERVER_H
#define NCFG_DHCP_SERVER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ncfg/document.h"
#include "ncfg/observed.h"

#define NCFG_DHCP_SERVER_PATH_MAX 512
#define NCFG_DHCP_SERVER_SUMMARY_MAX 512

/* What one server blocks at most, and the largest list file read (0305).
 * Measured: 300,000 names start dnsmasq in 0.56 s and cost it about 26 MB. */
#define NCFG_BLOCK_NAMES_MAX 1048576
#define NCFG_BLOCK_FILE_MAX (64ull * 1024ull * 1024ull)

/* Where a block list's files are kept when nobody privileged chose otherwise.
 * A `file` under it is ordinary for any caller; one anywhere else names where
 * root's fetch writes and is root's to name (privilege.c, 10.760). The GUI
 * offers it. */
#define NCFG_BLOCK_LIST_DIR "/var/lib/netcfgd/block"

/* `<run>/dhcp-server/<iface>.block`, the names the server refuses (0305). */
int ncfg_dhcp_server_block_path(const char *run, const char *iface, char *out,
    size_t out_size, char *err, size_t err_size);

/* Whether a block list's file is there to read and within the bound. */
int ncfg_block_list_file_usable(const char *path);

/*
 * A digest of what a server blocks -- the lists it names, their names, and
 * their files' contents -- into `out`, and the number of lists; 0 where it
 * blocks nothing. A refreshed file is a changed digest.
 */
size_t ncfg_dhcp_server_block_digest(const ncfg_document_t *document,
    const ncfg_dhcp_server_t *server, uint32_t *out);

/*
 * Fetch one block list file from `url` into `path` with curl (0305), for
 * `ncfg block fetch`; `program` is the curl to run, or NULL to find one. The
 * file is replaced only by a download holding at least one name, whose count
 * goes to `names_out`. 0 with a sentence, the old file kept.
 */
int ncfg_block_list_fetch(const char *url, const char *path, const char *program,
    size_t *names_out, char *err, size_t err_size);

/* Write the names a server blocks to `path` (0305). 0 with a sentence. */
int ncfg_dhcp_server_block_write(const ncfg_document_t *document,
    const ncfg_dhcp_server_t *server, const char *path, char *err, size_t err_size);

int ncfg_dhcp_server_config_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_dhcp_server_pid_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size);
int ncfg_dhcp_server_leases_path(const char *run, const char *iface, char *out, size_t out_size,
    char *err, size_t err_size);

/*
 * One line saying what an interface serves -- its range, lease and DNS
 * servers, as `192.168.1.100-192.168.1.249, 43200 s, dns 9.9.9.9`. The
 * generated file carries it as its second line and the planner computes it
 * from the document, so a changed policy is a difference an operator can
 * read in the plan. 0 where the interface serves nothing it can work out.
 */
/* `document` supplies the router's DNS records (0303), which a forwarding
 * server answers; NULL for none. */
int ncfg_dhcp_server_summary(const ncfg_document_t *document, const ncfg_interface_t *interface,
    char *out, size_t out_size);

/* The summary a running server's file carries, into `out`; 0 for none. */
int ncfg_dhcp_server_recorded(const char *run, const char *iface, char *out, size_t out_size);

/* Why a running server's file says its forwarder was left out (10.827) --
 * dnsmasq's own line about port 53 -- into `out`, cut to fit; 0 where it was
 * not. */
int ncfg_dhcp_server_forwarder_off(const char *run, const char *iface, char *out,
    size_t out_size);

/* And why its DHCPv6 range was left out (10.828); 0 where it was not. */
int ncfg_dhcp_server_dhcpv6_off(const char *run, const char *iface, char *out, size_t out_size);

/* The resolver file a forwarding dnsmasq reads its upstream servers from: its
 * own default, which netcfgd's file does not change. */
#define NCFG_DHCP_SERVER_UPSTREAM "/etc/resolv.conf"

/* Where a running forwarder's upstream was a link as it started and is not
 * that link now (10.1092) -- `PATH -> TARGET`, as its file recorded it, into
 * `out`; 0 where it was no link, or still is the same one. dnsmasq watches
 * the target it followed, so it never reads what took the link's place. */
int ncfg_dhcp_server_upstream_moved(const char *run, const char *iface, char *out,
    size_t out_size);

/*
 * dnsmasq's configuration for one interface. Pure, so what is served can be
 * checked without serving it. Allocated; free with `free`. NULL with a
 * sentence where the interface's policy cannot be worked out.
 */
/* `block_path` is the file the server's block lists were written to, read
 * with `conf-file=`; NULL for none (0305). */
char *ncfg_dhcp_server_render(const ncfg_document_t *document, const ncfg_interface_t *interface,
    const char *leases_path, const char *block_path, char *err, size_t err_size);

/* The same, with a part left out and a line saying why, for the plan to
 * read back: `forwarder_off` drops `dns_forward`, because port 53 could not
 * be had, and offers the interface's own address as the resolver (10.827);
 * `dhcpv6_off` drops `range6`, because this dnsmasq has no DHCPv6 (10.828).
 * NULL keeps a part. */
char *ncfg_dhcp_server_render_without(const ncfg_document_t *document,
    const ncfg_interface_t *interface, const char *leases_path, const char *block_path,
    const char *forwarder_off, const char *dhcpv6_off, char *err, size_t err_size);

/*
 * Start serving on one interface. `program` is the dnsmasq to run, or NULL
 * to find one. 0 with a sentence naming what failed, quoting dnsmasq.
 */
int ncfg_dhcp_server_start(const char *run, const ncfg_document_t *document,
    const ncfg_interface_t *interface, const char *program, char *err, size_t err_size);

/*
 * Stop serving on one interface: by the pid file dnsmasq wrote, checked
 * against `/proc/<pid>/cmdline` naming the configuration netcfgd generated,
 * so an operator's own dnsmasq cannot match. Nothing running is success.
 */
int ncfg_dhcp_server_stop(const char *run, const char *iface, char *err, size_t err_size);

/* The pid of netcfgd's dnsmasq on this interface, or 0. */
pid_t ncfg_dhcp_server_running_pid(const char *run, const char *iface);

/*
 * The name and address netcfgd's DHCP servers have given the host with this
 * MAC (doc/journal.md 10.602): read out of every lease file under
 * `<run>/dhcp-server/`, which dnsmasq keeps as `<expiry> <mac> <address>
 * <name> <client id>`, so it answers for a station on a radio that is itself the served interface
 * and on one bridged into it alike -- a MAC is one host, whichever interface
 * leased to it.
 *
 * A lease that has expired by `now` is not one; an expiry of 0 never does.
 * **The name is the client's, and is untrusted**: it is given only where it
 * is a plain host name -- letters, digits, hyphens and dots, starting with a
 * letter or digit, at most 63 characters -- and otherwise `hostname` is left
 * empty while `address` is still given. 1 where a lease was found, with
 * either buffer possibly empty; 0 where none was.
 */
#define NCFG_DHCP_SERVER_HOSTNAME_MAX 64
int ncfg_dhcp_server_lease_of(const char *run, const char *mac, long long now, char *hostname,
    size_t hostname_size, char *address, size_t address_size);
/* The same for one lease file's text, which is what the fuzzer drives. */
/*
 * Every unexpired lease in a lease file's text (0303), into `out`, which the
 * caller frees with `ncfg_dhcp_server_leases_free`. At most
 * NCFG_DHCP_SERVER_LEASES_MAX are kept: the file is written by dnsmasq from
 * what any machine on the LAN asked for, so its size is not netcfgd's to
 * trust. 0 only for a failed allocation.
 */
#define NCFG_DHCP_SERVER_LEASES_MAX 4096
int ncfg_dhcp_server_leases_in_text(const char *text, long long now,
    ncfg_observed_lease_t **out, size_t *count);
void ncfg_dhcp_server_leases_free(ncfg_observed_lease_t *leases, size_t count);

/*
 * A zone's clients' addresses (10.934): the address each unexpired lease
 * holds whose hardware address is one of `clients`, compared without case,
 * each once -- from given leases, or from every lease file the document's
 * DHCP servers write under `run`, setting `*partial` where a lease file
 * that is there could not be read. The caller frees each string and the
 * array. 0 only for a failed allocation.
 */
int ncfg_dhcp_server_clients_held(const ncfg_observed_lease_t *leases, size_t lease_count,
    char *const *clients, size_t client_count, char ***out, size_t *count);
int ncfg_dhcp_server_zone_clients(const char *run, const ncfg_document_t *document,
    char *const *clients, size_t client_count, char ***out, size_t *count, int *partial);

int ncfg_dhcp_server_lease_in_text(const char *text, const char *mac, long long now,
    char *hostname, size_t hostname_size, char *address, size_t address_size);

#endif /* NCFG_DHCP_SERVER_H */
