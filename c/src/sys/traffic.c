/*
 * traffic.c -- what traffic.h says: the kernel's connections read, and two looks at them
 * told apart by device.
 */
#include "ncfg/traffic.h"

#include "ncfg/log.h"
#include "ncfg/netlink.h"
#include "ncfg/wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

#define ACCOUNTING "/proc/sys/net/netfilter/nf_conntrack_acct"
/* The daemon answers nobody else meanwhile. */
#define LOOK_SECONDS 5

void ncfg_traffic_free(ncfg_traffic_t *traffic)
{
	free(traffic->seen);
	free(traffic->rows);
	free(traffic->now);
	memset(traffic, 0, sizeof(*traffic));
}

/* ---- where an address is ------------------------------------------------- */

int ncfg_traffic_net(const char *cidr, int own, ncfg_traffic_net_t *out)
{
	char          text[NCFG_TRAFFIC_ADDRESS_MAX];
	const char   *slash = cidr ? strchr(cidr, '/') : NULL;
	const size_t  length = slash ? (size_t)(slash - cidr) : 0u;
	unsigned long prefix;
	char         *end = NULL;

	if (length == 0u || length >= sizeof(text)) {
		return 0;
	}
	memcpy(text, cidr, length);
	text[length] = '\0';
	memset(out, 0, sizeof(*out));
	out->family = strchr(text, ':') ? AF_INET6 : AF_INET;
	out->own = own;
	prefix = strtoul(slash + 1, &end, 10);
	if (inet_pton(out->family, text, out->bytes) != 1 || end == slash + 1 || *end ||
	    prefix > (out->family == AF_INET6 ? 128u : 32u)) {
		return 0;
	}
	out->prefix = own ? (out->family == AF_INET6 ? 128u : 32u) : (unsigned)prefix;
	return 1;
}

static int within(const ncfg_traffic_net_t *net, const uint8_t *address)
{
	const size_t  whole = net->prefix / 8u;
	const uint8_t rest = (uint8_t)(0xff00u >> (net->prefix % 8u));

	return memcmp(net->bytes, address, whole) == 0 &&
	    (net->prefix % 8u == 0u || ((net->bytes[whole] ^ address[whole]) & rest) == 0);
}

typedef enum { AWAY, OURS, OWN, NOWHERE } place_t;

static place_t place_of(const ncfg_traffic_net_t *nets, size_t count, int family, const uint8_t *address)
{
	place_t place = AWAY;
	size_t  at;

	/* A group's, a loopback's or a link's own address is no way to the internet. */
	if (family == AF_INET ? address[0] >= 224u || address[0] == 127u || address[0] == 0u
	                      : address[0] == 0xffu || (address[0] == 0xfeu && (address[1] & 0xc0u) == 0x80u)) {
		return NOWHERE;
	}
	for (at = 0; at < count; at++) {
		if (nets[at].family == family && within(&nets[at], address)) {
			if (nets[at].own) {
				return OWN;
			}
			place = OURS;
		}
	}
	return place;
}

/* ---- a connection --------------------------------------------------------- */

static int nested(const ncfg_wire_attrs_t *area, uint16_t kind, ncfg_wire_attrs_t *out)
{
	ncfg_wire_attr_t attr;

	if (ncfg_wire_attrs_find(area, kind, &attr, NULL, 0) != NCFG_WIRE_OK) {
		return 0;
	}
	ncfg_wire_attrs_start(out, attr.value, attr.length);
	return 1;
}

static int sender_of(const ncfg_wire_attrs_t *message, uint16_t tuple, int *family, uint8_t *out)
{
	ncfg_wire_attrs_t area;
	ncfg_wire_attrs_t ip;
	ncfg_wire_attr_t  attr;

	if (!nested(message, tuple, &area) || !nested(&area, CTA_TUPLE_IP, &ip)) {
		return 0;
	}
	if (ncfg_wire_attrs_find(&ip, CTA_IP_V4_SRC, &attr, NULL, 0) == NCFG_WIRE_OK && attr.length == 4u) {
		*family = AF_INET;
	} else if (ncfg_wire_attrs_find(&ip, CTA_IP_V6_SRC, &attr, NULL, 0) == NCFG_WIRE_OK &&
	    attr.length == 16u) {
		*family = AF_INET6;
	} else {
		return 0;
	}
	memcpy(out, attr.value, attr.length);
	return 1;
}

static int bytes_of(const ncfg_wire_attrs_t *message, uint16_t counters, uint64_t *out)
{
	ncfg_wire_attrs_t area;
	ncfg_wire_attr_t  attr;
	size_t            at;

	if (!nested(message, counters, &area) ||
	    ncfg_wire_attrs_find(&area, CTA_COUNTERS_BYTES, &attr, NULL, 0) != NCFG_WIRE_OK ||
	    attr.length != 8u) {
		return 0;
	}
	for (*out = 0, at = 0; at < 8u; at++) {
		*out = (*out << 8) | attr.value[at];
	}
	return 1;
}

int ncfg_traffic_parse(const void *payload, size_t length, ncfg_traffic_flow_t *out)
{
	ncfg_wire_attrs_t message;
	ncfg_wire_attr_t  id;
	int               answering = 0;

	memset(out, 0, sizeof(*out));
	if (!payload || length < sizeof(struct nfgenmsg)) {
		return 0;
	}
	ncfg_wire_attrs_start(&message, (const uint8_t *)payload + sizeof(struct nfgenmsg),
	    length - sizeof(struct nfgenmsg));
	/* The answer's sender is who is really behind a forwarded port. */
	if (!sender_of(&message, CTA_TUPLE_ORIG, &out->family, out->from) ||
	    !sender_of(&message, CTA_TUPLE_REPLY, &answering, out->to) || answering != out->family ||
	    ncfg_wire_attrs_find(&message, CTA_ID, &id, NULL, 0) != NCFG_WIRE_OK || id.length != 4u) {
		return 0;
	}
	memcpy(&out->id, id.value, sizeof(out->id));
	out->counted = bytes_of(&message, CTA_COUNTERS_ORIG, &out->sent) &&
	    bytes_of(&message, CTA_COUNTERS_REPLY, &out->answered);
	return 1;
}

/* ---- a look --------------------------------------------------------------- */

void ncfg_traffic_begin(ncfg_traffic_t *traffic, uint64_t now_ms)
{
	traffic->first = !traffic->seen || now_ms - traffic->at_ms > NCFG_TRAFFIC_KEPT_MS;
	traffic->row_count = 0;
	traffic->uncounted = 0;
	traffic->now_count = 0;
	traffic->out_of_memory = 0;
}

static int by_id(const void *left, const void *right)
{
	const uint32_t a = ((const ncfg_traffic_seen_t *)left)->id;
	const uint32_t b = ((const ncfg_traffic_seen_t *)right)->id;

	return (a > b) - (a < b);
}

static ncfg_traffic_row_t *row_of(ncfg_traffic_t *traffic, int own, int family, const uint8_t *address)
{
	char   text[NCFG_TRAFFIC_ADDRESS_MAX] = "";
	size_t at;

	if (!own && !inet_ntop(family, address, text, sizeof(text))) {
		return NULL;
	}
	for (at = 0; at < traffic->row_count; at++) {
		if (traffic->rows[at].own == own && strcmp(traffic->rows[at].address, text) == 0) {
			return &traffic->rows[at];
		}
	}
	if (!traffic->rows) {
		traffic->rows = malloc(NCFG_TRAFFIC_ROWS_MAX * sizeof(*traffic->rows));
		if (!traffic->rows) {
			traffic->out_of_memory = 1;
			return NULL;
		}
	}
	if (traffic->row_count >= NCFG_TRAFFIC_ROWS_MAX) {
		ncfg_log_emitf("traffic", NCFG_LOG_DEBUG, "%s left out: more than %u addresses have connections",
		    text, NCFG_TRAFFIC_ROWS_MAX);
		return NULL;
	}
	memset(&traffic->rows[traffic->row_count], 0, sizeof(*traffic->rows));
	traffic->rows[traffic->row_count].own = own;
	memcpy(traffic->rows[traffic->row_count].address, text, sizeof(text));
	return &traffic->rows[traffic->row_count++];
}

void ncfg_traffic_add(ncfg_traffic_t *traffic, const ncfg_traffic_net_t *nets, size_t net_count,
    const ncfg_traffic_flow_t *flow)
{
	const place_t              from = place_of(nets, net_count, flow->family, flow->from);
	const place_t              to = place_of(nets, net_count, flow->family, flow->to);
	const int                  began = to == AWAY && (from == OURS || from == OWN);
	const ncfg_traffic_seen_t  key = { flow->id, flow->sent, flow->answered };
	const ncfg_traffic_seen_t *before;
	ncfg_traffic_row_t        *row;
	uint64_t                   sent = flow->sent;
	uint64_t                   answered = flow->answered;

	/* Between two of ours it is no use of the internet, nor is one passing through. */
	if (!began && !(from == AWAY && (to == OURS || to == OWN))) {
		return;
	}
	if (!flow->counted) {
		traffic->uncounted++;
	}
	if (traffic->now_count == traffic->now_room) {
		const size_t         room = traffic->now_room ? traffic->now_room * 2u : 256u;
		ncfg_traffic_seen_t *grown = realloc(traffic->now, room * sizeof(*grown));

		if (!grown) {
			traffic->out_of_memory = 1;
			return;
		}
		traffic->now = grown;
		traffic->now_room = room;
	}
	traffic->now[traffic->now_count++] = key;
	row = row_of(traffic, (began ? from : to) == OWN, flow->family, began ? flow->from : flow->to);
	if (!row) {
		return;
	}
	row->connections++;
	if (traffic->first) {
		return;
	}
	before = traffic->seen_count
	    ? bsearch(&key, traffic->seen, traffic->seen_count, sizeof(key), by_id)
	    : NULL;
	/* Fewer than before is another connection given the same number. */
	if (before && before->sent <= sent && before->answered <= answered) {
		sent -= before->sent;
		answered -= before->answered;
	}
	row->up += began ? sent : answered;
	row->down += began ? answered : sent;
}

int ncfg_traffic_end(ncfg_traffic_t *traffic, uint64_t now_ms)
{
	ncfg_traffic_seen_t *was = traffic->seen;

	if (traffic->out_of_memory) {
		traffic->row_count = 0;
		return 0;
	}
	if (!traffic->now) {
		/* No connection at all is a look as well, to be compared with. */
		traffic->now = malloc(sizeof(*traffic->now));
		if (!traffic->now) {
			return 0;
		}
		traffic->now_room = 1u;
	}
	if (traffic->now_count) {
		qsort(traffic->now, traffic->now_count, sizeof(*traffic->now), by_id);
	}
	traffic->over_ms = traffic->first ? 0u : now_ms - traffic->at_ms;
	traffic->at_ms = now_ms;
	traffic->seen = traffic->now;
	traffic->seen_count = traffic->now_count;
	traffic->now = NULL;
	traffic->now_count = 0;
	traffic->now_room = 0;
	free(was);
	return 1;
}

/* ---- whose an address is --------------------------------------------------- */

void ncfg_traffic_held_by(ncfg_traffic_t *traffic, const char *address, const char *mac)
{
	size_t at;

	for (at = 0; at < traffic->row_count; at++) {
		if (!traffic->rows[at].own && strcmp(traffic->rows[at].address, address) == 0) {
			(void)snprintf(traffic->rows[at].mac, sizeof(traffic->rows[at].mac), "%s", mac);
		}
	}
}

static int most_first(const void *left, const void *right)
{
	const ncfg_traffic_row_t *a = left;
	const ncfg_traffic_row_t *b = right;
	const uint64_t            of_a = a->down + a->up;
	const uint64_t            of_b = b->down + b->up;

	if (of_a != of_b) {
		return of_a < of_b ? 1 : -1;
	}
	return strcmp(a->address, b->address);
}

void ncfg_traffic_join(ncfg_traffic_t *traffic)
{
	size_t kept = 0;
	size_t at;
	size_t one;

	for (at = 0; at < traffic->row_count; at++) {
		const ncfg_traffic_row_t row = traffic->rows[at];

		for (one = 0; one < kept; one++) {
			if (row.mac[0] && strcasecmp(traffic->rows[one].mac, row.mac) == 0) {
				break;
			}
		}
		if (one == kept) {
			traffic->rows[kept++] = row;
			continue;
		}
		traffic->rows[one].down += row.down;
		traffic->rows[one].up += row.up;
		traffic->rows[one].connections += row.connections;
		/* The one people know a device by. */
		if (strchr(traffic->rows[one].address, ':') && !strchr(row.address, ':')) {
			memcpy(traffic->rows[one].address, row.address, sizeof(row.address));
		}
	}
	traffic->row_count = kept;
	if (kept) {
		qsort(traffic->rows, kept, sizeof(*traffic->rows), most_first);
	}
}

/* ---- the kernel ----------------------------------------------------------- */

typedef struct {
	ncfg_traffic_t           *traffic;
	const ncfg_traffic_net_t *nets;
	size_t                    net_count;
	unsigned                  unread;
} look_t;

static void one_connection(void *context, const void *payload, size_t length)
{
	look_t             *look = context;
	ncfg_traffic_flow_t flow;

	if (ncfg_traffic_parse(payload, length, &flow)) {
		ncfg_traffic_add(look->traffic, look->nets, look->net_count, &flow);
	} else {
		look->unread++;
	}
}

static void one_neighbour(void *context, const void *payload, size_t length)
{
	char address[NCFG_TRAFFIC_ADDRESS_MAX];
	char mac[18];

	if (ncfg_dump_neighbour(payload, length, address, sizeof(address), mac, sizeof(mac))) {
		ncfg_traffic_held_by(context, address, mac);
	}
}

/* A dump of KIND, its first bytes HEAD, each message given to EACH. */
static int dump(int protocol, uint16_t kind, const void *head, size_t head_length,
    ncfg_netlink_each_t each, void *context, char *err, size_t err_size)
{
	ncfg_netlink_t socket;
	ncfg_buf_t     body;
	int            ok;

	ncfg_buf_init(&body, 0);
	ncfg_buf_add(&body, head, head_length);
	ncfg_netlink_init(&socket);
	ok = ncfg_netlink_open_protocol(&socket, protocol, 0, err, err_size) &&
	    ncfg_netlink_set_timeout(&socket, LOOK_SECONDS, err, err_size) &&
	    ncfg_netlink_request_each(&socket, kind, NLM_F_REQUEST | NLM_F_DUMP, &body, NULL, each, context,
	        err, err_size);
	ncfg_netlink_close(&socket);
	ncfg_buf_free(&body);
	return ok;
}

int ncfg_traffic_read(ncfg_traffic_t *traffic, const ncfg_traffic_net_t *nets, size_t net_count,
    char *err, size_t err_size)
{
	struct nfgenmsg head = { AF_UNSPEC, NFNETLINK_V0, 0 };
	look_t          look = { traffic, nets, net_count, 0 };
	char            why[NCFG_ERROR_MAX] = "";

	if (!dump(NETLINK_NETFILTER, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET, &head, sizeof(head),
	        one_connection, &look, why, sizeof(why))) {
		ncfg_error_set(err, err_size, "the kernel would not list its connections: %s", why);
		return 0;
	}
	if (look.unread) {
		ncfg_log_emitf("traffic", NCFG_LOG_NOTE, "%u of the kernel's connections could not be read",
		    look.unread);
	}
	return 1;
}

int ncfg_traffic_neighbours(ncfg_traffic_t *traffic, char *err, size_t err_size)
{
	struct ndmsg head;

	memset(&head, 0, sizeof(head));
	head.ndm_family = AF_UNSPEC;
	return dump(NETLINK_ROUTE, RTM_GETNEIGH, &head, sizeof(head), one_neighbour, traffic, err, err_size);
}

int ncfg_traffic_count(const char *path, int *begun, char *err, size_t err_size)
{
	FILE *file = fopen(path ? path : ACCOUNTING, "r+e");
	int   is;
	int   ok;

	*begun = 0;
	if (!file) {
		ncfg_error_set(err, err_size, errno == ENOENT
		        ? "this machine follows no connections, as one that neither translates nor filters "
		          "traffic does not, so whose traffic is whose cannot be told"
		        : "connections cannot be counted: %s", strerror(errno));
		return 0;
	}
	is = fgetc(file);
	if (is == '1') {
		(void)fclose(file);
		return 1;
	}
	rewind(file);
	ok = fputs("1\n", file) >= 0;
	ok = fclose(file) == 0 && ok;
	if (!ok) {
		ncfg_error_set(err, err_size, "connections cannot be counted: %s", strerror(errno));
		return 0;
	}
	*begun = 1;
	ncfg_log_emitf("traffic", NCFG_LOG_INFO, "the bytes of each connection are counted from now on");
	return 1;
}
