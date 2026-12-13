/*
 * nft_list.c -- a host list read from files into two kernel sets (10.1017).
 *
 * WHAT THIS IS FOR
 *   A list of a hundred thousand networks -- a threat feed, a country -- is
 *   not configuration anybody writes into a rule, and copied into every rule
 *   that names it, it would be that many kernel rules. So a host list with a
 *   `file` becomes two named interval sets in netcfgd's table, `hosts-NAME-4`
 *   and `hosts-NAME-6`, which a rule looks its address up in, as it looks in
 *   a slot's.
 *
 * WHEN THE FILES ARE READ
 *   When the firewall is planned and when it is applied, never when the
 *   configuration is compiled: the document names the files and holds none
 *   of what is in them, as 0305 does for block lists. The set carries the
 *   digest of what it was filled with in its comment, so the planner sees a
 *   changed file without reading a million elements back.
 *
 * WHAT A FILE MAY HOLD
 *   One entry to a line: an address, a network `ADDRESS/PREFIX` or a range
 *   `FIRST-LAST` of one family. `#` and `;` start a comment, and only the
 *   first word of a line is read, so a feed with columns after the address
 *   is read as published. Anything else is counted and skipped, as a block
 *   list's lines are: a list is somebody else's file.
 *
 * THE BINARY FORM
 *   The holder asked for binary lists as well as text (10.1018): a feed of a
 *   million networks is 20 MB of text and 6 MB of this, and reading it is a
 *   copy rather than a parse. A file whose first nine bytes are
 *   NCFG_NFT_LIST_MAGIC is read as one; anything else as text, so `file`
 *   takes either. After the magic, records, each a kind byte and its bytes:
 *
 *     0x04  an IPv4 network: four address bytes and the prefix length
 *     0x06  an IPv6 network: sixteen address bytes and the prefix length
 *     0x44  an IPv4 range: its first and last address, four bytes each
 *     0x66  an IPv6 range: its first and last address, sixteen bytes each
 *
 *   Addresses in network order. A record of another kind, a prefix past its
 *   family or a range backwards, or a file ending inside a record, and the
 *   whole file is left out: a binary file is written by a program, and one
 *   that does not read is not one to take half of. `ncfg list pack` writes
 *   one from text.
 *
 * WHAT IS LEFT OUT
 *   A file that is missing, past NCFG_NFT_LIST_FILE_MAX, or whose sha256 is
 *   not the one pinned, contributes nothing, and `problem` says which and
 *   why for the plan to warn with. Leaving the firewall without its table
 *   because one feed did not arrive would open everything; a list missing
 *   one file opens only what the file held.
 */
#include "ncfg/nft.h"

#include "ncfg/sha256.h"
#include "ncfg/wire.h"
#include "nft_internal.h"

#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netlink.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* A line longer than any address with its comment is not one. */
#define LIST_LINE_MAX 512u

void ncfg_nft_list_set_name(const char *list, int ipv6, char *out, size_t out_size)
{
	(void)snprintf(out, out_size, "%s%s-%c", NCFG_NFT_LIST_SET_PREFIX, list ? list : "",
	    ipv6 ? '6' : '4');
}

void ncfg_nft_list_free(ncfg_nft_list_t *list)
{
	if (!list) {
		return;
	}
	free(list->ranges[0]);
	free(list->ranges[1]);
	memset(list, 0, sizeof(*list));
}

/* One more range of family `six`, grown by doubling. */
static int push_range(ncfg_nft_list_t *out, int six, const uint8_t *from, const uint8_t *to)
{
	ncfg_nft_list_range_t *one;

	if (out->range_count[0] + out->range_count[1] >= NCFG_NFT_LIST_RANGES_MAX) {
		out->over = 1;
		return 1;
	}
	if (out->range_count[six] == out->range_room[six]) {
		const size_t           room = out->range_room[six] ? out->range_room[six] * 2u : 64u;
		ncfg_nft_list_range_t *grown = realloc(out->ranges[six], room * sizeof(*grown));

		if (!grown) {
			return 0;
		}
		out->ranges[six] = grown;
		out->range_room[six] = room;
	}
	one = &out->ranges[six][out->range_count[six]++];
	memset(one, 0, sizeof(*one));
	memcpy(one->from, from, six ? 16u : 4u);
	memcpy(one->to, to, six ? 16u : 4u);
	return 1;
}

/* An address of either family into `bytes`: 4 or 6, 0 for neither. */
static int address_of(const char *text, uint8_t *bytes)
{
	if (inet_pton(AF_INET, text, bytes) == 1) {
		return 4;
	}
	if (inet_pton(AF_INET6, text, bytes) == 1) {
		return 6;
	}
	return 0;
}

/*
 * One entry -- an address, `ADDRESS/PREFIX` or `FIRST-LAST` -- as the range it
 * covers: 1 with it pushed, 0 for out of memory, -1 for text that is none of
 * them.
 */
int ncfg_nft_list_entry(ncfg_nft_list_t *out, const char *text)
{
	char        host[64];
	uint8_t     from[16];
	uint8_t     to[16];
	const char *slash = strchr(text, '/');
	const char *dash = strchr(text, '-');
	size_t      span = slash ? (size_t)(slash - text) : dash ? (size_t)(dash - text)
	                                                         : strlen(text);
	int         family;
	size_t      width;

	if (span == 0u || span >= sizeof(host) || (slash && dash)) {
		return -1;
	}
	memcpy(host, text, span);
	host[span] = '\0';
	family = address_of(host, from);
	if (!family) {
		return -1;
	}
	width = family == 6 ? 16u : 4u;
	memcpy(to, from, width);
	if (slash) {
		char *stop = NULL;
		long  prefix = strtol(slash + 1, &stop, 10);
		long  bit;

		if (!stop || stop == slash + 1 || *stop != '\0' || prefix < 0 ||
		    prefix > (long)(width * 8u)) {
			return -1;
		}
		/* A network written with host bits set is the network it is in, as
		 * the kernel and nft read one. */
		for (bit = prefix; bit < (long)(width * 8u); bit++) {
			from[bit / 8] = (uint8_t)(from[bit / 8] & ~(0x80u >> (bit % 8)));
			to[bit / 8] = (uint8_t)(to[bit / 8] | (0x80u >> (bit % 8)));
		}
	} else if (dash) {
		if (strlen(dash + 1) >= sizeof(host) || address_of(dash + 1, to) != family ||
		    memcmp(from, to, width) > 0) {
			return -1;
		}
	}
	return push_range(out, family == 6, from, to) ? 1 : 0;
}

/* The first word of a line, NUL-ended in place; NULL where it has none. */
static char *first_word(char *line)
{
	char *end;

	while (*line == ' ' || *line == '\t') {
		line++;
	}
	if (*line == '\0' || *line == '#' || *line == ';') {
		return NULL;
	}
	end = line;
	while (*end && *end != ' ' && *end != '\t' && *end != '#' && *end != ';' &&
	       *end != '\r' && *end != '\n' && *end != ',') {
		end++;
	}
	*end = '\0';
	return line;
}

static void problem(ncfg_nft_list_t *out, const char *path, const char *why)
{
	if (out->problem[0] == '\0') {
		(void)snprintf(out->problem, sizeof(out->problem), "%s %s", path, why);
	}
	out->left_out++;
}

/* A binary list's records (10.1018) into `out`: 1, 0 for out of memory, -1
 * for a file that does not read, with nothing of it kept. */
static int read_binary(ncfg_nft_list_t *out, const uint8_t *bytes, size_t length)
{
	const size_t kept[2] = { out->range_count[0], out->range_count[1] };
	size_t       at = NCFG_NFT_LIST_MAGIC_SIZE;

	while (at < length) {
		const uint8_t kind = bytes[at++];
		const int     six = kind == 0x06u || kind == 0x66u;
		const size_t  width = six ? 16u : 4u;
		uint8_t       from[16];
		uint8_t       to[16];

		if (kind == 0x04u || kind == 0x06u) {
			uint8_t bit;

			if (length - at < width + 1u || bytes[at + width] > width * 8u) {
				goto bad;
			}
			memcpy(from, bytes + at, width);
			memcpy(to, bytes + at, width);
			for (bit = bytes[at + width]; bit < width * 8u; bit++) {
				from[bit / 8u] = (uint8_t)(from[bit / 8u] & ~(0x80u >> (bit % 8u)));
				to[bit / 8u] = (uint8_t)(to[bit / 8u] | (0x80u >> (bit % 8u)));
			}
			at += width + 1u;
		} else if (kind == 0x44u || kind == 0x66u) {
			if (length - at < width * 2u || memcmp(bytes + at, bytes + at + width, width) > 0) {
				goto bad;
			}
			memcpy(from, bytes + at, width);
			memcpy(to, bytes + at + width, width);
			at += width * 2u;
		} else {
			goto bad;
		}
		if (!push_range(out, six, from, to)) {
			return 0;
		}
	}
	return 1;
bad:
	out->range_count[0] = kept[0];
	out->range_count[1] = kept[1];
	return -1;
}

/* One file's entries into `out`; 0 only for out of memory. */
static int read_file(ncfg_nft_list_t *out, const char *path, const char *pin)
{
	struct stat status;
	FILE       *file;
	char       *bytes;
	size_t      length;
	size_t      at;
	size_t      start;
	char        digest[NCFG_SHA256_HEX_SIZE];

	if (stat(path, &status) != 0 || !S_ISREG(status.st_mode)) {
		problem(out, path, "is not there");
		return 1;
	}
	if ((unsigned long long)status.st_size > (unsigned long long)NCFG_NFT_LIST_FILE_MAX) {
		problem(out, path, "is larger than a list file may be");
		return 1;
	}
	file = fopen(path, "rb");
	if (!file) {
		problem(out, path, "cannot be opened");
		return 1;
	}
	bytes = malloc((size_t)status.st_size + 1u);
	if (!bytes) {
		(void)fclose(file);
		return 0;
	}
	length = fread(bytes, 1u, (size_t)status.st_size, file);
	(void)fclose(file);
	bytes[length] = '\0';
	if (pin && pin[0]) {
		ncfg_sha256_hex(bytes, length, digest);
		if (strcmp(digest, pin) != 0) {
			problem(out, path, "is not the file its sha256 pins");
			free(bytes);
			return 1;
		}
	}
	if (length >= NCFG_NFT_LIST_MAGIC_SIZE &&
	    memcmp(bytes, NCFG_NFT_LIST_MAGIC, NCFG_NFT_LIST_MAGIC_SIZE) == 0) {
		const int read = read_binary(out, (const uint8_t *)bytes, length);

		free(bytes);
		if (read < 0) {
			problem(out, path, "is a binary list that does not read");
		}
		return read != 0;
	}
	for (start = 0, at = 0; at <= length; at++) {
		if (at == length || bytes[at] == '\n') {
			char  line[LIST_LINE_MAX];
			char *word;
			int   took;

			if (at - start >= sizeof(line)) {
				out->skipped++;
				start = at + 1u;
				continue;
			}
			memcpy(line, bytes + start, at - start);
			line[at - start] = '\0';
			start = at + 1u;
			word = first_word(line);
			if (!word) {
				continue;
			}
			took = ncfg_nft_list_entry(out, word);
			if (took == 0) {
				free(bytes);
				return 0;
			}
			if (took < 0) {
				out->skipped++;
			}
		}
	}
	free(bytes);
	return 1;
}

static size_t width_of(int six)
{
	return six ? 16u : 4u;
}

static int compare4(const void *left, const void *right)
{
	return memcmp(((const ncfg_nft_list_range_t *)left)->from,
	    ((const ncfg_nft_list_range_t *)right)->from, 4u);
}

static int compare6(const void *left, const void *right)
{
	return memcmp(((const ncfg_nft_list_range_t *)left)->from,
	    ((const ncfg_nft_list_range_t *)right)->from, 16u);
}

/* `bytes` plus one, as a big-endian number; 0 where it wrapped past the top. */
static int next_address(const uint8_t *bytes, uint8_t *out, size_t width)
{
	size_t at = width;

	memcpy(out, bytes, width);
	while (at > 0u) {
		at--;
		if (++out[at] != 0u) {
			return 1;
		}
	}
	return 0;
}

/*
 * Sorted, and overlapping or touching ranges made one: the kernel's interval
 * set refuses two that overlap, and nft merges them the same way before
 * sending.
 */
static void merge(ncfg_nft_list_t *out, int six)
{
	const size_t width = width_of(six);
	size_t       kept = 0;
	size_t       at;

	if (out->range_count[six] == 0u) {
		return;
	}
	qsort(out->ranges[six], out->range_count[six], sizeof(out->ranges[six][0]),
	    six ? compare6 : compare4);
	for (at = 1; at < out->range_count[six]; at++) {
		ncfg_nft_list_range_t *last = &out->ranges[six][kept];
		ncfg_nft_list_range_t *one = &out->ranges[six][at];
		uint8_t                after[16];
		const int              more = next_address(last->to, after, width);

		if (!more || memcmp(one->from, after, width) <= 0) {
			if (memcmp(one->to, last->to, width) > 0) {
				memcpy(last->to, one->to, width);
			}
			continue;
		}
		out->ranges[six][++kept] = *one;
	}
	out->range_count[six] = kept + 1u;
}

int ncfg_nft_list_load(const ncfg_host_list_t *list, ncfg_nft_list_t *out, char *err,
    size_t err_size)
{
	ncfg_buf_t bytes;
	size_t     at;
	int        six;

	memset(out, 0, sizeof(*out));
	if (!list) {
		ncfg_error_set(err, err_size, "no host list to read");
		return 0;
	}
	for (at = 0; at < list->address_count; at++) {
		if (ncfg_nft_list_entry(out, list->addresses[at]) == 0) {
			goto memory;
		}
	}
	for (at = 0; at < list->file_count; at++) {
		if (!read_file(out, list->file[at], at < list->file_sha256_count ? list->file_sha256[at] : NULL)) {
			goto memory;
		}
	}
	merge(out, 0);
	merge(out, 1);
	/* The digest is of what goes into the kernel, so a file reordered or
	 * commented differently is the same list. */
	ncfg_buf_init(&bytes, 0);
	for (six = 0; six < 2; six++) {
		const uint8_t tag = six ? 6u : 4u;

		for (at = 0; at < out->range_count[six]; at++) {
			ncfg_buf_add(&bytes, &tag, 1u);
			ncfg_buf_add(&bytes, out->ranges[six][at].from, width_of(six));
			ncfg_buf_add(&bytes, out->ranges[six][at].to, width_of(six));
		}
	}
	if (ncfg_buf_failed(&bytes)) {
		ncfg_buf_free(&bytes);
		goto memory;
	}
	ncfg_sha256_hex(bytes.data, bytes.length, out->digest);
	ncfg_buf_free(&bytes);
	if (out->over) {
		char most[32];

		(void)snprintf(most, sizeof(most), "%u", (unsigned)NCFG_NFT_LIST_RANGES_MAX);
		problem(out, list->name, "holds more entries than a list may, and is cut at");
		(void)strncat(out->problem, " ", sizeof(out->problem) - strlen(out->problem) - 1u);
		(void)strncat(out->problem, most, sizeof(out->problem) - strlen(out->problem) - 1u);
	}
	return 1;
memory:
	ncfg_nft_list_free(out);
	ncfg_error_set(err, err_size, "out of memory reading host list `%s`", list->name);
	return 0;
}

/* The set's comment: what it was filled with, which the planner compares. */
static void put_list_userdata(ncfg_buf_t *attrs, const char *digest)
{
	uint8_t udata[2u + NCFG_SHA256_HEX_SIZE + 8u];
	int     wrote = snprintf((char *)udata + 2, sizeof(udata) - 2u, "sha256=%s", digest);

	/* libnftnl's set comment, NFTNL_UDATA_SET_COMMENT: type, length, text
	 * and its terminator, which `nft list set` prints as `comment`. */
	udata[0] = NCFG_NFT_UDATA_SET_COMMENT;
	udata[1] = (uint8_t)(wrote + 1);
	ncfg_wire_attr_put(attrs, NFTA_SET_USERDATA, udata, (size_t)wrote + 3u);
}

static void put_element(ncfg_buf_t *list, const uint8_t *key, size_t width, int end)
{
	ncfg_buf_t element;
	ncfg_buf_t data;

	ncfg_buf_init(&element, 0);
	ncfg_buf_init(&data, 0);
	ncfg_wire_attr_put(&data, NFTA_DATA_VALUE, key, width);
	ncfg_wire_attr_put_nested(&element, NFTA_SET_ELEM_KEY, &data);
	if (end) {
		ncfg_nft_put_be32(&element, NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
	}
	ncfg_wire_attr_put_nested(list, NFTA_LIST_ELEM, &element);
	ncfg_buf_free(&data);
	ncfg_buf_free(&element);
}

/* Elements, a message at a time: a netlink attribute's length is 16 bits, so
 * one message holds at most a few thousand. */
static int flush_elements(ncfg_buf_t *transaction, uint32_t *seq, uint32_t *last_acked,
    const char *set_name, uint32_t set_id, ncfg_buf_t *list, char *err, size_t err_size)
{
	ncfg_buf_t attrs;
	int        ok;

	if (list->length == 0u) {
		return 1;
	}
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_str(&attrs, NFTA_SET_ELEM_LIST_TABLE, NCFG_NFT_TABLE);
	ncfg_wire_attr_put_str(&attrs, NFTA_SET_ELEM_LIST_SET, set_name);
	ncfg_nft_put_be32(&attrs, NFTA_SET_ELEM_LIST_SET_ID, set_id);
	ncfg_wire_attr_put_nested(&attrs, NFTA_SET_ELEM_LIST_ELEMENTS, list);
	*last_acked = *seq;
	ok = ncfg_nft_build_message(transaction, NFT_MSG_NEWSETELEM,
	    (uint16_t)(NLM_F_ACK | NLM_F_CREATE), (*seq)++, NFPROTO_INET, &attrs, err, err_size);
	ncfg_buf_free(&attrs);
	ncfg_buf_free(list);
	ncfg_buf_init(list, 0);
	return ok;
}

/*
 * One family's set and its elements, as nft writes `set hosts-NAME-4 { type
 * ipv4_addr; flags interval; elements = { ... } }` -- measured with `nft
 * --debug=netlink`: an end element at the zero address where the first range
 * does not start there, then each range as its first address and, flagged
 * as an end, the address after its last, which is left out where the range
 * runs to the top of the family.
 */
static int list_set(ncfg_buf_t *transaction, uint32_t *seq, uint32_t *last_acked,
    const char *name, const ncfg_nft_list_t *loaded, int six, char *err, size_t err_size)
{
	const size_t                 width = width_of(six);
	const ncfg_nft_list_range_t *ranges = loaded->ranges[six];
	const size_t                 count = loaded->range_count[six];
	const uint32_t               set_id = *seq + 2000000u;
	static const uint8_t         zero[16];
	char                         set_name[NCFG_NFT_NAME_MAX];
	ncfg_buf_t                   attrs;
	ncfg_buf_t                   list;
	size_t                       at;
	size_t                       held = 0;
	int                          ok;

	ncfg_nft_list_set_name(name, six, set_name, sizeof(set_name));
	ncfg_buf_init(&attrs, 0);
	ncfg_wire_attr_put_str(&attrs, NFTA_SET_TABLE, NCFG_NFT_TABLE);
	ncfg_wire_attr_put_str(&attrs, NFTA_SET_NAME, set_name);
	ncfg_nft_put_be32(&attrs, NFTA_SET_FLAGS, NFT_SET_INTERVAL);
	ncfg_nft_put_be32(&attrs, NFTA_SET_KEY_TYPE, six ? 8u : 7u);
	ncfg_nft_put_be32(&attrs, NFTA_SET_KEY_LEN, (uint32_t)width);
	ncfg_nft_put_be32(&attrs, NFTA_SET_ID, set_id);
	put_list_userdata(&attrs, loaded->digest);
	*last_acked = *seq;
	ok = ncfg_nft_build_message(transaction, NFT_MSG_NEWSET,
	    (uint16_t)(NLM_F_ACK | NLM_F_CREATE), (*seq)++, NFPROTO_INET, &attrs, err, err_size);
	ncfg_buf_free(&attrs);
	if (!ok || count == 0u) {
		return ok;
	}
	ncfg_buf_init(&list, 0);
	if (memcmp(ranges[0].from, zero, width) != 0) {
		put_element(&list, zero, width, 1);
		held++;
	}
	for (at = 0; ok && at < count; at++) {
		uint8_t after[16];

		put_element(&list, ranges[at].from, width, 0);
		held++;
		if (next_address(ranges[at].to, after, width)) {
			put_element(&list, after, width, 1);
			held++;
		}
		if (held >= NCFG_NFT_LIST_ELEMENTS_PER_MESSAGE) {
			ok = flush_elements(transaction, seq, last_acked, set_name, set_id, &list, err,
			    err_size);
			held = 0;
		}
	}
	if (ok) {
		ok = flush_elements(transaction, seq, last_acked, set_name, set_id, &list, err,
		    err_size);
	}
	ncfg_buf_free(&list);
	return ok;
}

int ncfg_nft_put_list(ncfg_buf_t *transaction, uint32_t *seq, uint32_t *last_acked,
    const char *name, const ncfg_nft_list_t *loaded, char *err, size_t err_size)
{
	return list_set(transaction, seq, last_acked, name, loaded, 0, err, err_size) &&
	       list_set(transaction, seq, last_acked, name, loaded, 1, err, err_size);
}

/*
 * The digests last computed, by what they were computed from (10.1017).
 *
 * The planner compares a list's sets with its files every pass, every few
 * seconds in the daemon, and a feed can be 64 MiB: reading it each time would
 * be most of what the daemon does. A file's identity -- device, inode, size,
 * modification time to the nanosecond -- moves with any write and with the
 * rename a sync lands a new version by, so where none moved the digest is the
 * last one. The key holds the list's own addresses and pins too, which are
 * the document's and move with an edit of it.
 */
#define DIGEST_CACHE_SLOTS 16u

typedef struct {
	char  *key;
	char   digest[NCFG_SHA256_HEX_SIZE];
	char   problem[512];
} digest_cache_t;

static digest_cache_t digest_cache[DIGEST_CACHE_SLOTS];
static size_t         digest_cache_next;

static int cache_key(const ncfg_host_list_t *list, ncfg_buf_t *key)
{
	size_t at;

	ncfg_buf_addf(key, "%s\n", list->name ? list->name : "");
	for (at = 0; at < list->address_count; at++) {
		ncfg_buf_addf(key, "a %s\n", list->addresses[at]);
	}
	for (at = 0; at < list->file_count; at++) {
		struct stat status;
		const char *pin = at < list->file_sha256_count ? list->file_sha256[at] : "";

		if (stat(list->file[at], &status) != 0) {
			ncfg_buf_addf(key, "f %s absent %s\n", list->file[at], pin);
			continue;
		}
		ncfg_buf_addf(key, "f %s %llu %llu %lld %lld.%09ld %s\n", list->file[at],
		    (unsigned long long)status.st_dev, (unsigned long long)status.st_ino,
		    (long long)status.st_size, (long long)status.st_mtim.tv_sec,
		    (long)status.st_mtim.tv_nsec, pin);
	}
	return !ncfg_buf_failed(key);
}

int ncfg_nft_list_digest(const ncfg_host_list_t *list, char *digest, size_t digest_size,
    char *problem_out, size_t problem_size)
{
	ncfg_buf_t      key;
	ncfg_nft_list_t loaded;
	digest_cache_t *slot;
	size_t          at;

	ncfg_buf_init(&key, 0);
	if (!list || !cache_key(list, &key)) {
		ncfg_buf_free(&key);
		return 0;
	}
	for (at = 0; at < DIGEST_CACHE_SLOTS; at++) {
		if (digest_cache[at].key && strcmp(digest_cache[at].key, ncfg_buf_text(&key)) == 0) {
			(void)snprintf(digest, digest_size, "%s", digest_cache[at].digest);
			(void)snprintf(problem_out, problem_size, "%s", digest_cache[at].problem);
			ncfg_buf_free(&key);
			return 1;
		}
	}
	if (!ncfg_nft_list_load(list, &loaded, NULL, 0)) {
		ncfg_buf_free(&key);
		return 0;
	}
	(void)snprintf(digest, digest_size, "%s", loaded.digest);
	(void)snprintf(problem_out, problem_size, "%s", loaded.problem);
	slot = &digest_cache[digest_cache_next];
	digest_cache_next = (digest_cache_next + 1u) % DIGEST_CACHE_SLOTS;
	free(slot->key);
	slot->key = strdup(ncfg_buf_text(&key));
	(void)snprintf(slot->digest, sizeof(slot->digest), "%s", loaded.digest);
	(void)snprintf(slot->problem, sizeof(slot->problem), "%s", loaded.problem);
	ncfg_nft_list_free(&loaded);
	ncfg_buf_free(&key);
	return 1;
}

/* Whether `from`-`to` is one network, and its prefix length if so. */
static int prefix_of(const uint8_t *from, const uint8_t *to, size_t width, uint8_t *prefix)
{
	size_t bits = width * 8u;
	size_t at;

	/* The first bit from the right where the two differ ends the host part,
	 * which has to be all zeros in `from` and all ones in `to`. */
	while (bits > 0u) {
		const size_t  bit = bits - 1u;
		const uint8_t mask = (uint8_t)(0x80u >> (bit % 8u));
		const int     low = (from[bit / 8u] & mask) != 0;
		const int     high = (to[bit / 8u] & mask) != 0;

		if (low == high) {
			break;
		}
		if (low || !high) {
			return 0;
		}
		bits--;
	}
	for (at = 0; at < bits; at++) {
		const uint8_t mask = (uint8_t)(0x80u >> (at % 8u));

		if ((from[at / 8u] & mask) != (to[at / 8u] & mask)) {
			return 0;
		}
	}
	*prefix = (uint8_t)bits;
	return 1;
}

int ncfg_nft_list_pack(const ncfg_nft_list_t *loaded, ncfg_buf_t *out)
{
	int six;

	ncfg_buf_add(out, NCFG_NFT_LIST_MAGIC, NCFG_NFT_LIST_MAGIC_SIZE);
	for (six = 0; six < 2; six++) {
		const size_t width = width_of(six);
		size_t       at;

		for (at = 0; at < loaded->range_count[six]; at++) {
			const ncfg_nft_list_range_t *one = &loaded->ranges[six][at];
			uint8_t                      prefix;

			if (prefix_of(one->from, one->to, width, &prefix)) {
				const uint8_t kind = six ? 0x06u : 0x04u;

				ncfg_buf_add(out, &kind, 1u);
				ncfg_buf_add(out, one->from, width);
				ncfg_buf_add(out, &prefix, 1u);
			} else {
				const uint8_t kind = six ? 0x66u : 0x44u;

				ncfg_buf_add(out, &kind, 1u);
				ncfg_buf_add(out, one->from, width);
				ncfg_buf_add(out, one->to, width);
			}
		}
	}
	return !ncfg_buf_failed(out);
}
