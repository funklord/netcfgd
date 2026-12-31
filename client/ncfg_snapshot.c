/*
 * ncfg_snapshot.c -- the tar of a configuration, written and read (`ncfg_snapshot.h`).
 */
#include "ncfg_snapshot.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK 512u

/* A ustar header, by where its fields lie. */
#define AT_NAME      0u
#define AT_MODE      100u
#define AT_UID       108u
#define AT_GID       116u
#define AT_SIZE      124u
#define AT_WHEN      136u
#define AT_SUM       148u
#define AT_KIND      156u
#define AT_MAGIC     257u
#define AT_USER      265u
#define AT_GROUP     297u
#define AT_PREFIX    345u
#define NAME_BYTES   100u
#define PREFIX_BYTES 155u

static void say(char *err, size_t err_size, const char *format, ...)
{
	va_list arguments;

	if (err && err_size > 0u) {
		va_start(arguments, format);
		(void)vsnprintf(err, err_size, format, arguments);
		va_end(arguments);
	}
}

void ncfg_snapshot_free(ncfg_snapshot_t *set)
{
	size_t at;

	if (!set) {
		return;
	}
	for (at = 0; at < set->count; at++) {
		free(set->at[at].file);
		free(set->at[at].text);
	}
	free(set->at);
	set->at = NULL;
	set->count = 0;
}

int ncfg_snapshot_name_ok(const char *file, char *err, size_t err_size)
{
	const char *at;
	const char *part = file;

	if (!file || !file[0]) {
		say(err, err_size, "a file in it has no name");
		return 0;
	}
	if (strlen(file) > NCFG_SNAPSHOT_NAME_MAX) {
		say(err, err_size, "`%.60s...` is a longer name than any here", file);
		return 0;
	}
	for (at = file; *at; at++) {
		/* A control character would be written to a terminal with the name. */
		if ((unsigned char)*at < 0x20u || (unsigned char)*at == 0x7fu) {
			say(err, err_size, "a file in it has a control character in its name");
			return 0;
		}
	}
	for (at = file;; at++) {
		if (*at == '/' || *at == '\0') {
			const size_t length = (size_t)(at - part);

			if (length == 0u || (length == 1u && part[0] == '.') ||
			    (length == 2u && part[0] == '.' && part[1] == '.')) {
				say(err, err_size, "`%s` is not a name under the configuration's directory", file);
				return 0;
			}
			part = at + 1;
		}
		if (*at == '\0') {
			return 1;
		}
	}
}

/* Where FILE is, or where it would go. */
static size_t place_of(const ncfg_snapshot_t *set, const char *file, int *found)
{
	size_t at;

	*found = 0;
	for (at = 0; at < set->count; at++) {
		const int order = strcmp(set->at[at].file, file);

		if (order >= 0) {
			*found = order == 0;
			break;
		}
	}
	return at;
}

int ncfg_snapshot_add(ncfg_snapshot_t *set, const char *file, const char *text, size_t length,
    unsigned mode, char *err, size_t err_size)
{
	ncfg_snapshot_file_t  made;
	ncfg_snapshot_file_t *grown;
	size_t                total = length;
	size_t                at;
	int                   found;

	if (!ncfg_snapshot_name_ok(file, err, err_size)) {
		return 0;
	}
	for (at = 0; at < set->count; at++) {
		total += set->at[at].length;
	}
	if (set->count >= NCFG_SNAPSHOT_FILES_MAX || length > NCFG_SNAPSHOT_BYTES_MAX ||
	    total > NCFG_SNAPSHOT_BYTES_MAX) {
		say(err, err_size, "with `%s` it is more than %u files or %u bytes, which is what one holds",
		    file, NCFG_SNAPSHOT_FILES_MAX, NCFG_SNAPSHOT_BYTES_MAX);
		return 0;
	}
	if (length > 0u && memchr(text, '\0', length)) {
		say(err, err_size, "`%s` is not text", file);
		return 0;
	}
	at = place_of(set, file, &found);
	if (found) {
		say(err, err_size, "`%s` is in it twice", file);
		return 0;
	}
	made.file = strdup(file);
	made.text = malloc(length + 1u);
	made.length = length;
	made.mode = mode & 0777u;
	grown = made.file && made.text ? realloc(set->at, (set->count + 1u) * sizeof(*grown)) : NULL;
	if (!grown) {
		free(made.file);
		free(made.text);
		say(err, err_size, "out of memory");
		return 0;
	}
	if (length > 0u) {
		memcpy(made.text, text, length);
	}
	made.text[length] = '\0';
	set->at = grown;
	memmove(&grown[at + 1u], &grown[at], (set->count - at) * sizeof(*grown));
	grown[at] = made;
	set->count++;
	return 1;
}

const ncfg_snapshot_file_t *ncfg_snapshot_find(const ncfg_snapshot_t *set, const char *file)
{
	int          found;
	const size_t at = place_of(set, file, &found);

	return found ? &set->at[at] : NULL;
}

static int file_same(const ncfg_snapshot_file_t *a, const ncfg_snapshot_file_t *b)
{
	return a->length == b->length && memcmp(a->text, b->text, a->length) == 0;
}

int ncfg_snapshot_same(const ncfg_snapshot_t *a, const ncfg_snapshot_t *b)
{
	size_t at;

	if (a->count != b->count) {
		return 0;
	}
	for (at = 0; at < a->count; at++) {
		if (strcmp(a->at[at].file, b->at[at].file) != 0 || !file_same(&a->at[at], &b->at[at])) {
			return 0;
		}
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * The archive
 * ------------------------------------------------------------------------ */

static unsigned sum_of(const unsigned char *header)
{
	unsigned sum = 0;
	size_t   at;

	for (at = 0; at < BLOCK; at++) {
		/* Its own field is counted as spaces. */
		sum += at >= AT_SUM && at < AT_SUM + 8u ? (unsigned)' ' : header[at];
	}
	return sum;
}

/* VALUE in octal, filling WIDTH - 1 digits and a NUL. */
static void octal(unsigned char *field, size_t width, uint64_t value)
{
	size_t at;

	field[width - 1u] = '\0';
	for (at = width - 1u; at > 0u; at--) {
		field[at - 1u] = (unsigned char)('0' + (value & 7u));
		value >>= 3;
	}
}

/* Octal digits, then spaces or NULs to the field's end; anything else is no number. */
static int from_octal(const unsigned char *field, size_t width, uint64_t *out)
{
	uint64_t value = 0;
	size_t   at = 0;
	size_t   digits = 0;

	while (at < width && field[at] == ' ') {
		at++;
	}
	for (; at < width && field[at] >= '0' && field[at] <= '7'; at++, digits++) {
		value = value << 3 | (uint64_t)(field[at] - '0');
	}
	while (at < width && (field[at] == ' ' || field[at] == '\0')) {
		at++;
	}
	*out = value;
	return digits > 0u && at == width;
}

/* FILE split over the two fields a name has. */
static int put_name(unsigned char *header, const char *file)
{
	const size_t length = strlen(file);
	const char  *at;

	if (length <= NAME_BYTES) {
		memcpy(header + AT_NAME, file, length);
		return 1;
	}
	for (at = strchr(file, '/'); at; at = strchr(at + 1, '/')) {
		const size_t before = (size_t)(at - file);

		if (before <= PREFIX_BYTES && length - before - 1u <= NAME_BYTES) {
			memcpy(header + AT_PREFIX, file, before);
			memcpy(header + AT_NAME, at + 1, length - before - 1u);
			return 1;
		}
	}
	return 0;
}

static size_t rounded(size_t length)
{
	return (length + BLOCK - 1u) / BLOCK * BLOCK;
}

char *ncfg_snapshot_tar(const ncfg_snapshot_t *set, int64_t when, size_t *length, char *err,
    size_t err_size)
{
	size_t         total = 2u * BLOCK;
	size_t         at;
	unsigned char *out;
	unsigned char *here;

	for (at = 0; at < set->count; at++) {
		total += BLOCK + rounded(set->at[at].length);
	}
	out = calloc(1u, total);
	if (!out) {
		say(err, err_size, "out of memory");
		return NULL;
	}
	here = out;
	for (at = 0; at < set->count; at++) {
		const ncfg_snapshot_file_t *file = &set->at[at];

		if (!put_name(here, file->file)) {
			say(err, err_size, "`%s` is a longer name than a tar holds", file->file);
			free(out);
			return NULL;
		}
		octal(here + AT_MODE, 8u, file->mode ? file->mode : 0644u);
		octal(here + AT_UID, 8u, 0u);
		octal(here + AT_GID, 8u, 0u);
		octal(here + AT_SIZE, 12u, file->length);
		octal(here + AT_WHEN, 12u, when > 0 ? (uint64_t)when : 0u);
		here[AT_KIND] = '0';
		memcpy(here + AT_MAGIC, "ustar\0" "00", 8u);
		memcpy(here + AT_USER, "root", 4u);
		memcpy(here + AT_GROUP, "root", 4u);
		/* Six digits, a NUL and a space, as every tar writes this one. */
		octal(here + AT_SUM, 7u, sum_of(here));
		here[AT_SUM + 7u] = ' ';
		here += BLOCK;
		memcpy(here, file->text, file->length);
		here += rounded(file->length);
	}
	*length = total;
	return (char *)out;
}

/* A field that ends at its first NUL, or where it is full. */
static size_t field_length(const unsigned char *field, size_t width)
{
	const unsigned char *end = memchr(field, '\0', width);

	return end ? (size_t)(end - field) : width;
}

/* The entry's name, `./` taken off its front and `/` off a directory's end. */
static void name_of(const unsigned char *header, int is_ustar, char *out)
{
	const size_t prefix = is_ustar ? field_length(header + AT_PREFIX, PREFIX_BYTES) : 0u;
	const size_t name = field_length(header + AT_NAME, NAME_BYTES);
	char         whole[PREFIX_BYTES + NAME_BYTES + 2u];
	const char  *from = whole;
	size_t       length = 0;

	if (prefix > 0u) {
		memcpy(whole, header + AT_PREFIX, prefix);
		whole[prefix] = '/';
		length = prefix + 1u;
	}
	memcpy(whole + length, header + AT_NAME, name);
	length += name;
	while (length > 1u && whole[length - 1u] == '/' && header[AT_KIND] == '5') {
		length--;
	}
	whole[length] = '\0';
	while (from[0] == '.' && from[1] == '/') {
		from += 2;
	}
	memcpy(out, from, strlen(from) + 1u);
}

static const char *kind_said(unsigned char kind)
{
	switch (kind) {
	case '1':
	case '2':
		return "a link";
	case '3':
	case '4':
		return "a device";
	case '6':
		return "a pipe";
	default:
		return "of a kind this does not read";
	}
}

static int all_zero(const unsigned char *block)
{
	size_t at;

	for (at = 0; at < BLOCK; at++) {
		if (block[at] != 0u) {
			return 0;
		}
	}
	return 1;
}

static int read_entries(const unsigned char *bytes, size_t length, ncfg_snapshot_t *out, char *err,
    size_t err_size)
{
	size_t at = 0;

	while (length - at >= BLOCK) {
		const unsigned char *header = bytes + at;
		char                 name[PREFIX_BYTES + NAME_BYTES + 2u];
		uint64_t             sum;
		uint64_t             size;
		uint64_t             mode;

		if (all_zero(header)) {
			return 1;
		}
		if (memcmp(header + AT_MAGIC, "ustar", 5u) != 0 ||
		    !from_octal(header + AT_SUM, 8u, &sum) || sum != sum_of(header)) {
			say(err, err_size, at == 0u ? "it is not a tar" : "it is damaged after its first %zu bytes",
			    at);
			return 0;
		}
		/* GNU's own format has other things where ustar has the prefix. */
		name_of(header, header[AT_MAGIC + 5u] == '\0', name);
		at += BLOCK;
		if (header[AT_KIND] == '5') {
			/* A directory of a tar made by hand: what is in it says so itself. */
			if (strcmp(name, ".") != 0 && name[0] && !ncfg_snapshot_name_ok(name, err, err_size)) {
				return 0;
			}
			continue;
		}
		if (!ncfg_snapshot_name_ok(name, err, err_size)) {
			return 0;
		}
		if (header[AT_KIND] != '0' && header[AT_KIND] != '\0') {
			say(err, err_size, "`%s` is %s, and only plain files are taken", name,
			    kind_said(header[AT_KIND]));
			return 0;
		}
		if (!from_octal(header + AT_SIZE, 12u, &size) || !from_octal(header + AT_MODE, 8u, &mode)) {
			say(err, err_size, "`%s` says no size or mode that can be read", name);
			return 0;
		}
		if (size > length - at || rounded((size_t)size) > length - at) {
			say(err, err_size, "it is cut short in `%s`", name);
			return 0;
		}
		if (!ncfg_snapshot_add(out, name, (const char *)bytes + at, (size_t)size, (unsigned)(mode & 0777u),
		        err, err_size)) {
			return 0;
		}
		at += rounded((size_t)size);
	}
	say(err, err_size, at == 0u ? "it is not a tar" : "it is cut short");
	return 0;
}

int ncfg_snapshot_untar(const char *bytes, size_t length, ncfg_snapshot_t *out, char *err,
    size_t err_size)
{
	out->at = NULL;
	out->count = 0;
	if (length > NCFG_SNAPSHOT_TAR_MAX) {
		say(err, err_size, "it is longer than any configuration's backup, %u bytes",
		    NCFG_SNAPSHOT_TAR_MAX);
		return 0;
	}
	if (!read_entries((const unsigned char *)bytes, length, out, err, err_size)) {
		ncfg_snapshot_free(out);
		return 0;
	}
	return 1;
}

/* ------------------------------------------------------------------------ *
 * What differs
 * ------------------------------------------------------------------------ */

typedef struct {
	char  *text;
	size_t length;
	size_t room;
	int    failed;
} said_t;

static void add_said(said_t *said, const char *text, size_t length)
{
	if (!said->failed && said->length + length + 1u > said->room) {
		const size_t room = (said->length + length + 1u) * 2u;
		char        *grown = realloc(said->text, room);

		if (!grown) {
			said->failed = 1;
			return;
		}
		said->text = grown;
		said->room = room;
	}
	if (!said->failed) {
		memcpy(said->text + said->length, text, length);
		said->length += length;
		said->text[said->length] = '\0';
	}
}

static void add_title(said_t *said, const char *file, const char *what)
{
	add_said(said, said->length ? "\n" : "", said->length ? 1u : 0u);
	add_said(said, file, strlen(file));
	add_said(said, what, strlen(what));
}

static size_t line_length(const char *at)
{
	const char *end = strchr(at, '\n');

	return end ? (size_t)(end - at) + 1u : strlen(at);
}

/* TEXT up to END, each line with SIGN before it. */
static void add_lines(said_t *said, const char *text, const char *end, const char *sign)
{
	while (text < end) {
		const size_t length = line_length(text);
		const int    ended = length > 0u && text[length - 1u] == '\n';

		add_said(said, sign, strlen(sign));
		add_said(said, text, ended ? length - 1u : length);
		add_said(said, "\n", 1u);
		text += length;
	}
}

/*
 * What is between the lines both begin with and the lines both end with. Not the
 * shortest account of a change in two places, but always a true one, in one pass.
 */
static void add_change(said_t *said, const char *now, const char *then)
{
	const char *now_end = now + strlen(now);
	const char *then_end = then + strlen(then);

	while (*now && *then) {
		const size_t length = line_length(now);

		if (length != line_length(then) || memcmp(now, then, length) != 0) {
			break;
		}
		now += length;
		then += length;
	}
	for (;;) {
		const char *now_line = now_end;
		const char *then_line = then_end;

		if (now_end == now || then_end == then) {
			break;
		}
		for (now_line--; now_line > now && now_line[-1] != '\n'; now_line--) {
		}
		for (then_line--; then_line > then && then_line[-1] != '\n'; then_line--) {
		}
		if (now_end - now_line != then_end - then_line ||
		    memcmp(now_line, then_line, (size_t)(now_end - now_line)) != 0) {
			break;
		}
		now_end = now_line;
		then_end = then_line;
	}
	add_lines(said, now, now_end, "\t- ");
	add_lines(said, then, then_end, "\t+ ");
}

char *ncfg_snapshot_difference(const ncfg_snapshot_t *now, const ncfg_snapshot_t *then)
{
	said_t said = { NULL, 0, 0, 0 };
	size_t a = 0;
	size_t b = 0;

	add_said(&said, "", 0u);
	while (a < now->count || b < then->count) {
		const int order = a == now->count ? 1
		    : b == then->count            ? -1
		                                  : strcmp(now->at[a].file, then->at[b].file);

		if (order < 0) {
			add_title(&said, now->at[a].file, " would be removed\n");
			a++;
		} else if (order > 0) {
			add_title(&said, then->at[b].file, " would be there again\n");
			add_lines(&said, then->at[b].text, then->at[b].text + then->at[b].length, "\t+ ");
			b++;
		} else {
			if (!file_same(&now->at[a], &then->at[b])) {
				add_title(&said, now->at[a].file, " would change\n");
				add_change(&said, now->at[a].text, then->at[b].text);
			}
			a++;
			b++;
		}
	}
	if (said.failed) {
		free(said.text);
		return NULL;
	}
	return said.text;
}
