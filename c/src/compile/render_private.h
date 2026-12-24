/*
 * render_private.h -- what the renderer's three sources share.
 *
 * The renderer is one module and three files because it passed a thousand
 * lines in one, and the split is by what a block *is* rather than by size:
 *
 *   render.c         the machinery, host-wide policy, DNS, and the walk
 *   render_link.c    interfaces and wireless networks, which share addressing,
 *                    routes and the eight 802.1X keys
 *   render_device.c  devices, link kinds, bluetooth and linksets
 *
 * **Nothing here is public.** `ncfg/render.h` is the module's face; this is
 * three files agreeing with each other, and it lives beside them rather than
 * under `include/` so that nothing outside the module can come to depend on
 * it. The `ncfg_render_` prefix is not decoration: code-style.md requires a
 * distinct prefix for any symbol that reaches the linker, whether or not it is
 * part of an API, because a bare `quote` here would collide at a call site
 * nobody touched.
 */
#ifndef NCFG_RENDER_PRIVATE_H
#define NCFG_RENDER_PRIVATE_H

#include <stddef.h>

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/render.h"

#define NCFG_COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

/*
 * The word for a value, or NULL where the value is outside the set.
 *
 * NULL rather than a plausible word, which is value.h's rule: a word for a
 * value that is not one is worse than no word. Nothing here can be reached
 * with a value outside its set from a document `ncfg_document_read` produced,
 * because the reader checks every closed set on the way in -- so the second
 * function exists for a document somebody built by hand, where the alternative
 * is a NULL at a `%s` and undefined behaviour in a library that is not allowed
 * to crash.
 */
const char *ncfg_render_word(const char *const *words, size_t count, int which);
const char *ncfg_render_word_or_gap(const char *word);
/* A rate in bits a second, quoted, in the largest unit that holds it exactly:
 * `"5mbit"`, or `"1234567bit"` (render_device.c). */
void ncfg_render_rate(ncfg_buf_t *body, int64_t bits);

/*
 * Record what could not be rendered: "`scope` `name`: what", or "`scope`: what"
 * where the scope is a singleton such as `global`, or bare "what" for the
 * document as a whole.
 *
 * The scope is carried in two pieces rather than pre-joined by every caller
 * because joining it allocates, and an allocation per refusal site would be an
 * error path per refusal site. Here it is one path, and its failure is sticky
 * in `missing->failed`.
 */
void ncfg_render_refuse(ncfg_unrenderable_t *missing, const char *scope, const char *name,
    const char *format, ...);

/*
 * A string as the lexer reads it back.
 *
 * A quote or a backslash left raw would end the string early and produce a
 * file that does not compile -- which takes every *other* block with it, since
 * the loader compiles the whole directory as one document.
 */
void ncfg_render_quote(ncfg_buf_t *out, const char *value);

/* A block's label, bare where the lexer would read it back as an identifier and
 * quoted where it would not -- `eth0.42` bare, `4g0` and `.th0` quoted. */
void ncfg_render_label(ncfg_buf_t *out, const char *name);

/*
 * A credential as the document refers to it -- **never as its value.**
 *
 * The provider is written only when it is not the default, which keeps an
 * ordinary `psk` reading as `@secret:home-wifi` rather than as something with
 * machinery in it.
 */
void ncfg_render_quote_secret(ncfg_buf_t *out, const ncfg_secret_ref_t *reference);

/*
 * One value bare, several as a list.
 *
 * Both are legal and the compiler reads either; a single-element list is noise
 * in a file somebody has to read. A DNS server list and a linkset's members
 * are always bracketed, which is what `always_bracket` is for.
 *
 * The entries are joined as they arrive rather than held in an array, so an
 * entry may be quoted, escaped or built up a piece at a time without this
 * needing to know which: `next` opens the slot and hands back the buffer to
 * write it into.
 */
typedef struct {
	ncfg_buf_t joined;
	size_t     count;
} ncfg_render_list_t;

void        ncfg_render_list_init(ncfg_render_list_t *list);
void        ncfg_render_list_free(ncfg_render_list_t *list);
ncfg_buf_t *ncfg_render_list_next(ncfg_render_list_t *list);
void        ncfg_render_list_emit(ncfg_buf_t *body, const char *indent, const char *key,
               const ncfg_render_list_t *list, int always_bracket);

/* `override ` when the base defines this block, nothing when it does not, with
 * the blank line and the block word that always precede a name. */
void ncfg_render_opening(ncfg_buf_t *text, const char *kind, const char *name,
    const ncfg_overrides_t *overrides);

/* One DNS scope. Returns whether it wrote a block at all, which the callers
 * that have an empty-block meaning need; see the definition. */
int ncfg_render_dns(const ncfg_dns_policy_t *dns, const char *indent, ncfg_buf_t *body);

void ncfg_render_interface(const ncfg_interface_t *interface, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
/* One `access_point` block. In `render_link.c` with the networks, because it
 * reuses that file's `render_security` and `quote_ssid`. */
void ncfg_render_access_point(const ncfg_access_point_t *point,
    const ncfg_overrides_t *overrides, ncfg_buf_t *text, ncfg_unrenderable_t *missing);

/* One `dns_record` block (0303). */
void ncfg_render_dns_record(const ncfg_dns_record_t *record, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);

/* One `block_list` block (0305). */
void ncfg_render_block_list(const ncfg_block_list_t *list, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);

/* One `managed_switch` block, a switch set over SNMP (10.1117). */
void ncfg_render_managed_switch(const ncfg_managed_switch_t *sw, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
/* One `swconfig` block, a router's switch (10.1094). */
void ncfg_render_swconfig(const ncfg_swconfig_t *sw, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
/* One `unifi` block, a UniFi controller (10.1114). */
void ncfg_render_unifi(const ncfg_unifi_t *unifi, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
/* One `host_list` block (10.591). */
void ncfg_render_zone(const ncfg_zone_t *zone, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
void ncfg_render_host_list(const ncfg_host_list_t *list, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);

/* One `mesh` block, beside the access point's for the same reason. */
void ncfg_render_mesh(const ncfg_mesh_t *mesh, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);

void ncfg_render_network(const ncfg_wifi_network_t *network, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text, ncfg_unrenderable_t *missing);
/* Takes the document, because undoing the ingress shaper is a question about
 * two devices: the one that asked for it and the `ifb` it was expanded into. */
void ncfg_render_device(const ncfg_device_t *device, const ncfg_overrides_t *overrides,
    const ncfg_document_t *document, ncfg_buf_t *text, ncfg_unrenderable_t *missing);
void ncfg_render_bluetooth(const ncfg_bluetooth_device_t *device,
    const ncfg_overrides_t *overrides, ncfg_buf_t *text);
void ncfg_render_linkset(const ncfg_linkset_t *set, const ncfg_overrides_t *overrides,
    ncfg_buf_t *text);

#endif /* NCFG_RENDER_PRIVATE_H */
