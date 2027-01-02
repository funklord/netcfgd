/*
 * ncfg_radio.h -- which radio of several a screen with room for one shows.
 *
 * WHY ONE RULE
 *   The tray, the desktop's tray and `ncfg tui` each took the first radio the kernel
 *   listed. On a laptop with a USB radio beside its own, that is the one doing nothing as
 *   often as not: the tray then offered "disconnect" of nothing and ticked no network. Here
 *   rather than in `ncfg_client.h` because `ncfg` links none of that.
 */
#ifndef NCFG_RADIO_H
#define NCFG_RADIO_H

#include <stdint.h>

#include "ncfg_json.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Whether a link with this kind and name is a radio, where the daemon does not say. */
int ncfg_link_is_wireless(const char *kind, const char *name);

/*
 * The radio to show, as its place in the `links` of a `status` answer: the one the internet
 * goes through, else one on a configured network, else one that is not switched off, else
 * any; the first of equals. -1 where there is none.
 */
int32_t ncfg_radio_main(const ncfg_json_doc_t *doc, uint32_t status);

/* The radio an access point of this machine runs on, the same way. -1 where none does. */
int32_t ncfg_radio_offering(const ncfg_json_doc_t *doc, uint32_t status);

#ifdef __cplusplus
}
#endif

#endif
