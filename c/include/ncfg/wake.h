/*
 * wake.h -- a device on one of this machine's networks switched on from here (project.md
 * 10.1189).
 */
#ifndef NCFG_WAKE_H
#define NCFG_WAKE_H

#include "ncfg/buf.h"
#include "ncfg/document.h"
#include "ncfg/observed.h"

#include <stddef.h>
#include <stdint.h>

/* Six bytes of 0xff and the address sixteen times. */
#define NCFG_WAKE_FRAME 102u

void ncfg_wake_frame(const uint8_t mac[6], uint8_t out[NCFG_WAKE_FRAME]);

/*
 * The address of ASKED -- a hardware address, or the name or the IP address of a device a
 * DHCP server here keeps an address for or has given one -- and the INTERFACE it is on, NULL
 * where only its hardware address is known. 0 with a sentence where there is none, or two.
 */
int ncfg_wake_find(const ncfg_document_t *document, const ncfg_observed_t *observed,
    const char *asked, uint8_t mac[6], const char **interface, char *err, size_t err_size);

/* Call it, on INTERFACE, or where it is known to be, or on every network this machine is on:
 * the `wake` response, saying which. Whether anything woke nobody can say. */
int ncfg_wake(const ncfg_document_t *document, const ncfg_observed_t *observed, const char *asked,
    const char *interface, ncfg_buf_t *out, char *err, size_t err_size);

int ncfg_wake_encode(const char *device, const char *const *interfaces, size_t count, ncfg_buf_t *out,
    char *err, size_t err_size);

#endif /* NCFG_WAKE_H */
