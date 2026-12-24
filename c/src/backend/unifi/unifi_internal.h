/*
 * unifi_internal.h -- what the UniFi modules share and nothing else sees
 * (project.md 10.1114).
 */
#ifndef NCFG_UNIFI_INTERNAL_H
#define NCFG_UNIFI_INTERNAL_H

#include "ncfg/unifi.h"

/* The transport in force: HTTPS, or the one a test installed (`tls.c`). */
const ncfg_unifi_transport_t *ncfg_unifi_transport(void);

#endif /* NCFG_UNIFI_INTERNAL_H */
