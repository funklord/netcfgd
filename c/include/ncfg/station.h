/*
 * station.h -- netcfgd's own station on one WPA2 network (0348, step 2): it looks,
 * joins, does the key exchange and holds the association until it is lost.
 *
 * WHY IT RUNS FOR AS LONG AS THE NETWORK IS JOINED
 *   An open network is joined by one message, and the kernel keeps it. A network with
 *   a passphrase changes its group key, every hour or every minute, and whoever does
 *   not answer is put out, so somebody has to be there. The association is its
 *   socket's: ended, however it ended, the radio is in no network.
 *
 * ONE ASSOCIATION AND NO MORE
 *   `ncfg_station_hold` returns when it is over and says how. Whether to try again,
 *   and after how long, is the caller's.
 */
#ifndef NCFG_STATION_H
#define NCFG_STATION_H

#include "ncfg/wpa.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
	const char *interface;
	uint8_t     ssid[32];
	size_t      ssid_length;
	uint8_t     pmk[NCFG_WPA_PMK_LEN];
} ncfg_station_t;

typedef enum {
	NCFG_STATION_STOPPED,     /* the caller's descriptor became readable */
	NCFG_STATION_NOT_HEARD,   /* no access point of that name, after a look */
	NCFG_STATION_UNFIT,       /* heard, and none of them one this can join */
	NCFG_STATION_TURNED_AWAY, /* the access point refused it, or never answered */
	NCFG_STATION_NO_KEYS,     /* joined, and the keys were not agreed: most often another passphrase */
	NCFG_STATION_LOST,        /* it was up, and is not any more */
	NCFG_STATION_BROKEN       /* the kernel refused something */
} ncfg_station_end_t;

/*
 * Look, join and hold. STOP is a descriptor that ends it by becoming readable. UP is
 * called once, when ordinary traffic passes. The end, always with a sentence in ERR.
 */
ncfg_station_end_t ncfg_station_hold(const ncfg_station_t *station, const ncfg_wpa_crypto_t *crypto,
    int stop, void (*up)(void *context, const uint8_t bssid[6]), void *context, char *err,
    size_t err_size);

#endif /* NCFG_STATION_H */
