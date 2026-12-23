/* station_internal.h -- what the two halves of netcfgd's own station share. */
#ifndef NCFG_STATION_INTERNAL_H
#define NCFG_STATION_INTERNAL_H

#include "ncfg/wpa.h"

#define NCFG_WPA_AT_MIC 81
#define NCFG_WPA_AT_DATA 99

/* A frame of this side's into OUT, of NCFG_WPA_REPLY_MAX, its MIC left zero. NONCE
 * may be NULL. The length. */
size_t ncfg_wpa_frame_write(uint8_t *out, uint16_t info, const uint8_t replay[8],
    const uint8_t *nonce, const uint8_t *data, size_t data_length);

/* What key data carries, once unwrapped, pointing into it. */
typedef struct {
	const uint8_t *rsn; /* id and length included */
	size_t         rsn_length;
	const uint8_t *gtk;
	size_t         gtk_length;
	uint8_t        gtk_index;
	const uint8_t *igtk;       /* the management group key's 16 bytes (AKM 8) */
	const uint8_t *igtk_pn;    /* its packet number, 6 bytes */
	uint8_t        igtk_index; /* 4 or 5 */
} ncfg_wpa_key_data_t;

/* 1, or 0 where an element runs past the end or the group key is there twice. */
int ncfg_wpa_key_data_read(const uint8_t *data, size_t length, ncfg_wpa_key_data_t *out);

#endif /* NCFG_STATION_INTERNAL_H */
