/* station_internal.h -- what the two halves of netcfgd's own station share. */
#ifndef NCFG_STATION_INTERNAL_H
#define NCFG_STATION_INTERNAL_H

#include "ncfg/eap_tls.h"
#include "ncfg/station.h"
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
	const uint8_t *mobility;   /* AKM 4's (10.1112): the mobility domain element, whole, 5 bytes */
	const uint8_t *ft;         /* and the FT element, id and length included */
	size_t         ft_length;
} ncfg_wpa_key_data_t;

/* 1, or 0 where an element runs past the end or the group key is there twice. */
int ncfg_wpa_key_data_read(const uint8_t *data, size_t length, ncfg_wpa_key_data_t *out);

/*
 * An 802.1X network's settings in the station's file (10.1105, `enterprise.c`): its
 * `eap` lines, written into TEXT of CAP, their length or 0 where they do not fit; one
 * line's words after `eap ` taken, 1 or 0 for one that is none of them; and whether
 * what was read is enough to join by.
 */
size_t ncfg_station_eap_lines(const ncfg_station_eap_t *eap, char *text, size_t cap);
int ncfg_station_eap_line(ncfg_station_eap_t *eap, char *words);
int ncfg_station_eap_complete(const ncfg_station_eap_t *eap);

/* At the join: the CA, the certificate and key or the password read, from their files and
 * through STATION's secrets, and the TLS tunnel made of them, each wiped after. NULL with WHY. */
ncfg_eap_tls_t *ncfg_station_eap_open(const ncfg_station_t *station, char *why, size_t why_size);

#endif /* NCFG_STATION_INTERNAL_H */
