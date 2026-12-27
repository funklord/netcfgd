/*
 * pmksa.h -- the station's PMKSA cache (project.md 10.1139): a PMK agreed by SAE or by
 * 802.1X with one access point, kept so that the next join to it, or a roam back to it
 * that is not a fast transition, offers the PMK's name in the RSN element and goes
 * straight to the 4-way handshake where the access point still holds it.
 *
 * WHAT IT IS
 *   A bounded table in the station's own memory, keyed by the access point's BSSID, the
 *   SSID and the AKM: the PMK, its PMKID and when it lapses. Nothing in it is written to
 *   a file or a log -- a PMKID is said on the air in the clear, a PMK never -- and an
 *   entry is wiped when it lapses, when it is dropped, when it is replaced and at exit.
 *   Time is the caller's, in milliseconds of one clock, so a test drives its expiry.
 *
 * WHAT IT IS NOT
 *   **Not a passphrase's**: WPA2's PMK is the passphrase's, and there is nothing to
 *   skip. **Not fast transition's**: FT keeps its own key hierarchy for as long as the
 *   mobility domain is held (10.1112). **Not OWE's**: 12.12 allows it, but a cached OWE
 *   join saves one Diffie-Hellman in the association and few access points honour it.
 *   **No opportunistic key caching**: OKC hands one access point's PMK to another of
 *   the network, which the standard leaves optional and hostapd off by default.
 */
#ifndef NCFG_PMKSA_H
#define NCFG_PMKSA_H

#include "ncfg/wpa.h"

#include <stddef.h>
#include <stdint.h>

#define NCFG_PMKSA_PMKID_LEN 16u
/* As many as wpa_supplicant keeps (its pmksa_cache's 32): the access points of a few
 * networks, each once. */
#define NCFG_PMKSA_MAX 32u
/* dot11RSNAConfigPMKLifetime's default, 802.11-2020 Annex C: twelve hours. The station never
 * learns a RADIUS server's Session-Timeout -- that goes to the access point -- so an
 * access point that lets its copy lapse sooner is met by the refusal it gives. */
#define NCFG_PMKSA_LIFETIME_S 43200L

typedef struct {
	int      used;
	uint8_t  bssid[6];
	uint8_t  ssid[32];
	size_t   ssid_length;
	unsigned akm;
	uint8_t  pmk[NCFG_WPA_PMK_LEN];
	uint8_t  pmkid[NCFG_PMKSA_PMKID_LEN];
	long     added_ms;
	long     expires_ms;
} ncfg_pmksa_entry_t;

typedef struct {
	ncfg_pmksa_entry_t entries[NCFG_PMKSA_MAX];
} ncfg_pmksa_t;

/*
 * The PMKID of an 802.1X PMK (802.11-2020 12.7.1.3): the first 128 bits of
 * HMAC-SHA1(PMK, "PMK Name" | AA | SPA) for AKM 1, and of HMAC-SHA-256 over the same for
 * AKM 5. 1, or 0 for another AKM or where the hash could not be had.
 */
int ncfg_pmksa_pmkid(const ncfg_wpa_crypto_t *crypto, unsigned akm, const uint8_t pmk[NCFG_WPA_PMK_LEN],
    const uint8_t aa[6], const uint8_t spa[6], uint8_t out[NCFG_PMKSA_PMKID_LEN]);

/*
 * PMK and PMKID kept for BSSID, SSID and AKM, for LIFETIME_S from NOW_MS: one for the same
 * three replaced, or where the table is full the one that lapses first. 1, or 0 where the
 * SSID is longer than 32 bytes.
 */
int ncfg_pmksa_add(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid, size_t ssid_length,
    unsigned akm, const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t pmkid[NCFG_PMKSA_PMKID_LEN], long lifetime_s,
    long now_ms);

/* The entry for the three that has not lapsed at NOW_MS, or NULL; any that has is wiped. */
const ncfg_pmksa_entry_t *ncfg_pmksa_find(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid,
    size_t ssid_length, unsigned akm, long now_ms);

/* The entry for the three wiped, as an access point that did not take it: 1 where there was one. */
int ncfg_pmksa_drop(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid, size_t ssid_length,
    unsigned akm);

/* Those lapsed at NOW_MS wiped; how many stand. */
size_t ncfg_pmksa_expire(ncfg_pmksa_t *cache, long now_ms);

/* Every entry wiped. */
void ncfg_pmksa_clear(ncfg_pmksa_t *cache);

/*
 * The station process's own table, and whether it is used: on unless switched off, which
 * the station does where NCFG_STATION_PMKSA=off is in its environment (a rig's control).
 * Its clock is CLOCK_BOOTTIME's, which counts a suspend as the access point does.
 */
ncfg_pmksa_t *ncfg_pmksa_station(void);
int ncfg_pmksa_station_on(void);
void ncfg_pmksa_station_switch(int on);
long ncfg_pmksa_now_ms(void);

#endif /* NCFG_PMKSA_H */
