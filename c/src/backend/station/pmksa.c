/*
 * pmksa.c -- the station's PMKSA cache (`pmksa.h`, project.md 10.1139).
 */
#include "ncfg/pmksa.h"

#include <string.h>
#include <time.h>

int ncfg_pmksa_pmkid(const ncfg_wpa_crypto_t *crypto, unsigned akm, const uint8_t pmk[NCFG_WPA_PMK_LEN],
    const uint8_t aa[6], const uint8_t spa[6], uint8_t out[NCFG_PMKSA_PMKID_LEN])
{
	uint8_t data[8u + 6u + 6u];
	uint8_t digest[32];
	int     ok;

	if (!crypto || (akm != NCFG_WPA_AKM_8021X && akm != NCFG_WPA_AKM_8021X_SHA256)) {
		return 0;
	}
	memcpy(data, "PMK Name", 8);
	memcpy(data + 8, aa, 6);
	memcpy(data + 14, spa, 6);
	if (akm == NCFG_WPA_AKM_8021X) {
		ok = crypto->hmac_sha1 && crypto->hmac_sha1(crypto->context, pmk, NCFG_WPA_PMK_LEN, data, sizeof(data),
		                              digest);
	} else {
		ok = crypto->hmac_sha256 && crypto->hmac_sha256(crypto->context, pmk, NCFG_WPA_PMK_LEN, data,
		                                sizeof(data), digest);
	}
	if (ok) {
		memcpy(out, digest, NCFG_PMKSA_PMKID_LEN);
	}
	explicit_bzero(digest, sizeof(digest));
	return ok;
}

static int same(const ncfg_pmksa_entry_t *entry, const uint8_t bssid[6], const uint8_t *ssid, size_t ssid_length,
    unsigned akm)
{
	return entry->used && entry->akm == akm && entry->ssid_length == ssid_length &&
	    memcmp(entry->bssid, bssid, 6) == 0 && memcmp(entry->ssid, ssid, ssid_length) == 0;
}

static void wipe(ncfg_pmksa_entry_t *entry)
{
	explicit_bzero(entry, sizeof(*entry));
}

int ncfg_pmksa_add(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid, size_t ssid_length,
    unsigned akm, const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t pmkid[NCFG_PMKSA_PMKID_LEN], long lifetime_s,
    long now_ms)
{
	ncfg_pmksa_entry_t *into = NULL;
	size_t              at;

	if (ssid_length > sizeof(into->ssid)) {
		return 0;
	}
	(void)ncfg_pmksa_expire(cache, now_ms);
	for (at = 0; at < NCFG_PMKSA_MAX && !into; at++) {
		if (same(&cache->entries[at], bssid, ssid, ssid_length, akm)) {
			into = &cache->entries[at];
		}
	}
	for (at = 0; at < NCFG_PMKSA_MAX && !into; at++) {
		if (!cache->entries[at].used) {
			into = &cache->entries[at];
		}
	}
	/* Full: the one that lapses first makes room, as the bound is what keeps the
	 * table from growing with every access point heard in a day. */
	if (!into) {
		into = &cache->entries[0];
		for (at = 1; at < NCFG_PMKSA_MAX; at++) {
			if (cache->entries[at].expires_ms < into->expires_ms) {
				into = &cache->entries[at];
			}
		}
	}
	wipe(into);
	into->used = 1;
	memcpy(into->bssid, bssid, 6);
	memcpy(into->ssid, ssid, ssid_length);
	into->ssid_length = ssid_length;
	into->akm = akm;
	memcpy(into->pmk, pmk, NCFG_WPA_PMK_LEN);
	memcpy(into->pmkid, pmkid, NCFG_PMKSA_PMKID_LEN);
	into->added_ms = now_ms;
	into->expires_ms = now_ms + (lifetime_s > 0 ? lifetime_s : NCFG_PMKSA_LIFETIME_S) * 1000L;
	return 1;
}

const ncfg_pmksa_entry_t *ncfg_pmksa_find(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid,
    size_t ssid_length, unsigned akm, long now_ms)
{
	size_t at;

	(void)ncfg_pmksa_expire(cache, now_ms);
	for (at = 0; at < NCFG_PMKSA_MAX; at++) {
		if (same(&cache->entries[at], bssid, ssid, ssid_length, akm)) {
			return &cache->entries[at];
		}
	}
	return NULL;
}

int ncfg_pmksa_drop(ncfg_pmksa_t *cache, const uint8_t bssid[6], const uint8_t *ssid, size_t ssid_length,
    unsigned akm)
{
	int    dropped = 0;
	size_t at;

	for (at = 0; at < NCFG_PMKSA_MAX; at++) {
		if (same(&cache->entries[at], bssid, ssid, ssid_length, akm)) {
			wipe(&cache->entries[at]);
			dropped = 1;
		}
	}
	return dropped;
}

size_t ncfg_pmksa_expire(ncfg_pmksa_t *cache, long now_ms)
{
	size_t standing = 0;
	size_t at;

	for (at = 0; at < NCFG_PMKSA_MAX; at++) {
		if (!cache->entries[at].used) {
			continue;
		}
		if (now_ms >= cache->entries[at].expires_ms) {
			wipe(&cache->entries[at]);
		} else {
			standing++;
		}
	}
	return standing;
}

void ncfg_pmksa_clear(ncfg_pmksa_t *cache)
{
	explicit_bzero(cache, sizeof(*cache));
}

static ncfg_pmksa_t station_cache;
static int          station_off;

ncfg_pmksa_t *ncfg_pmksa_station(void)
{
	return &station_cache;
}

int ncfg_pmksa_station_on(void)
{
	return !station_off;
}

void ncfg_pmksa_station_switch(int on)
{
	station_off = !on;
	if (!on) {
		ncfg_pmksa_clear(&station_cache);
	}
}

long ncfg_pmksa_now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_BOOTTIME, &now);
	return (long)now.tv_sec * 1000L + now.tv_nsec / 1000000L;
}
