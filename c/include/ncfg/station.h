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

#include "ncfg/document.h"
#include "ncfg/eap.h"
#include "ncfg/sae.h"
#include "ncfg/secrets.h"
#include "ncfg/wpa.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* A passphrase's secret's name, as the station is told it (10.1099). */
#define NCFG_STATION_SECRET_NAME_MAX 128u

/* The ways a network is joined (10.1099): its passphrase (WPA2), SAE (WPA3), or
 * either, SAE first where the access point offers it. 0 is the passphrase's. */
#define NCFG_STATION_WAY_PSK 1u
#define NCFG_STATION_WAY_SAE 2u
/* An open network's, encrypted by OWE (10.1102): no passphrase at all. */
#define NCFG_STATION_WAY_OWE 4u
/* 802.1X's (10.1105): EAP by PEAP, TTLS or EAP-TLS, then the 4-way by AKM 1 or 5. */
#define NCFG_STATION_WAY_EAP 8u

#define NCFG_STATION_PATH_MAX 512u
#define NCFG_STATION_EAP_TEXT_MAX 256u

/*
 * A certificate or key an 802.1X network's station reads at the join (10.1105): a file
 * by its path, which the station, root's, opens; or content netcfgd keeps (`stored`),
 * by its secret's provider and name, resolved as a passphrase is. Never the content.
 */
typedef struct {
	int  has;
	int  stored;                        /* 0 a path, 1 a secret's reference */
	int  provider;                      /* ncfg_secret_provider_t, where stored */
	char where[NCFG_STATION_PATH_MAX];  /* the path, or the secret's name */
} ncfg_station_source_t;

/*
 * An 802.1X network's EAP, as the station is told it (10.1105): the method and what it
 * says of itself, and where each secret is -- **the password a reference, as the SAE
 * passphrase is**, read at the join and wiped after. The method's inner one is the one
 * it implies, PAP inside TTLS and MSCHAPv2 inside PEAP; any other is wpa_supplicant's.
 */
typedef struct {
	uint8_t               method;   /* NCFG_EAP_TYPE_TLS, _TTLS or _PEAP; 0 for none */
	char                  identity[NCFG_EAP_IDENTITY_MAX + 1u];
	char                  anonymous_identity[NCFG_EAP_IDENTITY_MAX + 1u]; /* empty: the identity */
	int                   password_provider;
	char                  password_name[NCFG_STATION_SECRET_NAME_MAX]; /* empty: none */
	char                  domain_suffix_match[NCFG_STATION_EAP_TEXT_MAX]; /* empty: any name */
	ncfg_station_source_t ca;
	ncfg_station_source_t client_cert;
	ncfg_station_source_t private_key;
} ncfg_station_eap_t;

typedef struct {
	const char *interface;
	uint8_t     ssid[32];
	size_t      ssid_length;
	uint8_t     pmk[NCFG_WPA_PMK_LEN];
	unsigned    ways;                     /* NCFG_STATION_WAY_*, 0 the passphrase's alone */
	uint8_t     pt[NCFG_SAE_ELEMENT_LEN]; /* SAE's PT, by hash to element, where WAY_SAE */
	/*
	 * SAE by hunting and pecking (10.1099's 3b) needs the passphrase itself at the
	 * join, its element depending on the access point's address: so the station is
	 * told where it is kept -- a reference, never the passphrase -- and reads it then,
	 * through SECRETS, wiping it after. Empty where it may not (an `estate` secret
	 * needs a node, which the station does not serve).
	 */
	int                           secret_provider; /* ncfg_secret_provider_t */
	char                          secret_name[NCFG_STATION_SECRET_NAME_MAX];
	const ncfg_secret_resolver_t *secrets;
	/* 802.1X's, where WAY_EAP: its secrets read through SECRETS too. */
	ncfg_station_eap_t            eap;
} ncfg_station_t;

typedef enum {
	NCFG_STATION_STOPPED,     /* the caller's descriptor became readable */
	NCFG_STATION_NOT_HEARD,   /* no access point of that name, after a look */
	NCFG_STATION_UNFIT,       /* heard, and none of them one this can join */
	NCFG_STATION_TURNED_AWAY, /* the access point refused it, or never answered */
	NCFG_STATION_NO_KEYS,     /* joined, and the keys were not agreed: most often another passphrase */
	NCFG_STATION_LOST,        /* it was up, and is not any more */
	NCFG_STATION_BROKEN,      /* the kernel refused something */
	NCFG_STATION_BETTER       /* up, and one of the networks before it was heard */
} ncfg_station_end_t;

/*
 * Look, join and hold. STOP is a descriptor that ends it by becoming readable. UP is
 * called once, when ordinary traffic passes. The end, always with a sentence in ERR.
 */
ncfg_station_end_t ncfg_station_hold(const ncfg_station_t *station, const ncfg_wpa_crypto_t *crypto,
    int stop, void (*up)(void *context, const uint8_t bssid[6]), void *context, char *err,
    size_t err_size);

/*
 * The same, and while it holds the network it looks every two minutes for those in
 * BEFORE, which it would rather hold: one heard ends it, NCFG_STATION_BETTER, and the
 * caller joins that one. The look is off the network's channel for a moment, which is
 * why only a station not on its first network is given any.
 *
 * LOOKED says a look ended a moment ago -- the hold before this one's, which left for a
 * better access point or network, or another network's tried just before: what it heard is
 * read at once. Otherwise, and where it heard none of the network, the join looks on every
 * channel and waits for the look's end, to take the loudest it heard (10.1134).
 */
ncfg_station_end_t ncfg_station_hold_watching(const ncfg_station_t *station, const ncfg_station_t *before,
    size_t before_count, int looked, const ncfg_wpa_crypto_t *crypto, int stop, void (*up)(void *context,
    const uint8_t bssid[6]), void *context, char *err, size_t err_size);

/*
 * THE STATION AS A BACKEND (10.1091): a process of its own per radio, `netcfgd-station`,
 * the program itself under another name, which holds one network for as long as it is
 * there and joins again when it is lost. The daemon starts it with a configuration of
 * root's alone under the run directory, which holds the key and never the passphrase,
 * and it keeps its pid file and a state file beside it.
 *
 *   station/IFACE.conf    the interface, and a line a network, in the order they are tried:
 *                         ssid and pmk in hex and the passphrase's digest; an 802.1X
 *                         network's `eap` lines after its own, where each secret is kept
 *   station/IFACE.pid     its own, written by it
 *   station/IFACE.state   `joining`, `up BSSID SSID`, or `ended WORD: SENTENCE`, replaced whole
 */
#define NCFG_STATION_PROGRAM_NAME "netcfgd-station"
#define NCFG_STATION_DIGEST_HEX 65u
/* The most networks one station tries, in turn. */
#define NCFG_STATION_NETWORKS_MAX 8u

/* What a station is started with: its radio, and the networks it may hold, the first that
 * is heard of them held. */
typedef struct {
	char           interface[16];
	size_t         count;
	ncfg_station_t networks[NCFG_STATION_NETWORKS_MAX];
	char           digests[NCFG_STATION_NETWORKS_MAX][NCFG_STATION_DIGEST_HEX];
	char           secrets_dir[NCFG_STATION_PATH_MAX]; /* empty for the default */
} ncfg_station_set_t;

int ncfg_station_path(const char *run, const char *iface, const char *suffix, char *out, size_t out_size,
    char *err, size_t err_size);

/* The configuration a station is started with: what it may join, each key and the digest by
 * which a changed passphrase is noticed. Written 0600 under a directory 0700, whole. */
int ncfg_station_write_config(const char *run, const ncfg_station_set_t *set, char *err, size_t err_size);
/* Read back; the set's `interface` names the radio. */
int ncfg_station_read_config(const char *path, ncfg_station_set_t *set, char *err, size_t err_size);

/* Start, by PROGRAM run as NCFG_STATION_PROGRAM_NAME, and wait for its pid file. */
int ncfg_station_start(const char *run, const char *iface, const char *program, char *err,
    size_t err_size);
/* Stop the one netcfgd started, by its pid file and its marker; none running is done. */
int ncfg_station_stop(const char *run, const char *iface, char *err, size_t err_size);
pid_t ncfg_station_running_pid(const char *run, const char *iface);

/* What it last said of itself, its state file's one line; 0 where there is none. */
int ncfg_station_state(const char *run, const char *iface, char *out, size_t out_size);

/*
 * Read from what it said: where it is up, the access point and the network it holds, and 1;
 * 0 for anything else. BSSID takes at least 18 bytes.
 */
int ncfg_station_said_up(const char *said, char *bssid, size_t bssid_size, ncfg_ssid_t *ssid);

/* What it said, in the words a person reads, into OUT, which is returned. */
const char *ncfg_station_words(const char *said, char *out, size_t out_size);

/*
 * The networks a radio's station may hold, in the order it tries them: those with a
 * passphrase that join of themselves, by WPA2, the lowest metric first and those with none
 * after, as written. Their count, at most MAX into OUT. The document alone decides it, so
 * the plan, the observation and the start all name the same ones. `ncfg_station_network`
 * is the first of them, or NULL.
 */
size_t ncfg_station_networks(const ncfg_document_t *desired, const ncfg_wifi_network_t **out, size_t max);
const ncfg_wifi_network_t *ncfg_station_network(const ncfg_document_t *desired);

/*
 * Whether the station can hold an 802.1X network (10.1105): PEAP, TTLS or EAP-TLS, the
 * inner method the one the outer implies, a CA to check the server by, an identity, and
 * the password or the certificate and key the method needs -- each where the station can
 * read it, which an estate's secret is not. 1, or 0 with why not in WHY, as the end of a
 * sentence that begins with the network, saying where wpa_supplicant does it.
 */
int ncfg_station_eap_fits(const ncfg_eap_config_t *eap, char *why, size_t why_size);

/* The same, and the settings as the station's file carries them into OUT. */
int ncfg_station_eap_settings(const ncfg_eap_config_t *eap, ncfg_station_eap_t *out, char *why,
    size_t why_size);

/*
 * The digest a held network's line carries, by which the observation tells it changed
 * (10.1091): the passphrase's SHA-256 for WPA2 and WPA3, the empty string's for OWE, and
 * for 802.1X that of its settings and the password the store has now. 1, or 0 with WHY
 * where a secret it needs could not be read.
 */
int ncfg_station_digest(const ncfg_wifi_network_t *network, const ncfg_secret_resolver_t *secrets,
    char out[NCFG_STATION_DIGEST_HEX], char *why, size_t why_size);

/* The program: `netcfgd-station CONFIG PID STATE`. Its exit status. */
int ncfg_station_main(int argc, char **argv);

#endif /* NCFG_STATION_H */
