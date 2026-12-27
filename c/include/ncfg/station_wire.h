/*
 * station_wire.h -- the nl80211 messages netcfgd's own station joins a network
 * with a passphrase by (0348, step 2).
 *
 * `wds.h` has an open network's join, which is one message the kernel sees to the
 * end. This is the other kind: the kernel associates and carries the key
 * exchange's frames, this side does the exchange (`wpa.h`), and the keys go back as
 * messages of their own, after which the port is opened.
 *
 * Bytes in and bytes out, as everywhere in `sys/`: nothing here opens a socket.
 */
#ifndef NCFG_STATION_WIRE_H
#define NCFG_STATION_WIRE_H

#include "ncfg/buf.h"
#include "ncfg/genl.h"

#include <stddef.h>
#include <stdint.h>

/* One access point, as a dump of what a radio has heard describes it. */
typedef struct {
	uint8_t  bssid[6];
	uint32_t frequency;           /* MHz */
	int32_t  signal;              /* hundredths of a dBm; 0 where the driver has no such measure */
	uint8_t  ssid[32];
	size_t   ssid_length;
	uint8_t  security[257];       /* its RSN element whole, id and length included */
	size_t   security_length;     /* 0 where it has none */
	int      h2e;                 /* its RSNXE says SAE hash to element (bit 5) */
	/* WFA's OWE Transition Mode element (OWE spec 2.2): this open network's encrypted
	 * twin, by its BSSID and the SSID it hides (project.md 10.1107). */
	int      owe_twin;
	uint8_t  owe_twin_bssid[6];
	uint8_t  owe_twin_ssid[32];
	size_t   owe_twin_ssid_length;
	/* 802.11r's mobility domain element (9.4.2.46), whole: id 54, length 3, its id two
	 * bytes and a byte of capability; where it offers fast transition (10.1112). */
	int      has_mobility;
	uint8_t  mobility[5];
	/* How long ago the kernel last heard it, at the dump (10.1127); 0 with `seen` unset
	 * where it did not say. */
	int      seen;
	uint32_t seen_ms_ago;
	/* Its Extended Capabilities say BSS transition, bit 19: it may ask a station to move,
	 * by 802.11v (10.1130). */
	int      transition;
	/* Its RM Enabled Capabilities say neighbour report, the first byte's bit 1: it answers a
	 * station's request for the others near it, by 802.11k (10.1131). */
	int      neighbour_reports;
} ncfg_station_point_t;

/* One message of a `GET_SCAN` dump (`ncfg_wds_heard_request`). 0 for one that names no
 * BSSID or frequency, or whose elements run past their end. */
int ncfg_station_point_parse(const void *payload, size_t length, ncfg_station_point_t *out, char *err,
    size_t err_size);

/* Look for networks, asking for SSID by name besides, as one that keeps its name to
 * itself answers nothing else. */
int ncfg_station_look_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, uint32_t seq, char *err, size_t err_size);

/* The same for COUNT networks at once, of SSIDS and LENGTHS, and whoever else is there. A
 * radio takes only so many names in one look, four on the least, so COUNT is three at most. */
#define NCFG_STATION_LOOK_NAMES_MAX 3u
int ncfg_station_look_for_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *const *ssids, const size_t *lengths, size_t count, uint32_t seq, char *err, size_t err_size);

/* A look for SSID on FREQUENCIES alone, COUNT of them in MHz, at most
 * NCFG_STATION_LOOK_FREQUENCIES_MAX: where an access point said its neighbours are, or the
 * candidates it named (10.1130). A COUNT of 0 is every channel, as the look above. */
#define NCFG_STATION_LOOK_FREQUENCIES_MAX 16u
int ncfg_station_look_on_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *ssid, size_t ssid_length, const uint32_t *frequencies, size_t count, uint32_t seq, char *err,
    size_t err_size);

/* Give up the look under way on the interface (10.1141): the kernel ends it with
 * NL80211_CMD_SCAN_ABORTED, and refuses with ENOENT where none runs. */
int ncfg_station_look_abort_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint32_t seq, char *err, size_t err_size);

/*
 * **Action frames to this side** (10.1130): the kernel hands those of the category and
 * first bytes MATCH, of MATCH_LENGTH, to the socket that asked, as NL80211_CMD_FRAME, for
 * as long as it is open; a robust one only where its protection held. And one sent: BODY,
 * of LENGTH, from its category on, to the access point TO from FROM, behind 802.11's
 * header, on the channel the station is on. No word of its delivery is asked for.
 */
int ncfg_station_frames_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *match, size_t match_length, uint32_t seq, char *err, size_t err_size);
int ncfg_station_action_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t to[6], const uint8_t from[6], const uint8_t *body, size_t length, uint32_t seq, char *err,
    size_t err_size);

/* Leave the access point held, saying REASON (802.11's reason codes): before joining another
 * afresh, which the kernel refuses while one is held. */
int ncfg_station_leave_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    uint16_t reason, uint32_t seq, char *err, size_t err_size);

/*
 * Associate with POINT, asking with ELEMENT. **The association is this socket's**:
 * the kernel ends it when the socket closes, so a station that died leaves no
 * half-joined radio. Its port stays shut to everything but the key exchange until
 * `ncfg_station_open_request`.
 */
int ncfg_station_connect_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq,
    char *err, size_t err_size);

/* Give the kernel a CCMP key: the pairwise one with BSSID, or with BSSID NULL the
 * group's, whose packet numbers have got to RSC, six bytes. */
int ncfg_station_key_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t *bssid, const uint8_t key[16], uint8_t key_index, const uint8_t *rsc, uint32_t seq,
    char *err, size_t err_size);

/*
 * SAE's way in (10.1099), where CONNECT has none: the station's own SME. An
 * authentication frame of SAE's to POINT -- its transaction sequence number SEQ,
 * its STATUS and the BODY after them, as nl80211's SAE data carries them -- and
 * then the association, with protected management frames required and ELEMENT,
 * the RSN element (and an RSNXE after it where H2E is used).
 */
int ncfg_station_authenticate_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, uint16_t auth_seq, uint16_t status, const uint8_t *body,
    size_t body_length, uint32_t seq, char *err, size_t err_size);
int ncfg_station_associate_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq,
    char *err, size_t err_size);

/* OWE's (10.1102): open system authentication by the station's own SME, then the
 * association with AKM 18 and ELEMENT, OWE's RSN element and its Diffie-Hellman one;
 * the response's elements come back in the ASSOCIATE event's `body`. 802.1X's (10.1105)
 * the same with AKM 1, its management frames unprotected, or AKM 5, protected. */
int ncfg_station_authenticate_open_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, uint32_t seq, char *err, size_t err_size);
int ncfg_station_associate_akm_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t akm, uint32_t seq,
    char *err, size_t err_size);

/*
 * Fast transition's (10.1112, 10.1113). Its first association is ncfg_station_associate_ft_request
 * with AKM, 4 or 9, and ELEMENT its RSN and mobility domain elements, management frames
 * protected where MANAGEMENT says (always for AKM 9). The transition is an authentication
 * of algorithm 2 to POINT with ELEMENT -- RSN, mobility domain and FT elements, `ft.h`'s --
 * and a reassociation from PREVIOUS with the same AKM and MANAGEMENT, as the kernel makes
 * it where it is told the access point left: the answer to each comes back in its event's
 * `body`.
 */
int ncfg_station_associate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t akm,
    int management, uint32_t seq, char *err, size_t err_size);
int ncfg_station_authenticate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t *element, size_t element_length, uint32_t seq, char *err,
    size_t err_size);
int ncfg_station_reassociate_ft_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const ncfg_station_point_t *point, const uint8_t previous[6], const uint8_t *element, size_t element_length,
    uint32_t akm, int management, uint32_t seq, char *err, size_t err_size);

/* Give the kernel the management group key (BIP-CMAC-128), numbered 4 or 5, its
 * packet number PN six bytes. */
int ncfg_station_management_key_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t key[16], uint8_t key_index, const uint8_t pn[6], uint32_t seq, char *err, size_t err_size);

/* Let ordinary traffic through. */
int ncfg_station_open_request(ncfg_buf_t *out, const ncfg_genl_family_t *family, uint32_t index,
    const uint8_t bssid[6], uint32_t seq, char *err, size_t err_size);

typedef enum {
	NCFG_STATION_OTHER,      /* another interface's, or nothing this side has to know */
	NCFG_STATION_JOINED,     /* associated, with `bssid` */
	NCFG_STATION_REFUSED,    /* the access point said no, with `code`, or never answered: 0 */
	NCFG_STATION_LEFT,       /* not associated any more; `code` the reason, 0 where none came */
	NCFG_STATION_AUTHENTICATION, /* an authentication frame from `bssid`: `auth_algorithm`,
	                                `auth_seq`, `code` its status, `body` what follows */
	/* The `scan` group's (10.1127): a look begun, ended with what it heard, or given up. */
	NCFG_STATION_LOOK_BEGUN,
	NCFG_STATION_LOOK_ENDED,
	NCFG_STATION_LOOK_ABORTED,
	/* An action frame this side asked for (10.1130), from `bssid`: `body` from its
	 * category on. */
	NCFG_STATION_ACTION
} ncfg_station_news_t;

/* An authentication frame's body as SAE's are, a commit with a token at most, or an
 * association answer's elements: FT's reassociation answer carries its RSN, mobility
 * domain and FT elements, the group key wrapped in the last, beside the rates and the
 * radio's capabilities (10.1112). */
#define NCFG_STATION_AUTH_BODY_MAX 1024u

typedef struct {
	ncfg_station_news_t news;
	uint8_t             bssid[6];
	uint16_t            code;
	uint16_t            auth_algorithm;
	uint16_t            auth_seq;
	uint8_t             body[NCFG_STATION_AUTH_BODY_MAX];
	size_t              body_length;
} ncfg_station_event_t;

/* One message of the `mlme` or the `scan` group, about interface INDEX. */
int ncfg_station_event_parse(const void *payload, size_t length, uint32_t index,
    ncfg_station_event_t *out, char *err, size_t err_size);

/*
 * The link's signal to the access point BSSID, in dBm, out of one message of a
 * station dump (`GET_STATION` of the interface, mesh_peer.h's request): 1 with
 * `dbm`, the last frame's, and `average`, the kernel's over the frames heard --
 * the last frame's again where it gives none; 0 where the message is another
 * station's or carries no signal. A walk is seen first in the one, where the
 * link stands in the other (10.1091).
 */
int ncfg_station_link_signal(const void *payload, size_t length, const uint8_t bssid[6], int *dbm,
    int *average, char *err, size_t err_size);

/*
 * **A look read when the kernel says it ended** (10.1127). A scan of both bands takes ten
 * seconds and more where a fixed wait read it at five, half way, and the 5 GHz channels
 * come last. So a look the station asks for is followed by the `scan` group's news: its
 * start, then its end, read at once, or its abort, which is no look. A look's end heard
 * before its start is an older scan's, queued before the kernel took ours, and is not
 * read. Where no end comes by NCFG_STATION_LOOK_CEILING_MS, what was heard is read anyway.
 */
#define NCFG_STATION_LOOK_CEILING_MS 15000L

typedef enum {
	NCFG_STATION_LOOK_IDLE,    /* none asked for */
	NCFG_STATION_LOOK_ASKED,   /* the kernel took it; its start not heard yet */
	NCFG_STATION_LOOK_RUNNING  /* under way, its end the one to read */
} ncfg_station_look_state_t;

typedef enum {
	NCFG_STATION_LOOK_WAIT,    /* nothing to do yet */
	NCFG_STATION_LOOK_READ,    /* it ended: read what it heard */
	NCFG_STATION_LOOK_LATE,    /* no end heard by the ceiling: read what there is */
	NCFG_STATION_LOOK_NOTHING  /* the kernel gave it up: no look */
} ncfg_station_look_verdict_t;

typedef struct {
	ncfg_station_look_state_t state;
	long                      asked_at; /* ms, the caller's clock */
} ncfg_station_look_t;

/* Asked for at NOW; RUNNING where the kernel had one under way already and refused ours,
 * whose end is as good. */
void ncfg_station_look_asked(ncfg_station_look_t *look, long now, int running);
/* What NEWS of this interface means for LOOK; a verdict other than WAIT leaves it idle. */
ncfg_station_look_verdict_t ncfg_station_look_news(ncfg_station_look_t *look, ncfg_station_news_t news);
/* LATE once NOW is at the ceiling of a look asked for, WAIT otherwise. */
ncfg_station_look_verdict_t ncfg_station_look_due(ncfg_station_look_t *look, long now);
/* Milliseconds until LOOK's ceiling from NOW, 0 past it; -1 where none is asked. */
long ncfg_station_look_wait(const ncfg_station_look_t *look, long now);

/*
 * **A join waits for its look's end** (10.1134): a scan hears 2.4 GHz first, and a join
 * that took the first access point heard took one 9 dB quieter than another on 5 GHz,
 * and kept it. So a join reads what its look heard when the look ends and takes the
 * loudest -- except one heard, while the look still runs, at NCFG_STATION_JOIN_SURE_DBM or
 * above, which nothing louder could better: at -50 dBm a link already meets the
 * standard's sensitivity for 802.11ac's top rate at 80 MHz (MCS 9, -51 dBm).
 */
#define NCFG_STATION_JOIN_SURE_DBM (-50)

/* Whether a join takes the loudest heard so far, SIGNAL in hundredths of a dBm (0 where the
 * driver has no such measure), with its look ENDED or still under way. */
int ncfg_station_join_now(int32_t signal, int ended);

#endif /* NCFG_STATION_WIRE_H */
