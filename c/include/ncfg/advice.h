/*
 * advice.h -- what access points tell a station of where to go: 802.11v's BSS transition
 * management (project.md 10.1130), the frames of it netcfgd's own station reads and writes.
 *
 * An access point that wants a station elsewhere -- it is full, it is going down, another
 * of the network hears the station better -- sends a BSS Transition Management Request
 * (802.11-2020 9.6.13.9): a list of candidates, each a Neighbor Report element (9.4.2.36)
 * with its preference, and whether it will disassociate the station soon. The station
 * answers with a Response (9.6.13.10): accepted, naming where it goes, or refused with a
 * reason; and moves. Which candidate, if any, is the station's own rules (`hold.c`).
 *
 * And 802.11k's neighbour report (project.md 10.1131): the station asks the access point it
 * joined which others of the network are near and on which channels (9.6.6.6), and the
 * answer (9.6.6.7) is a run of the same Neighbor Report elements; a roam's look then listens
 * on those channels alone.
 *
 * Bytes in and bytes out. What is read came over the air from the access point held,
 * after the kernel checked its protection where management frames are protected: read
 * as hostile all the same, as everything the air carries.
 *
 * A FRAME here is an action frame's body, from its category on; `station_wire.h` puts the
 * 802.11 header around it, and takes it off.
 */
#ifndef NCFG_ADVICE_H
#define NCFG_ADVICE_H

#include <stddef.h>
#include <stdint.h>

/* WNM's category and its two actions this side takes part in (9.6.13.1). */
#define NCFG_ADVICE_CATEGORY_WNM     10u
#define NCFG_ADVICE_TRANSITION_ASKED 7u
#define NCFG_ADVICE_TRANSITION_ANSWER 8u

/* Radio measurement's category and its neighbour report's two actions (9.6.6.1). */
#define NCFG_ADVICE_CATEGORY_RADIO      5u
#define NCFG_ADVICE_NEIGHBOURS_ASKED    4u
#define NCFG_ADVICE_NEIGHBOURS_ANSWER   5u

/* The request's mode (9.6.13.9): a candidate list follows; those not in it are not to be
 * used; it disassociates the station when its timer runs out; the BSS is ending, its
 * duration given; the whole network is leaving the station, a URL given. */
#define NCFG_ADVICE_MODE_CANDIDATES      0x01u
#define NCFG_ADVICE_MODE_ABRIDGED        0x02u
#define NCFG_ADVICE_MODE_DISASSOCIATION  0x04u
#define NCFG_ADVICE_MODE_TERMINATION     0x08u
#define NCFG_ADVICE_MODE_ESS             0x10u

/* The answer's status (Table 9-428): accepted; refused for no reason given; refused as no
 * candidate is one the station would go to. */
#define NCFG_ADVICE_ACCEPT                 0u
#define NCFG_ADVICE_REJECT                 1u
#define NCFG_ADVICE_REJECT_NO_CANDIDATES   7u

/* The most candidates a request is read for; more are counted and not kept. A request
 * that fills an action frame holds about 160 of the shortest. */
#define NCFG_ADVICE_CANDIDATES_MAX 16u
/* An answer, the longest this side writes: category, action, token, status, delay and a
 * target BSSID. */
#define NCFG_ADVICE_ANSWER_MAX 11u

/* One access point a neighbour report names (9.4.2.36). */
typedef struct {
	uint8_t  bssid[6];
	uint32_t information;     /* BSSID Information, as it came */
	uint8_t  operating_class;
	uint8_t  channel;
	uint8_t  phy_type;
	uint32_t frequency;       /* MHz, from the class and channel; 0 where they name none known */
	int      has_preference;  /* its BSS Transition Candidate Preference subelement */
	uint8_t  preference;      /* 1 to 255, the higher the more wanted; 0 is "not this one" */
} ncfg_advice_neighbour_t;

/* A BSS Transition Management Request, read. */
typedef struct {
	uint8_t                 token;
	uint8_t                 mode;
	uint16_t                disassociation_timer; /* beacon intervals, 0 for none set */
	uint8_t                 validity;             /* beacon intervals the list holds for */
	int                     has_termination;
	uint16_t                termination_minutes;
	ncfg_advice_neighbour_t candidates[NCFG_ADVICE_CANDIDATES_MAX];
	size_t                  candidate_count;
	size_t                  dropped;              /* candidates past the most kept */
} ncfg_advice_request_t;

/*
 * FRAME, of LENGTH, as a request: 1 with OUT, its candidates in the order they are to be
 * tried -- the highest preference first, and of one preference the order they came in --
 * or 0 with WHY for one that is not a request or runs past its end.
 */
int ncfg_advice_request_read(const uint8_t *frame, size_t length, ncfg_advice_request_t *out, char *why,
    size_t why_size);

/*
 * The neighbour reports among ELEMENTS, of LENGTH, into OUT, of CAP, their count in COUNT
 * and those not kept in DROPPED; other elements are passed over. 1, or 0 for elements that
 * run past their end or a report too short to be one.
 */
int ncfg_advice_neighbours_read(const uint8_t *elements, size_t length, ncfg_advice_neighbour_t *out, size_t cap,
    size_t *count, size_t *dropped);

/* The answer to request TOKEN with STATUS, naming TARGET where it accepts: its length,
 * at most NCFG_ADVICE_ANSWER_MAX, or 0 where OUT, of CAP, is too short. */
size_t ncfg_advice_answer(uint8_t *out, size_t cap, uint8_t token, uint8_t status, const uint8_t target[6]);

/*
 * 802.11k's request for a neighbour report, numbered TOKEN, for the network SSID of
 * SSID_LENGTH: its length into OUT, of CAP, or 0 where it does not fit or the SSID is longer
 * than 32 bytes.
 */
size_t ncfg_advice_neighbours_request(uint8_t *out, size_t cap, uint8_t token, const uint8_t *ssid,
    size_t ssid_length);

/*
 * FRAME, of LENGTH, as a neighbour report: 1 with its TOKEN and the access points it names in
 * OUT, of CAP, their count in COUNT and those not kept in DROPPED; 0 with WHY for one that is
 * not a report or whose elements run past its end. Elements of other kinds among them (a
 * measurement report an access point adds) are passed over.
 */
int ncfg_advice_neighbours_answer_read(const uint8_t *frame, size_t length, uint8_t *token,
    ncfg_advice_neighbour_t *out, size_t cap, size_t *count, size_t *dropped, char *why, size_t why_size);

/* A channel's centre in MHz, by its operating class (Annex E's global ones) and number,
 * or 0 where they name none this knows: 2.4, 5 and 6 GHz. */
uint32_t ncfg_advice_frequency(uint8_t operating_class, uint8_t channel);

/*
 * ELEMENTS, of LENGTH, the station's own for an association, with its Extended Capabilities
 * element (9.4.2.26) added where TRANSITION says: the radio's own, RADIO of RADIO_LENGTH as
 * the kernel says them, with BSS transition, bit 19, so the access point knows it may be
 * asked to move. The kernel puts the radio's in where the station sends none, and takes the
 * station's where it does: so they are said here, not lost. Put before an RSNXE, where the
 * order is the standard's, else at the end. Its length into OUT, of CAP, or 0 where it does
 * not fit or RADIO is longer than NCFG_ADVICE_EXTENDED_MAX.
 */
#define NCFG_ADVICE_EXTENDED_MAX 16u
size_t ncfg_advice_capabilities(const uint8_t *elements, size_t length, const uint8_t *radio, size_t radio_length,
    int transition, uint8_t *out, size_t cap);

#endif /* NCFG_ADVICE_H */
