/*
 * hold.c -- one association with a WPA2 network, from the look to its end (`station.h`).
 *
 * THREE DESCRIPTORS
 *   nl80211's answers, on the socket the association belongs to; its news, on
 *   another, so that a request's answer is never taken for news or the other way
 *   round; and a packet socket for the key exchange's frames, which the kernel
 *   carries through a port that is shut to everything else.
 *
 * WHAT IS BOUNDED
 *   Every wait: a join's look until the kernel says it ended, 15 s at most and three
 *   looks at most, an association 10 s, the keys 10 s. Once up it waits for
 *   as long as the network lasts, which is what it is for; a look while up is read
 *   when the kernel says it ended, or at 15 s where that is never heard. An
 *   access point's request to move (802.11v) is answered after a look of the
 *   same bound, and leaving for a join afresh waits 10 s at most.
 */
#include "station_internal.h"

#include "ncfg/advice.h"
#include "ncfg/base.h"
#include "ncfg/buf.h"
#include "ncfg/ft.h"
#include "ncfg/genl_socket.h"
#include "ncfg/log.h"
#include "ncfg/mesh_peer.h"
#include "ncfg/netlink.h"
#include "ncfg/pmksa.h"
#include "ncfg/station.h"
#include "ncfg/station_wire.h"
#include "ncfg/wds.h"
#include "ncfg/wiphy.h"
#include "ncfg/wire.h"

#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

/* A join's look (10.1134): what it heard so far read every JOIN_EARLY_MS while it runs, for
 * one heard at NCFG_STATION_JOIN_SURE_DBM; JOIN_LOOKS of them at most, for one the kernel
 * gave up and an OWE twin asked for by name. */
#define JOIN_EARLY_MS 1000L
#define JOIN_LOOKS    3
#define JOIN_MS 10000
#define KEYS_MS 10000
/*
 * 802.1X's (10.1105): the whole of EAP within EAP_MS, the TLS handshake's round trips
 * included. An EAPOL-Start is sent where the authenticator has said nothing EAP_START_MS
 * after the association, and again as often, EAP_STARTS in all -- 802.1X-2010's startPeriod
 * and maxStart, shortened. The authenticator's requests it repeats itself, and a repeat
 * is answered with the same response (`eap.h`).
 */
/* What the kernel says after a refused association is read and passed over before a join in
 * full where a cached PMKSA was refused (10.1139): until it has said nothing for
 * SETTLE_QUIET_MS, SETTLE_MS at most. */
#define SETTLE_MS       300L
#define SETTLE_QUIET_MS 50L
#define EAP_MS       30000
#define EAP_START_MS 1000
#define EAP_STARTS   3

/* How a network is joined at an access point, as `fits` chooses. */
enum {
	BY_PASSPHRASE,
	BY_SAE,
	BY_OWE,
	BY_EAP,       /* AKM 1 */
	BY_EAP_SHA256, /* AKM 5, protected management frames required */
	BY_FT,        /* AKM 4, a passphrase's by 802.11r's key hierarchy (10.1112) */
	BY_FT_SAE,    /* AKM 9, SAE's by it, protected management frames required (10.1113) */
	BY_FT_EAP     /* AKM 3, 802.1X's by it (10.1212) */
};
/* How often a station holding a network that is not its first looks for those before it.
 * What a look heard is read when it ends (`ncfg_station_look_t`, 10.1127). */
#define WATCH_MS 120000L
/*
 * **A roam within the network held** (project.md 10.1091): the link's signal read every
 * SIGNAL_MS, or every SIGNAL_NEAR_MS once its average is within the margin of the threshold,
 * where a walk takes it across in seconds. With the last frame below ROAM_BELOW_DBM the
 * network is looked for, at most every ROAM_LOOK_MS -- or sooner where the link's average
 * has fallen ROAM_FALL_DB below where it stood at the last look, as it does while its holder
 * walks away -- and another of its access points heard ROAM_MARGIN_DB above the link's
 * average is left for. The margin keeps two access points of one strength from being traded
 * back and forth, and is measured from the average so that one faded frame does not count
 * as the difference; the threshold keeps a strong link from ever going off its channel to
 * look.
 */
#define SIGNAL_MS      5000L
#define SIGNAL_NEAR_MS 1000L
#define ROAM_LOOK_MS   30000L
#define ROAM_BELOW_DBM (-70)
#define ROAM_MARGIN_DB 8
#define ROAM_FALL_DB   3
/* After a look that heard another of the network above the link but short of the margin, the
 * next comes this soon rather than ROAM_LOOK_MS (10.1126): its holder is most often walking
 * toward it, and one faded probe answer decided the refusal. */
#define ROAM_NEARER_MS 10000L
/* How long the end of a look given up is waited for before a roam leaves anyway (10.1141):
 * hull's radio ends one in milliseconds. */
#define LOOK_GIVE_UP_MS 1000L

typedef struct {
	const ncfg_station_t *station;
	const ncfg_station_t *before;
	size_t                before_count;
	ncfg_netlink_t        ask;
	ncfg_netlink_t        news;
	ncfg_genl_family_t    family;
	int                   port;
	uint32_t              index;
	uint8_t               own[6];
	char                 *err;
	size_t                err_size;
	/* An OWE twin heard with its name still hidden (10.1107): probed for by name, as the
	 * kernel will authenticate only to an entry carrying the SSID asked for. */
	uint8_t               twin_ssid[32];
	size_t                twin_ssid_length;
	/* Fast transition's first level of keys (10.1112), for as long as the mobility domain
	 * is held: each move to another of its access points is made from it. */
	int                   ft;
	int                   ft_moved; /* held by a transition, so its PMK-R1 came from another */
	ncfg_ft_root_t        ft_root;
	/* 802.11v (10.1130): whether the kernel hands this side the access point's requests to
	 * move, and the one it was asked to move to and accepted, where that is a join afresh. */
	int                   advised;
	int                   move;
	ncfg_station_point_t  move_to;
	/* The radio's extended capabilities, said with the station's own (10.1130). */
	uint8_t               extended[NCFG_ADVICE_EXTENDED_MAX];
	size_t                extended_length;
	/* 802.11k (10.1131): whether the kernel hands this side neighbour reports; the token of
	 * the last asked for; the channels the access point held named, its own first, 0 where
	 * none was had, and a roam's look is on every channel; and whether the next look is on
	 * every channel anyway, as the last on the report's heard none worth leaving for. */
	int                   reported;
	uint8_t               neighbours_token;
	uint32_t              neighbours[NCFG_STATION_LOOK_FREQUENCIES_MAX];
	size_t                neighbour_count;
	int                   look_every;
	/* The status of the last refusal an authentication or an association met, 0 where it
	 * was none: 53 is an access point that holds no PMKSA by the PMKID offered (10.1139). */
	unsigned              refused_status;
	/* When the join began, and how it is being made, for the line that says how long the
	 * way in took: "in full", "by the cached PMKSA", or NULL where neither is said. */
	long                  join_began;
	const char           *join_way;
} holding_t;

/* Room for the elements of any association this side asks for, with its own capabilities
 * added (10.1130): a fast transition's reassociation is the longest. */
#define ASKED_MAX (NCFG_FT_ELEMENTS_MAX + 16u)

static long now_ms(void)
{
	struct timespec now;

	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)now.tv_sec * 1000L + now.tv_nsec / 1000000L;
}

/* Send MESSAGE on SOCKET, free it, and have what came back in REPLY, which may be NULL. */
static int tell_on(holding_t *h, ncfg_netlink_t *socket, ncfg_buf_t *message, int built, ncfg_netlink_reply_t *reply)
{
	ncfg_netlink_reply_t own;
	ncfg_buf_t           body;
	uint16_t             kind = 0;
	uint16_t             flags = 0;
	int                  ok;

	memset(&own, 0, sizeof(own));
	ncfg_buf_init(&body, 0);
	ok = built && ncfg_wire_request_parts(message, "nl80211", &kind, &flags, &body, h->err, h->err_size) &&
	    ncfg_netlink_request(socket, kind, flags, &body, NULL, reply ? reply : &own, h->err,
	        h->err_size);
	/* A key may have been in either. */
	if (body.data) {
		explicit_bzero(body.data, body.length);
	}
	if (message->data) {
		explicit_bzero(message->data, message->length);
	}
	ncfg_buf_free(&body);
	ncfg_buf_free(message);
	ncfg_netlink_reply_free(&own);
	return ok;
}

/* `tell_on` the socket requests are answered on. */
static int tell(holding_t *h, ncfg_buf_t *message, int built, ncfg_netlink_reply_t *reply)
{
	return tell_on(h, &h->ask, message, built, reply);
}

/*
 * ELEMENTS, of LENGTH, as they go to the kernel for an association with POINT: with what
 * this station can do said where the access point asks it (10.1130) -- BSS transition, so
 * that it may be asked to move, where the kernel hands this side the asking. Into OUT, of ASKED_MAX; the length, or LENGTH with the
 * elements as they were where they do not fit. The key exchange repeats the RSN element
 * alone, so this is a copy for the kernel's request and nothing else.
 */
static size_t with_capabilities(const holding_t *h, const ncfg_station_point_t *point, const uint8_t *elements,
    size_t length, uint8_t out[ASKED_MAX])
{
	const size_t made = ncfg_advice_capabilities(elements, length, h->extended, h->extended_length,
	    point->transition && h->advised, out, ASKED_MAX);

	if (made) {
		return made;
	}
	memcpy(out, elements, length < ASKED_MAX ? length : ASKED_MAX);
	return length < ASKED_MAX ? length : ASKED_MAX;
}

static int open_all(holding_t *h)
{
	struct sockaddr_ll where;
	struct ifreq       request;
	uint32_t           group = 0;
	uint32_t           scan_group = 0;

	h->index = if_nametoindex(h->station->interface);
	if (h->index == 0u) {
		ncfg_error_set(h->err, h->err_size, "%s is not an interface this machine has",
		    h->station->interface);
		return 0;
	}
	if (!ncfg_genl_family_open("nl80211", &h->ask, &h->family, h->err, h->err_size) ||
	    !ncfg_genl_family_group(&h->family, "mlme", &group, h->err, h->err_size) ||
	    !ncfg_genl_family_group(&h->family, "scan", &scan_group, h->err, h->err_size) ||
	    !ncfg_netlink_open_protocol(&h->news, NETLINK_GENERIC, 0, h->err, h->err_size)) {
		return 0;
	}
	/*
	 * **The access point's requests to move come to the news socket** (10.1130): asked
	 * for there, before it joins a group, so the answer to asking is not taken among news,
	 * and handed to it for as long as it is open. A kernel that refuses leaves the station
	 * without 802.11v, which it says, and holds as before.
	 */
	{
		static const uint8_t transition[2] = { NCFG_ADVICE_CATEGORY_WNM, NCFG_ADVICE_TRANSITION_ASKED };
		ncfg_buf_t           message;

		ncfg_buf_init(&message, 0);
		h->advised = tell_on(h, &h->news, &message, ncfg_station_frames_request(&message, &h->family, h->index,
		    transition, sizeof(transition), ncfg_netlink_take_seq(&h->news), h->err, h->err_size), NULL);
		if (!h->advised) {
			ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the kernel will not hand this side an access "
			    "point's requests to move, so none is answered (no 802.11v): %s", h->station->interface, h->err);
			h->err[0] = '\0';
		}
	}
	/* And its neighbour reports (10.1131), the same way: refused, a roam looks on every
	 * channel, as before. */
	{
		static const uint8_t report[2] = { NCFG_ADVICE_CATEGORY_RADIO, NCFG_ADVICE_NEIGHBOURS_ANSWER };
		ncfg_buf_t           message;

		ncfg_buf_init(&message, 0);
		h->reported = tell_on(h, &h->news, &message, ncfg_station_frames_request(&message, &h->family, h->index,
		    report, sizeof(report), ncfg_netlink_take_seq(&h->news), h->err, h->err_size), NULL);
		if (!h->reported) {
			ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the kernel will not hand this side neighbour "
			    "reports, so a roam looks on every channel (no 802.11k): %s", h->station->interface, h->err);
			h->err[0] = '\0';
		}
	}
	/* The radio's extended capabilities, which the kernel sends for a station that sends
	 * none and drops for one that sends its own: said with its own, not lost. */
	{
		ncfg_netlink_reply_t reply;
		ncfg_buf_t           message;
		size_t               at;

		memset(&reply, 0, sizeof(reply));
		ncfg_buf_init(&message, 0);
		if (!tell(h, &message, ncfg_wiphy_of_request(&message, &h->family, h->index,
		        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), &reply)) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the radio's capabilities could not be read, and "
			    "only BSS transition is said: %s", h->station->interface, h->err);
			h->err[0] = '\0';
		} else {
			for (at = 0; at < reply.count; at++) {
				ncfg_wiphy_t part;
				char         why[256];

				if (ncfg_wiphy_parse(reply.items[at].bytes, reply.items[at].length, &part, why, sizeof(why)) &&
				    part.extended_length && part.extended_length <= sizeof(h->extended)) {
					memcpy(h->extended, part.extended, part.extended_length);
					h->extended_length = part.extended_length;
				}
			}
		}
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the radio's extended capabilities: %zu bytes",
		    h->station->interface, h->extended_length);
		ncfg_netlink_reply_free(&reply);
	}
	if (!ncfg_netlink_join(&h->news, group, h->err, h->err_size) ||
	    !ncfg_netlink_join(&h->news, scan_group, h->err, h->err_size) ||
	    !ncfg_netlink_set_timeout(&h->news, 1, h->err, h->err_size)) {
		return 0;
	}
	h->port = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_PAE));
	memset(&where, 0, sizeof(where));
	where.sll_family = AF_PACKET;
	where.sll_protocol = htons(ETH_P_PAE);
	where.sll_ifindex = (int)h->index;
	memset(&request, 0, sizeof(request));
	(void)snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", h->station->interface);
	if (h->port < 0 || bind(h->port, (struct sockaddr *)&where, sizeof(where)) != 0 ||
	    ioctl(h->port, SIOCGIFHWADDR, &request) != 0) {
		ncfg_error_set(h->err, h->err_size, "no socket for the key exchange on %s: %s",
		    h->station->interface, strerror(errno));
		return 0;
	}
	memcpy(h->own, request.ifr_hwaddr.sa_data, sizeof(h->own));
	return 1;
}

static void close_all(holding_t *h)
{
	ncfg_ft_root_forget(&h->ft_root);
	if (h->port >= 0) {
		(void)close(h->port);
	}
	ncfg_netlink_close(&h->news);
	ncfg_genl_family_free(&h->family);
	ncfg_netlink_close(&h->ask); /* and the association with it */
}

/* The strongest access point of the first of AMONG heard that can be joined, its place in
 * WHICH where that is not NULL. 1 found, 0 none, -1 heard and none fit, why in ERR; -2 for
 * a failure. */
/*
 * Whether POINT is one NETWORK can be joined at, and how (10.1099): by SAE where the
 * network may be and the access point offers it with protected management frames and
 * hash to element, which comes first; else by the passphrase, as WPA2. 1 with *HOW,
 * a BY_*, or 0 with WHY.
 */
static int fits(const ncfg_station_t *network, const ncfg_station_point_t *point, int *how, char *why,
    size_t why_size)
{
	const unsigned ways = network->ways ? network->ways : NCFG_STATION_WAY_PSK;
	char           sae_why[256] = "";

	*how = BY_PASSPHRASE;
	/* OWE's (10.1102): an open network the access point encrypts by AKM 18. */
	if (ways == NCFG_STATION_WAY_OWE) {
		if (!ncfg_wpa_offered_owe(point->security, point->security_length, why, why_size)) {
			return 0;
		}
		*how = BY_OWE;
		return 1;
	}
	/* 802.1X's (10.1105): AKM 5 where the access point offers it with protected management
	 * frames, else AKM 1. */
	if (ways == NCFG_STATION_WAY_EAP) {
		unsigned akm = 0;
		int      management = 0;

		/* By fast transition before either, where it is offered in a mobility domain: a
		 * move within it then asks no server (10.1212). */
		if (point->has_mobility && ncfg_wpa_offered_ft(point->security, point->security_length,
		        NCFG_WPA_AKM_FT_8021X, &management, why, why_size)) {
			*how = BY_FT_EAP;
			return 1;
		}
		if (!ncfg_wpa_offered_eap(point->security, point->security_length, &akm, why, why_size)) {
			return 0;
		}
		*how = akm == NCFG_WPA_AKM_8021X_SHA256 ? BY_EAP_SHA256 : BY_EAP;
		return 1;
	}
	/* Fast transition by SAE first (10.1113), where the access point offers it in a
	 * mobility domain, beside SAE or alone: a later move within the domain is then a
	 * transition. By hash to element, from PT; or by hunting and pecking, from the
	 * passphrase read at the join where the station was told where it is. */
	if ((ways & NCFG_STATION_WAY_SAE) && point->has_mobility &&
	    (point->h2e || (network->secret_name[0] && network->secrets))) {
		char ft_why[NCFG_ERROR_MAX];
		int  management = 0;

		if (ncfg_wpa_offered_ft(point->security, point->security_length, NCFG_WPA_AKM_FT_SAE, &management, ft_why,
		        sizeof(ft_why))) {
			*how = BY_FT_SAE;
			return 1;
		}
	}
	if ((ways & NCFG_STATION_WAY_SAE) &&
	    ncfg_wpa_offered_sae(point->security, point->security_length, sae_why, sizeof(sae_why))) {
		/* By hash to element, from PT; or by hunting and pecking, from the passphrase
		 * read at the join where the station was told where it is (10.1099's 3b). */
		if (point->h2e || (network->secret_name[0] && network->secrets)) {
			*how = BY_SAE;
			return 1;
		}
		(void)snprintf(sae_why, sizeof(sae_why), "offers SAE by hunting and pecking alone, and this "
		    "station was not told where the passphrase is kept (an estate's secret, which needs a "
		    "node): hash to element only");
	}
	/* Fast transition by the passphrase (10.1112) before WPA2's plain one, where the access
	 * point offers it in a mobility domain: a later move within the domain is then a
	 * transition rather than a join afresh. An FT-only network is joined only this way. */
	if (ways & NCFG_STATION_WAY_PSK) {
		int management = 0;

		if (point->has_mobility &&
		    ncfg_wpa_offered_ft(point->security, point->security_length, NCFG_WPA_AKM_FT_PSK, &management, why,
		        why_size)) {
			*how = BY_FT;
			return 1;
		}
	}
	if ((ways & NCFG_STATION_WAY_PSK) && ncfg_wpa_offered(point->security, point->security_length, why, why_size)) {
		return 1;
	}
	if (!(ways & NCFG_STATION_WAY_PSK) || sae_why[0]) {
		ncfg_error_set(why, why_size, "%s", sae_why[0] ? sae_why : "offers no SAE");
	}
	return 0;
}

/*
 * The access point to join of the networks AMONG, COUNT of them in the order they are
 * wanted: of the first network heard that this side can join, the loudest. FRESH_MS, where
 * not 0, reads only what was heard within it. HEARD, where not NULL, is given every access
 * point that fits, with its channel and signal, for the log. 1 with BEST (and WHICH); 0
 * where none is heard; -1 where some are and none fits, why in the error buffer; -2 a
 * failure.
 */
static int choose_among(holding_t *h, const ncfg_station_t *among, size_t count, ncfg_station_point_t *best,
    size_t *which, long fresh_ms, char *heard, size_t heard_size)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	size_t               at;
	size_t               first = count;
	int                  found = 0;

	/* OWE's twins (10.1107): an open access point of an OWE network's name pointing at the
	 * hidden one that encrypts it. */
	struct {
		uint8_t bssid[6];
		uint8_t ssid[32];
		size_t  ssid_length;
		size_t  network;
	} twins[8];
	size_t twin_count = 0;
	int    twin_hidden = 0;
	int    heard_full = 0;

	if (heard && heard_size) {
		heard[0] = '\0';
	}
	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_wds_heard_request(&message, &h->family, h->index,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), &reply)) {
		ncfg_netlink_reply_free(&reply);
		return -2;
	}
	for (at = 0; at < reply.count && twin_count < sizeof(twins) / sizeof(twins[0]); at++) {
		ncfg_station_point_t point;
		char                 why[256];
		size_t               one;

		if (!ncfg_station_point_parse(reply.items[at].bytes, reply.items[at].length, &point, why,
		        sizeof(why)) || !point.owe_twin) {
			continue;
		}
		for (one = 0; one < count; one++) {
			if (among[one].ways == NCFG_STATION_WAY_OWE && point.ssid_length == among[one].ssid_length &&
			    memcmp(point.ssid, among[one].ssid, point.ssid_length) == 0) {
				memcpy(twins[twin_count].bssid, point.owe_twin_bssid, 6u);
				memcpy(twins[twin_count].ssid, point.owe_twin_ssid, point.owe_twin_ssid_length);
				twins[twin_count].ssid_length = point.owe_twin_ssid_length;
				twins[twin_count].network = one;
				twin_count++;
				break;
			}
		}
	}
	for (at = 0; at < reply.count; at++) {
		ncfg_station_point_t point;
		char                 why[256];
		size_t               one;
		int                  how = BY_PASSPHRASE;

		if (!ncfg_station_point_parse(reply.items[at].bytes, reply.items[at].length, &point, why,
		        sizeof(why))) {
			continue;
		}
		/* Only what was heard within FRESH_MS, where that is asked: what the look under way
		 * has heard so far, and nothing an older look left (10.1127). */
		if (fresh_ms > 0 && (!point.seen || (long)point.seen_ms_ago > fresh_ms)) {
			continue;
		}
		if (twin_count) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: heard %02x:%02x:%02x:%02x:%02x:%02x, its name %zu "
			    "bytes, %s", h->station->interface, point.bssid[0], point.bssid[1], point.bssid[2],
			    point.bssid[3], point.bssid[4], point.bssid[5], point.ssid_length,
			    point.owe_twin ? "naming a twin" : "naming none");
		}
		for (one = 0; one < count; one++) {
			if (point.ssid_length == among[one].ssid_length &&
			    memcmp(point.ssid, among[one].ssid, point.ssid_length) == 0) {
				break;
			}
		}
		if (one == count) {
			size_t twin;

			/* The hidden twin an open access point named: joined by the SSID it was named by. */
			for (twin = 0; twin < twin_count; twin++) {
				if (memcmp(point.bssid, twins[twin].bssid, 6u) == 0) {
					size_t shown = 0;

					/* Still hidden in what the kernel holds: asked for by name first. */
					while (shown < point.ssid_length && point.ssid[shown] == 0u) {
						shown++;
					}
					if (point.ssid_length == 0u || shown == point.ssid_length) {
						memcpy(h->twin_ssid, twins[twin].ssid, twins[twin].ssid_length);
						h->twin_ssid_length = twins[twin].ssid_length;
						twin_hidden = 1;
						break;
					}
					memcpy(point.ssid, twins[twin].ssid, twins[twin].ssid_length);
					point.ssid_length = twins[twin].ssid_length;
					one = twins[twin].network;
					ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: %02x:%02x:%02x:%02x:%02x:%02x is "
					    "the OWE twin of an open access point of the network", h->station->interface,
					    point.bssid[0], point.bssid[1], point.bssid[2], point.bssid[3], point.bssid[4],
					    point.bssid[5]);
					break;
				}
			}
		}
		if (one == count || one > first) {
			continue;
		}
		if (!fits(&among[one], &point, &how, why, sizeof(why))) {
			if (found == 0) {
				found = -1;
				ncfg_error_set(h->err, h->err_size, "the network %s", why);
			}
			continue;
		}
		if (heard && heard_size && !heard_full) {
			const size_t used = strlen(heard);

			if (used + 64u < heard_size) {
				(void)snprintf(heard + used, heard_size - used, "%s%02x:%02x:%02x:%02x:%02x:%02x on %u MHz at %d dBm",
				    used ? ", " : "", point.bssid[0], point.bssid[1], point.bssid[2], point.bssid[3],
				    point.bssid[4], point.bssid[5], (unsigned)point.frequency, (int)(point.signal / 100));
			} else {
				(void)snprintf(heard + used, heard_size - used, ", more");
				heard_full = 1;
			}
		}
		if (found != 1 || one < first || point.signal > best->signal) {
			*best = point;
			first = one;
			found = 1;
		}
	}
	ncfg_netlink_reply_free(&reply);
	if (which) {
		*which = first;
	}
	/* A twin named and not heard at all is asked for by name too: its beacon, nameless, may
	 * not have been heard yet, and a probe answer is what gives the kernel its name. */
	if (found != 1 && !twin_hidden && twin_count) {
		memcpy(h->twin_ssid, twins[0].ssid, twins[0].ssid_length);
		h->twin_ssid_length = twins[0].ssid_length;
		twin_hidden = 1;
	}
	/* A twin not yet asked for by name is not "none fit": `look` asks, and chooses again. */
	if (found != 1 && twin_hidden) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: an OWE twin is heard with its name hidden; "
		    "it is asked for by name", h->station->interface);
		return 0;
	}
	return found;
}

/* Looks for the networks before the one held, the names of the first of them asked for; 1
 * where the kernel took it, 0 where it refused it. */
static int look_before(holding_t *h)
{
	const uint8_t *ssids[NCFG_STATION_LOOK_NAMES_MAX];
	size_t         lengths[NCFG_STATION_LOOK_NAMES_MAX];
	size_t         at;
	ncfg_buf_t     message;
	char           why[NCFG_ERROR_MAX];

	for (at = 0; at < h->before_count && at < NCFG_STATION_LOOK_NAMES_MAX; at++) {
		ssids[at] = h->before[at].ssid;
		lengths[at] = h->before[at].ssid_length;
	}
	ncfg_buf_init(&message, 0);
	/* Busy is as good: whatever the radio is looking at is read the same. */
	if (!tell(h, &message, ncfg_station_look_for_request(&message, &h->family, h->index, ssids, lengths, at,
	        ncfg_netlink_take_seq(&h->ask), why, sizeof(why)), NULL)) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a look for the networks before it was not begun, "
		    "and the end of the one under way is read instead: %s", h->station->interface, h->err);
		return 0;
	}
	return 1;
}

/* Why what a look heard is read now, for the log. */
static const char *look_read_why(ncfg_station_look_verdict_t verdict)
{
	return verdict == NCFG_STATION_LOOK_READ ? "the kernel says it ended" : "no end of it was heard";
}

/* The signal of the link to BSSID in dBm, the last frame's and the kernel's average, 1 with
 * them; 0 where it could not be read. */
static int link_signal(holding_t *h, const uint8_t bssid[6], int *dbm, int *average)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	size_t               at;
	int                  found = 0;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_mesh_peers_request(&message, &h->family, h->index,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), &reply)) {
		ncfg_netlink_reply_free(&reply);
		return 0;
	}
	for (at = 0; at < reply.count && !found; at++) {
		char why[256];

		found = ncfg_station_link_signal(reply.items[at].bytes, reply.items[at].length, bssid, dbm,
		    average, why, sizeof(why)) == 1;
	}
	ncfg_netlink_reply_free(&reply);
	return found;
}

/*
 * Whether another access point of the network held is worth leaving for: read after a look,
 * one heard ROAM_MARGIN_DB above DBM, the link's average. 1 with the reason in the error
 * buffer; 0 with NEARER set where the best other was heard above DBM, short of the margin.
 * FRESH_MS, where not 0, reads only what was heard within it, and says nothing of a 0: the
 * look still under way, read early.
 */
static int roam_worth(holding_t *h, const ncfg_station_point_t *point, int dbm, ncfg_station_point_t *found,
    int *nearer, long fresh_ms)
{
	ncfg_station_point_t other;
	char                 bssid[18];
	int                  heard;

	*nearer = 0;
	if (choose_among(h, h->station, 1u, &other, NULL, fresh_ms, NULL, 0) != 1 ||
	    memcmp(other.bssid, point->bssid, 6) == 0) {
		if (fresh_ms > 0) {
			return 0;
		}
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: at %d dBm on average, and no other access "
		    "point of the network is heard above it", h->station->interface, dbm);
		return 0;
	}
	heard = other.signal / 100;
	if (heard < dbm + ROAM_MARGIN_DB && fresh_ms > 0) {
		return 0;
	}
	if (heard < dbm + ROAM_MARGIN_DB) {
		*nearer = heard > dbm;
		if (*nearer) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: at %d dBm on average, and the best other "
			    "access point is heard at %d, above it and less than %d dB above: looked for again "
			    "within %ld s", h->station->interface, dbm, heard, ROAM_MARGIN_DB, ROAM_NEARER_MS / 1000);
		} else {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: at %d dBm on average, and the best other "
			    "access point is heard at %d, less than %d dB above", h->station->interface, dbm, heard,
			    ROAM_MARGIN_DB);
		}
		return 0;
	}
	snprintf(bssid, sizeof(bssid), "%02x:%02x:%02x:%02x:%02x:%02x", other.bssid[0], other.bssid[1],
	    other.bssid[2], other.bssid[3], other.bssid[4], other.bssid[5]);
	ncfg_error_set(h->err, h->err_size, "%s of the same network is heard at %d dBm, where this one "
	    "is at %d on average", bssid, heard, dbm);
	*found = other;
	return 1;
}

/* The next news of this interface, NCFG_STATION_OTHER where there was none. A gap is
 * taken for the worst it can have hidden. */
static int next_news(holding_t *h, ncfg_station_event_t *event)
{
	static uint8_t        bytes[16384];
	ncfg_wire_messages_t  walk;
	ncfg_wire_message_t   message;
	size_t                length = 0;
	int                   gap = 0;

	memset(event, 0, sizeof(*event));
	if (!ncfg_netlink_next_event(&h->news, bytes, sizeof(bytes), &length, &gap, h->err, h->err_size)) {
		return 0;
	}
	if (gap) {
		event->news = NCFG_STATION_LEFT;
		return 1;
	}
	ncfg_wire_messages_start(&walk, bytes, length);
	while (event->news == NCFG_STATION_OTHER &&
	    ncfg_wire_messages_next(&walk, &message, h->err, h->err_size) == NCFG_WIRE_OK) {
		if (message.header.kind == h->family.id &&
		    !ncfg_station_event_parse(message.payload, message.payload_length, h->index, event, h->err,
		        h->err_size)) {
			memset(event, 0, sizeof(*event));
		}
	}
	return 1;
}

/*
 * **A roam does not leave while its own look runs** (10.1141). One read early for a yes
 * (10.1127) is still under way in the kernel, the radio off the channel held for most of
 * it, and the station's deauthentication, sent as the hold is left, went out there: the
 * access point never heard it, and with protected management frames it held the station
 * as associated, so the next association with it -- a roam back -- was refused for a
 * second (status 30, its comeback time) while it asked the station by SA Query. So the
 * look is given up and its end waited for, LOOK_GIVE_UP_MS at most, before the hold is
 * left or the fast transition made. The error buffer is kept as it was, as it says why the
 * roam is made. 0 where it was told to stop.
 */
static int look_give_up(holding_t *h, int stop)
{
	const long started = now_ms();
	const long until = started + LOOK_GIVE_UP_MS;
	char       why[NCFG_ERROR_MAX];
	ncfg_buf_t message;
	int        told = 1;

	(void)snprintf(why, sizeof(why), "%s", h->err);
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_station_look_abort_request(&message, &h->family, h->index,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		/* ENOENT is a look that ended as it was given up. */
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the look under way was not given up, as the kernel "
		    "says: %s", h->station->interface, h->err);
		(void)snprintf(h->err, h->err_size, "%s", why);
		return 1;
	}
	for (;;) {
		struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		ncfg_station_event_t event;
		const long           left = until - now_ms();

		if (left <= 0) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look given up did not end within %ld ms; "
			    "the roam goes on all the same", h->station->interface, LOOK_GIVE_UP_MS);
			break;
		}
		if (poll(fds, 2, (int)left) <= 0) {
			continue;
		}
		if (fds[0].revents) {
			told = 0;
			break;
		}
		if (!next_news(h, &event)) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the kernel's news could not be read while the "
			    "look was given up: %s; the roam goes on", h->station->interface, h->err);
			break;
		}
		if (event.news == NCFG_STATION_LOOK_ABORTED || event.news == NCFG_STATION_LOOK_ENDED) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the look under way was given up, and ended %ld ms "
			    "later; the roam is made on the channel held", h->station->interface, now_ms() - started);
			break;
		}
		if (event.news != NCFG_STATION_OTHER) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: news %d while the look was given up, passed over",
			    h->station->interface, (int)event.news);
		}
	}
	(void)snprintf(h->err, h->err_size, "%s", why);
	return told;
}

/* Says which access point a join takes, and why, with all its look heard that fits. */
static void join_says(holding_t *h, const ncfg_station_point_t *best, const char *why, const char *heard)
{
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: joins %02x:%02x:%02x:%02x:%02x:%02x at %d dBm on %u MHz, %s; "
	    "heard: %s", h->station->interface, best->bssid[0], best->bssid[1], best->bssid[2], best->bssid[3],
	    best->bssid[4], best->bssid[5], (int)(best->signal / 100), (unsigned)best->frequency, why,
	    heard[0] ? heard : "it alone");
}

/*
 * **The look a join chooses by** (10.1134). Where LOOKED -- the hold before this one has
 * just looked, for a better access point or another network -- what that look heard is read
 * at once, as it always was, and a look is made only where nothing was heard. Otherwise, a
 * first join or one afresh after a loss, a look on every channel is made and **its end
 * waited for**, the kernel's word or NCFG_STATION_LOOK_CEILING_MS, and the loudest it heard
 * that fits is joined: a scan hears 2.4 GHz first, and taking the first heard took an access
 * point 9 dB quieter than one on 5 GHz, and kept it. While the look runs what it heard so far
 * is read every JOIN_EARLY_MS, and one heard at NCFG_STATION_JOIN_SURE_DBM or above is joined
 * at once (`ncfg_station_join_now`). A look the kernel gave up is made again, and an OWE twin
 * heard with its name hidden is asked for by name in a look of its own: JOIN_LOOKS at most.
 * 1 with BEST; 0 where none was heard; -1 heard, none fits; -2 a failure; -3 stopped.
 */
static int look(holding_t *h, int stop, int looked, ncfg_station_point_t *best)
{
	char heard[512];
	int  found = 0;
	int  looks;

	if (looked) {
		found = choose_among(h, h->station, 1u, best, NULL, 0, heard, sizeof(heard));
		if (found == 1) {
			join_says(h, best, "the loudest the look before it heard, read at once", heard);
		}
		if (found != 0) {
			return found;
		}
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the look before it heard none of the network; it "
		    "looks", h->station->interface);
	}
	for (looks = 0; looks < JOIN_LOOKS; looks++) {
		const long                  asked_at = now_ms();
		long                        early_at = asked_at + JOIN_EARLY_MS;
		ncfg_station_look_t         under_way;
		ncfg_station_look_verdict_t verdict = NCFG_STATION_LOOK_WAIT;
		ncfg_buf_t                  message;
		char                        why[160];
		long                        fresh;
		int                         taken;

		ncfg_buf_init(&message, 0);
		if (h->twin_ssid_length) {
			const uint8_t *ssids[2] = { h->station->ssid, h->twin_ssid };
			const size_t   lengths[2] = { h->station->ssid_length, h->twin_ssid_length };

			taken = tell(h, &message, ncfg_station_look_for_request(&message, &h->family, h->index, ssids,
			    lengths, 2u, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL);
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: asked for the network and its OWE twin by name",
			    h->station->interface);
		} else {
			taken = tell(h, &message, ncfg_station_look_request(&message, &h->family, h->index,
			    h->station->ssid, h->station->ssid_length, ncfg_netlink_take_seq(&h->ask), h->err,
			    h->err_size), NULL);
		}
		/* Busy with one under way is as good: its end is read instead. */
		if (!taken) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a look to join by was refused (%s); the end of "
			    "the one under way is read instead", h->station->interface, h->err);
			h->err[0] = '\0';
		}
		ncfg_station_look_asked(&under_way, asked_at, !taken);
		while (verdict == NCFG_STATION_LOOK_WAIT) {
			struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
			const long           now = now_ms();
			ncfg_station_event_t event;
			long                 wait;

			verdict = ncfg_station_look_due(&under_way, now);
			if (verdict != NCFG_STATION_LOOK_WAIT) {
				break;
			}
			if (now >= early_at) {
				char why_early[128];

				early_at = now + JOIN_EARLY_MS;
				found = choose_among(h, h->station, 1u, best, NULL, now - asked_at > 0 ? now - asked_at : 1,
				    heard, sizeof(heard));
				if (found == -2) {
					return -2;
				}
				if (found == 1 && ncfg_station_join_now(best->signal, 0)) {
					(void)snprintf(why_early, sizeof(why_early), "heard at %d dBm or above %.1f s into the "
					    "look, which nothing louder could better", NCFG_STATION_JOIN_SURE_DBM,
					    (double)(now - asked_at) / 1000.0);
					join_says(h, best, why_early, heard);
					return 1;
				}
			}
			wait = ncfg_station_look_wait(&under_way, now);
			if (early_at - now < wait) {
				wait = early_at - now;
			}
			if (poll(fds, 2, (int)(wait < 0 ? 0 : wait)) < 0 && errno != EINTR) {
				ncfg_error_set(h->err, h->err_size, "waiting for a look: %s", strerror(errno));
				return -2;
			}
			if (fds[0].revents) {
				return -3;
			}
			if (!fds[1].revents) {
				continue;
			}
			/* Not joined yet, so a word that it left is nobody's: only the look's news counts. */
			if (!next_news(h, &event)) {
				return -2;
			}
			verdict = ncfg_station_look_news(&under_way, event.news);
		}
		fresh = now_ms() - asked_at;
		if (verdict == NCFG_STATION_LOOK_NOTHING) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look to join by was given up by the kernel "
			    "after %.1f s%s", h->station->interface, (double)fresh / 1000.0,
			    looks + 1 < JOIN_LOOKS ? "; it looks again" : "");
			continue;
		}
		if (verdict == NCFG_STATION_LOOK_LATE) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: no end of the look to join by was heard in %.1f s; "
			    "what was heard is read", h->station->interface, (double)fresh / 1000.0);
		}
		(void)snprintf(why, sizeof(why), "the loudest the look heard, read %.1f s after it was asked for: %s",
		    (double)fresh / 1000.0, look_read_why(verdict));
		/* A look under way when ours was refused began before ours: what it heard is read
		 * from as far back as it could have begun. */
		found = choose_among(h, h->station, 1u, best, NULL,
		    (fresh > 0 ? fresh : 1) + (taken ? 0 : NCFG_STATION_LOOK_CEILING_MS), heard, sizeof(heard));
		if (found == 1) {
			join_says(h, best, why, heard);
			return 1;
		}
		/* A twin heard with its name hidden is asked for by name; anything else is the answer. */
		if (found != 0 || !h->twin_ssid_length) {
			break;
		}
	}
	return found;
}

/* The answer sent and the keys given, in that order: the access point waits for the
 * one before it uses the others. */
static int carry_out(holding_t *h, const ncfg_station_point_t *point, const ncfg_wpa_outcome_t *out,
    int first)
{
	struct sockaddr_ll to;
	ncfg_buf_t         message;

	memset(&to, 0, sizeof(to));
	to.sll_family = AF_PACKET;
	to.sll_protocol = htons(ETH_P_PAE);
	to.sll_ifindex = (int)h->index;
	to.sll_halen = 6;
	memcpy(to.sll_addr, point->bssid, 6);
	/* A fast transition's keys come with no key frame to answer (10.1112). */
	if (out->reply_length &&
	    sendto(h->port, out->reply, out->reply_length, 0, (struct sockaddr *)&to, sizeof(to)) !=
	    (ssize_t)out->reply_length) {
		ncfg_error_set(h->err, h->err_size, "an answer of the key exchange could not be sent: %s",
		    strerror(errno));
		return 0;
	}
	ncfg_buf_init(&message, 0);
	if (out->pairwise &&
	    !tell(h, &message, ncfg_station_key_request(&message, &h->family, h->index, point->bssid, out->tk,
	        0, NULL, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	if (out->group &&
	    !tell(h, &message, ncfg_station_key_request(&message, &h->family, h->index, NULL, out->gtk,
	        out->gtk_index, out->gtk_rsc, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	if (out->management &&
	    !tell(h, &message, ncfg_station_management_key_request(&message, &h->family, h->index, out->igtk,
	        out->igtk_index, out->igtk_pn, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	return !(out->pairwise && first) ||
	    tell(h, &message, ncfg_station_open_request(&message, &h->family, h->index, point->bssid,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL);
}

/* A fast transition from POINT to OTHER (10.1112), POINT OTHER after it; 0 with a sentence. */
static int ft_move(holding_t *h, ncfg_wpa_t *wpa, ncfg_station_point_t *point, const ncfg_station_point_t *other,
    int stop, ncfg_station_end_t *end);

/* Whether a move to OTHER can be a fast transition: within the mobility domain held, OTHER
 * offering the same AKM with the same protection. */
static int ft_reaches(const holding_t *h, const ncfg_station_point_t *other)
{
	char why[NCFG_ERROR_MAX];
	int  management = 0;

	return h->ft && other->has_mobility && memcmp(other->mobility + 2, h->ft_root.mobility + 2, 2) == 0 &&
	    ncfg_wpa_offered_ft(other->security, other->security_length, h->ft_root.way.akm, &management, why,
	        sizeof(why)) &&
	    management == h->ft_root.way.management;
}

static void bssid_text(const uint8_t bssid[6], char out[18])
{
	(void)snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4],
	    bssid[5]);
}

/*
 * A look on FREQUENCIES, COUNT of them in MHz (every channel for 0), for the network held,
 * waited for until the kernel says it ended or NCFG_STATION_LOOK_CEILING_MS: 1 with ASKED_AT,
 * when it was asked for, so that only what it heard is read; -1 with END where the access
 * point ended the link or the station was told to stop. One the kernel refuses on those
 * channels is asked for on every channel; one refused again, for a look under way, reads
 * that look's end, which heard every channel (10.1126).
 */
static int look_on(holding_t *h, const uint32_t *frequencies, size_t count, int stop, long *asked_at,
    ncfg_station_end_t *end)
{
	ncfg_station_look_t look;
	ncfg_buf_t          message;
	int                 taken;

	*asked_at = now_ms();
	ncfg_buf_init(&message, 0);
	taken = tell(h, &message, ncfg_station_look_on_request(&message, &h->family, h->index, h->station->ssid,
	    h->station->ssid_length, frequencies, count, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL);
	if (!taken && count) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a look on %zu channels was refused (%s); asked for on "
		    "every channel", h->station->interface, count, h->err);
		ncfg_buf_init(&message, 0);
		taken = tell(h, &message, ncfg_station_look_on_request(&message, &h->family, h->index, h->station->ssid,
		    h->station->ssid_length, NULL, 0u, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL);
	}
	if (!taken) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a look was refused (%s); the end of the one under way is "
		    "read instead", h->station->interface, h->err);
	}
	h->err[0] = '\0';
	ncfg_station_look_asked(&look, *asked_at, !taken);
	for (;;) {
		struct pollfd                     fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		const long                        now = now_ms();
		ncfg_station_event_t              event;
		ncfg_station_look_verdict_t       verdict = ncfg_station_look_due(&look, now);

		if (verdict != NCFG_STATION_LOOK_WAIT) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: no end of the look was heard in %.1f s; what was heard "
			    "is read", h->station->interface, (double)(now - *asked_at) / 1000.0);
			return 1;
		}
		if (poll(fds, 2, (int)ncfg_station_look_wait(&look, now)) < 0 && errno != EINTR) {
			ncfg_error_set(h->err, h->err_size, "waiting for a look: %s", strerror(errno));
			*end = NCFG_STATION_BROKEN;
			return -1;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			return -1;
		}
		if (!fds[1].revents) {
			continue;
		}
		if (!next_news(h, &event)) {
			*end = NCFG_STATION_BROKEN;
			return -1;
		}
		if (event.news == NCFG_STATION_LEFT || event.news == NCFG_STATION_REFUSED) {
			ncfg_error_set(h->err, h->err_size, "the access point ended it, for reason %u", (unsigned)event.code);
			*end = NCFG_STATION_LOST;
			return -1;
		}
		verdict = ncfg_station_look_news(&look, event.news);
		if (verdict == NCFG_STATION_LOOK_NOTHING) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look was given up by the kernel after %.1f s; what "
			    "was heard is read", h->station->interface, (double)(now_ms() - *asked_at) / 1000.0);
			return 1;
		}
		if (verdict == NCFG_STATION_LOOK_READ) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look on %s ended %.1f s after it was asked for",
			    h->station->interface, count && taken ? "the named channels" : "every channel",
			    (double)(now_ms() - *asked_at) / 1000.0);
			return 1;
		}
	}
}

/* The access point BSSID of the network held as the kernel heard it within FRESH_MS: 1 with
 * POINT, 0 where it was not heard so, -2 for a failure. */
static int heard_point(holding_t *h, const uint8_t bssid[6], long fresh_ms, ncfg_station_point_t *point)
{
	ncfg_netlink_reply_t reply;
	ncfg_buf_t           message;
	size_t               at;
	int                  found = 0;

	memset(&reply, 0, sizeof(reply));
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_wds_heard_request(&message, &h->family, h->index, ncfg_netlink_take_seq(&h->ask),
	        h->err, h->err_size), &reply)) {
		ncfg_netlink_reply_free(&reply);
		return -2;
	}
	for (at = 0; at < reply.count && !found; at++) {
		char why[256];

		found = ncfg_station_point_parse(reply.items[at].bytes, reply.items[at].length, point, why, sizeof(why)) &&
		    memcmp(point->bssid, bssid, 6) == 0 && point->seen && (long)point->seen_ms_ago <= fresh_ms;
	}
	ncfg_netlink_reply_free(&reply);
	return found;
}

/*
 * **Which candidate an access point's request to move is answered with** (10.1130): the
 * roam's own rules, asked of each in the order the access point prefers them. One it says
 * not to use (preference 0), the one held, one not heard in the look just made, one of
 * another network or one this station cannot join is passed over. Of the rest the first is
 * taken where the access point is about to let the station go -- disassociation imminent,
 * the BSS ending, the network leaving it -- whatever its signal; otherwise only where it
 * is heard at ROAM_BELOW_DBM or above, or above the link's AVERAGE: a station is not
 * talked onto a link it would itself leave. 1 with CHOSEN and the reason in the error
 * buffer, or 0 with why none in WHY.
 */
static int transition_choose(holding_t *h, const ncfg_station_point_t *point, const ncfg_advice_request_t *request,
    int average, long fresh_ms, ncfg_station_point_t *chosen, char *why, size_t why_size)
{
	const int leaving = (request->mode & (NCFG_ADVICE_MODE_DISASSOCIATION | NCFG_ADVICE_MODE_TERMINATION |
	                                      NCFG_ADVICE_MODE_ESS)) != 0;
	size_t    at;
	size_t    used = 0;

	ncfg_error_set(why, why_size, "it named no candidate");
	/* No list: the station chooses, as its roam does -- the loudest other of the network. */
	if (request->candidate_count == 0u) {
		if (choose_among(h, h->station, 1u, chosen, NULL, fresh_ms, NULL, 0) != 1 ||
		    memcmp(chosen->bssid, point->bssid, 6) == 0) {
			ncfg_error_set(why, why_size, "it named no candidate, and no other access point of the network was "
			    "heard");
			return 0;
		}
		if (!leaving && chosen->signal / 100 < ROAM_BELOW_DBM && chosen->signal / 100 <= average) {
			ncfg_error_set(why, why_size, "it named no candidate, and the loudest other access point of the "
			    "network is heard at %d dBm, below %d and the link's %d", chosen->signal / 100, ROAM_BELOW_DBM,
			    average);
			return 0;
		}
		ncfg_error_set(h->err, h->err_size, "it named no candidate, and the loudest other access point of the "
		    "network is heard at %d dBm", chosen->signal / 100);
		return 1;
	}
	for (at = 0; at < request->candidate_count; at++) {
		const ncfg_advice_neighbour_t *one = &request->candidates[at];
		ncfg_station_point_t           heard;
		char                           bssid[18];
		char                           unfit[256];
		int                            how = BY_PASSPHRASE;
		int                            signal;
		int                            found;

		bssid_text(one->bssid, bssid);
		if (one->has_preference && one->preference == 0u) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: candidate %s: the access point says not to use it",
			    h->station->interface, bssid);
			continue;
		}
		if (memcmp(one->bssid, point->bssid, 6) == 0) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: candidate %s: the access point held",
			    h->station->interface, bssid);
			continue;
		}
		used++;
		found = heard_point(h, one->bssid, fresh_ms, &heard);
		if (found == -2) {
			ncfg_error_set(why, why_size, "what the radio heard could not be read: %s", h->err);
			return 0;
		}
		if (found == 0) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: candidate %s on channel %u: not heard",
			    h->station->interface, bssid, (unsigned)one->channel);
			ncfg_error_set(why, why_size, "%s, its best candidate, is not heard", bssid);
			continue;
		}
		signal = heard.signal / 100;
		if (heard.ssid_length != h->station->ssid_length ||
		    memcmp(heard.ssid, h->station->ssid, heard.ssid_length) != 0 ||
		    !fits(h->station, &heard, &how, unfit, sizeof(unfit))) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: candidate %s: heard, and not of the network held, or "
			    "not one it can join", h->station->interface, bssid);
			ncfg_error_set(why, why_size, "%s is not of the network held, or not one it can join", bssid);
			continue;
		}
		if (!leaving && signal < ROAM_BELOW_DBM && signal <= average) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: candidate %s: heard at %d dBm, below %d and the link's "
			    "%d, and the access point is not letting it go", h->station->interface, bssid, signal,
			    ROAM_BELOW_DBM, average);
			ncfg_error_set(why, why_size, "%s is heard at %d dBm, below %d and the link's %d", bssid, signal,
			    ROAM_BELOW_DBM, average);
			continue;
		}
		ncfg_error_set(h->err, h->err_size, "%s is heard at %d dBm, where this one is at %d on average%s", bssid,
		    signal, average, leaving ? ", and the access point is letting it go" : "");
		*chosen = heard;
		return 1;
	}
	if (used == 0u) {
		ncfg_error_set(why, why_size, "it named none but the one held, or those it says not to use");
	}
	return 0;
}

/* The answer to REQUEST with STATUS, naming TARGET where it accepts, sent to POINT. */
static int transition_answer(holding_t *h, const ncfg_station_point_t *point, const ncfg_advice_request_t *request,
    uint8_t status, const uint8_t *target)
{
	uint8_t      answer[NCFG_ADVICE_ANSWER_MAX];
	const size_t length = ncfg_advice_answer(answer, sizeof(answer), request->token, status, target);
	ncfg_buf_t   message;

	ncfg_buf_init(&message, 0);
	if (!length || !tell(h, &message, ncfg_station_action_request(&message, &h->family, h->index, point->bssid,
	                         h->own, answer, length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the answer to the request to move could not be sent: %s",
		    h->station->interface, length ? h->err : "it does not fit");
		h->err[0] = '\0';
		return 0;
	}
	return 1;
}

/*
 * **An access point's request to move** (802.11v, 10.1130), in EVENT from POINT, the one
 * held: read, its candidates looked for on their channels alone, one chosen by
 * `transition_choose`, the answer sent -- accepted with the target, or refused, "no
 * suitable candidate" -- and the move made: a fast transition where `ft_reaches`, else a
 * join afresh to the one chosen. 1 moved, POINT the one moved to; 0 stayed; -1 with END:
 * NCFG_STATION_BETTER with the target in `move_to`, which the caller joins, or the end of
 * the link.
 */
static int transition_asked(holding_t *h, ncfg_wpa_t *wpa, ncfg_station_point_t *point,
    const ncfg_station_event_t *event, int stop, ncfg_station_end_t *end)
{
	ncfg_advice_request_t request;
	ncfg_station_point_t  chosen;
	uint32_t              frequencies[NCFG_STATION_LOOK_FREQUENCIES_MAX];
	size_t                count = 0;
	size_t                at;
	char                  why[NCFG_ERROR_MAX];
	char                  from[18];
	char                  listed[NCFG_ERROR_MAX] = "";
	size_t                used = 0;
	long                  asked_at = 0;
	int                   dbm = 0;
	int                   average = 0;
	int                   looked;

	bssid_text(point->bssid, from);
	if (!ncfg_advice_request_read(event->body, event->body_length, &request, why, sizeof(why))) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: a request to move from %s could not be read, and is "
		    "not answered: %s", h->station->interface, from, why);
		return 0;
	}
	for (at = 0; at < request.candidate_count; at++) {
		const ncfg_advice_neighbour_t *one = &request.candidates[at];
		size_t                         known;

		if (used < sizeof(listed)) {
			const int wrote = snprintf(listed + used, sizeof(listed) - used, "%s%02x:%02x:%02x:%02x:%02x:%02x "
			    "channel %u preference %d", at ? ", " : "", one->bssid[0], one->bssid[1], one->bssid[2],
			    one->bssid[3], one->bssid[4], one->bssid[5], (unsigned)one->channel,
			    one->has_preference ? (int)one->preference : -1);

			used += wrote > 0 ? (size_t)wrote : 0u;
		}
		for (known = 0; known < count && frequencies[known] != one->frequency; known++) {
		}
		if (one->frequency && known == count && count < NCFG_STATION_LOOK_FREQUENCIES_MAX &&
		    !(one->has_preference && one->preference == 0u)) {
			frequencies[count++] = one->frequency;
		}
	}
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: asked by %s to move (request %u%s%s%s, valid %u beacon "
	    "intervals): %zu candidate(s)%s%s%s", h->station->interface, from, (unsigned)request.token,
	    request.mode & NCFG_ADVICE_MODE_DISASSOCIATION ? ", disassociation imminent" : "",
	    request.mode & NCFG_ADVICE_MODE_TERMINATION ? ", the BSS ending" : "",
	    request.mode & NCFG_ADVICE_MODE_ESS ? ", the network leaving it" : "", (unsigned)request.validity,
	    request.candidate_count, request.dropped ? " and more not read" : "", used ? ": " : "", listed);
	(void)link_signal(h, point->bssid, &dbm, &average);
	/* Their channels alone; every channel where none is known, or none was named. */
	looked = look_on(h, frequencies, request.candidate_count ? count : 0u, stop, &asked_at, end);
	if (looked < 0) {
		return -1;
	}
	if (!transition_choose(h, point, &request, average, now_ms() - asked_at + 1, &chosen, why, sizeof(why))) {
		const int sent = transition_answer(h, point, &request, NCFG_ADVICE_REJECT_NO_CANDIDATES, NULL);

		ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: the request to move from %s is refused%s: %s",
		    h->station->interface, from, sent ? "" : " (and the answer not sent)", why);
		return 0;
	}
	(void)snprintf(why, sizeof(why), "%s", h->err);
	bssid_text(chosen.bssid, from);
	(void)transition_answer(h, point, &request, NCFG_ADVICE_ACCEPT, chosen.bssid);
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: the request to move is accepted, to %s: %s; %s",
	    h->station->interface, from, why, ft_reaches(h, &chosen) ? "by fast transition" : "joined afresh");
	if (ft_reaches(h, &chosen)) {
		if (ft_move(h, wpa, point, &chosen, stop, end)) {
			return 1;
		}
		if (*end == NCFG_STATION_STOPPED) {
			return -1;
		}
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the fast transition to %s failed, so it is joined afresh: "
		    "%s", h->station->interface, from, h->err);
	}
	h->move = 1;
	h->move_to = chosen;
	ncfg_error_set(h->err, h->err_size, "the access point asked it to move, and %s", why);
	*end = NCFG_STATION_BETTER;
	return -1;
}

/*
 * **802.11k: the access point just joined is asked for its neighbour report** (10.1131),
 * where it offers one: which others of the network are near, and on which channels. What it
 * names is forgotten first -- a report is the access point's that made it -- and until an
 * answer comes a roam's look is on every channel, as it is where none is offered.
 */
static void neighbours_ask(holding_t *h, const ncfg_station_point_t *point)
{
	uint8_t    frame[40];
	size_t     length;
	ncfg_buf_t message;
	char       bssid[18];

	h->neighbour_count = 0;
	h->look_every = 0;
	bssid_text(point->bssid, bssid);
	if (!point->neighbour_reports || !h->reported) {
		ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: %s %s; a roam's look is on every channel",
		    h->station->interface, bssid, point->neighbour_reports ? "offers neighbour reports, and the kernel "
		    "will not hand them over" : "offers no neighbour report");
		return;
	}
	h->neighbours_token = (uint8_t)(h->neighbours_token == 255u ? 1u : h->neighbours_token + 1u);
	length = ncfg_advice_neighbours_request(frame, sizeof(frame), h->neighbours_token, h->station->ssid,
	    h->station->ssid_length);
	ncfg_buf_init(&message, 0);
	if (!length || !tell(h, &message, ncfg_station_action_request(&message, &h->family, h->index, point->bssid,
	                         h->own, frame, length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the request for %s's neighbour report could not be sent, "
		    "so a roam's look is on every channel: %s", h->station->interface, bssid,
		    length ? h->err : "it does not fit");
		h->err[0] = '\0';
		return;
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: asked %s for its neighbour report (request %u)",
	    h->station->interface, bssid, (unsigned)h->neighbours_token);
}

/* A neighbour report from POINT in EVENT, kept where it answers the request asked: its
 * channels, POINT's own first, for a roam's look. One naming no other access point is no
 * help, and the look stays on every channel. */
static void neighbours_heard(holding_t *h, const ncfg_station_point_t *point, const ncfg_station_event_t *event)
{
	ncfg_advice_neighbour_t named[NCFG_ADVICE_CANDIDATES_MAX];
	size_t                  count = 0;
	size_t                  dropped = 0;
	size_t                  at;
	size_t                  others = 0;
	uint8_t                 token = 0;
	char                    why[NCFG_ERROR_MAX];
	char                    listed[NCFG_ERROR_MAX] = "";
	size_t                  used = 0;
	char                    bssid[18];

	bssid_text(point->bssid, bssid);
	if (!ncfg_advice_neighbours_answer_read(event->body, event->body_length, &token, named,
	        NCFG_ADVICE_CANDIDATES_MAX, &count, &dropped, why, sizeof(why))) {
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: a neighbour report from %s could not be read, and a "
		    "roam's look stays on every channel: %s", h->station->interface, bssid, why);
		return;
	}
	if (token != h->neighbours_token) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a neighbour report from %s answers request %u, not %u, and "
		    "is passed over", h->station->interface, bssid, (unsigned)token, (unsigned)h->neighbours_token);
		return;
	}
	h->neighbour_count = 0;
	h->neighbours[h->neighbour_count++] = point->frequency;
	for (at = 0; at < count; at++) {
		size_t known;

		if (memcmp(named[at].bssid, point->bssid, 6) == 0) {
			continue;
		}
		others++;
		if (used < sizeof(listed)) {
			const int wrote = snprintf(listed + used, sizeof(listed) - used, "%s%02x:%02x:%02x:%02x:%02x:%02x "
			    "channel %u", others > 1u ? ", " : "", named[at].bssid[0], named[at].bssid[1],
			    named[at].bssid[2], named[at].bssid[3], named[at].bssid[4], named[at].bssid[5],
			    (unsigned)named[at].channel);

			used += wrote > 0 ? (size_t)wrote : 0u;
		}
		for (known = 0; known < h->neighbour_count && h->neighbours[known] != named[at].frequency; known++) {
		}
		if (named[at].frequency && known == h->neighbour_count &&
		    h->neighbour_count < NCFG_STATION_LOOK_FREQUENCIES_MAX) {
			h->neighbours[h->neighbour_count++] = named[at].frequency;
		}
	}
	if (others == 0u) {
		h->neighbour_count = 0;
		ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: %s's neighbour report names no other access point, so a "
		    "roam's look stays on every channel", h->station->interface, bssid);
		return;
	}
	used = 0;
	why[0] = '\0';
	for (at = 0; at < h->neighbour_count && used < sizeof(why); at++) {
		const int wrote = snprintf(why + used, sizeof(why) - used, "%s%u", at ? " " : "",
		    (unsigned)h->neighbours[at]);

		used += wrote > 0 ? (size_t)wrote : 0u;
	}
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: %s's neighbour report names %zu other access point(s)%s: %s; a "
	    "roam's look is on %s MHz alone", h->station->interface, bssid, others, dropped ? " and more not read" : "",
	    listed, why);
}

static int authenticate_eap(holding_t *h, const ncfg_station_point_t *point, unsigned akm, ncfg_wpa_t *held,
    int stop, uint8_t key[NCFG_WPA_PMK_LEN], ncfg_station_end_t *end);
static void cache_keep(const holding_t *h, const ncfg_station_point_t *point, unsigned akm,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t pmkid[NCFG_PMKSA_PMKID_LEN]);

/* Whether what waits on the key exchange's socket is an EAP request of POINT's; left there. A
 * Success or a Failure with no login under way begins none. */
static int eap_waits(const holding_t *h, const ncfg_station_point_t *point)
{
	struct sockaddr_ll from;
	socklen_t          from_length = sizeof(from);
	uint8_t            frame[5];

	return recvfrom(h->port, frame, sizeof(frame), MSG_PEEK, (struct sockaddr *)&from, &from_length) >= 5 &&
	    from.sll_halen == 6 && memcmp(from.sll_addr, point->bssid, 6) == 0 && frame[1] == NCFG_EAPOL_EAP_PACKET &&
	    frame[4] == 1u;
}

/*
 * Asked to log in again on the association held (10.1213): hostapd does it every hour unless
 * told otherwise, others when the server's Session-Timeout says, and one not answered lets the
 * station go. The login in full, as at the join, and its key for the 4-way that follows.
 *
 * **A login that fails does not end the holding.** Nothing signs these frames, so anybody near
 * can ask; the access point that did ask, and was refused, ends the association itself, and
 * the join after it says why. 1 to go on holding; 0 with END where it was told to leave, the
 * access point ended it, or the kernel or a socket failed.
 */
static int log_in_again(holding_t *h, ncfg_wpa_t *wpa, const ncfg_station_point_t *point, int stop,
    ncfg_station_end_t *end)
{
	const unsigned    akm = wpa->akm;
	uint8_t           key[NCFG_WPA_PMK_LEN];
	uint8_t           pmk_r1[NCFG_WPA_PMK_LEN];
	uint8_t           name[NCFG_PMKSA_PMKID_LEN];
	ncfg_ft_root_t    root;
	ncfg_ft_element_t ft;
	int               ok;

	if (!authenticate_eap(h, point, akm, wpa, stop, key, end)) {
		explicit_bzero(key, sizeof(key));
		if (*end == NCFG_STATION_STOPPED || *end == NCFG_STATION_BROKEN || *end == NCFG_STATION_LOST) {
			return 0;
		}
		ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: asked to log in again, and it came to nothing: %s. "
		    "Still holding it; the access point ends it where it means to", h->station->interface, h->err);
		h->err[0] = '\0';
		return 1;
	}
	if (akm != NCFG_WPA_AKM_FT_8021X) {
		ok = ncfg_wpa_logged_in_again(wpa, key, NULL);
		if (ok && ncfg_pmksa_pmkid(wpa->crypto, akm, key, point->bssid, h->own, name)) {
			cache_keep(h, point, akm, key, name);
		}
	} else if (h->ft_moved) {
		/* hostapd 2.10 goes on with the transition's PMK-R1, whatever the login gave, so this
		 * side does (`make hull-air-ft`, the way `eap`). */
		ok = 1;
	} else {
		memset(&root, 0, sizeof(root));
		ok = ncfg_ft_element_read(wpa->ft_element, wpa->ft_element_length, &ft) && ft.r1kh &&
		    ncfg_ft_root(wpa->crypto, &h->ft_root.way, key, h->station->ssid, h->station->ssid_length,
		        h->ft_root.mobility, h->ft_root.r0kh, h->ft_root.r0kh_length, h->own, &root) &&
		    ncfg_ft_r1(wpa->crypto, &root, ft.r1kh, pmk_r1, name) && ncfg_wpa_logged_in_again(wpa, pmk_r1, name);
		if (ok) {
			h->ft_root = root;
		}
		ncfg_ft_root_forget(&root);
		explicit_bzero(pmk_r1, sizeof(pmk_r1));
	}
	explicit_bzero(key, sizeof(key));
	if (!ok) {
		ncfg_error_set(h->err, h->err_size, "logged in again, and the key it gave could not be taken up");
		*end = NCFG_STATION_BROKEN;
	}
	return ok;
}

/* Joined: the key exchange, and every one after it, until something ends it. POINT is the
 * access point held, which a fast transition changes. */
static ncfg_station_end_t keep(holding_t *h, ncfg_wpa_t *wpa, ncfg_station_point_t *point,
    int stop, void (*up)(void *, const uint8_t *), void *context)
{
	const long until = now_ms() + KEYS_MS;
	long       watch_at = 0;
	long       signal_at = 0;
	long       roam_look_at = 0;
	/* The look for those before it and the roam's look (10.1127), and what the news said
	 * of each since the last turn. */
	ncfg_station_look_t before_look = { NCFG_STATION_LOOK_IDLE, 0 };
	ncfg_station_look_t roam_look = { NCFG_STATION_LOOK_IDLE, 0 };
	ncfg_station_look_verdict_t before_said = NCFG_STATION_LOOK_WAIT;
	ncfg_station_look_verdict_t roam_said = NCFG_STATION_LOOK_WAIT;
	long                        roam_early_at = 0;
	int                         roam_narrowed = 0;
	int        dbm = 0;
	int        average = 0;
	int        looked = 0;
	int        looked_average = 0;
	int        is_up = 0;

	for (;;) {
		struct pollfd      fds[3] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 },
			{ h->port, POLLIN, 0 } };
		struct sockaddr_ll from;
		socklen_t          from_length = sizeof(from);
		ncfg_wpa_outcome_t out;
		uint8_t            frame[2048];
		ssize_t            got;
		const long         left = until - now_ms();
		long               wait = -1;

		/*
		 * **Holding one that is not its first, it looks for those before it**, every two
		 * minutes, and leaves for one that is heard. The look is off the network's channel
		 * for a moment, so a station on its first network never looks.
		 */
		if (is_up && h->before_count > 0u) {
			const long                        now = now_ms();
			const ncfg_station_look_verdict_t said = before_said != NCFG_STATION_LOOK_WAIT ? before_said
			                                         : ncfg_station_look_due(&before_look, now);

			before_said = NCFG_STATION_LOOK_WAIT;
			if (said == NCFG_STATION_LOOK_NOTHING) {
				/* Given up by the kernel: no look, and another at the next turn but one. */
				ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look for the networks before it was given "
				    "up by the kernel after %.1f s; it is asked for again", h->station->interface,
				    (double)(now - before_look.asked_at) / 1000.0);
				watch_at = now + SIGNAL_NEAR_MS;
			} else if (said != NCFG_STATION_LOOK_WAIT) {
				ncfg_station_point_t better;
				size_t               which = 0;

				ncfg_log_emitf("station", said == NCFG_STATION_LOOK_LATE ? NCFG_LOG_INFO : NCFG_LOG_DEBUG,
				    "%s: the look for the networks before it is read %.1f s after it was asked for: %s",
				    h->station->interface, (double)(now - before_look.asked_at) / 1000.0,
				    look_read_why(said));
				watch_at = now + WATCH_MS;
				if (choose_among(h, h->before, h->before_count, &better, &which, 0, NULL, 0) == 1) {
					ncfg_error_set(h->err, h->err_size, "%.*s is heard, which comes before it",
					    (int)h->before[which].ssid_length, (const char *)h->before[which].ssid);
					return NCFG_STATION_BETTER;
				}
			} else if (before_look.state == NCFG_STATION_LOOK_IDLE && now >= watch_at) {
				/* Busy is as good: the end of the look under way is read instead. */
				ncfg_station_look_asked(&before_look, now, !look_before(h));
			}
			wait = before_look.state != NCFG_STATION_LOOK_IDLE ? ncfg_station_look_wait(&before_look, now)
			                                                   : watch_at - now;
			wait = wait < 0 ? 0 : wait;
		}
		if (is_up) {
			const long now = now_ms();
			long       next;

			const ncfg_station_look_verdict_t said = roam_said != NCFG_STATION_LOOK_WAIT ? roam_said
			                                         : ncfg_station_look_due(&roam_look, now);

			roam_said = NCFG_STATION_LOOK_WAIT;
			if (said == NCFG_STATION_LOOK_NOTHING) {
				/* Given up by the kernel: no look, asked for again at the next read, as one it
				 * refused is. */
				ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look for another access point was "
				    "given up by the kernel after %.1f s; it is asked for again at the next read",
				    h->station->interface, (double)(now - roam_look.asked_at) / 1000.0);
				roam_look_at = now;
			}
			/*
			 * **Read early for a yes** (10.1127): a scan of both bands takes ten seconds on
			 * hull's radio, its 2.4 GHz channels first, and a roam waited for its end where a
			 * read at five had found the access point ahead. So while it runs, what it has
			 * heard so far -- only what was heard since it was asked for, never an older
			 * look's -- is read at each SIGNAL_NEAR_MS, and one worth leaving for is left for
			 * at once; anything short of that waits for the end, which may hear more.
			 */
			ncfg_station_point_t early;
			int                  found_early = 0;

			memset(&early, 0, sizeof(early));
			if (said == NCFG_STATION_LOOK_WAIT && roam_look.state == NCFG_STATION_LOOK_RUNNING &&
			    now >= roam_early_at) {
				int nearer_early = 0;

				roam_early_at = now + SIGNAL_NEAR_MS;
				found_early = roam_worth(h, point, average, &early, &nearer_early,
				    now - roam_look.asked_at > 0 ? now - roam_look.asked_at : 1);
				if (found_early) {
					ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the look for another access point "
					    "is read %.1f s after it was asked for, still under way: what it heard so far "
					    "is worth leaving for", h->station->interface,
					    (double)(now - roam_look.asked_at) / 1000.0);
					roam_look.state = NCFG_STATION_LOOK_IDLE;
					if (!look_give_up(h, stop)) {
						ncfg_error_set(h->err, h->err_size, "it was told to leave");
						return NCFG_STATION_STOPPED;
					}
				}
			}
			if (said == NCFG_STATION_LOOK_NOTHING) {
				/* Logged and asked for again above. */
			} else if (said != NCFG_STATION_LOOK_WAIT || found_early) {
				ncfg_station_point_t other = early;
				int                  nearer = 0;

				if (!found_early) {
					ncfg_log_emitf("station", said == NCFG_STATION_LOOK_LATE ? NCFG_LOG_INFO
					                                                        : NCFG_LOG_DEBUG,
					    "%s: the look for another access point is read %.1f s after it was asked for: "
					    "%s", h->station->interface, (double)(now - roam_look.asked_at) / 1000.0,
					    look_read_why(said));
				}
				if (!found_early && !roam_worth(h, point, average, &other, &nearer, 0)) {
					if (nearer) {
						roam_look_at = now + ROAM_NEARER_MS;
					} else if (roam_narrowed) {
						/* The report's channels heard nothing worth leaving for: the next
						 * look is on every channel, where one the report left out may be. */
						h->look_every = 1;
						ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the look on the neighbour report's "
						    "channels heard none worth leaving for; the next is on every channel",
						    h->station->interface);
					}
				} else {
					ncfg_station_end_t moved_end = NCFG_STATION_BETTER;
					char               why[NCFG_ERROR_MAX];

					/* Within the mobility domain held, a transition: the keys agreed in the
					 * reassociation, and nothing ends. Anything else, and a transition that
					 * fails, is a join afresh, as before. */
					if (!ft_reaches(h, &other)) {
						return NCFG_STATION_BETTER;
					}
					(void)snprintf(why, sizeof(why), "%s", h->err);
					if (!ft_move(h, wpa, point, &other, stop, &moved_end)) {
						if (moved_end == NCFG_STATION_STOPPED) {
							return NCFG_STATION_STOPPED;
						}
						ncfg_log_emitf("station", NCFG_LOG_WARNING, "%s: the fast transition to "
						    "%02x:%02x:%02x:%02x:%02x:%02x failed, so it is joined afresh: %s",
						    h->station->interface, other.bssid[0], other.bssid[1], other.bssid[2],
						    other.bssid[3], other.bssid[4], other.bssid[5], h->err);
						ncfg_error_set(h->err, h->err_size, "%s, and the fast transition to it failed", why);
						return NCFG_STATION_BETTER;
					}
					/* Held where it moved: its signal read afresh, said up, and its
					 * neighbours asked of it. */
					looked = 0;
					signal_at = now_ms() + SIGNAL_MS;
					roam_look_at = now_ms() + ROAM_LOOK_MS;
					if (up) {
						up(context, point->bssid);
					}
					neighbours_ask(h, point);
					continue;
				}
			}
			if (now >= signal_at) {
				const int read = link_signal(h, point->bssid, &dbm, &average);
				const int fell = read && looked && average <= looked_average - ROAM_FALL_DB;

				signal_at = now + (read && average < ROAM_BELOW_DBM + ROAM_MARGIN_DB ? SIGNAL_NEAR_MS
				                                                                      : SIGNAL_MS);
				if (read && dbm < ROAM_BELOW_DBM && roam_look.state == NCFG_STATION_LOOK_IDLE &&
				    (now >= roam_look_at || fell)) {
					ncfg_buf_t message;
					/* **On the neighbour report's channels where there is one** (10.1131),
					 * the one held among them: a look on every channel of both bands takes
					 * ten seconds on hull's radio (10.1127), most of it off the network's
					 * channel. */
					const int  narrowed = h->neighbour_count > 0u && !h->look_every;

					/* **A look the kernel refuses is not a look** (10.1126): one already
					 * under way -- the last look's, where the link fell 3 dB while it ran
					 * -- refuses another (EBUSY), and what was read when it ended was that
					 * one's, heard where the holder stood ten seconds before. So the
					 * look is asked for again at the next read, and nothing of it is kept
					 * until the kernel has taken it. */
					ncfg_buf_init(&message, 0);
					if (!tell(h, &message, ncfg_station_look_on_request(&message, &h->family, h->index,
					        h->station->ssid, h->station->ssid_length, narrowed ? h->neighbours : NULL,
					        narrowed ? h->neighbour_count : 0u, ncfg_netlink_take_seq(&h->ask), h->err,
					        h->err_size), NULL)) {
						ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the link is at %d dBm, %d on "
						    "average, and a look for another access point did not start: %s; it is "
						    "asked for again at the next read", h->station->interface, dbm, average,
						    h->err);
						h->err[0] = '\0';
					} else {
						if (now >= roam_look_at) {
							ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the link is at %d dBm, %d on "
							    "average, below %d: looking for another access point of the network, %s",
							    h->station->interface, dbm, average, ROAM_BELOW_DBM,
							    narrowed ? "on the neighbour report's channels" : "on every channel");
						} else {
							ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the link is at %d dBm on "
							    "average, %d dB below the last look's %d: looking again for another "
							    "access point of the network, %s", h->station->interface, average,
							    looked_average - average, looked_average,
							    narrowed ? "on the neighbour report's channels" : "on every channel");
						}
						roam_narrowed = narrowed;
						if (!narrowed) {
							h->look_every = 0;
						}
						looked = 1;
						looked_average = average;
						ncfg_station_look_asked(&roam_look, now, 0);
						roam_look_at = now + ROAM_LOOK_MS;
					}
				}
			}
			next = signal_at;
			if (roam_look.state != NCFG_STATION_LOOK_IDLE &&
			    now + ncfg_station_look_wait(&roam_look, now) < next) {
				next = now + ncfg_station_look_wait(&roam_look, now);
			}
			if (roam_look.state == NCFG_STATION_LOOK_RUNNING && roam_early_at < next) {
				next = roam_early_at;
			}
			if (wait < 0 || next - now < wait) {
				wait = next - now < 0 ? 0 : next - now;
			}
		}
		if (!is_up) {
			wait = left < 0 ? 0 : left;
		}

		if (!is_up && left <= 0) {
			if (h->station->ways == NCFG_STATION_WAY_EAP) {
				ncfg_error_set(h->err, h->err_size, "802.1X let it in, and the access point did not agree on "
				    "keys within %d seconds of it", KEYS_MS / 1000);
			} else {
				ncfg_error_set(h->err, h->err_size, "the access point did not agree on keys within %d "
				    "seconds, which is what it does with another passphrase than its own", KEYS_MS / 1000);
			}
			return NCFG_STATION_NO_KEYS;
		}
		if (poll(fds, 3, (int)wait) < 0 && errno != EINTR) {
			ncfg_error_set(h->err, h->err_size, "waiting for the access point: %s", strerror(errno));
			return NCFG_STATION_BROKEN;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			return NCFG_STATION_STOPPED;
		}
		if (fds[1].revents) {
			ncfg_station_event_t event;

			if (!next_news(h, &event)) {
				return NCFG_STATION_BROKEN;
			}
			/* A look's start, end or abort (10.1127): kept for the next turn, which reads it. */
			if (before_said == NCFG_STATION_LOOK_WAIT) {
				before_said = ncfg_station_look_news(&before_look, event.news);
			}
			if (roam_said == NCFG_STATION_LOOK_WAIT) {
				roam_said = ncfg_station_look_news(&roam_look, event.news);
			}
			/* Its neighbour report (10.1131), kept for the roam's looks. */
			if (event.news == NCFG_STATION_ACTION && event.body_length >= 2u &&
			    event.body[0] == NCFG_ADVICE_CATEGORY_RADIO && event.body[1] == NCFG_ADVICE_NEIGHBOURS_ANSWER &&
			    memcmp(event.bssid, point->bssid, 6) == 0) {
				neighbours_heard(h, point, &event);
				continue;
			}
			/* **The access point asks it to move** (10.1130): answered, and moved, before
			 * anything else; the looks under way are given up for it, as it makes its own. */
			if (event.news == NCFG_STATION_ACTION && event.body_length >= 2u &&
			    event.body[0] == NCFG_ADVICE_CATEGORY_WNM && event.body[1] == NCFG_ADVICE_TRANSITION_ASKED &&
			    memcmp(event.bssid, point->bssid, 6) == 0) {
				ncfg_station_end_t advised_end = NCFG_STATION_BROKEN;
				int                moved;

				if (!is_up) {
					ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: a request to move came before the keys were "
					    "agreed, and is passed over", h->station->interface);
					continue;
				}
				before_look.state = NCFG_STATION_LOOK_IDLE;
				roam_look.state = NCFG_STATION_LOOK_IDLE;
				before_said = NCFG_STATION_LOOK_WAIT;
				roam_said = NCFG_STATION_LOOK_WAIT;
				moved = transition_asked(h, wpa, point, &event, stop, &advised_end);
				if (moved < 0) {
					return advised_end;
				}
				if (moved > 0) {
					looked = 0;
					signal_at = now_ms() + SIGNAL_MS;
					roam_look_at = now_ms() + ROAM_LOOK_MS;
					if (up) {
						up(context, point->bssid);
					}
					neighbours_ask(h, point);
				}
				continue;
			}
			/* **Only an end ends it.** The SME's events (10.1099) come for CONNECT too --
			 * the authentication and the association, then CONNECT's own -- and taken
			 * for an end they left every WPA2 join "ended, for reason 0". */
			if (event.news == NCFG_STATION_LEFT || event.news == NCFG_STATION_REFUSED) {
				/* 15 is the 4-way handshake given up by the access point. */
				ncfg_error_set(h->err, h->err_size, "the access point ended it, for reason %u%s",
				    (unsigned)event.code,
				    is_up ? "" : " and before the keys were agreed: most often another passphrase");
				return is_up ? NCFG_STATION_LOST : NCFG_STATION_NO_KEYS;
			}
		}
		if (!fds[2].revents) {
			continue;
		}
		if (is_up && h->station->ways == NCFG_STATION_WAY_EAP && eap_waits(h, point)) {
			ncfg_station_end_t ended = NCFG_STATION_BROKEN;

			if (!log_in_again(h, wpa, point, stop, &ended)) {
				return ended;
			}
			continue;
		}
		got = recvfrom(h->port, frame, sizeof(frame), 0, (struct sockaddr *)&from, &from_length);
		if (got <= 0) {
			if (got < 0 && (errno == EAGAIN || errno == EINTR)) {
				continue;
			}
			ncfg_error_set(h->err, h->err_size, "%s is gone, or down", h->station->interface);
			return NCFG_STATION_LOST;
		}
		if (from.sll_halen != 6 || memcmp(from.sll_addr, point->bssid, 6) != 0) {
			continue;
		}
		ncfg_wpa_receive(wpa, frame, (size_t)got, &out);
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: %s", h->station->interface, out.said);
		if (out.verdict == NCFG_WPA_FAILED) {
			ncfg_error_set(h->err, h->err_size, "%s", out.said);
			return NCFG_STATION_NO_KEYS;
		}
		if (out.verdict == NCFG_WPA_ANSWER) {
			const int agreed = out.pairwise;
			const int ok = carry_out(h, point, &out, !is_up);

			ncfg_wpa_outcome_forget(&out);
			if (!ok) {
				return NCFG_STATION_BROKEN;
			}
			if (agreed && !is_up) {
				is_up = 1;
				watch_at = now_ms() + WATCH_MS;
				if (h->join_way) {
					char bssid[18];

					bssid_text(point->bssid, bssid);
					ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: the keys agreed with %s %ld ms after the "
					    "join began, %s", h->station->interface, bssid, now_ms() - h->join_began, h->join_way);
					h->join_way = NULL;
				}
				if (up) {
					up(context, point->bssid);
				}
				neighbours_ask(h, point);
			}
		}
	}
}

/* Associated with POINT, or how it was not. */
/* Associated with POINT within JOIN_MS, as the kernel says it; 0 with END and a
 * sentence otherwise. */
static int wait_joined_with(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end,
    ncfg_station_event_t *joined);

static int wait_joined(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end)
{
	return wait_joined_with(h, point, stop, end, NULL);
}

/* As wait_joined, the event that said it in JOINED where not NULL: the association
 * response's elements, which OWE's key is in (10.1102). */
static int wait_joined_with(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end,
    ncfg_station_event_t *joined)
{
	const long until = now_ms() + JOIN_MS;

	for (;;) {
		struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		ncfg_station_event_t event;
		const long           left = until - now_ms();

		*end = NCFG_STATION_TURNED_AWAY;
		if (left <= 0) {
			ncfg_error_set(h->err, h->err_size, "the access point did not answer within %d seconds",
			    JOIN_MS / 1000);
			return 0;
		}
		if (poll(fds, 2, (int)left) <= 0) {
			continue;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			return 0;
		}
		if (!next_news(h, &event)) {
			*end = NCFG_STATION_BROKEN;
			return 0;
		}
		if (event.news == NCFG_STATION_JOINED && memcmp(event.bssid, point->bssid, 6) == 0 &&
		    (!joined || event.body_length > 0u)) {
			if (joined) {
				*joined = event;
			}
			return 1;
		}
		/* LEFT is the end of what the radio was in before, which the kernel says
		 * as it begins this; a join that fails says REFUSED. */
		if (event.news == NCFG_STATION_REFUSED) {
			ncfg_error_set(h->err, h->err_size, event.code ? "the access point refused it, with status %u"
			    : "the access point never answered", (unsigned)event.code);
			h->refused_status = event.code;
			return 0;
		}
	}
}

static int associate(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end)
{
	uint8_t      element[NCFG_WPA_ELEMENT_MAX];
	uint8_t      asked[ASKED_MAX];
	const size_t length = with_capabilities(h, point, element, ncfg_wpa_element(element), asked);
	ncfg_buf_t   message;

	*end = NCFG_STATION_BROKEN;
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_station_connect_request(&message, &h->family, h->index, point, asked,
	        length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	return wait_joined(h, point, stop, end);
}

/* An SAE frame of ours to POINT, as OUT has it. */
static int send_sae(holding_t *h, const ncfg_station_point_t *point, const ncfg_sae_outcome_t *out)
{
	ncfg_buf_t message;

	ncfg_buf_init(&message, 0);
	return tell(h, &message, ncfg_station_authenticate_request(&message, &h->family, h->index, point, out->seq,
	    out->status, out->reply, out->reply_length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL);
}

/*
 * SAE with POINT (10.1099), the station its own SME: by hash to element or by hunting and
 * pecking, over AUTHENTICATE, within JOIN_MS. 1 with SAE's PMK in PMK, and its PMKID in
 * PMKID where that is not NULL (10.1139), or 0 with END and a sentence. The association is the caller's: SAE's own, or fast transition's (10.1113).
 */
static int authenticate_sae(holding_t *h, const ncfg_station_point_t *point, int stop,
    uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t *pmkid, ncfg_station_end_t *end)
{
	const long         until = now_ms() + JOIN_MS;
	ncfg_sae_t         sae;
	ncfg_sae_outcome_t out;
	int                done = 0;

	*end = NCFG_STATION_BROKEN;
	if (point->h2e) {
		if (!ncfg_sae_begin(&sae, ncfg_sae_crypto(), NULL, 0u, h->station->pt, h->own, point->bssid, 1, &out)) {
			ncfg_error_set(h->err, h->err_size, "SAE could not begin: %s", out.why);
			return 0;
		}
	} else {
		/* Hunting and pecking (10.1099's 3b): the passphrase read now, from where the
		 * daemon keeps it, and wiped as soon as the element is found. */
		ncfg_secret_ref_t reference;
		ncfg_secret_t    *passphrase;
		char              why[NCFG_ERROR_MAX] = "";
		int               begun;

		reference.provider = h->station->secret_provider;
		reference.name = (char *)(uintptr_t)h->station->secret_name;
		passphrase = h->station->secrets
		                 ? ncfg_secret_resolve(h->station->secrets, &reference, NULL, why, sizeof(why))
		                 : NULL;
		if (!passphrase) {
			ncfg_error_set(h->err, h->err_size, "SAE by hunting and pecking needs the passphrase, and it "
			    "could not be read: %s", why[0] ? why : "the station was told no place for it");
			return 0;
		}
		begun = ncfg_sae_begin(&sae, ncfg_sae_crypto(), ncfg_secret_expose(passphrase),
		    strlen(ncfg_secret_expose(passphrase)), NULL, h->own, point->bssid, 0, &out);
		ncfg_secret_free(passphrase);
		if (!begun) {
			ncfg_error_set(h->err, h->err_size, "SAE could not begin: %s", out.why);
			return 0;
		}
	}
	if (!send_sae(h, point, &out)) {
		ncfg_sae_clear(&sae);
		return 0;
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: SAE commit sent to %02x:%02x:%02x:%02x:%02x:%02x, %s",
	    h->station->interface, point->bssid[0], point->bssid[1], point->bssid[2], point->bssid[3],
	    point->bssid[4], point->bssid[5], point->h2e ? "hash to element" : "hunting and pecking");
	while (!done) {
		struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		ncfg_station_event_t event;
		const long           left = until - now_ms();

		*end = NCFG_STATION_TURNED_AWAY;
		if (left <= 0) {
			ncfg_error_set(h->err, h->err_size, "the access point did not finish SAE within %d seconds",
			    JOIN_MS / 1000);
			ncfg_sae_clear(&sae);
			return 0;
		}
		if (poll(fds, 2, (int)left) <= 0) {
			continue;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			ncfg_sae_clear(&sae);
			return 0;
		}
		if (!next_news(h, &event)) {
			*end = NCFG_STATION_BROKEN;
			ncfg_sae_clear(&sae);
			return 0;
		}
		if (event.news == NCFG_STATION_REFUSED) {
			ncfg_error_set(h->err, h->err_size, "the access point never answered SAE");
			ncfg_sae_clear(&sae);
			return 0;
		}
		if (event.news != NCFG_STATION_AUTHENTICATION || event.auth_algorithm != 3u ||
		    memcmp(event.bssid, point->bssid, 6) != 0) {
			continue;
		}
		ncfg_sae_receive(&sae, event.auth_seq, event.code, event.body, event.body_length, &out);
		switch (out.verdict) {
		case NCFG_SAE_SEND:
			if (!send_sae(h, point, &out)) {
				ncfg_sae_clear(&sae);
				*end = NCFG_STATION_BROKEN;
				return 0;
			}
			break;
		case NCFG_SAE_DONE:
			memcpy(pmk, sae.pmk, NCFG_SAE_PMK_LEN);
			if (pmkid) {
				memcpy(pmkid, sae.pmkid, NCFG_SAE_PMKID_LEN);
			}
			done = 1;
			break;
		case NCFG_SAE_FAIL:
			ncfg_error_set(h->err, h->err_size, "SAE: %s", out.why);
			ncfg_sae_clear(&sae);
			return 0;
		case NCFG_SAE_IGNORE:
		default:
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: an SAE frame passed over: %s",
			    h->station->interface, out.why);
			break;
		}
	}
	ncfg_sae_clear(&sae);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: SAE done; associating, protected management frames required",
	    h->station->interface);
	return 1;
}

/*
 * WPA3's way in (10.1099): SAE, then the association with ELEMENT -- SAE's RSN element and
 * the RSNXE -- and protected management frames required. 1 with SAE's PMK in PMK.
 */
static int associate_sae(holding_t *h, const ncfg_station_point_t *point, const uint8_t *element,
    size_t length, int stop, uint8_t pmk[NCFG_SAE_PMK_LEN], uint8_t pmkid[NCFG_SAE_PMKID_LEN],
    ncfg_station_end_t *end)
{
	uint8_t      asked[ASKED_MAX];
	const size_t asked_length = with_capabilities(h, point, element, length, asked);
	ncfg_buf_t   message;

	if (!authenticate_sae(h, point, stop, pmk, pmkid, end)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	if (!tell(h, &message, ncfg_station_associate_request(&message, &h->family, h->index, point, asked,
	        asked_length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		explicit_bzero(pmk, NCFG_SAE_PMK_LEN);
		return 0;
	}
	if (!wait_joined(h, point, stop, end)) {
		explicit_bzero(pmk, NCFG_SAE_PMK_LEN);
		return 0;
	}
	return 1;
}

/*
 * Open system authentication by the station's own SME, the way in of OWE's and 802.1X's:
 * AUTHENTICATE, and the access point's answer, sequence 2, within JOIN_MS. 1, or 0 with
 * END and a sentence.
 */
static int authenticate_open(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end)
{
	const long           until = now_ms() + JOIN_MS;
	ncfg_station_event_t event;
	ncfg_buf_t           message;

	*end = NCFG_STATION_BROKEN;
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_station_authenticate_open_request(&message, &h->family, h->index, point,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	for (;;) {
		struct pollfd fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		const long    left = until - now_ms();

		*end = NCFG_STATION_TURNED_AWAY;
		if (left <= 0 || poll(fds, 2, (int)left) < 0) {
			ncfg_error_set(h->err, h->err_size, "the access point did not authenticate within %d seconds",
			    JOIN_MS / 1000);
			return 0;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			return 0;
		}
		if (!fds[1].revents) {
			continue;
		}
		if (!next_news(h, &event)) {
			*end = NCFG_STATION_BROKEN;
			return 0;
		}
		if (event.news == NCFG_STATION_REFUSED) {
			ncfg_error_set(h->err, h->err_size, "the access point never answered the authentication");
			return 0;
		}
		if (event.news == NCFG_STATION_AUTHENTICATION && event.auth_algorithm == 0u && event.auth_seq == 2u &&
		    memcmp(event.bssid, point->bssid, 6) == 0) {
			if (event.code != 0u) {
				ncfg_error_set(h->err, h->err_size, "the access point refused the authentication, status %u",
				    (unsigned)event.code);
				h->refused_status = event.code;
				return 0;
			}
			return 1;
		}
	}
}

/*
 * OWE's way in (10.1102): open system authentication, then the association with
 * ELEMENT -- OWE's RSN element and our Diffie-Hellman element -- and the access
 * point's element read from the response, whose shared secret is the PMK. 1 with it.
 */
static int associate_owe(holding_t *h, const ncfg_station_point_t *point, int stop,
    uint8_t pmk[NCFG_SAE_PMK_LEN], ncfg_station_end_t *end)
{
	uint8_t              element[NCFG_WPA_ELEMENT_MAX + 40u];
	uint8_t              private_key[NCFG_SAE_SCALAR_LEN];
	uint8_t              public_x[NCFG_OWE_PUBLIC_LEN];
	uint8_t              pmkid[NCFG_SAE_PMKID_LEN];
	uint8_t              asked[ASKED_MAX];
	size_t               asked_length;
	ncfg_station_event_t event;
	ncfg_buf_t           message;
	size_t               length = ncfg_wpa_element_owe(element);
	size_t               at;
	int                  ok = 0;

	*end = NCFG_STATION_BROKEN;
	if (!ncfg_owe_keypair(private_key, public_x)) {
		ncfg_error_set(h->err, h->err_size, "no key pair for OWE could be made");
		return 0;
	}
	/* OWE's Diffie-Hellman element (9.4.2.243): extension 32, group 19, our x. */
	element[length] = 255u;
	element[length + 1u] = (uint8_t)(1u + 2u + NCFG_OWE_PUBLIC_LEN);
	element[length + 2u] = 32u;
	element[length + 3u] = (uint8_t)(NCFG_SAE_GROUP & 0xffu);
	element[length + 4u] = (uint8_t)(NCFG_SAE_GROUP >> 8);
	memcpy(element + length + 5u, public_x, NCFG_OWE_PUBLIC_LEN);
	if (!authenticate_open(h, point, stop, end)) {
		explicit_bzero(private_key, sizeof(private_key));
		return 0;
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	asked_length = with_capabilities(h, point, element, length + 5u + NCFG_OWE_PUBLIC_LEN, asked);
	if (!tell(h, &message, ncfg_station_associate_akm_request(&message, &h->family, h->index, point, asked,
	        asked_length, 18u, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL) ||
	    !wait_joined_with(h, point, stop, end, &event)) {
		explicit_bzero(private_key, sizeof(private_key));
		return 0;
	}
	/* Its Diffie-Hellman element among the response's: group 19 and an x of 32. */
	for (at = 0; at + 2u <= event.body_length && at + 2u + event.body[at + 1u] <= event.body_length;
	     at += 2u + event.body[at + 1u]) {
		const uint8_t *one = event.body + at;

		if (one[0] == 255u && one[1] == 1u + 2u + NCFG_OWE_PUBLIC_LEN && one[2] == 32u &&
		    (uint16_t)(one[3] | one[4] << 8) == NCFG_SAE_GROUP) {
			ok = ncfg_owe_pmk(private_key, public_x, one + 5, 1, pmk, pmkid);
			break;
		}
	}
	explicit_bzero(private_key, sizeof(private_key));
	if (!ok) {
		ncfg_error_set(h->err, h->err_size, "the access point's association answer carries no OWE key of group "
		    "19 this station can take");
		*end = NCFG_STATION_TURNED_AWAY;
		return 0;
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: OWE's key agreed in the association", h->station->interface);
	return 1;
}

/* An EAPOL frame of TYPE around BODY to POINT, by the key exchange's socket. */
static int send_eapol(holding_t *h, const ncfg_station_point_t *point, uint8_t type, const uint8_t *body,
    size_t length)
{
	struct sockaddr_ll to;
	uint8_t            frame[4u + NCFG_EAP_PACKET_MAX];
	const size_t       size = ncfg_eap_eapol(type, body, length, frame, sizeof(frame));

	memset(&to, 0, sizeof(to));
	to.sll_family = AF_PACKET;
	to.sll_protocol = htons(ETH_P_PAE);
	to.sll_ifindex = (int)h->index;
	to.sll_halen = 6;
	memcpy(to.sll_addr, point->bssid, 6);
	if (size == 0u || sendto(h->port, frame, size, 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)size) {
		ncfg_error_set(h->err, h->err_size, "an 802.1X frame could not be sent: %s",
		    size ? strerror(errno) : "it is longer than EAPOL carries");
		explicit_bzero(frame, sizeof(frame));
		return 0;
	}
	explicit_bzero(frame, sizeof(frame));
	return 1;
}

/*
 * 802.1X's EAP (10.1105), once associated with POINT: the authenticator's requests answered
 * through the TLS tunnel the station's settings make, an EAPOL-Start sent where it says
 * nothing, all within EAP_MS. 1 with KEY, AKM's half of the MSK: the first 32 bytes, the PMK,
 * or the second, a fast transition's XXKey (802.11-2020 12.7.1.7.3); 0 with END and the
 * peer's and the tunnel's why. HELD is the key exchange of a station that is up, logging in
 * again, whose group key may change meanwhile; NULL for one joining.
 */
static int authenticate_eap(holding_t *h, const ncfg_station_point_t *point, unsigned akm, ncfg_wpa_t *held,
    int stop, uint8_t key[NCFG_WPA_PMK_LEN], ncfg_station_end_t *end)
{
	const ncfg_station_eap_t *eap = &h->station->eap;
	const long                until = now_ms() + EAP_MS;
	long                      start_at = now_ms() + EAP_START_MS;
	int                       starts = 0;
	int                       heard = 0;
	ncfg_eap_tls_t           *tls;
	ncfg_eap_tunnel_t         tunnel;
	ncfg_eap_peer_t           peer;
	char                      why[NCFG_ERROR_MAX] = "";
	int                       done = 0;

	*end = NCFG_STATION_BROKEN;
	tls = ncfg_station_eap_open(h->station, why, sizeof(why));
	if (!tls) {
		ncfg_error_set(h->err, h->err_size, "802.1X could not begin: %s", why);
		return 0;
	}
	ncfg_eap_tls_tunnel(tls, &tunnel);
	/* The outer identity, which anybody on the air reads: the anonymous one where given. */
	if (!ncfg_eap_peer_init(&peer, eap->method, eap->anonymous_identity[0] ? eap->anonymous_identity
	                                                                        : eap->identity, &tunnel)) {
		ncfg_error_set(h->err, h->err_size, "802.1X could not begin: no EAP peer for method %u",
		    (unsigned)eap->method);
		ncfg_eap_tls_free(tls);
		return 0;
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: %s; 802.1X by %s as `%s`", h->station->interface,
	    held ? "asked to log in again" : "associated",
	    eap->method == NCFG_EAP_TYPE_TLS ? "EAP-TLS" : eap->method == NCFG_EAP_TYPE_TTLS ? "TTLS" : "PEAP",
	    eap->anonymous_identity[0] ? eap->anonymous_identity : eap->identity);
	while (!done) {
		struct pollfd      fds[3] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 },
			{ h->port, POLLIN, 0 } };
		struct sockaddr_ll from;
		socklen_t          from_length = sizeof(from);
		ncfg_eap_outcome_t out;
		uint8_t            frame[2048];
		ssize_t            got;
		size_t             body;
		const long         now = now_ms();
		long               wait = until - now;

		*end = NCFG_STATION_TURNED_AWAY;
		if (wait <= 0) {
			ncfg_error_set(h->err, h->err_size, "802.1X did not finish within %d seconds%s", EAP_MS / 1000,
			    heard ? "" : ": the authenticator never asked who it is");
			break;
		}
		if (!heard && starts < EAP_STARTS) {
			if (now >= start_at) {
				ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: the authenticator has said nothing; "
				    "EAPOL-Start %d of %d", h->station->interface, starts + 1, EAP_STARTS);
				if (!send_eapol(h, point, NCFG_EAPOL_START, NULL, 0)) {
					*end = NCFG_STATION_BROKEN;
					break;
				}
				starts++;
				start_at = now + EAP_START_MS;
			}
			if (start_at - now < wait) {
				wait = start_at - now < 0 ? 0 : start_at - now;
			}
		}
		if (poll(fds, 3, (int)wait) < 0 && errno != EINTR) {
			ncfg_error_set(h->err, h->err_size, "waiting for the authenticator: %s", strerror(errno));
			*end = NCFG_STATION_BROKEN;
			break;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			break;
		}
		if (fds[1].revents) {
			ncfg_station_event_t event;

			if (!next_news(h, &event)) {
				*end = NCFG_STATION_BROKEN;
				break;
			}
			if (event.news == NCFG_STATION_LEFT || event.news == NCFG_STATION_REFUSED) {
				ncfg_error_set(h->err, h->err_size, "802.1X: the access point ended the association, for "
				    "reason %u, before EAP had finished", (unsigned)event.code);
				*end = held ? NCFG_STATION_LOST : NCFG_STATION_NO_KEYS;
				break;
			}
		}
		if (!fds[2].revents) {
			continue;
		}
		got = recvfrom(h->port, frame, sizeof(frame), 0, (struct sockaddr *)&from, &from_length);
		if (got <= 0) {
			if (got < 0 && (errno == EAGAIN || errno == EINTR)) {
				continue;
			}
			ncfg_error_set(h->err, h->err_size, "%s is gone, or down", h->station->interface);
			*end = NCFG_STATION_LOST;
			break;
		}
		if (from.sll_halen != 6 || memcmp(from.sll_addr, point->bssid, 6) != 0 || got < 4) {
			continue;
		}
		/* 802.1X's header: a version, the type, and the body's length, which Ethernet's
		 * padding may follow but which must be there. */
		body = (size_t)frame[2] << 8 | frame[3];
		if (body > (size_t)got - 4u) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: an EAPOL frame saying %zu bytes, of %zd, passed over",
			    h->station->interface, body, got - 4);
			continue;
		}
		if (frame[1] == 3u && held) {
			ncfg_wpa_outcome_t changed;
			int                given = 1;

			ncfg_wpa_receive(held, frame, (size_t)got, &changed);
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: while logging in again: %s", h->station->interface,
			    changed.said);
			if (changed.verdict == NCFG_WPA_ANSWER) {
				given = carry_out(h, point, &changed, 0);
			}
			ncfg_wpa_outcome_forget(&changed);
			if (!given) {
				*end = NCFG_STATION_BROKEN;
				break;
			}
			continue;
		}
		if (frame[1] == 3u) {
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: a key frame before 802.1X has succeeded, passed over",
			    h->station->interface);
			continue;
		}
		if (frame[1] != NCFG_EAPOL_EAP_PACKET) {
			continue;
		}
		heard = 1;
		ncfg_eap_peer_receive(&peer, frame + 4, body, &out);
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: EAP: %s", h->station->interface, out.why);
		if (out.response_length && !send_eapol(h, point, NCFG_EAPOL_EAP_PACKET, out.response,
		                               out.response_length)) {
			*end = NCFG_STATION_BROKEN;
			explicit_bzero(&out, sizeof(out));
			break;
		}
		explicit_bzero(out.response, sizeof(out.response));
		if (out.state == NCFG_EAP_FAILED) {
			const char *tunnel_why = ncfg_eap_tls_why(tls);

			ncfg_error_set(h->err, h->err_size, "802.1X refused: %s%s%s", out.why,
			    tunnel_why && tunnel_why[0] ? "; the tunnel: " : "", tunnel_why ? tunnel_why : "");
			*end = NCFG_STATION_NO_KEYS;
			break;
		}
		if (out.state == NCFG_EAP_SUCCEEDED) {
			uint8_t msk[NCFG_EAP_MSK_LEN];

			if (!ncfg_eap_peer_msk(&peer, msk)) {
				ncfg_error_set(h->err, h->err_size, "802.1X succeeded and its method gave no key");
				*end = NCFG_STATION_BROKEN;
				break;
			}
			memcpy(key, akm == NCFG_WPA_AKM_FT_8021X ? msk + NCFG_WPA_PMK_LEN : msk, NCFG_WPA_PMK_LEN);
			explicit_bzero(msk, sizeof(msk));
			done = 1;
		}
	}
	ncfg_eap_peer_free(&peer);
	ncfg_eap_tls_free(tls);
	if (done) {
		ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: 802.1X succeeded; the 4-way handshake next",
		    h->station->interface);
	}
	return done;
}

/*
 * 802.1X's way in (10.1105): open system authentication, the association with ELEMENT for
 * AKM -- 1, or 5 with protected management frames required -- and EAP. 1 with the PMK.
 */
static int associate_eap(holding_t *h, const ncfg_station_point_t *point, unsigned akm, const uint8_t *element,
    size_t length, int stop, uint8_t pmk[NCFG_WPA_PMK_LEN], ncfg_station_end_t *end)
{
	uint8_t      asked[ASKED_MAX];
	const size_t asked_length = with_capabilities(h, point, element, length, asked);
	ncfg_buf_t   message;

	if (!authenticate_open(h, point, stop, end)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	if (!tell(h, &message, ncfg_station_associate_akm_request(&message, &h->family, h->index, point, asked,
	        asked_length, akm, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL) ||
	    !wait_joined(h, point, stop, end)) {
		return 0;
	}
	return authenticate_eap(h, point, akm, NULL, stop, pmk, end);
}

/* ---- the PMKSA cache (10.1139) ------------------------------------------------ */

/* The first bytes of a PMKID, for the log: it is said on the air in the clear, and names
 * the PMK without giving it away; the PMK itself is never logged. */
static void pmkid_text(const uint8_t pmkid[NCFG_PMKSA_PMKID_LEN], char out[17])
{
	(void)snprintf(out, 17, "%02x%02x%02x%02x%02x%02x%02x%02x", pmkid[0], pmkid[1], pmkid[2], pmkid[3], pmkid[4],
	    pmkid[5], pmkid[6], pmkid[7]);
}

/* The cached PMKSA for POINT by AKM, where the station keeps one and it is on. */
static const ncfg_pmksa_entry_t *cached(const holding_t *h, const ncfg_station_point_t *point, unsigned akm)
{
	if (!ncfg_pmksa_station_on()) {
		return NULL;
	}
	return ncfg_pmksa_find(ncfg_pmksa_station(), point->bssid, h->station->ssid, h->station->ssid_length, akm,
	    ncfg_pmksa_now_ms());
}

/* PMK and PMKID kept for POINT by AKM, for dot11RSNAConfigPMKLifetime, and said. */
static void cache_keep(const holding_t *h, const ncfg_station_point_t *point, unsigned akm,
    const uint8_t pmk[NCFG_WPA_PMK_LEN], const uint8_t pmkid[NCFG_PMKSA_PMKID_LEN])
{
	char bssid[18];
	char name[17];

	if (!ncfg_pmksa_station_on() || !ncfg_pmksa_add(ncfg_pmksa_station(), point->bssid, h->station->ssid,
	                                    h->station->ssid_length, akm, pmk, pmkid, NCFG_PMKSA_LIFETIME_S,
	                                    ncfg_pmksa_now_ms())) {
		return;
	}
	bssid_text(point->bssid, bssid);
	pmkid_text(pmkid, name);
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: PMKSA cache: kept the PMK agreed with %s by AKM %u, PMKID "
	    "%s..., for %ld s", h->station->interface, bssid, akm, name, NCFG_PMKSA_LIFETIME_S);
}

/* POINT's cached PMKSA by AKM dropped, as it did not take it, and said with WHY. */
static void cache_drop(const holding_t *h, const ncfg_station_point_t *point, unsigned akm, const char *why)
{
	char bssid[18];

	(void)ncfg_pmksa_drop(ncfg_pmksa_station(), point->bssid, h->station->ssid, h->station->ssid_length, akm);
	bssid_text(point->bssid, bssid);
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: PMKSA cache: %s did not take the cached PMKSA (%s); dropped, "
	    "and %s in full", h->station->interface, bssid, why, akm == NCFG_WPA_AKM_SAE ? "SAE" : "802.1X");
}

/*
 * The join by a cached PMKSA (10.1139): open system authentication, then the association
 * with ELEMENT, the RSN element naming the cached PMKID, for AKM. An access point that
 * holds it answers with the 4-way handshake; one that does not refuses the association with
 * status 53 (SAE's, as hostapd's does), or starts EAP (802.1X's, which the caller reads).
 * wpa_supplicant's SME does SAE's the same way: open system authentication where it holds
 * a PMKSA, rather than SAE's commit. 1, or 0 with END and a sentence.
 */
static int associate_cached(holding_t *h, const ncfg_station_point_t *point, unsigned akm, const uint8_t *element,
    size_t length, int stop, ncfg_station_end_t *end)
{
	uint8_t      asked[ASKED_MAX];
	const size_t asked_length = with_capabilities(h, point, element, length, asked);
	ncfg_buf_t   message;

	h->refused_status = 0;
	if (!authenticate_open(h, point, stop, end)) {
		return 0;
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	if (!tell(h, &message, ncfg_station_associate_akm_request(&message, &h->family, h->index, point, asked,
	        asked_length, akm, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		return 0;
	}
	if (wait_joined(h, point, stop, end)) {
		return 1;
	}
	/* **What the kernel says after a refused association is read here, not by the join in
	 * full that follows**: it says the refusal more than once (measured on hull, 10.1139),
	 * and SAE's wait took the second for its own commit going unanswered. */
	if (*end == NCFG_STATION_TURNED_AWAY) {
		const long until = now_ms() + SETTLE_MS;
		long       left;

		while ((left = until - now_ms()) > 0) {
			struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
			ncfg_station_event_t event;

			if (poll(fds, 2, (int)(left < SETTLE_QUIET_MS ? left : SETTLE_QUIET_MS)) <= 0 || fds[0].revents ||
			    !next_news(h, &event)) {
				break;
			}
			ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: after the refusal the kernel says news %d, status %u; "
			    "passed over", h->station->interface, (int)event.news, (unsigned)event.code);
		}
	}
	return 0;
}

/*
 * Associated by a cached PMKID, what the authenticator says first (802.1X's, 10.1139),
 * looked at and left on the socket for whoever reads it: 1 a key frame, the 4-way
 * handshake begun, as the PMKSA was taken; 0 an EAP packet, or nothing within EAP_START_MS,
 * as it was not; -1 with END where it was told to stop or the socket failed.
 */
static int first_eapol(holding_t *h, const ncfg_station_point_t *point, int stop, ncfg_station_end_t *end)
{
	const long until = now_ms() + EAP_START_MS;

	for (;;) {
		struct pollfd      fds[2] = { { stop, POLLIN, 0 }, { h->port, POLLIN, 0 } };
		struct sockaddr_ll from;
		socklen_t          from_length = sizeof(from);
		uint8_t            frame[4];
		ssize_t            got;
		const long         left = until - now_ms();

		if (left <= 0) {
			return 0;
		}
		if (poll(fds, 2, (int)left) < 0) {
			if (errno == EINTR) {
				continue;
			}
			ncfg_error_set(h->err, h->err_size, "waiting for the authenticator: %s", strerror(errno));
			*end = NCFG_STATION_BROKEN;
			return -1;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			return -1;
		}
		if (!fds[1].revents) {
			continue;
		}
		got = recvfrom(h->port, frame, sizeof(frame), MSG_PEEK, (struct sockaddr *)&from, &from_length);
		if (got < 0) {
			if (errno == EAGAIN || errno == EINTR) {
				continue;
			}
			ncfg_error_set(h->err, h->err_size, "%s is gone, or down", h->station->interface);
			*end = NCFG_STATION_LOST;
			return -1;
		}
		if (got < 4 || from.sll_halen != 6 || memcmp(from.sll_addr, point->bssid, 6) != 0) {
			/* Not the authenticator's, or no 802.1X header: taken off, as nobody reads it. */
			(void)recv(h->port, frame, sizeof(frame), MSG_DONTWAIT);
			continue;
		}
		return frame[1] == 3u ? 1 : 0;
	}
}

/*
 * Fast transition's first association in a mobility domain (10.1112, 10.1113, 13.8.2's
 * "initial mobility domain association"): open system authentication and AKM 4, or 3 with EAP
 * once associated (10.1212), or SAE and AKM 9, then the association with the RSN element --
 * SAE's, management frames protected, where AKM 9 or the access point requires them -- the
 * access point's mobility domain element and, with SAE by hash to element, the RSNXE. Its answer names the key holders,
 * R0KH-ID and R1KH-ID, from which PMK-R0 and PMK-R1 are made, XXKey the passphrase's PMK,
 * SAE's or EAP's, and the 4-way that follows is begun with PMK-R1 in WPA. 1, or 0 with END and a
 * sentence.
 */
static int associate_ft(holding_t *h, const ncfg_station_point_t *point, const ncfg_wpa_crypto_t *crypto,
    unsigned akm, ncfg_wpa_t *wpa, int stop, ncfg_station_end_t *end)
{
	uint8_t              element[NCFG_WPA_ELEMENT_MAX + NCFG_FT_MOBILITY_LEN + NCFG_WPA_RSNX_MAX];
	uint8_t              asked[ASKED_MAX];
	size_t               asked_length;
	ncfg_wpa_ft_way_t    way;
	ncfg_station_event_t event;
	ncfg_ft_elements_t   answer;
	ncfg_ft_element_t    ft;
	ncfg_buf_t           message;
	uint8_t              kept[2304]; /* a frame's body at most (9.2.4.7) */
	uint8_t              xxkey[NCFG_WPA_PMK_LEN];
	uint8_t              pmk_r1[NCFG_WPA_PMK_LEN];
	uint8_t              r1_name[NCFG_FT_NAME_LEN];
	char                 why[NCFG_ERROR_MAX];
	const char          *name = akm == NCFG_WPA_AKM_FT_SAE ? "FT-SAE" : akm == NCFG_WPA_AKM_FT_8021X ? "FT-EAP"
	                                                                                                  : "FT-PSK";
	size_t               length;
	int                  ok;

	*end = NCFG_STATION_BROKEN;
	memset(&way, 0, sizeof(way));
	way.akm = akm;
	if (!ncfg_wpa_offered_ft(point->security, point->security_length, akm, &way.management, why, sizeof(why))) {
		ncfg_error_set(h->err, h->err_size, "the access point %s", why);
		*end = NCFG_STATION_UNFIT;
		return 0;
	}
	/* The RSNXE only where SAE is by hash to element, as SAE's own join has it. */
	if (akm == NCFG_WPA_AKM_FT_SAE && point->h2e) {
		way.rsnx[0] = 244u;
		way.rsnx[1] = 1u;
		way.rsnx[2] = 0x20u;
		way.rsnx_length = 3u;
	}
	length = ncfg_wpa_element_ft(element, akm, way.management, NULL);
	memcpy(element + length, point->mobility, NCFG_FT_MOBILITY_LEN);
	length += NCFG_FT_MOBILITY_LEN;
	memcpy(element + length, way.rsnx, way.rsnx_length);
	length += way.rsnx_length;
	if (akm == NCFG_WPA_AKM_FT_SAE) {
		if (!authenticate_sae(h, point, stop, xxkey, NULL, end)) {
			return 0;
		}
	} else {
		if (!authenticate_open(h, point, stop, end)) {
			return 0;
		}
		if (akm == NCFG_WPA_AKM_FT_PSK) {
			memcpy(xxkey, h->station->pmk, sizeof(xxkey));
		} else {
			memset(xxkey, 0, sizeof(xxkey)); /* EAP's, which comes once associated */
		}
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	asked_length = with_capabilities(h, point, element, length, asked);
	if (!tell(h, &message, ncfg_station_associate_ft_request(&message, &h->family, h->index, point, asked,
	        asked_length, akm, way.management, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL) ||
	    !wait_joined_with(h, point, stop, end, &event)) {
		explicit_bzero(xxkey, sizeof(xxkey));
		return 0;
	}
	*end = NCFG_STATION_TURNED_AWAY;
	/* Kept: the event's body is in the buffer the kernel's next news is read into, and EAP
	 * waits for news before these elements have been used. */
	if (event.body_length > sizeof(kept)) {
		ncfg_error_set(h->err, h->err_size, "the access point's association answer carries %zu bytes of "
		    "elements, more than a frame holds", event.body_length);
		explicit_bzero(xxkey, sizeof(xxkey));
		return 0;
	}
	if (event.body_length) {
		memcpy(kept, event.body, event.body_length);
	}
	if (!ncfg_ft_elements_read(kept, event.body_length, &answer) || !answer.mobility || !answer.ft ||
	    !ncfg_ft_element_read(answer.ft, answer.ft_length, &ft) || !ft.r0kh || !ft.r1kh) {
		ncfg_error_set(h->err, h->err_size, "the access point's association answer for fast transition "
		    "names no key holders, or its elements cannot be read");
		explicit_bzero(xxkey, sizeof(xxkey));
		return 0;
	}
	if (memcmp(answer.mobility + 2, point->mobility + 2, 2) != 0) {
		ncfg_error_set(h->err, h->err_size, "the access point answered for mobility domain %02x%02x, where "
		    "its beacon says %02x%02x", answer.mobility[2], answer.mobility[3], point->mobility[2],
		    point->mobility[3]);
		explicit_bzero(xxkey, sizeof(xxkey));
		return 0;
	}
	/* The server asked, this once in the mobility domain. */
	if (akm == NCFG_WPA_AKM_FT_8021X && !authenticate_eap(h, point, akm, NULL, stop, xxkey, end)) {
		explicit_bzero(xxkey, sizeof(xxkey));
		return 0;
	}
	*end = NCFG_STATION_BROKEN;
	ok = ncfg_ft_root(crypto, &way, xxkey, h->station->ssid, h->station->ssid_length, answer.mobility, ft.r0kh,
	         ft.r0kh_length, h->own, &h->ft_root) &&
	    ncfg_ft_r1(crypto, &h->ft_root, ft.r1kh, pmk_r1, r1_name) &&
	    ncfg_wpa_begin_ft(wpa, crypto, &way, pmk_r1, r1_name, h->own, point->bssid, point->security,
	        point->security_length, answer.mobility, answer.ft, answer.ft_length);
	explicit_bzero(xxkey, sizeof(xxkey));
	explicit_bzero(pmk_r1, sizeof(pmk_r1));
	if (!ok) {
		ncfg_ft_root_forget(&h->ft_root);
		ncfg_error_set(h->err, h->err_size, "the fast transition's keys could not be made for the key "
		    "exchange");
		return 0;
	}
	h->ft = 1;
	h->ft_moved = 0;
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: associated by fast transition in mobility domain %02x%02x "
	    "(%s, AKM %u%s), R0KH-ID %.*s; the key exchange follows", h->station->interface, answer.mobility[2],
	    answer.mobility[3], name, akm,
	    way.management ? ", management frames protected" : "", (int)ft.r0kh_length, (const char *)ft.r0kh);
	return 1;
}

static int ft_move(holding_t *h, ncfg_wpa_t *wpa, ncfg_station_point_t *point, const ncfg_station_point_t *other,
    int stop, ncfg_station_end_t *end)
{
	const ncfg_wpa_crypto_t *crypto = wpa->crypto;
	const long               until = now_ms() + JOIN_MS;
	uint8_t                  elements[NCFG_FT_ELEMENTS_MAX];
	uint8_t                  asked[ASKED_MAX];
	size_t                   asked_length;
	ncfg_ft_t                ft;
	ncfg_ft_group_t          group;
	ncfg_ft_elements_t       answer;
	ncfg_wpa_outcome_t       out;
	ncfg_station_event_t     event;
	ncfg_buf_t               message;
	size_t                   length;
	int                      answered = 0;
	int                      ok;

	*end = NCFG_STATION_BROKEN;
	length = ncfg_ft_begin(&ft, crypto, &h->ft_root, other->bssid, elements, sizeof(elements), h->err,
	    h->err_size);
	if (!length) {
		return 0;
	}
	ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: a fast transition from %02x:%02x:%02x:%02x:%02x:%02x to "
	    "%02x:%02x:%02x:%02x:%02x:%02x begun", h->station->interface, point->bssid[0], point->bssid[1],
	    point->bssid[2], point->bssid[3], point->bssid[4], point->bssid[5], other->bssid[0], other->bssid[1],
	    other->bssid[2], other->bssid[3], other->bssid[4], other->bssid[5]);
	ncfg_buf_init(&message, 0);
	if (!tell(h, &message, ncfg_station_authenticate_ft_request(&message, &h->family, h->index, other, elements,
	        length, ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		ncfg_ft_forget(&ft);
		return 0;
	}
	/* Its answer, algorithm 2 sequence 2, within JOIN_MS. The kernel ends the old
	 * association as it authenticates with the new, and says LEFT: that is no end here. */
	while (!answered) {
		struct pollfd fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		const long    left = until - now_ms();

		*end = NCFG_STATION_TURNED_AWAY;
		if (left <= 0 || poll(fds, 2, (int)left) < 0) {
			ncfg_error_set(h->err, h->err_size, "the access point did not answer the fast transition's "
			    "authentication within %d seconds", JOIN_MS / 1000);
			ncfg_ft_forget(&ft);
			return 0;
		}
		if (fds[0].revents) {
			ncfg_error_set(h->err, h->err_size, "it was told to leave");
			*end = NCFG_STATION_STOPPED;
			ncfg_ft_forget(&ft);
			return 0;
		}
		if (!fds[1].revents) {
			continue;
		}
		if (!next_news(h, &event)) {
			*end = NCFG_STATION_BROKEN;
			ncfg_ft_forget(&ft);
			return 0;
		}
		if (event.news == NCFG_STATION_REFUSED) {
			ncfg_error_set(h->err, h->err_size, "the access point never answered the fast transition's "
			    "authentication");
			ncfg_ft_forget(&ft);
			return 0;
		}
		if (event.news != NCFG_STATION_AUTHENTICATION || event.auth_algorithm != 2u || event.auth_seq != 2u ||
		    memcmp(event.bssid, other->bssid, 6) != 0) {
			continue;
		}
		if (event.code != 0u) {
			ncfg_error_set(h->err, h->err_size, "the access point refused the fast transition's "
			    "authentication, status %u", (unsigned)event.code);
			ncfg_ft_forget(&ft);
			return 0;
		}
		if (!ncfg_ft_answered(&ft, event.body, event.body_length, h->err, h->err_size)) {
			ncfg_ft_forget(&ft);
			return 0;
		}
		answered = 1;
	}
	ncfg_buf_init(&message, 0);
	*end = NCFG_STATION_BROKEN;
	/* What it can do said again in the reassociation: the signature covers its own
	 * elements, which are where they were. */
	asked_length = with_capabilities(h, other, ft.request, ft.request_length, asked);
	if (!tell(h, &message, ncfg_station_reassociate_ft_request(&message, &h->family, h->index, other,
	        point->bssid, asked, asked_length, h->ft_root.way.akm, h->ft_root.way.management,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL) ||
	    !wait_joined_with(h, other, stop, end, &event)) {
		ncfg_ft_forget(&ft);
		return 0;
	}
	*end = NCFG_STATION_TURNED_AWAY;
	if (!ncfg_ft_finished(&ft, event.body, event.body_length, &group, h->err, h->err_size) ||
	    !ncfg_ft_elements_read(event.body, event.body_length, &answer) || !answer.mobility) {
		ncfg_ft_forget(&ft);
		explicit_bzero(&group, sizeof(group));
		return 0;
	}
	/* The keys the reassociation agreed, to the kernel, and the port opened: no key frame. */
	memset(&out, 0, sizeof(out));
	out.verdict = NCFG_WPA_ANSWER;
	out.pairwise = 1;
	memcpy(out.tk, ft.keys.tk, NCFG_WPA_TK_LEN);
	out.group = 1;
	memcpy(out.gtk, group.gtk, NCFG_WPA_TK_LEN);
	out.gtk_index = group.gtk_index;
	memcpy(out.gtk_rsc, group.gtk_rsc, sizeof(out.gtk_rsc));
	out.management = group.management;
	memcpy(out.igtk, group.igtk, NCFG_WPA_IGTK_LEN);
	out.igtk_index = group.igtk_index;
	memcpy(out.igtk_pn, group.igtk_pn, sizeof(out.igtk_pn));
	out.said = "";
	*end = NCFG_STATION_BROKEN;
	ok = carry_out(h, other, &out, 1) &&
	    ncfg_wpa_ft_moved(wpa, crypto, &h->ft_root.way, ft.pmk_r1, ft.r1_name, h->own, other->bssid,
	        other->security, other->security_length, answer.mobility, group.ft, group.ft_length, &ft.keys,
	        group.gtk, group.gtk_index, group.management ? group.igtk : NULL, group.igtk_index);
	ncfg_wpa_outcome_forget(&out);
	explicit_bzero(&group, sizeof(group));
	ncfg_ft_forget(&ft);
	if (!ok) {
		if (!h->err[0]) {
			ncfg_error_set(h->err, h->err_size, "the fast transition's keys could not be given to the kernel");
		}
		return 0;
	}
	ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: moved by fast transition to %02x:%02x:%02x:%02x:%02x:%02x, "
	    "its keys agreed in the reassociation", h->station->interface, other->bssid[0], other->bssid[1],
	    other->bssid[2], other->bssid[3], other->bssid[4], other->bssid[5]);
	h->ft_moved = 1;
	*point = *other;
	return 1;
}

ncfg_station_end_t ncfg_station_hold(const ncfg_station_t *station, const ncfg_wpa_crypto_t *crypto,
    int stop, void (*up)(void *context, const uint8_t bssid[6]), void *context, char *err,
    size_t err_size)
{
	return ncfg_station_hold_watching(station, NULL, 0u, 0, crypto, stop, up, context, err, err_size);
}

/*
 * Join POINT, by the way `fits` says, and hold it with `keep` until something ends it: the
 * end, with a sentence in the error buffer.
 */
static ncfg_station_end_t join(holding_t *h, ncfg_station_point_t *point, const ncfg_wpa_crypto_t *crypto, int stop,
    void (*up)(void *context, const uint8_t bssid[6]), void *context)
{
	const ncfg_station_t *station = h->station;
	char                 *err = h->err;
	const size_t          err_size = h->err_size;
	ncfg_wpa_t            wpa;
	uint8_t               element[NCFG_WPA_ELEMENT_MAX];
	ncfg_station_end_t    end = NCFG_STATION_BROKEN;
	int                   how = BY_PASSPHRASE;
	char                  why[256];

	memset(&wpa, 0, sizeof(wpa));
	h->join_began = now_ms();
	h->join_way = NULL;
	(void)fits(station, point, &how, why, sizeof(why));
	if (how == BY_FT || how == BY_FT_SAE || how == BY_FT_EAP) {
		const unsigned akm = how == BY_FT_SAE ? NCFG_WPA_AKM_FT_SAE
		                   : how == BY_FT_EAP ? NCFG_WPA_AKM_FT_8021X : NCFG_WPA_AKM_FT_PSK;

		ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: joining by fast transition (%s, AKM %u)",
		    station->interface, how == BY_FT_SAE ? "FT-SAE" : how == BY_FT_EAP ? "FT-EAP" : "FT-PSK", akm);
		if (associate_ft(h, point, crypto, akm, &wpa, stop, &end)) {
			end = keep(h, &wpa, point, stop, up, context);
		}
	} else if (how == BY_EAP || how == BY_EAP_SHA256) {
		const unsigned            akm = how == BY_EAP_SHA256 ? NCFG_WPA_AKM_8021X_SHA256 : NCFG_WPA_AKM_8021X;
		const ncfg_pmksa_entry_t *entry = cached(h, point, akm);
		uint8_t                   pmk[NCFG_WPA_PMK_LEN];
		uint8_t                   pmkid[NCFG_PMKSA_PMKID_LEN];
		size_t                    length = ncfg_wpa_element_eap(element, akm);
		int                       joined = 0;
		int                       by_cache = 0;

		ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: joining by 802.1X, AKM %u%s", station->interface,
		    akm, akm == NCFG_WPA_AKM_8021X_SHA256 ? ", protected management frames required" : "");
		/* **A PMKSA cached for this access point is offered first** (10.1139): its PMKID in
		 * the RSN element, and EAP skipped where the 4-way handshake is what answers. */
		if (entry) {
			uint8_t      offered[NCFG_WPA_ELEMENT_MAX];
			size_t       offered_length;
			char         name[17];
			int          first;

			memcpy(offered, element, length);
			offered_length = ncfg_wpa_element_pmkid(offered, length, entry->pmkid);
			memcpy(pmk, entry->pmk, sizeof(pmk));
			pmkid_text(entry->pmkid, name);
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: PMKSA cache: offering PMKID %s...; 802.1X is skipped "
			    "where the access point holds it", station->interface, name);
			if (associate_cached(h, point, akm, offered, offered_length, stop, &end)) {
				/* Associated with the PMKID said: the RSN element repeated in message 2 is
				 * the one the association carried, whichever way the PMK comes. */
				memcpy(element, offered, offered_length);
				length = offered_length;
				first = first_eapol(h, point, stop, &end);
				if (first == 1) {
					ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: PMKSA cache: the access point took it; "
					    "802.1X skipped, the 4-way handshake next", station->interface);
					joined = 1;
					by_cache = 1;
					h->join_way = "by the cached PMKSA, 802.1X skipped";
				} else if (first == 0) {
					cache_drop(h, point, akm, "it began EAP, or said nothing");
					if (authenticate_eap(h, point, akm, NULL, stop, pmk, &end)) {
						joined = 1;
					}
				}
			} else if (end == NCFG_STATION_TURNED_AWAY) {
				char refused[NCFG_ERROR_MAX];

				(void)snprintf(refused, sizeof(refused), "%s", err);
				cache_drop(h, point, akm, refused);
				err[0] = '\0';
				length = ncfg_wpa_element_eap(element, akm);
				joined = associate_eap(h, point, akm, element, length, stop, pmk, &end);
			}
		} else {
			joined = associate_eap(h, point, akm, element, length, stop, pmk, &end);
		}
		if (joined && !by_cache) {
			h->join_way = entry ? "by 802.1X in full, the cached PMKSA not taken" : "by 802.1X in full";
		}
		if (joined && !by_cache &&
		    ncfg_pmksa_pmkid(crypto, akm, pmk, point->bssid, h->own, pmkid)) {
			cache_keep(h, point, akm, pmk, pmkid);
		}
		if (joined) {
			if (!ncfg_wpa_begin_akm(&wpa, crypto, akm, pmk, h->own, point->bssid, element, length,
			        point->security, point->security_length)) {
				ncfg_error_set(err, err_size, "the key exchange could not be begun for 802.1X");
				end = NCFG_STATION_BROKEN;
			} else {
				end = keep(h, &wpa, point, stop, up, context);
				if (by_cache && end == NCFG_STATION_NO_KEYS) {
					cache_drop(h, point, akm, "the keys were not agreed by it");
				}
			}
		}
		explicit_bzero(pmk, sizeof(pmk));
	} else if (how == BY_OWE) {
		uint8_t      pmk[NCFG_SAE_PMK_LEN];
		const size_t length = ncfg_wpa_element_owe(element);

		if (associate_owe(h, point, stop, pmk, &end)) {
			if (!ncfg_wpa_begin_akm(&wpa, crypto, NCFG_WPA_AKM_OWE, pmk, h->own, point->bssid, element,
			        length, point->security, point->security_length)) {
				ncfg_error_set(err, err_size, "the key exchange could not be begun for OWE");
				end = NCFG_STATION_BROKEN;
			} else {
				end = keep(h, &wpa, point, stop, up, context);
			}
		}
		explicit_bzero(pmk, sizeof(pmk));
	} else if (how == BY_SAE) {
		/* SAE's RSN element, and the RSNXE saying hash to element, both in the
		 * association and repeated in message 2. */
		const ncfg_pmksa_entry_t *entry = cached(h, point, NCFG_WPA_AKM_SAE);
		uint8_t                   pmk[NCFG_SAE_PMK_LEN];
		uint8_t                   pmkid[NCFG_SAE_PMKID_LEN];
		uint8_t                   rsnx[3] = { 244u, 1u, 0x20u };
		size_t                    length = ncfg_wpa_element_sae(element);
		int                       joined = 0;
		int                       by_cache = 0;

		/* **A PMKSA cached for this access point is offered first** (10.1139), as
		 * wpa_supplicant's SME does: open system authentication rather than SAE's commit,
		 * and its PMKID in the RSN element. One that does not hold it refuses the
		 * association, and SAE is done in full. */
		if (entry) {
			char name[17];

			length = ncfg_wpa_element_pmkid(element, length, entry->pmkid);
			memcpy(pmk, entry->pmk, sizeof(pmk));
			pmkid_text(entry->pmkid, name);
			if (point->h2e) {
				memcpy(element + length, rsnx, sizeof(rsnx));
				length += sizeof(rsnx);
			}
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: PMKSA cache: offering PMKID %s... by open system "
			    "authentication; SAE is skipped where the access point holds it", station->interface, name);
			if (associate_cached(h, point, NCFG_WPA_AKM_SAE, element, length, stop, &end)) {
				ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: PMKSA cache: the access point took it; SAE "
				    "skipped, the 4-way handshake next", station->interface);
				joined = 1;
				by_cache = 1;
				h->join_way = "by the cached PMKSA, SAE skipped";
			} else if (end == NCFG_STATION_TURNED_AWAY) {
				char refused[NCFG_ERROR_MAX];

				(void)snprintf(refused, sizeof(refused), "%s%s", err,
				    h->refused_status == 53u ? ": INVALID_PMKID" : "");
				cache_drop(h, point, NCFG_WPA_AKM_SAE, refused);
				err[0] = '\0';
			}
		}
		if (!joined && (!entry || end == NCFG_STATION_TURNED_AWAY)) {
			length = ncfg_wpa_element_sae(element);
			/* The RSNXE only where H2E is used: one saying it beside a commit by
			 * hunting and pecking is a downgrade the access point refuses. */
			if (point->h2e) {
				memcpy(element + length, rsnx, sizeof(rsnx));
				length += sizeof(rsnx);
			}
			if (associate_sae(h, point, element, length, stop, pmk, pmkid, &end)) {
				joined = 1;
				h->join_way = entry ? "by SAE in full, the cached PMKSA refused" : "by SAE in full";
				cache_keep(h, point, NCFG_WPA_AKM_SAE, pmk, pmkid);
			}
		}
		if (joined) {
			if (!ncfg_wpa_begin_akm(&wpa, crypto, NCFG_WPA_AKM_SAE, pmk, h->own, point->bssid, element,
			        length, point->security, point->security_length)) {
				ncfg_error_set(err, err_size, "the key exchange could not be begun for SAE");
				end = NCFG_STATION_BROKEN;
			} else {
				end = keep(h, &wpa, point, stop, up, context);
				if (by_cache && end == NCFG_STATION_NO_KEYS) {
					cache_drop(h, point, NCFG_WPA_AKM_SAE, "the keys were not agreed by it");
				}
			}
		}
		explicit_bzero(pmk, sizeof(pmk));
	} else if (!ncfg_wpa_begin(&wpa, crypto, station->pmk, h->own, point->bssid, element,
	               ncfg_wpa_element(element), point->security, point->security_length)) {
		ncfg_error_set(err, err_size, "the key exchange could not be begun");
	} else if (associate(h, point, stop, &end)) {
		end = keep(h, &wpa, point, stop, up, context);
	}
	ncfg_wpa_forget(&wpa);
	return end;
}

/*
 * Leave the access point held, before joining another afresh where one asked it to move
 * (10.1130): the kernel refuses a join while one is held. Waited for, JOIN_MS at most; 0
 * where it was told to stop.
 */
static int leave(holding_t *h, int stop)
{
	const long until = now_ms() + JOIN_MS;
	ncfg_buf_t message;

	ncfg_buf_init(&message, 0);
	/* 3: leaving the network's BSS (Table 9-49), as a station that roams says it. */
	if (!tell(h, &message, ncfg_station_leave_request(&message, &h->family, h->index, 3u,
	        ncfg_netlink_take_seq(&h->ask), h->err, h->err_size), NULL)) {
		ncfg_log_emitf("station", NCFG_LOG_DEBUG, "%s: nothing to leave (%s)", h->station->interface, h->err);
		h->err[0] = '\0';
		return 1;
	}
	for (;;) {
		struct pollfd        fds[2] = { { stop, POLLIN, 0 }, { ncfg_netlink_descriptor(&h->news), POLLIN, 0 } };
		ncfg_station_event_t event;
		const long           left = until - now_ms();

		if (left <= 0) {
			ncfg_log_emitf("station", NCFG_LOG_INFO, "%s: no word that it left within %d s; joining anyway",
			    h->station->interface, JOIN_MS / 1000);
			return 1;
		}
		if (poll(fds, 2, (int)left) <= 0) {
			continue;
		}
		if (fds[0].revents) {
			return 0;
		}
		if (next_news(h, &event) && event.news == NCFG_STATION_LEFT) {
			return 1;
		}
	}
}

ncfg_station_end_t ncfg_station_hold_watching(const ncfg_station_t *station, const ncfg_station_t *before,
    size_t before_count, int looked, const ncfg_wpa_crypto_t *crypto, int stop, void (*up)(void *context,
    const uint8_t bssid[6]), void *context, char *err, size_t err_size)
{
	holding_t            h;
	ncfg_station_point_t point;
	ncfg_station_end_t   end = NCFG_STATION_BROKEN;

	memset(&h, 0, sizeof(h));
	memset(&point, 0, sizeof(point));
	h.station = station;
	h.before = before;
	h.before_count = before ? before_count : 0u;
	h.port = -1;
	h.err = err;
	h.err_size = err_size;
	ncfg_netlink_init(&h.ask);
	ncfg_netlink_init(&h.news);
	if (open_all(&h)) {
		switch (look(&h, stop, looked, &point)) {
		case 1:
			end = join(&h, &point, crypto, stop, up, context);
			/* **Asked to move, and not by a fast transition** (10.1130): the one the access
			 * point named and the station chose is joined afresh, not the loudest a look
			 * would choose. */
			while (end == NCFG_STATION_BETTER && h.move) {
				char bssid[18];

				h.move = 0;
				point = h.move_to;
				h.ft = 0;
				ncfg_ft_root_forget(&h.ft_root);
				bssid_text(point.bssid, bssid);
				ncfg_log_emitf("station", NCFG_LOG_NOTE, "%s: leaving to join %s afresh: %s", station->interface,
				    bssid, err);
				if (!leave(&h, stop)) {
					ncfg_error_set(err, err_size, "it was told to leave");
					end = NCFG_STATION_STOPPED;
					break;
				}
				err[0] = '\0';
				end = join(&h, &point, crypto, stop, up, context);
			}
			break;
		case 0:
			ncfg_error_set(err, err_size, "no access point of that name is heard");
			end = NCFG_STATION_NOT_HEARD;
			break;
		case -1:
			end = NCFG_STATION_UNFIT;
			break;
		case -3:
			ncfg_error_set(err, err_size, "it was told to leave");
			end = NCFG_STATION_STOPPED;
			break;
		default:
			break;
		}
	}
	close_all(&h);
	return end;
}
