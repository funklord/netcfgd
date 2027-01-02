#include "ncfg_tde_connection.h"

extern "C" {
	#include "ncfg_client.h"
}

#include <stdlib.h>
#include <string.h>

#include <tdelocale.h>

ncfg_tde_connection::ncfg_tde_connection()
    : m_client(0), m_view(false), m_laptop(false), m_root(false), m_known(false),
      m_rung(0)
{
}

ncfg_tde_connection::~ncfg_tde_connection()
{
	close();
}

void ncfg_tde_connection::forget_tiers()
{
	/*
	 * Nothing granted is the safe direction. A front end that could not ask
	 * what it may do should offer less rather than more, which is what
	 * ncfg_client_tiers() itself does on failure.
	 */
	m_view = false;
	m_laptop = false;
	m_root = false;
}

bool ncfg_tde_connection::is_open() const
{
	return m_client != 0 && !ncfg_client_broken(m_client);
}

bool ncfg_tde_connection::open()
{
	close();

	char err[256];
	err[0] = '\0';

	m_client = ncfg_client_open(ncfg_client_default_socket(), err, sizeof(err));
	if (!m_client) {
		m_error = err[0] ? TQString::fromLocal8Bit(err)
		                 : i18n("could not reach the netcfgd socket");
		forget_tiers();
		return false;
	}

	m_error = TQString::null;
	refresh_tiers();
	return true;
}

void ncfg_tde_connection::close()
{
	if (m_client) {
		ncfg_client_close(m_client);
		m_client = 0;
	}
	forget_tiers();
}

bool ncfg_tde_connection::refresh_tiers()
{
	forget_tiers();
	if (!m_client) return false;

	ncfg_tiers_t tiers;
	char err[256];
	err[0] = '\0';

	if (!ncfg_client_tiers(m_client, &tiers, err, sizeof(err))) {
		m_error = TQString::fromLocal8Bit(err);
		return false;
	}

	m_view = tiers.view != 0;
	m_laptop = tiers.laptop != 0;
	m_root = tiers.root != 0;
	return true;
}

TQString ncfg_tde_connection::status_line()
{
	if (!m_client) return i18n("netcfgd is not reachable");

	ncfg_links_t links;
	char err[256];
	err[0] = '\0';

	if (!ncfg_client_links(m_client, &links, err, sizeof(err))) {
		m_known = false;
		return i18n("netcfgd: %1").arg(TQString::fromLocal8Bit(err));
	}

	/*
	 * Deliberately a count rather than a verdict. netcfgd's own claim is
	 * that it is not a black box, and a tray that reduced the whole machine
	 * to one adjective would be arguing the opposite. Anything more
	 * detailed than this belongs in a window that has room for the reason.
	 */
	const unsigned long total = (unsigned long)links.count;
	ncfg_links_free(&links);

	return i18n("netcfgd: 1 interface", "netcfgd: %n interfaces", total);
}

bool ncfg_tde_connection::profiles( TQStringList &names, TQString &chosen )
{
	names.clear();
	chosen = TQString::null;

	if (!m_client) {
		m_error = i18n("netcfgd is not reachable");
		return false;
	}

	ncfg_profiles_t profiles;
	char err[256];
	err[0] = '\0';

	if (!ncfg_client_profiles(m_client, &profiles, err, sizeof(err))) {
		m_error = TQString::fromLocal8Bit(err);
		return false;
	}

	for (size_t i = 0; i < profiles.count; i++)
		if (profiles.items[i].name)
			names.append(TQString::fromLocal8Bit(profiles.items[i].name));

	/*
	 * A null chosen is not a profile called "none": it means the machine
	 * runs its own configuration, which is the default rather than a
	 * selection. The menu says so in those words.
	 */
	if (profiles.chosen)
		chosen = TQString::fromLocal8Bit(profiles.chosen);

	ncfg_profiles_free(&profiles);
	return true;
}

bool ncfg_tde_connection::profile_set( const TQString &name )
{
	if (!m_client) {
		m_error = i18n("netcfgd is not reachable");
		return false;
	}

	char err[256];
	err[0] = '\0';

	/*
	 * An empty name is "stop using a profile". The daemon owns where the
	 * selection is written; this never spells the drop-in's name.
	 */
	const TQCString local = name.local8Bit();
	const char *arg = name.isEmpty() ? "" : local.data();

	if (!ncfg_client_profile_set(m_client, arg, err, sizeof(err))) {
		m_error = TQString::fromLocal8Bit(err);
		return false;
	}

	m_error = TQString::null;
	return true;
}

/*
 * The same reading the Qt tray makes, in the same words, deliberately.
 *
 * Two front ends onto one daemon that describe the same radio differently is
 * how an operator ends up with two names for one condition -- the thing
 * ncfg_client.h refuses to do with the supplicant's own vocabulary, for the
 * same reason. Where this composes a line it composes gui/src/tray.cpp's.
 */
/*
 * The rung, from the daemon rather than worked out here.
 *
 * **The words this file builds stay this file's.** What moves is only the
 * verdict: netcfgd computes it once and four clients render it, because 0146
 * settled what the rungs mean and never settled where they are computed --
 * this tray, the Qt tray and the NetworkManager shim each had a copy, and the
 * shim's did not look at routes at all. Decision 0243.
 *
 * Two faults went with the local reading, and both are gone with it: an
 * interface that is administratively down counted as addressed, so a machine
 * with docker installed and no network reported itself locally connected; and
 * the probe verdict netcfgd already computes was consulted by nothing, so a
 * captive portal read as connected.
 *
 * Falls back to what the caller worked out when the daemon says nothing, which
 * means a netcfgd older than this build. Reporting the old answer beats
 * reporting none, and it is the only place in this tree where the derivation
 * is kept -- deliberately, as the compatibility path rather than as a second
 * opinion.
 */
ncfg_tde_connection::reach ncfg_tde_connection::daemon_reach( reach derived )
{
	ncfg_connectivity_t answer;
	char err[256];
	err[0] = '\0';

	if (!m_client || !ncfg_client_connectivity(m_client, &answer, err, sizeof(err))) {
		m_known = false;
		return derived;
	}

	const ncfg_rung_t rung = answer.rung;
	const TQString label = TQString::fromUtf8(answer.label ? answer.label : "");
	/* The notice is decided by the client library, so this tray and the Qt
	 * one say the same thing about the same change. */
	const TQString portal = TQString::fromUtf8(answer.portal_url ? answer.portal_url : "");
	if (m_known) {
		char *said = ncfg_connectivity_notice((ncfg_rung_t)m_rung, m_label.utf8().data(),
		                                      rung, answer.label ? answer.label : "");
		m_notice = said ? TQString::fromUtf8(said) : TQString::null;
		free(said);
		/* A captive portal found, or signed in to (10.1029): news the rung
		 * does not carry, since a portal leaves the machine routed. This
		 * tray has no entry to open it, so the notice names the page. */
		if (m_portal.isEmpty() && !portal.isEmpty()) {
			m_notice = TQString("%1 wants you to sign in before anything gets through: "
			                    "open %2").arg(label.isEmpty() ? TQString("this network") : label)
			               .arg(portal);
		} else if (!m_portal.isEmpty() && portal.isEmpty() && answer.connected) {
			m_notice = TQString("Signed in: %1 lets traffic through now.")
			               .arg(label.isEmpty() ? TQString("this network") : label);
		}
	}
	m_known = true;
	m_rung = (int)rung;
	m_label = label;
	m_portal = portal;
	ncfg_connectivity_free(&answer);

	switch (rung) {
	/*
	 * `online` and `routed` draw one picture. The difference between them is
	 * whether a probe confirmed traffic arrives, and this tray has no glyph
	 * for that; the Qt one says it in words instead.
	 */
	case ncfg_rung_online:
	case ncfg_rung_routed:
		return reach_routed;
	case ncfg_rung_local:
		return reach_local;
	default:
		return reach_offline;
	}
}

TQString ncfg_tde_connection::state_line( reach &out )
{
	out = reach_no_daemon;
	m_notice = TQString::null;
	m_radio = TQString::null;
	m_network = TQString::null;
	if (!m_client) {
		m_known = false;
		return i18n("netcfgd is not reachable");
	}

	ncfg_links_t links;
	char err[256];
	err[0] = '\0';

	if (!ncfg_client_links(m_client, &links, err, sizeof(err)))
		return i18n("netcfgd: %1").arg(TQString::fromLocal8Bit(err));

	TQString radio;
	for (size_t i = 0; i < links.count; i++) {
		if (links.items[i].main_radio) {
			radio = TQString::fromLocal8Bit(links.items[i].name);
			break;
		}
	}
	m_radio = radio;

	if (radio.isEmpty()) {
		/*
		 * A wired-only machine is ordinary, so this is a state and not a
		 * complaint. The addresses are what an operator wants to read.
		 */
		TQStringList addressed;
		bool routed = false;
		for (size_t i = 0; i < links.count; i++) {
			const ncfg_link_t &link = links.items[i];
			const TQString name = TQString::fromLocal8Bit(link.name);
			if (name == TQString::fromLatin1("lo")) continue;
			const TQString addr = TQString::fromLocal8Bit(link.addresses ? link.addresses : "");
			if (!addr.isEmpty())
				addressed.append(TQString::fromLatin1("%1 %2").arg(name).arg(addr));
			/*
			 * Any link with a default route will do. Which one carries the
			 * traffic is the kernel's business and a metric's, and an icon
			 * that picked one would answer a question nobody asked.
			 */
			routed = routed || link.default_route;
		}
		ncfg_links_free(&links);

		out = daemon_reach(routed ? reach_routed
		                          : (!addressed.isEmpty() ? reach_local : reach_offline));

		TQString line = addressed.isEmpty()
		    ? i18n("no addressed interface")
		    : addressed.join(TQString::fromLatin1(", "));
		if (out == reach_local) {
			/*
			 * Said outright, because this is the state that used to be drawn
			 * as connected: an address with nothing to route through is a
			 * machine that will fail every request and look configured while
			 * it does.
			 */
			line += i18n(" -- no default route");
		}
		return line;
	}

	/* The radio's own row, for the rungs above association. */
	bool addressed = false;
	bool routed = false;
	for (size_t i = 0; i < links.count; i++) {
		if (radio != TQString::fromLocal8Bit(links.items[i].name)) continue;
		addressed = links.items[i].addresses && links.items[i].addresses[0] != '\0';
		routed = links.items[i].default_route;
		break;
	}
	ncfg_links_free(&links);

	ncfg_wifi_status_t status;
	err[0] = '\0';
	if (!ncfg_client_wifi_status(m_client, radio.local8Bit().data(),
	                             &status, err, sizeof(err))) {
		out = reach_offline;
		return TQString::fromLocal8Bit(err);
	}

	const TQString state   = TQString::fromLocal8Bit(status.state ? status.state : "");
	const TQString network = TQString::fromLocal8Bit(status.network ? status.network : "");
	m_network = network;
	const TQString blocked = TQString::fromUtf8(status.blocked ? status.blocked : "");
	const TQString own = TQString::fromUtf8(status.own_station ? status.own_station : "");
	/* The networks the supplicant gave up on -- credentials or settings,
	 * never distance (0192). The ones merely turned off are a choice. */
	TQStringList given_up;
	for (size_t i = 0; i < status.not_trying_count; i++) {
		const ncfg_not_trying_t &one = status.not_trying[i];
		if (!strstr(one.flags, "TEMP-DISABLED"))
			continue;
		given_up.append(one.name[0] ? TQString::fromUtf8(one.name)
		                            : TQString::fromLatin1("hex:") +
		                                  TQString::fromLatin1(one.ssid));
	}
	TQString display = TQString::fromLocal8Bit(status.name ? status.name : "");
	if (display.isEmpty())
		display = TQString::fromLocal8Bit(status.ssid ? status.ssid : "");

	TQString line = TQString::fromLatin1("%1: %2").arg(radio).arg(state);
	if (!display.isEmpty())
		line += i18n(" on %1").arg(display);
	if (!display.isEmpty() && network.isEmpty())
		line += i18n(" -- not from any network block");
	else if (!network.isEmpty())
		line += TQString::fromLatin1(" (%1)").arg(network);

	ncfg_wifi_status_free(&status);

	/*
	 * **Association is not connectivity.** A non-empty network means the
	 * supplicant joined something, which is the earliest rung and is true of
	 * a radio that never got a lease.
	 */
	const bool joined = !network.isEmpty() || !display.isEmpty();
	out = daemon_reach(routed ? reach_routed
	                          : ((joined || addressed) ? reach_local : reach_offline));

	if (out == reach_local)
		line += addressed ? i18n(" -- no default route")
		                  : i18n(" -- joined, no address");
	/* A radio switched off by rfkill reads as one in range of nothing; the
	 * daemon says which, and what clears it. */
	if (!blocked.isEmpty())
		line += TQString::fromLatin1(" -- ") + blocked;
	/* netcfgd's own station, where it holds the radio: its sentence is the
	 * reason a bare DISCONNECTED does not give. */
	if (!own.isEmpty())
		line += state == TQString::fromLatin1("COMPLETED")
		            ? i18n(" -- by netcfgd's own station")
		            : i18n(" -- netcfgd's own station: %1").arg(own);
	if (!given_up.isEmpty())
		line += i18n(" -- gave up on %1 after repeated failures, usually a wrong passphrase")
		            .arg(given_up.join(TQString::fromLatin1(", ")));

	return line;
}

bool ncfg_tde_connection::scan( TQValueList<join_choice> &out, TQString &stale )
{
	out.clear();
	stale = TQString::null;
	if (!m_client || m_radio.isEmpty()) {
		m_error = m_client ? i18n("there is no wireless interface")
		                   : i18n("netcfgd is not reachable");
		return false;
	}

	ncfg_scan_t scan;
	char err[256];
	err[0] = '\0';
	/* Synchronous, as the Qt tray's is: the menu has closed by now, and the
	 * tooltip says what is happening for the seconds the radio takes. */
	if (!ncfg_client_wifi_scan(m_client, m_radio.local8Bit().data(), &scan, err,
	                           sizeof(err))) {
		m_error = TQString::fromLocal8Bit(err);
		return false;
	}
	stale = TQString::fromUtf8(scan.stale ? scan.stale : "");

	ncfg_join_choices_t found;
	const TQCString current = m_network.utf8();
	const int built = ncfg_join_choices(scan.items, scan.count, current.data(), &found);
	ncfg_scan_free(&scan);
	if (!built) {
		m_error = i18n("out of memory");
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		join_choice choice;
		choice.network = TQString::fromUtf8(found.items[i].network);
		choice.label = TQString::fromUtf8(found.items[i].label);
		choice.signal = found.items[i].signal;
		choice.current = found.items[i].current != 0;
		out.append(choice);
	}
	ncfg_join_choices_free(&found);
	return true;
}

bool ncfg_tde_connection::wifi_connect( const TQString &network )
{
	char err[256];
	err[0] = '\0';
	if (!m_client || m_radio.isEmpty() ||
	    !ncfg_client_wifi_connect(m_client, m_radio.local8Bit().data(),
	                              network.utf8().data(), err, sizeof(err))) {
		m_error = err[0] ? TQString::fromLocal8Bit(err) : i18n("there is no wireless interface");
		return false;
	}
	return true;
}

bool ncfg_tde_connection::wifi_disconnect()
{
	char err[256];
	err[0] = '\0';
	if (!m_client || m_radio.isEmpty() ||
	    !ncfg_client_wifi_disconnect(m_client, m_radio.local8Bit().data(), err, sizeof(err))) {
		m_error = err[0] ? TQString::fromLocal8Bit(err) : i18n("there is no wireless interface");
		return false;
	}
	return true;
}
