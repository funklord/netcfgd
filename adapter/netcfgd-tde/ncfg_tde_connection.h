/*
 * A TQt3-shaped handle on netcfgd's C client library.
 *
 * Both the tray and the control module need the same four questions answered
 * and the same one written, so they ask through this rather than each calling
 * the C API. Nothing here reimplements the protocol: every method is a thin
 * turn of ncfg_client.h into TQt3 types, which is the whole reason a TDE front
 * end is cheap.
 */
#ifndef NCFG_TDE_CONNECTION_H
#define NCFG_TDE_CONNECTION_H

#include <tqstring.h>
#include <tqstringlist.h>
#include <tqvaluelist.h>

struct ncfg_client;

class ncfg_tde_connection
{
public:
	ncfg_tde_connection();
	~ncfg_tde_connection();

	//! open the socket; false leaves error() set and every query refusing
	bool open();
	void close();
	/*!
	 * Whether this connection can still be asked anything.
	 *
	 * **Not `m_client != 0`, which is what it was.** That tests whether a
	 * client was ever made, and netcfgd is restarted by every package
	 * upgrade -- which closes the socket and leaves the pointer exactly as it
	 * was. The tray's `refresh()` reopens only when this says shut, so an
	 * upgrade left it asking on a dead socket for ever, reporting no daemon
	 * and drawing the icon for it. The C client knows which failures were the
	 * transport, and this is that answer.
	 */
	bool is_open() const;

	//! the last failure, in the daemon's own words where it gave any
	TQString error() const { return m_error; }

	//! what this connection may do. Three independent grants, not a ladder.
	bool may_view() const { return m_view; }
	bool may_laptop() const { return m_laptop; }
	bool may_root() const { return m_root; }

	//! one line for the tray tooltip and the module's header
	TQString status_line();

	/*
	 * How far this machine actually got, which is a different question from
	 * whether the daemon answers -- and the one a tray icon is asked.
	 *
	 * The rungs are netcfgd's own, from ncfg_client.h: a link can be up with
	 * no carrier, carry traffic with no address, and hold an address with
	 * nothing to route through, so "connected" is none of up, carrier or a
	 * non-empty addresses. A default route is the last thing observable
	 * without putting a packet on the wire, which makes it the honest
	 * ceiling for an icon.
	 */
	enum reach { reach_no_daemon, reach_offline, reach_local, reach_routed };

	/* The daemon's own verdict, falling back to what the caller derived when
	 * it is talking to a netcfgd older than itself (0243). */
	reach daemon_reach( reach derived );

	TQString state_line( reach &out );

	/*
	 * The radio and the network block it is on, as the last state_line()
	 * found them. Empty where there is no radio, or it has joined nothing a
	 * block names.
	 */
	TQString radio() const { return m_radio; }
	TQString network() const { return m_network; }

	/*
	 * What the tray says unasked since the previous state_line(): the client
	 * library's `ncfg_connectivity_notice`, which the Qt tray says too.
	 * Empty when nothing moved, and for the first answer after the daemon is
	 * reached -- that is where things stand, not news.
	 */
	TQString notice() const { return m_notice; }

	//! one entry in "Connect to": a saved network the last scan heard
	struct join_choice {
		TQString network; //!< the id wifi_connect() takes
		TQString label;
		int      signal;
		bool     current;
	};
	/*
	 * Scan the radio and say which saved networks it heard, by
	 * `ncfg_join_choices` -- the rule the Qt tray uses. `stale` is the
	 * daemon's reason where the results are the previous scan's.
	 */
	bool scan( TQValueList<join_choice> &out, TQString &stale );
	//! join a saved network by its id; the `laptop` tier
	bool wifi_connect( const TQString &network );
	//! leave whatever the radio is on; the `laptop` tier
	bool wifi_disconnect();

	//! profiles on this machine, and which is in effect
	bool profiles( TQStringList &names, TQString &chosen );
	//! switch; an empty name stops using a profile altogether
	bool profile_set( const TQString &name );

private:
	ncfg_client *m_client;
	TQString     m_error;
	bool         m_view;
	bool         m_laptop;
	bool         m_root;
	TQString     m_radio;
	TQString     m_network;
	TQString     m_notice;
	//! the previous connectivity answer, so a change can be said
	bool         m_known;
	int          m_rung;
	TQString     m_label;
	/* The captive portal's sign-in URL while one stands (10.1029). */
	TQString     m_portal;

	void forget_tiers();
	bool refresh_tiers();
};

#endif
