/*
 * wifi_view.h -- scan, join and leave a wireless network.
 *
 * The tab the operator this was written for actually needs: there is no
 * NetworkManager applet on their desktop, so the shim's tier 1 and 2 buy
 * nothing and `nmtui` is what they reach for. `ncfg tui` already has a wifi
 * pane; this is the same pane, in the same vocabulary, so that a person moving
 * between the two clients is not learning two words for one thing.
 *
 * WHAT IT DELIBERATELY CANNOT DO
 *   Join a network the configuration does not already describe. That is not a
 *   gap to fill in later: the socket has no request for it, because decision
 *   0013 puts joining a *known* network in the `laptop` tier and writing config
 *   in `root`, and decision 0069 makes adding a network *writing a file*
 *   rather than a socket operation at all. So no passphrase is entered here and
 *   none can be read back (0029, 0031).
 *
 *   The consequence is visible instead of surprising: an access point with no
 *   `network` block is listed, marked, and not offered a join button. The
 *   proto's own note on that field asks for exactly this, on the grounds that
 *   the alternative is the operator finding out by being refused.
 *
 * WHY SCANNING IS A BUTTON AND NOT A TIMER
 *   A scan takes as long as the radio takes to walk its channels -- seconds, on
 *   hardware, and this pane blocks while it happens. A window that scanned on a
 *   refresh tick would stall on a cadence nobody chose, and a cached list is a
 *   list of places that may no longer be there.
 */
#ifndef NCFG_WIFI_VIEW_H
#define NCFG_WIFI_VIEW_H

#include <QList>
#include <QWidget>

#include "ncfg_connection.h"
#include "pane_read.h"

class QComboBox;
class QLabel;
class QPushButton;
class QTableWidget;

class ncfg_connection;
struct ncfg_wifi_read;

class ncfg_wifi_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_wifi_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h): the tab's, the radio's status, a scan, or
	 * the look for a network just added. */
	bool reading() const
	{
		return read.reading() || status_read.reading() || scan_read.reading() ||
		       join_read.reading();
	}

	/* A network's code, however it was read (10.1156): the form for adding a
	 * network, filled in from it. Nothing is added until the person presses Add. */
	void take_code(const QByteArray &code);
	/* A university's `.eap-config` file (10.1188). */
	void take_campus(const QByteArray &text);

public slots:
	/* Re-reads which interfaces are wireless and what the chosen one is
	 * doing. Does **not** scan: see the header comment. */
	void refresh();

signals:
	void reported(const QString &summary);
	/* The configuration changed, so anything showing a plan is stale. The
	 * same signal the dns and access tabs emit, so the window reloads the
	 * same way whichever tab wrote. */
	void changed();

private slots:
	void scan();
	/* The scan itself, again where the radio had not finished. */
	void look_on();
	void join();
	void add();
	/* A network that does not broadcast its name, so no scan row can stand
	 * for it: the name is typed, and `wifi_add` carries `hidden`. The `wifi`
	 * tier, as `add` is -- "add by hand" writes a whole block and needs
	 * `root`, which a laptop's owner usually does not hold. */
	void add_hidden();
	/* Join the network just added, once the daemon has loaded it: the tray's
	 * `join_added`, for the window (10.774). */
	void join_added();
	void leave();
	void switch_wifi();
	void activate();
	void selection_changed();
	void edit_selected();
	/* Take a saved network away, and its credential with it. */
	void forget_selected();
	void add_manually();
	void import_saved();
	void choose_campus();
	/* The access points this machine *offers*, which is the other half of
	 * wifi: a saved network is somewhere it joins, an access point is a
	 * network it runs. */
	void edit_access_point();
	void new_access_point();
	void share_internet();
	/* The chosen saved network or access point as a code for a phone. */
	void show_code();
	void show_access_point_code();
	void let_in_by_button();
#ifdef NCFG_WIFI_SCAN
	void scan_code();
#endif

private:
	QString chosen_interface() const;
	/* What a refresh read, drawn (10.1110). */
	void    show_wifi(const ncfg_wifi_read &got);
	/* The chosen radio's status, read off the window's thread. */
	void    update_status();
	void    show_status(bool ok, const ncfg_wifi_status_row &state, const QString &error);
	/* What a scan came to, drawn. */
	void    show_scan(const QString &interface, bool done, const QList<ncfg_access_point_row> &points,
	                  const QString &stale, const QString &error, bool plan_ok,
	                  const ncfg_plan_data &plan);
	/* What the look for a network just added found: join it, or look again. */
	void    join_looked(const QString &error, const QList<ncfg_saved_network_row> &saved);
	/* Warnings the planner raised about the chosen radio, which is where
	 * netcfgd records that something else is managing it. Read from the plan
	 * rather than asked for separately: the daemon already works this out for
	 * every apply, and a second answer in a second place is the drift this
	 * tree keeps finding. */
	void    show_contention(bool ok, const ncfg_plan_data &plan);

	ncfg_connection *connection;
	QComboBox       *interfaces;
	QLabel          *status;
	/* Another daemon on this radio, shown above the table rather than in the
	 * status line: it is a standing condition, and a status line is where the
	 * last thing that happened goes. Hidden when there is none, so a machine
	 * where netcfgd is the only manager sees nothing. */
	QLabel          *contention;
	QPushButton     *scan_button;
	int looks = 0;
	QPushButton     *join_button;
	QPushButton     *add_button;
	QPushButton *hidden_button;
	QPushButton     *leave_button;
	QPushButton     *switch_button; /* every radio on or off (10.1196) */
	bool             wifi_off = false;
	/* Hands the chosen radio to netcfgd. Shown only when that is a thing
	 * that could be done: a radio already netcfgd's needs no button, and one
	 * another manager holds cannot be taken while that manager runs. */
	QPushButton     *activate_button;
	/* The chosen radio's state, kept so `scan` and `join` can be disabled
	 * without asking the daemon again. */
	ncfg_radio_row   chosen_radio;
	/* Whether the last refresh could reach netcfgd at all.
	 *
	 * The buttons below are decided from what the daemon last said, so a
	 * refresh that could not ask it must not leave them offering actions
	 * against a machine this view can no longer see. Kept rather than
	 * clearing the radio list, because a daemon that blips should not also
	 * lose the radio the operator picked. */
	bool             reachable = true;
	QTableWidget    *table;
	/* The rows as the daemon sent them, because the table holds rendered text
	 * and `add` needs the exact SSID octets as hex. Re-drawing from a QString
	 * would mean parsing back what was formatted for a person. */
	QList<ncfg_access_point_row> scanned;
	/* The network just added, by SSID as hex, while this waits for the
	 * daemon to load it; the id is the dialog's, or empty where the daemon
	 * chose it, which is why the wait looks by SSID. As the tray's. */
	QString          added_ssid;
	QString          added_id;
	QString          added_label;
	int              added_looks = 0;
	void             begin_join(const QString &ssid, const QString &id, const QString &label);

	/*
	 * The networks the document configures, which is a different list from
	 * what a scan found.
	 *
	 * A configured network out of range appears here and in no scan, and
	 * before this it appeared nowhere at all: the `configured` column marks
	 * scan rows, so the only saved networks a screen could show were the ones
	 * that happened to be broadcasting. "Where do I see my saved networks"
	 * had no answer in this program.
	 */
	QTableWidget    *saved_table;
	QPushButton     *edit_button;
	QPushButton     *forget_button;
	QPushButton     *code_button;
	QPushButton     *manual_button;
	QList<ncfg_saved_network_row> saved;
	/* Whether the last read of it was answered. */
	bool             saved_ok = true;
	/* The access points this machine offers: the document's blocks with what
	 * hostapd is actually running joined on. */
	QTableWidget    *ap_table;
	QPushButton     *ap_edit_button;
	QPushButton     *ap_code_button;
	QPushButton     *ap_join_button;
	QPushButton     *ap_new_button;
	QList<ncfg_access_point_config> offered;
	/* Redraw the saved list from `saved` and the last scan; asks nothing. */
	void    show_saved();
	/* Mark the saved 802.1X networks netcfgd's own station leaves out, where
	 * it holds the chosen radio: "not joined here", and why (10.1105). */
	void    mark_left_out();
	/* Whether the last status said netcfgd's own station holds the radio. */
	bool    station_holds = false;
	/* Redraw the access point list from `offered`; asks nothing. */
	void    show_access_points(bool ok);
	/* Open the editor on a saved network, or on nothing to write one by
	 * hand. One dialog for both, because "view what this is set to" and
	 * "set one up" are the same form with different starting values. */
	void    edit_network(const ncfg_saved_network_row &existing);

	/* A sentence of the person's own act, said again once the refresh it set
	 * off has drawn its own line about the radio (forget_selected). */
	QString          said_after_read;
	/* Scan once the refresh after an activation has drawn, where the radio is
	 * netcfgd's by then. */
	bool             scan_after_read = false;
	ncfg_pane_read   read;
	ncfg_pane_read   status_read;
	ncfg_pane_read   scan_read;
	ncfg_pane_read   join_read;
};

#endif /* NCFG_WIFI_VIEW_H */
