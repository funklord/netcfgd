/*
 * main_window.h -- the one window there is, and its three tabs.
 *
 * WHY THESE THREE
 *   They are `ncfg`'s three answers. What is the machine doing (`status`), what
 *   would change and why (`plan`), and what has happened since you looked
 *   (`monitor`). The TUI's panes are the same three for the same reason, and a
 *   client that had only the first would be a client that can watch but never
 *   understand.
 *
 * WHAT IS ON SCREEN NO MATTER WHICH TAB
 *   **Which machine this is**, and **what the daemon said when it refused**.
 *   gui/project.md sec 4 says the first must never be inferable rather than
 *   visible, and the second matters more than it looks -- 0013's tiers mean an
 *   unprivileged client is told no, and a window that showed an empty table for
 *   that would be a client that lies.
 */
#ifndef NCFG_MAIN_WINDOW_H
#define NCFG_MAIN_WINDOW_H

#include <QHash>
#include <QElapsedTimer>
#include <QMainWindow>
#include <QString>
#include <QByteArray>
#include <QStringList>

class QLabel;
class QTabWidget;
class QSocketNotifier;
class QTimer;

class ncfg_connection;
class ncfg_access_view;
class ncfg_dns_view;
class ncfg_links_view;
class ncfg_devices_view;
class ncfg_modems_view;
class ncfg_stations_view;
class ncfg_leases_view;
class ncfg_global_view;
class ncfg_config_view;
class ncfg_secrets_view;
class ncfg_logins_view;
class ncfg_profiles_view;
class ncfg_rules_view;
class ncfg_firewall_view;
class ncfg_host_lists_view;
class ncfg_zones_view;
class ncfg_switches_view;
class ncfg_unifi_view;
class ncfg_block_lists_view;
class ncfg_dns_records_view;
class ncfg_meshes_view;
class ncfg_bluetooth_view;
class ncfg_hooks_view;
class ncfg_wifi_view;
class ncfg_events_view;
class ncfg_plan_view;
class ncfg_tray;
class ncfg_internet_strip;

class ncfg_main_window : public QMainWindow {
	Q_OBJECT

public:
	explicit ncfg_main_window(ncfg_connection *connection, QWidget *parent = nullptr);
	~ncfg_main_window() override;

public slots:
	/* Re-asks the tab in front of the operator. Refreshing all three would
	 * mean two extra round trips for a pane nobody is looking at, and the
	 * events pane has nothing to re-ask in the first place -- it is fed. */
	void refresh();
	void look_for_members();
	void hold_estate_events();

	/* Everything, after something changed the machine. */
	void reload();

	void open_apply();

	/* Adopt the tray, where the desktop has one. The window owns it because
	 * the window is what "show" and "quit" mean, and because a refresh has to
	 * reach both -- the icon saying one thing while a tab says another is the
	 * drift this project keeps finding in smaller places. */
	void attach_tray(ncfg_tray *tray);
	/* In front, from wherever it is: hidden in the tray, minimised or behind. */
	void present();
	/* Whether the program may end and go on as an upgraded one with nobody
	 * the worse for it (10.1150): no visit, no command out, no network being
	 * joined, and nothing typed in a page that was closed over. Asked only
	 * with no window up, so a dialog, a confirm window's among them, has said
	 * no already. */
	bool nothing_under_way() const;

protected:
	/* Hides to the tray instead of closing, but only when there is a tray and
	 * the operator asked for one. Doing it unconditionally is the behaviour
	 * everybody has been surprised by at least once. */
	void closeEvent(QCloseEvent *event) override;
	/* The Menu key, in the mobile layout, opens the overflow menu (10.1143). */
	void keyPressEvent(QKeyEvent *event) override;

private:
	/* The pane the operator is actually looking at.
	 *
	 * `tabs->currentWidget()` is a *group* now, and a group has no rows to
	 * draw. Everything that asks "which tab is in front" descends one level,
	 * and it is one function so that nothing forgets to. */
	QWidget *current_pane() const;

private slots:
	void note(const QString &summary);
	/* Another node chosen in the toolbar's node box, or this machine (10.699). */
	void node_chosen(int index);
	/* The machine elsewhere somebody asks for, joined or logged in to. */
	void join_host();

public slots:
	/*
	 * Another node's events cursor, read on the node timer (10.704): a new
	 * event, a gap or a restart refreshes the window and lists the events;
	 * where the cursor cannot be read, every third tick refreshes anyway, as
	 * the 15-second refresh did before there was a cursor. Public so that a
	 * probe can drive it without waiting on the timer.
	 */
	void poll_node();
	/* Whether a read of the node's cursor is still out, for a probe to wait on. */
	bool node_cursor_reading() const { return node_polling; }
	void tab_changed();

	/* An event says the machine moved. Restarts the settle timer rather than
	 * refreshing, so a burst of events costs one look. */
	void moved();

private:
	ncfg_connection   *connection;
	ncfg_tray         *tray = nullptr;
	/* The menu bar's menus as one, behind a button at the toolbar's end, in
	 * the mobile layout that shows no menu bar (10.1143); null on a desktop. */
	class QMenu       *overflow = nullptr;
	class QToolButton *overflow_button = nullptr;
	void               open_overflow();
	/* Single-shot, restarted on every event, so the refresh happens once the
	 * events stop rather than once per event. Not a poll: it never fires
	 * unless something arrived, which is the difference between this and
	 * asking the daemon on a schedule. */
	QTimer            *settle;
	/* The node box, and the 15-second refresh a node needs for want of an
	 * event stream; the socket this machine's daemon was reached on, to go
	 * back to (10.699). */
	class QComboBox   *nodes = nullptr;
	QString            host_shown() const;
	void               name_window();
	void               say_status(const QString &text);
	void               hold_status(const QString &text);
	QElapsedTimer      said_until;
	QWidget           *shown_pane = nullptr;
	bool               eventFilter(QObject *watched, QEvent *event) override;
	class QPushButton *join_button = nullptr;
	void               join_estate(const QString &code);
	void               visit_host(const QString &where_to, const QString &name, const QString &password);
	void               go_by_own_host(const QString &key);
	void               look_after(class ncfg_visit_login *visit);
	void               visit_over(const QString &key);
	void               call_host(const QString &key, const QString &host);
	/* Every node at once, where there are any (10.710); null otherwise. */
	class ncfg_fleet_view *fleet = nullptr;
	static QStringList estate_members();
	/* A look at the estate off the window's thread (10.1104), its answer, and
	 * whether another was asked for while it ran. */
	void               members_answered(const struct ncfg_estate_answers &answers);
	bool               members_asking = false;
	bool               members_again = false;
	QTimer            *poll;
	/* The estate's members at the last look, sorted, to notice one joining. */
	QStringList        members_seen;
	/* The user's own host's events (10.1046): the stream, what is half read of
	 * it, and how long before it is held again once dropped. */
	QSocketNotifier   *estate_events = nullptr;
	int                estate_fd = -1;
	QByteArray         estate_heard;
	int                estate_retry_ms = 5000;
	QString            home_socket;
	void               follow_node();
	/* Where the node's events were last read to, once known (10.704). */
	size_t             node_cursor = 0;
	bool               cursor_known = false;
	int                blind_ticks = 0;
	/* The cursor is read off the window's thread (10.1109): whether a read is
	 * out, and which following of a node it belongs to. */
	bool               node_polling = false;
	unsigned           follow_count = 0;
	void               node_cursor_answered(const QByteArray &key, unsigned following,
	                                        const struct ncfg_node_cursor_answer &answer);
	QTabWidget        *tabs;
	/* The three groups. Thirteen tabs in one row is a list to read rather
	 * than a place to look, and the grouping is the question an operator
	 * arrives with: what is this machine doing, what is it configured to do,
	 * and what is about to change. */
	QTabWidget        *machine;
	QTabWidget        *configuration;
	QTabWidget        *changes;
	ncfg_links_view *links;
	ncfg_devices_view *devices;
	ncfg_modems_view  *modems;
	ncfg_stations_view *stations;
	ncfg_leases_view *leases;
	ncfg_global_view  *global;
	ncfg_secrets_view *secrets;
	ncfg_logins_view  *logins;
	ncfg_config_view  *config;
	ncfg_profiles_view *profiles;
	ncfg_rules_view *rules;
	ncfg_firewall_view *firewall;
	ncfg_host_lists_view *host_lists;
	ncfg_zones_view      *zones;
	ncfg_switches_view   *switches;
	ncfg_unifi_view      *unifi;
	ncfg_dns_records_view *dns_records;
	ncfg_block_lists_view *block_lists;
	ncfg_meshes_view *meshes;
	ncfg_bluetooth_view *bluetooth;
	ncfg_hooks_view *hooks;
	ncfg_access_view  *access;
	ncfg_dns_view     *dns;
	ncfg_wifi_view    *wifi;
	ncfg_plan_view    *plan;
	ncfg_events_view  *events;
	QLabel            *where;
	/* What keeps the machine from the internet, above the tabs (10.1152). */
	ncfg_internet_strip *internet;
	QLabel            *status;

	/* One remembered line per tab. Without it, switching tabs leaves the
	 * status bar describing the pane the operator just left, which is the
	 * kind of small lie that costs somebody an hour. */
	QHash<QWidget *, QString> summaries;

	/* Asks the pane in front, the tray and the estate, as `refresh` does,
	 * without saying the machine moved. */
	void read_front();
	/* How often something said the machine may have moved, and when each pane
	 * was last read and at which count: a tab switch reads a pane again only
	 * where it is older than either (10.1109). */
	struct pane_read {
		unsigned moved;
		qint64   at;
	};
	static constexpr qint64     PANE_FRESH_MS = 2000;
	unsigned                    machine_moved = 0;
	QElapsedTimer               panes_clock;
	QHash<QWidget *, pane_read> panes_read;
};

#endif /* NCFG_MAIN_WINDOW_H */
