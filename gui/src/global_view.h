/*
 * global_view.h -- the host-wide policy, and the one switch that turns the
 * machine's networking off.
 *
 * The `global` block is a fundamental thing without being a list, which is why
 * it gets a tab of its own rather than rows in somebody else's. Everything in
 * it is host-wide: whether this machine does networking at all, who may ask it
 * to do what, what happens when something drifts, and how long an unconfirmed
 * change has before it reverts.
 *
 * **The dns half is not here.** It has a tab already, and `global` takes
 * contributions from several files (decision 0147) precisely so that two tools
 * writing different parts of it do not lock each other out. Showing dns twice
 * would invite somebody to change it in the place that is not wired up.
 *
 * **`networking = "off"` is the only control, and it is a large one.** It
 * disables every interface in the document -- links down, addresses withdrawn
 * -- so it asks before writing, in the same words a profile switch asks. It is
 * not `managed = false`, which leaves an interface alone with whatever address
 * it had; this takes the network away deliberately, which is what somebody
 * choosing it wants.
 *
 * **The country is the other control** (0296): a machine follows the
 * country its radios hear unless one is pinned, and pinning is written to its
 * own drop-in, `50-regdom`, so unpinning removes the file rather than writing
 * an empty value somebody has to know means "follow".
 *
 * **UPnP and NAT-PMP are the third** (0310), written to `50-upnp`: the uplink
 * mappings are made on and the LAN interfaces that may ask. Turning it on
 * asks first, in the holder's words, because it lets any device on those
 * networks open a port on this router; turning it off removes the drop-in.
 * The compiler's refusals -- an uplink without NAT, a LAN with no interface
 * block -- come back as the write's error, so the tab does not restate them.
 *
 * The rest is shown and not settable yet. Reading a policy you cannot change
 * is still worth the tab: `control` says who may do what on this machine, and
 * an operator who cannot see it cannot know why a client is being refused.
 */
#ifndef NCFG_GLOBAL_VIEW_H
#define NCFG_GLOBAL_VIEW_H

#include "pane_read.h"

#include <QWidget>

class qtkit_choice_edit;
struct ncfg_global_read;
class QComboBox;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class ncfg_word_checks;
class QRadioButton;
class QPushButton;
class QSpinBox;
class QTableWidget;

class ncfg_connection;

class ncfg_global_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_global_view(ncfg_connection *connection, QWidget *parent = nullptr);

public slots:
	void refresh();

signals:
	void reported(const QString &summary);
	void changed();

private slots:
	/* Turn the machine's networking off, or back on. Needs `root`. */
	void toggle_networking();
	/* Pin the country typed, or follow the machine again where it is blank. */
	void set_country();
	/* Ask, then turn UPnP on with the interfaces typed, or off. */
	void toggle_upnp();
	/* The write alone, which is what a test drives: the question is the
	 * button's. */
	void write_upnp();
	/* Carry mDNS between the networks ticked (10.1176), or remove this tab's file for
	 * none. */
	void set_mdns();
	/* Carry a provider's television from the uplink to the networks ticked (10.1178), or
	 * remove this tab's file for neither. */
	void set_iptv();
	/* Write the flow offload chosen, or remove this tab's file for off. */
	void set_offload();
	/* The hostname chosen: left alone, the lease's, or the name typed. */
	void set_hostname();
	/* The commit-confirm window every apply arms, or none at 0. */
	void set_confirm();
	/* What netcfgd does when the machine drifts, or the build's default. */
	void set_drift();
	/* What may not change (10.550), or nothing locked from here. */
	void set_locked();
	/* What counts as connected (0243): the requirement and the interfaces
	 * not counted, each following the default where left so. */
	void set_connectivity();
	void set_in_use();

public:
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

private:
	/* What a refresh read, drawn. */
	void show_globals(const ncfg_global_read &got);
	/* Write `global { KEY = VALUE }` to `file`, or remove the file where
	 * `value` is empty and it is this tab's; `said` names the choice. */
	void write_choice(const char *file, bool ours, const char *key, const QString &value,
	    const QString &said);

	ncfg_connection *connection;
	QTableWidget    *table;
	QPushButton     *networking_button;
	qtkit_choice_edit *country;
	QPushButton     *country_button;
	/* Whether `50-regdom` was there at the last refresh, so a blank country
	 * removes a pin rather than asking to remove a file that is not there. */
	bool             pinned = false;
	qtkit_choice_edit *upnp_uplink;
	ncfg_word_checks *upnp_lan;
	/* The words its boxes were made with, and the row it stands in: a box's
	 * set is fixed when it is made, so new links make a new one there. */
	QStringList       upnp_lan_words;
	QHBoxLayout      *upnp_lan_row = nullptr;
	QPushButton     *upnp_button;
	/* Whether UPnP was on at the last refresh, and whether this tab's
	 * `50-upnp` was what turned it on, which is the only file it removes. */
	bool             upnp_on = false;
	bool             upnp_ours = false;
	/* The networks mDNS is carried between, made again with `upnp_lan` for new links. */
	ncfg_word_checks *mdns_between;
	QHBoxLayout      *mdns_row = nullptr;
	bool              mdns_ours = false;
	/* And the ones a provider's television is carried to, likewise. */
	qtkit_choice_edit *iptv_uplink;
	ncfg_word_checks  *iptv_lan;
	QHBoxLayout       *iptv_row = nullptr;
	bool               iptv_ours = false;
	QComboBox       *offload;
	QPushButton     *offload_button;
	/* Whether `50-offload` was there at the last refresh: off removes it. */
	bool             offload_ours = false;
	/* Locks and connectivity, each its own drop-in for the same reason. */
	QLineEdit       *locked;
	bool             locked_ours = false;
	QComboBox       *connectivity_requires;
	QLineEdit       *connectivity_ignore;
	bool             connectivity_ours = false;
	/* What keeps a link from being cut (10.1042): three choices, each
	 * Default (on), on or off, in a drop-in of their own. */
	QComboBox       *in_use_nfs;
	QComboBox       *in_use_ssh;
	QComboBox       *in_use_estate;
	bool             in_use_ours = false;

	/* Hostname, confirm window and drift, each its own drop-in for the
	 * reason `50-regdom` is: the default is the file's absence. */
	QLineEdit       *hostname;
	QRadioButton    *hostname_none;
	QRadioButton    *hostname_dhcp;
	QRadioButton    *hostname_static;
	bool             hostname_ours = false;
	QSpinBox        *confirm;
	bool             confirm_ours = false;
	QComboBox       *drift;
	bool             drift_ours = false;
	QLabel          *note;
	/* What the last refresh read, so the button knows which way it points
	 * without re-asking the daemon at the moment it is clicked. */
	bool             networking_on = true;
	ncfg_pane_read   read;
};

#endif /* NCFG_GLOBAL_VIEW_H */
