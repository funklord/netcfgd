/*
 * access_view.h -- who may ask netcfgd for what, and the red frame around it.
 *
 * KDE 3.5's administrator mode, deliberately. The policy is shown read-only;
 * pressing the button unlocks the editors and **draws a red frame around
 * them**, and applying runs one privileged command.
 *
 * WHY THE FRAME IS THE POINT
 *   polkit prompts per action and leaves nothing on screen saying whether you
 *   are privileged *now*. A frame is a mode, and a mode can be looked at: an
 *   operator who walks away from a machine can tell at a glance what they left
 *   it able to do. That property is the reason to prefer this shape over a
 *   sequence of invisible prompts (0118).
 *
 * WHY IT SHELLS OUT
 *   This client cannot write `/etc/netcfgd`, and it must not try: 0117 already
 *   refused running a Qt application as root so that it can write one file. So
 *   the privileged step is `ncfg control set`, a typed command that renders the
 *   block itself and can express no hook and no path -- run through whatever
 *   the desktop has to elevate with.
 *
 *   No authentication happens here. This client owns no password prompt and
 *   must never grow one; where nothing can elevate, it prints the command for
 *   the operator to run, which is the answer with no dependency at all.
 *
 * WHY THIS TAB EXISTS AT ALL
 *   `view` and `laptop` default to the netcfgd group and `root` to root
 *   (project.md 10.994), so a desktop user outside the group is refused
 *   before anything can be shown, and a member is refused what is root's. This
 *   is the one screen that is useful while everything else is saying no, and
 *   it is where the operator is sent.
 */
#ifndef NCFG_ACCESS_VIEW_H
#define NCFG_ACCESS_VIEW_H

#include "pane_read.h"

#include <QList>
#include <QString>
#include <QStringList>
#include <QWidget>

class QComboBox;
class QProcess;
class QTableWidget;
class QFrame;
class QLabel;
class QPushButton;

class ncfg_connection;

class ncfg_access_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_access_view(ncfg_connection *connection, QWidget *parent = nullptr);
	~ncfg_access_view() override;
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

	/* Who the kernel says is running this, or an empty string where the
	 * account has no password-database entry.
	 *
	 * Public for the same reason the tray's painters are: it is the piece
	 * worth checking on a machine with no session, and `$USER` disagreeing
	 * with it is the defect it exists to prevent. See
	 * gui/tests/access_identity.cpp. */
	static QString current_user();

	/* Something on PATH that can run a command as root, or an empty string.
	 *
	 * Public for the same reason as `current_user`: PATH decides the answer,
	 * so a probe can decide it too, and the `sudo` case carries a guard worth
	 * pinning -- see gui/tests/access_elevator.cpp. */
	static QString elevator();

public slots:
	void refresh();

signals:
	void reported(const QString &summary);
	/* The policy changed, so everything else is stale. */
	void changed();

private slots:
	void unlock();
	void apply();
	/* The helper said something, or went away. */
	void helper_spoke();
	void helper_finished();
	/* A slot so the headless probe can leave the mode the way the button does. */
	void stop_helper();

private:
	/* Enter or leave administrator mode.
	 *
	 * `live` is only ever true because a helper reported uid 0. It is not a
	 * mode the client may put itself into. */
	void set_administrator_mode(bool live);
	/* On another host (project.md 10.1025): the grants open for editing, sent
	 * there by `ncfg control user ... --at HOST`, which that host judges. No
	 * helper and no red frame, since nothing here becomes root; the three
	 * tiers stay shut, since nothing sets them from another host. */
	void set_remote_editing(bool live);
	/* The next `ncfg` of a remote Apply, until none is left. */
	void send_next_grant();

	/* What a refresh read, drawn: the policy where it was read, the tiers. */
	void load_policy(const ncfg_globals &globals);
	void show_tiers(const ncfg_tiers_t &held);
	/* One row of the grants table (0347). */
	void add_grant_row(const QString &user, const QString &tier, bool estate);
	void add_grant();
	void remove_grant();

	ncfg_connection *connection;
	QFrame          *frame;
	QComboBox       *view_choice;
	QComboBox       *laptop_choice;
	QComboBox       *root_choice;
	QTableWidget    *grants;
	QComboBox       *grant_user;
	QPushButton     *grant_add;
	QPushButton     *grant_remove;
	/* Somebody from outside, to view (10.1077): an admin's, with no helper. */
	QPushButton     *let_in;
	/* The users granted when the policy was read, so Apply can take away a
	 * grant whose row was removed. */
	QStringList      loaded_grants;
	QLabel          *note;
	/* TDE's RootInfoWidget: the read-only state saying why it is read-only. */
	QLabel          *notice;
	QPushButton     *unlock_button;
	QPushButton     *apply_button;
	QPushButton     *leave_button;
	/* The privileged process. Non-null exactly while administrator mode is
	 * live, which is what makes the red frame a statement about something
	 * that exists rather than about a bool this class set. */
	QProcess        *helper = nullptr;
	bool             administrator = false;
	/* Editing another host's grants, and what is left to send of an Apply. */
	bool             remote_editing = false;
	QList<QStringList> grants_to_send;
	QStringList      grants_refused;
	ncfg_pane_read   read;
};

#endif /* NCFG_ACCESS_VIEW_H */
