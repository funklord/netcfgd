/*
 * profiles_view.h -- the profiles this machine has, and which one it is on.
 *
 * A profile is a fundamental thing and there is a list of them, which is this
 * program's rule for what earns a tab. Until this it was reachable only from
 * the tray menu, which could *switch* but could not show what a profile is,
 * where it came from, or that a shipped one has been shadowed by a local copy.
 *
 * **The tray keeps its menu, and that is not duplication.** The tray exists so
 * that switching costs one click for an operator who does it several times a
 * day between office, home and offline; this exists so that somebody can look
 * at what the machine has before choosing. Two surfaces onto one verb, for two
 * different questions.
 *
 * **"None chosen" is a row, not an absence.** It is the default and it is not a
 * profile called `none`: a machine with no selection runs its own
 * configuration, which is what a machine that has never heard of profiles
 * does. Leaving it out of the list would make "stop using a profile" invisible,
 * and it is the one an operator reaches for when a profile has broken
 * something.
 */
#ifndef NCFG_PROFILES_VIEW_H
#define NCFG_PROFILES_VIEW_H

#include "pane_read.h"

#include <QWidget>

class QPushButton;

class ncfg_connection;
class ncfg_table_view;

class ncfg_profiles_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_profiles_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

public slots:
	void refresh();

signals:
	void reported(const QString &summary);
	/* The configuration changed, so anything showing a plan is stale. */
	void changed();

private slots:
	/* Switch to the selected profile, asking first. Needs `root`. */
	void use_selected();
	/* Write what this machine is running into a profile, and select it.
	 * Needs `root`. The verb is the daemon's: what gets written is the
	 * effective document rendered back out, which only the machine holding
	 * it can produce -- this client does not have the text. */
	void save_current();
	/* Delete the selected profile, asking first. Needs `root` (10.801). */
	void delete_selected();

public:
	/* Whether a row may be offered for deletion: this machine's own, and not
	 * the one in use. Public for the headless probe. */
	static bool deletable(const QString &name, const QString &source, const QString &in_use);

private:
	ncfg_connection *connection;
	ncfg_table_view *table;
	QPushButton     *use_button;
	QPushButton     *save_button;
	QPushButton     *delete_button;
	/* What a refresh read, drawn (10.1110). */
	void show_read(bool ok, const QList<ncfg_profile_row> &found, const QString &chosen, const QString &error);
	ncfg_pane_read read;
};

#endif /* NCFG_PROFILES_VIEW_H */
