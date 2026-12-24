/*
 * rules_view.h -- the routing rules the configuration declares.
 *
 * A rule is a fundamental thing and there is a list of them, which is this
 * program's rule for what earns a tab.
 *
 * **From the document, not from the kernel.** This is what netcfgd was asked
 * for; what the kernel currently has is a different question and belongs to
 * drift, which the plan tab answers. Showing the two in one table without
 * saying which is which is how somebody concludes a rule is installed when it
 * is only configured.
 *
 * The priority leads because it is the identity as far as the kernel is
 * concerned -- it decides when the rule is consulted -- and the selector is
 * one column rather than eight, since a rule setting six of them is
 * unreadable as six columns that are empty on every other row.
 *
 * **Editable since 0257, and the distinction the old comment drew still
 * holds.** What this window writes is the *document*; what the kernel has is
 * changed by plan and apply, where the operator sees the whole change before
 * any of it happens. A rule written here appears in the plan like every other
 * configuration change.
 */
#ifndef NCFG_RULES_VIEW_H
#define NCFG_RULES_VIEW_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QList>
#include <QWidget>

class QPushButton;
class ncfg_connection;
class ncfg_table_view;

class ncfg_rules_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_rules_view(ncfg_connection *connection, QWidget *parent = nullptr);
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

public slots:
	void refresh();

private slots:
	/* Open the editor on the selected rule, or on nothing to write one. */
	void edit_selected();
	void new_rule();

signals:
	void reported(const QString &summary);
	/* The configuration changed, so anything showing a plan is stale. */
	void changed();

private:
	ncfg_connection *connection;
	/* The rules as the daemon reports them, so the editor opens on the row
	 * rather than on a re-parse of the table's strings. */
	QList<ncfg_rule_row> rules;
	QPushButton *edit_button;
	QPushButton *new_button;
	/* The shared read-only table: columns, rows, and the sentence underneath
	 * that says why an empty one is empty. What is this view's own is turning
	 * a row into strings, which is below. */
	ncfg_table_view *table;
	/* What a refresh read, drawn (10.1110). */
	void show_read(bool ok, const QList<ncfg_rule_row> &found, const QString &error);
	ncfg_pane_read read;
};

#endif /* NCFG_RULES_VIEW_H */
