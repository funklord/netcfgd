/*
 * firewall_view.h -- the firewall the configuration declares (0294).
 *
 * **One table for the three chains, in the order they are evaluated.** A
 * packet meets a chain's rules top to bottom and then its policy, so the rows
 * are shown that way, chain by chain, and moving a row up or down is an edit
 * in its own right: it changes what the chain does without changing a match.
 *
 * **From the document, not from the kernel**, as the rules tab is: what
 * nftables currently holds is drift's question, and the plan tab answers it.
 *
 * Every change rewrites the whole `firewall` drop-in (firewall_dialog.h says
 * why), and nothing reaches the kernel until apply -- which matters more here
 * than anywhere: an input policy of `drop` with no rule for the way the
 * operator is connected is how a machine is locked out, and the plan's
 * warnings (10.620) are written to be read before that happens.
 */
#ifndef NCFG_FIREWALL_VIEW_H
#define NCFG_FIREWALL_VIEW_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QList>
#include <QPair>
#include <QWidget>

struct ncfg_firewall_read;

class QComboBox;
class QPushButton;
class ncfg_table_view;

class ncfg_firewall_view : public QWidget {
	Q_OBJECT

public:
	explicit ncfg_firewall_view(ncfg_connection *connection, QWidget *parent = nullptr);

	/* A slot's member written live (0340), as the tab's buttons write one.
	 * Public so a test can drive it past the input dialog. */
	bool write_slot_member(const QString &slot, const QString &address, bool add,
	    const QString &lifetime);
	/* The firewall's presets (0341), and its slots (0340), as the tab's
	 * controls write them; public for the reason the one above is. A slot
	 * of the same name is replaced, so this edits as well as adds. */
	bool set_presets(const QStringList &presets);
	/* The presets the configuration defines -- each `preset "NAME"` block
	 * heading a line of a file, `override` or not -- in the order first met,
	 * which is what the tab offers to tick (0341). */
	static QStringList defined_presets(const QList<ncfg_config_row> &files);
	bool put_slot(const QString &chain, const ncfg_firewall_slot_row &slot);
	bool remove_slot(const QString &name);

public slots:
	void refresh();

private slots:
	void edit_selected();
	void new_rule();
	void move_up();
	void move_down();
	void set_policies();

signals:
	void reported(const QString &summary);
	/* The configuration changed, so anything showing a plan is stale. */
	void changed();

public:
	/* A read is out (pane_read.h). */
	bool reading() const { return read.reading(); }

private:
	/* What a refresh read, drawn. */
	void show_firewall(const ncfg_firewall_read &got);
	void move(int by);
	bool refuse_preset_rule(int row);
	QString slot_at(int row) const;
	void ask_member(bool add);
	bool write(const ncfg_firewall_settings &next, const QString &said);
	void show_elsewhere(bool ok, const ncfg_firewall_elsewhere_rows &found, const QString &error,
	                    bool offered);
	void import_elsewhere();
	void slot_dialog(const QString &chain, const ncfg_firewall_slot_row &existing);

	ncfg_connection        *connection;
	ncfg_firewall_settings  settings;
	/* Each row's chain and its position there, so a row selects a rule
	 * rather than a re-parse of the table's strings. */
	QList<QPair<QString, int>> places;
	ncfg_table_view *table;
	QComboBox       *input_policy;
	QComboBox       *forward_policy;
	QComboBox       *output_policy;
	QComboBox       *prerouting_policy;  /* 0346 */
	QComboBox       *postrouting_policy; /* 0346 */
	QPushButton     *edit_button;
	QPushButton     *up_button;
	QPushButton     *down_button;
	QPushButton     *member_add_button;
	QPushButton     *member_remove_button;
	QPushButton     *slot_delete_button;
	/* One box a preset defined or used, rebuilt when that set changes. */
	class ncfg_word_checks *presets_checks;
	class QHBoxLayout      *presets_row;
	class QLabel           *presets_label;
	class QPushButton      *presets_button;
	QStringList             presets_words;
	/* What filters this machine besides netcfgd (10.1034), read-only. */
	class QPlainTextEdit   *elsewhere;
	/* Where iptables is what filters and netcfgd has no firewall: taking it
	 * over (10.1057). */
	QPushButton            *import_button;
	ncfg_pane_read          read;
};

#endif /* NCFG_FIREWALL_VIEW_H */
