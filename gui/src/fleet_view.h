/*
 * fleet_view.h -- every node of the estate at once (doc/journal.md 10.710).
 *
 * The node box moves the window to one node, so a person minding ten routers
 * had to visit ten to learn which one was down. This is the look across: one
 * row a node, by the name it gives itself, saying whether it answers, whether
 * it is online and on what, with a double click to go there.
 *
 * **Child `ncfg status --at` processes, not the client library.** A request
 * of a node waits on the estate, and `ncfg_connection` waits on the window's
 * thread: one node off the air would freeze the window for as long as the
 * call took, multiplied by the nodes. A process can be waited for without
 * blocking and killed when it takes too long, and a thread in the client
 * cannot.
 *
 * **Asked only while it is looked at**, and at most four at a time, so an open
 * window costs the estate nothing until somebody turns to this tab. A row
 * keeps the name a node last gave when it stops answering, since "router-3 has
 * no answer" is the sentence wanted, and a key alone cannot say it.
 *
 * **And what an operator does to many at once** (10.713): reload them all, name
 * a node a member of a group, seal a value to a group. These are `ncfg`'s own
 * verbs, so what they refuse and what they print is theirs. A sealed value goes
 * to the child's standard input and is never on a command line, where any user
 * of the machine could read it.
 *
 * **The list is fuzznet's machine list** (`fzn_estate_tree`, fuzznet sec 1992;
 * project.md 10.1120), the one every fuzznet program shows: machines with their
 * peers under them, sorted by state, with netcfgd's columns on it. **Fed, not
 * fetched**: the tree is given rows built from what the rounds above learned,
 * with no ask of its own, because its own asks would run on the window's
 * thread -- the freeze 10.1104 took out. So its built-in hold and switch are
 * not offered; netcfgd's are, as actions asked off the window's thread, each
 * one `ncfg` verb, said in the row's Asked column and stoppable: a person at a
 * desktop is no member of the estate, and holds a machine through root's
 * netcfgd by their grant (10.1022), which no built-in of fuzznet's can ask.
 *
 * **On a node of the person's own -- a phone's -- the list is the node's**
 * (project.md 10.1129): the tree asks that node, its rows read off the window's
 * thread each round, and its built-ins -- the hold, the switch, a machine's
 * settings, lost or stolen, joining -- are fuzznet's, asked off the window's
 * thread (fuzznet sec 2030) by an ask that may be called there.
 */
#ifndef NCFG_FLEET_VIEW_H
#define NCFG_FLEET_VIEW_H

#include <gui/estate_tree.h>

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QWidget>

#include <functional>

class qtkit_flow_layout;
class QLabel;
class QTimer;

struct ncfg_fleet_row {
	QString   host;
	QString   state;
	/* What a node that gave no answer said of it, for the state's tooltip:
	 * in the cell it took half a desktop's width, the same sentence on every
	 * row, and put the columns after it past the edge of a phone. */
	QString   why;
	QString   connectivity;
	QString   primary;
	QString   links;
	QDateTime answered;
};

class ncfg_fleet_view : public QWidget {
	Q_OBJECT

public:
	/* `members` lists the estate's other nodes by key, asked at each round,
	 * so a node that joined appears without a restart. `node`, where given, is
	 * the socket of a fuzznet node of this person's own -- a phone's -- whose
	 * rows and built-in actions the list then takes (10.1129). */
	explicit ncfg_fleet_view(std::function<QStringList()> members, QWidget *parent = nullptr,
	                         const QString &node = QString());
	~ncfg_fleet_view() override;

	/* Fill a row from `ncfg status --json`; false for what is not one. */
	static bool read_status(const QByteArray &json, ncfg_fleet_row *row);
	/* What `ncfg holds` printed -- fuzznet's `list hostup` page, `ok AT SHOWN
	 * MORE` and a row a hold, `TARGET,HOLDER,TAG,FROM,FOR,EVERY,UNTIL` -- as
	 * the holds standing at `now` (seconds since 1970) on each machine, by the
	 * first 16 digits of its key: "2: funk_backup, nas_ncfg". */
	static QHash<QString, QString> read_holds(const QByteArray &out, qint64 now);
	/* What `ncfg alarms` printed -- `HOST LEVEL SUBJECT SEEN: TEXT` a line --
	 * as each machine's, by the first 16 digits of its key: how many, and the
	 * worst said whole, "2: error netcfgd.config: the configuration ...". */
	static QHash<QString, QString> read_alarms(const QByteArray &out);

	/* How long one node is waited for. A probe shortens it. */
	void set_wait(int milliseconds);

	/* The machine list itself, for a probe to choose a row and read it back. */
	fzn_estate_tree *machine_tree() const { return tree; }
	/* The whole key of the peer chosen in it; empty for none. */
	QString chosen_key() const;

	/* What the buttons do once they have asked. False while another runs. */
	bool reload_all();
	bool add_member(const QString &key, const QString &group);
	bool seal(const QString &group, const QString &key, const QString &value);
	/* Hold the chosen node's machine up for `minutes` through `ncfg hold`,
	 * or let this user's hold go where it is 0 (10.1022). Asked off the
	 * window's thread as the tree's own action, so said in its Asked column;
	 * on a node of the person's own, the tree's built-in hold and let go. */
	bool hold_selected(int minutes);
	/* Turn the chosen node's machine on or off through `ncfg turn-on` and
	 * `ncfg turn-off`, or the tree's built-in switch on a node of the person's
	 * own: on keeps it on, off hands it back to its holds. */
	bool switch_selected(bool on);
	/* FILE as the estate's file, `ncfg config publish` as root (0350): what it says shown
	 * in a dialog, or the command to run where nothing here can ask for root. */
	void publish_file(const QString &file);
	/* What the machine of KEY may do on the others, `ncfg hosts let KEY TIER` as root. */
	void let(const QString &key, const QString &tier);

public slots:
	/* One round, unless one is still going: a slow node must not stack up
	 * rounds behind it. */
	void refresh();

signals:
	void reported(const QString &summary);
	/* The operator asked to go to this node. */
	void opened(const QString &key);
	/* A node said what it is called. */
	void named(const QString &key, const QString &host);
	/* A round has every answer in. */
	void finished_round();
	/* An action has ended, `said` being what the operator is shown: one of
	 * the tree's once it has shown its answer, so the next may be asked here. */
	void acted(bool worked, const QString &said);

protected:
	void showEvent(QShowEvent *event) override;
	void hideEvent(QHideEvent *event) override;

private:
	void start_next();
	void answered(const QString &key, int code, const QByteArray &out, const QByteArray &err);
	void draw();
	void open_selected();
	void ask_reload();
	void ask_member();
	void ask_seal();
	void ask_together();
	void ask_compare();
	void ask_publish();
	void ask_let();
	void ask_pair();
	void ask_holds();
	/* The node's own rows, read off the window's thread, where the list is a
	 * node's (10.1129). */
	void read_node_rows();
	/* The tree's ask on that node: one line, waited for on whichever thread
	 * calls it, keeping nothing between calls (`ask_from_threads`). */
	static size_t node_ask(void *context, const char *line, char *reply, size_t reply_cap);
	void ask_names(const QStringList &nameless);
	/* One `ncfg` run a round whose output fills a column, kept as last known
	 * where it fails: `ncfg holds` and `ncfg alarms`. */
	void ask_column(const QString &verb, QHash<QString, QString> *into, bool *asked,
	                QHash<QString, QString> (*read)(const QByteArray &));
	bool act(const QStringList &arguments, const QByteArray &input);
	/* One of the tree's asked actions, run to its end on the action's own
	 * thread: `ncfg ARGUMENTS`, or on a phone the line its host is asked. */
	void add_verb(const QString &text, std::function<QStringList(const QString &key)> arguments);
	/* The key of the peer a row of the tree stands for: the peer where the row
	 * is one, else a peer of that machine. */
	QString key_of(const QString &machine, const QString &peer) const;
	void set_note(const QString &text);
	void keep_shut(class QTreeWidget *rows_shown);

	std::function<QStringList()>  members;
	/* The socket of the person's own node, where the list is its (10.1129); never
	 * freed, since the tree's threads are detached and may outlive this view. */
	const QByteArray             *node_path = nullptr;
	/* Whether the node has said its rows; the rows are the tree's (rows()). */
	bool                          node_read = false;
	bool                          node_reading = false;
	fzn_estate_tree              *tree;
	/* The machines whose peers a person has shut, and whether the list has just
	 * been made anew (keep_shut). */
	QSet<QString>                 shut;
	bool                          refilled = false;
	qtkit_flow_layout            *controls;
	QLabel                       *note;
	/* What the tree last said was chosen. */
	QString                       chosen_machine;
	QString                       chosen_peer;
	/* netcfgd's own columns on the tree. */
	int                           state_column = -1;
	int                           connectivity_column = -1;
	int                           primary_column = -1;
	int                           links_column = -1;
	int                           answered_column = -1;
	QTimer                       *timer;
	QStringList                   keys;
	QStringList                   waiting;
	QHash<QString, ncfg_fleet_row> rows;
	/* The holds standing on each machine, by the start of its key (10.1022). */
	QHash<QString, QString>       held;
	bool                          holds_asked = false;
	/* What is wrong on each machine, by the same (10.1026). */
	QHash<QString, QString>       alarmed;
	bool                          alarms_asked = false;
	/* What the last action said, under the table until the next. */
	QString                       action_said;
	bool                          acting = false;
	int                           asking = 0;
	/* The hosts' names are being asked, off the window's thread. */
	bool                          naming = false;
	/* A refresh was asked for while a round ran: one more when it ends. */
	bool                          again = false;
	int                           wait = 35000;
};

#endif /* NCFG_FLEET_VIEW_H */
