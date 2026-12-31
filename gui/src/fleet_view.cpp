/*
 * fleet_view.cpp -- the machine list described in fleet_view.h.
 */
#include "fleet_view.h"

#include "access_view.h"
#include "in_window.h"
#include "pair_code.h"
#include "together_dialog.h"

#include <gui/estate_tree.h>
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>

#include <QComboBox>
#include <QElapsedTimer>
#include <QTreeWidget>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QShowEvent>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#ifdef Q_OS_ANDROID
#include "phone/phone_host.h"

#include <QApplication>
#include <QPointer>
#include <QStandardPaths>
#include <QThread>

#include <cstdlib>
#endif

#include <QCoreApplication>
#include <QFile>
#include <QLoggingCategory>
#include <memory>
#include <QPointer>
#include <QThreadPool>

#include <cstring>

extern "C" {
#include "ncfg_fuzznet.h"
#include <local/rpc.h>
}

Q_LOGGING_CATEGORY(ncfg_fleet_log, "netcfgd.gui.fleet", QtInfoMsg)

/* What `ncfg status --at` takes up on a node at once, and how often the tab
 * asks while it is in front. */
static const int MOST_AT_ONCE = 4;
static const int ROUND_EVERY = 60000;
/* `reload --at estate` waits on every host's round. */
static const int ACTION_WAIT = 120000;
/* One line asked of the person's own node for the tree (10.1129): local, so a
 * node that does not answer in this long is not going to. */
static const int NODE_WAIT = 5000;
/* The suffix under which a machine's latest standing hold's end is kept beside
 * its holds, for fuzznet's list to say "held by N until ..." (10.1120). */
static const QString UNTIL_KEY = QStringLiteral("@until");

ncfg_fleet_view::ncfg_fleet_view(std::function<QStringList()> members, QWidget *parent,
                                 const QString &node)
    : QWidget(parent), members(std::move(members))
{
	if (node.isEmpty()) {
		/* fuzznet's machine list, fed (fleet_view.h): no ask of its own. */
		tree = new fzn_estate_tree(nullptr, nullptr, this);
	} else {
		/* The person's own node's list (10.1129): its built-ins asked of the
		 * node off the window's thread, by an ask that is safe there. */
		node_path = new QByteArray(QFile::encodeName(node));
		tree = new fzn_estate_tree(&ncfg_fleet_view::node_ask, (void *)node_path, this);
		tree->ask_from_threads(true);
		qCInfo(ncfg_fleet_log, "the machine list is the node's at %s, its built-ins asked off the window's thread",
		       node_path->constData());
	}
	tree->setObjectName(QStringLiteral("fleet_tree"));
	state_column = tree->add_column(tr("Answers"));
	connectivity_column = tree->add_column(tr("Connectivity"));
	primary_column = tree->add_column(tr("Primary"));
	links_column = tree->add_column(tr("Links up"));
	answered_column = tree->add_column(tr("Answered"));
	tree->on_chosen([this](const QString &machine, const QString &peer) {
		chosen_machine = machine;
		chosen_peer = peer;
	});
	/* Each answer of an asked action or a built-in, told by the tree on the
	 * window's thread once it is shown and the row is no longer asked of
	 * (fuzznet sec 2057), so the next action may be asked from `acted`. A
	 * stopped one is not told, and was never said here. */
	tree->on_answered([this](const QString &key, const QString &text, const fzn_estate_answer &answer) {
		qCInfo(ncfg_fleet_log, "%s on %s answered: %s, %s", qPrintable(text), qPrintable(key),
		       answer.done ? "done" : "not done", qPrintable(answer.words));
		action_said = answer.words;
		/* A hold or a switch may have changed the holds: read them again.
		 * A node's tree has read its rows again itself, holds and all. */
		if (!node_path) {
			ask_holds();
		}
		draw();
		emit acted(answer.done, answer.words);
	});
	if (auto *rows_shown = tree->findChild<QTreeWidget *>()) {
		/* A machine to a line of text: so a finger's scroll by the pixel does
		 * not ask every row for its height at each refill (qtkit_finger.h). */
		rows_shown->setUniformRowHeights(true);
		/* A finger's tap on a machine opens and shuts its peers, where the
		 * arrow is 20 pixels wide (10.1150); fuzznet's list does not. */
		qtkit_open_by_tap(rows_shown);
		keep_shut(rows_shown);
		/* Said once the estate has been read (draw()), not while it loads. */
		connect(rows_shown, &QTreeWidget::itemDoubleClicked, this,
		        [this](QTreeWidgetItem *, int) { open_selected(); });
	}
	/* fuzznet's holds (10.1022) and its switch (its sec 1827), through this
	 * machine's netcfgd and this user's grant: asked off the window's thread.
	 * On a node of the person's own they are the tree's built-ins instead. */
	if (!node_path) {
		add_verb(tr("Keep it up for an hour"), [](const QString &key) {
			return QStringList { QStringLiteral("hold"), key, QStringLiteral("60"), QStringLiteral("window") };
		});
		add_verb(tr("Let it go"), [](const QString &key) {
			return QStringList { QStringLiteral("release"), key, QStringLiteral("window") };
		});
		add_verb(tr("Turn on"), [](const QString &key) {
			return QStringList { QStringLiteral("turn-on"), key };
		});
		add_verb(tr("Turn off"), [](const QString &key) {
			return QStringList { QStringLiteral("turn-off"), key };
		});
	}

	controls = new qtkit_flow_layout(nullptr, 0);
	note = new QLabel(this);
	note->setObjectName(QStringLiteral("fleet_note"));
	note->setWordWrap(true);
	auto *open_button = new QPushButton(tr("Open"), this);
	open_button->setObjectName(QStringLiteral("fleet_open"));
	open_button->setToolTip(tr("Move this window to the chosen node."));
	connect(open_button, &QPushButton::clicked, this, &ncfg_fleet_view::open_selected);
	controls->addWidget(open_button);
	auto *reload_button = new QPushButton(QStringLiteral("Reload all..."), this);
	reload_button->setToolTip(QStringLiteral(
	    "Have every node re-read its configuration. A node's own `remote` block decides."));
	connect(reload_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_reload);
	controls->addWidget(reload_button);
	auto *member_button = new QPushButton(QStringLiteral("Add to group..."), this);
	member_button->setToolTip(QStringLiteral(
	    "Say the chosen node is in a group, so that what is sealed to the group reaches it."));
	connect(member_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_member);
	controls->addWidget(member_button);
	auto *seal_button = new QPushButton(QStringLiteral("Seal a value..."), this);
	seal_button->setToolTip(QStringLiteral(
	    "A value only a group's members can read, which a configuration names as "
	    "@secret:estate:KEY."));
	connect(seal_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_seal);
	controls->addWidget(seal_button);
	/* What the selected machine may do on the others (10.1088). */
	auto *let_button = new QPushButton(tr("What it may do..."), this);
	let_button->setObjectName(QStringLiteral("fleet_let"));
	let_button->setToolTip(tr(
	    "Hold the selected machine to less than the others: one that is only to watch them, say."));
	connect(let_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_let);
	controls->addWidget(let_button);
	/* One change on several of them at the same moment (0349). */
	auto *together_button = new QPushButton(QStringLiteral("Change together..."), this);
	together_button->setObjectName(QStringLiteral("fleet_together"));
	together_button->setToolTip(QStringLiteral(
	    "One change on several machines at the same moment, kept only where every one of them "
	    "has it: moving them to new addresses, say."));
	connect(together_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_together);
	controls->addWidget(together_button);
	/* Whether they still say the same where the estate's settings are concerned
	 * (10.1085). */
	auto *compare_button = new QPushButton(tr("Compare settings..."), this);
	compare_button->setObjectName(QStringLiteral("fleet_compare"));
	compare_button->setToolTip(tr(
	    "Whether every machine still has the same networks, zones and resolvers, and "
	    "where not, which machine has which."));
	connect(compare_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_compare);
	controls->addWidget(compare_button);
	auto *publish_button = new QPushButton(tr("Publish shared settings..."), this);
	publish_button->setObjectName(QStringLiteral("fleet_publish"));
	publish_button->setToolTip(tr(
	    "Hand one file of what every machine is to share -- networks, zones, resolvers -- to all "
	    "of them. Each takes it where it fits with its own, and says why not where it does not."));
	connect(publish_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_publish);
	controls->addWidget(publish_button);
	auto *pair_button = new QPushButton(QStringLiteral("Pair a phone..."), this);
	pair_button->setToolTip(QStringLiteral(
	    "Show a code the netcfgd app on a phone scans to join this machine's estate."));
	connect(pair_button, &QPushButton::clicked, this, &ncfg_fleet_view::ask_pair);
	controls->addWidget(pair_button);
#ifdef Q_OS_ANDROID
	/* Each of these runs `ncfg`, which a phone has none of. A button that
	 * answers that it could not run a program is no use to the person. Holding a
	 * machine up and turning it on are asked of the phone's own host (`act`). */
	reload_button->hide();
	member_button->hide();
	let_button->hide();
	seal_button->hide();
	together_button->hide();
	compare_button->hide();
	publish_button->hide();
	pair_button->hide();
	auto *forget_button = new QPushButton(QStringLiteral("Forget this host..."), this);
	connect(forget_button, &QPushButton::clicked, this, [this]() {
		if (ncfg_box(QMessageBox::Question, this, QStringLiteral("Forget this host"),
		                          QStringLiteral("This phone leaves the host and starts over, "
		                                         "at the pairing screen, with a new key. For a "
		                                         "host that moved, or a phone it revoked."),
		             QMessageBox::Yes | QMessageBox::No)
		    != QMessageBox::Yes) {
			return;
		}
		QString why;

		if (!ncfg_phone_host_forget(
		        QStandardPaths::writableLocation(QStandardPaths::AppDataLocation), qApp, &why)) {
			ncfg_box(QMessageBox::Warning, this, QStringLiteral("Forget this host"), why);
			return;
		}
		/* The app ends here: a window on a host this phone has left shows nothing
		 * true, and the next start is the pairing screen. */
		QCoreApplication::quit();
	});
	controls->addWidget(forget_button);
#endif
	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(tree, 1);
	layout->addLayout(controls);
	layout->addWidget(note);

	timer = new QTimer(this);
	timer->setInterval(ROUND_EVERY);
	connect(timer, &QTimer::timeout, this, &ncfg_fleet_view::refresh);
}

void ncfg_fleet_view::set_wait(int milliseconds)
{
	wait = milliseconds;
}

/*
 * **A machine that was shut stays shut** (10.1150). fuzznet's list is made anew
 * at every answer of a round, each machine opened in it, so one shut by a tap was
 * open again within the second. Its model says as it is emptied; what is opened
 * from there until the event loop is back is the list's doing and not a person's.
 */
void ncfg_fleet_view::keep_shut(QTreeWidget *rows_shown)
{
	const auto machine_of = [](const QTreeWidgetItem *item) {
		return item->data(0, Qt::UserRole).toString();
	};

	connect(rows_shown, &QTreeWidget::itemCollapsed, this,
	        [this, machine_of](QTreeWidgetItem *item) { shut.insert(machine_of(item)); });
	connect(rows_shown, &QTreeWidget::itemExpanded, this, [this, machine_of](QTreeWidgetItem *item) {
		if (!refilled) {
			shut.remove(machine_of(item));
		}
	});
	connect(rows_shown->model(), &QAbstractItemModel::modelReset, this, [this, rows_shown, machine_of]() {
		if (refilled) {
			return;
		}
		refilled = true;
		QMetaObject::invokeMethod(rows_shown, [this, rows_shown, machine_of]() {
			for (int at = 0; at < rows_shown->topLevelItemCount(); at++) {
				QTreeWidgetItem *item = rows_shown->topLevelItem(at);

				if (shut.contains(machine_of(item))) {
					item->setExpanded(false);
				}
			}
			refilled = false;
		}, Qt::QueuedConnection);
	});
}

void ncfg_fleet_view::showEvent(QShowEvent *event)
{
	QWidget::showEvent(event);
	timer->start();
	refresh();
}

void ncfg_fleet_view::hideEvent(QHideEvent *event)
{
	timer->stop();
	QWidget::hideEvent(event);
}

bool ncfg_fleet_view::read_status(const QByteArray &json, ncfg_fleet_row *row)
{
	const QJsonDocument document = QJsonDocument::fromJson(json);

	if (!document.isObject() || !document.object().value(QStringLiteral("links")).isArray()) {
		return false;
	}
	const QJsonObject status = document.object();
	const QJsonObject connectivity = status.value(QStringLiteral("connectivity")).toObject();
	const QJsonObject primary = connectivity.value(QStringLiteral("primary")).toObject();
	const QJsonArray  links = status.value(QStringLiteral("links")).toArray();
	int               up = 0;

	for (const QJsonValue &link : links) {
		up += link.toObject().value(QStringLiteral("carrier")).toBool() ? 1 : 0;
	}
	row->host = status.value(QStringLiteral("hostname")).toString();
	row->connectivity = connectivity.value(QStringLiteral("rung")).toString();
	row->primary = primary.value(QStringLiteral("interface")).toString();
	row->links = QStringLiteral("%1 of %2").arg(up).arg(links.size());
	return true;
}

void ncfg_fleet_view::refresh()
{
	/* **A refresh asked for during a round is kept, not dropped**: the
	 * Refresh button pressed while one ran did nothing at all, and said
	 * nothing (2026-12-15). It runs when this round is over. */
	if (asking > 0 || !waiting.isEmpty()) {
		again = true;
		return;
	}
	again = false;
	keys = members();
	for (const QString &gone : rows.keys()) {
		if (!keys.contains(gone)) {
			rows.remove(gone);
		}
	}
	waiting = keys;
	ask_holds();
	QStringList nameless;
	for (const QString &key : keys) {
		ncfg_fleet_row &row = rows[key];

		if (row.state.isEmpty()) {
			row.state = QStringLiteral("asking...");
		}
		if (row.host.isEmpty()) {
			nameless << key;
		}
	}
	ask_names(nameless);
	draw();
	if (keys.isEmpty()) {
		emit finished_round();
		return;
	}
	start_next();
}

/*
 * **Before the view is gone.** A running QProcess is this object's child, so it
 * dies in ~QObject, after this class has; it says `finished` as it goes, and that
 * would run a handler on what is left. Closing the window during a round
 * is all it takes.
 */
ncfg_fleet_view::~ncfg_fleet_view()
{
	for (QProcess *running : findChildren<QProcess *>(Qt::FindDirectChildrenOnly)) {
		running->disconnect(this);
	}
}

/*
 * What the estate calls each, which is known here: a machine that is off is
 * shown by its name too, and not by a key nobody recognises. Asked of the
 * person's own host, off the window's thread (10.1110): each ask waits up to
 * 2 s, and a round has one for every machine. One look at a time.
 */
void ncfg_fleet_view::ask_names(const QStringList &nameless)
{
	if (nameless.isEmpty() || naming) {
		return;
	}
	naming = true;
	QPointer<ncfg_fleet_view> self(this);
	QThreadPool::globalInstance()->start([self, nameless]() {
		QHash<QString, QString> names;
		char                    socket[1100];

		for (const QString &key : nameless) {
			char name[64];

			if (ncfg_fuzznet_user_socket(socket, sizeof(socket)) &&
			    ncfg_fuzznet_host_name(socket, key.toLatin1().constData(), name, sizeof(name))) {
				names.insert(key, QString::fromUtf8(name));
			}
		}
		QMetaObject::invokeMethod(qApp, [self, names]() {
			if (!self) {
				return;
			}
			self->naming = false;
			bool any = false;
			for (auto at = names.constBegin(); at != names.constEnd(); ++at) {
				if (self->rows.contains(at.key()) && self->rows[at.key()].host.isEmpty()) {
					self->rows[at.key()].host = at.value();
					emit self->named(at.key(), at.value());
					any = true;
				}
			}
			if (any) {
				self->draw();
			}
		}, Qt::QueuedConnection);
	});
}

void ncfg_fleet_view::start_next()
{
	while (asking < MOST_AT_ONCE && !waiting.isEmpty()) {
		const QString key = waiting.takeFirst();
#ifdef Q_OS_ANDROID
		/* There is no `ncfg` to run on a phone, so the same read is made here,
		 * off the window's thread: each call waits on another host. */
		asking++;
		QPointer<ncfg_fleet_view> self(this);
		QThread                  *worker = QThread::create([self, key]() {
			char       socket[1100];
			char       err[256];
			char      *json = nullptr;
			size_t     length = 0;
			err[0] = '\0';
			const bool ok = ncfg_fuzznet_user_socket(socket, sizeof(socket)) &&
			    ncfg_fuzznet_status_at(socket, key.toUtf8().constData(), &json, &length, err,
			                           sizeof(err));
			const QByteArray out = ok ? QByteArray(json, (qsizetype)length) : QByteArray();
			const QByteArray said(err);

			free(json);
			QMetaObject::invokeMethod(qApp, [self, key, ok, out, said]() {
				if (self) {
					self->answered(key, ok ? 0 : 1, out, said);
				}
			});
		});
		connect(worker, &QThread::finished, worker, &QObject::deleteLater);
		worker->start();
		continue;
#endif
		auto         *process = new QProcess(this);
		auto         *limit = new QTimer(process);

		asking++;
		limit->setSingleShot(true);
		limit->setInterval(wait);
		connect(limit, &QTimer::timeout, process, &QProcess::kill);
		connect(process, &QProcess::finished, this, [this, key, process](int code,
		                                                                 QProcess::ExitStatus how) {
			const QByteArray out = process->readAllStandardOutput();
			const QByteArray err = process->readAllStandardError();

			process->deleteLater();
			answered(key, how == QProcess::NormalExit ? code : -1, out, err);
		});
		/* The one failure `finished` does not follow. */
		connect(process, &QProcess::errorOccurred, this, [this, key, process](QProcess::ProcessError what) {
			if (what == QProcess::FailedToStart) {
				process->deleteLater();
				answered(key, -1, QByteArray(), QByteArrayLiteral("`ncfg` could not be run"));
			}
		});
		process->start(QStringLiteral("ncfg"),
		               QStringList { QStringLiteral("status"), QStringLiteral("--at"), key,
		                             QStringLiteral("--json") });
		limit->start();
	}
}

void ncfg_fleet_view::answered(const QString &key, int code, const QByteArray &out,
    const QByteArray &err)
{
	asking--;
	if (rows.contains(key)) {
		ncfg_fleet_row &row = rows[key];
		ncfg_fleet_row  fresh = row;
		const QString   said = QString::fromUtf8(err).section(QLatin1Char('\n'), 0, 0).trimmed();

		row.why.clear();
		if (code == 0 && read_status(out, &fresh)) {
			row = fresh;
			row.why.clear();
			row.state = QStringLiteral("answering");
			row.answered = QDateTime::currentDateTime();
			if (!row.host.isEmpty()) {
				emit named(key, row.host);
			}
		} else if (said.contains(QStringLiteral("denied"))) {
			/* It is there and said no: a closed tier, not a dead node. */
			row.state = QStringLiteral("refused: %1")
			                .arg(said.mid(said.indexOf(QStringLiteral("denied"))));
		} else if (code == 0) {
			row.state = QStringLiteral("no answer: not a status");
		} else {
			row.state = QStringLiteral("no answer");
			/* `ncfg: ` says only which program said it. */
			row.why = said.startsWith(QStringLiteral("ncfg: ")) ? said.mid(6) : said;
		}
	}
	draw();
	start_next();
	if (asking == 0 && waiting.isEmpty()) {
		emit finished_round();
		if (again) {
			QTimer::singleShot(0, this, &ncfg_fleet_view::refresh);
		}
	}
}

/* A column of `ncfg holds` or `ncfg alarms`, "2: ..." -- its count, and for an
 * alarm its worst level, the word after the count. */
static int count_said(const QString &said)
{
	return said.section(QLatin1Char(':'), 0, 0).toInt();
}

void ncfg_fleet_view::draw()
{
	QList<fzn_estate_row> peers;
	int                   answering = 0;
	const QDateTime       now = QDateTime::currentDateTime();

	for (const QString &key : keys) {
		answering += rows.value(key).state == QStringLiteral("answering") ? 1 : 0;
	}
	/* Why the list is empty (10.1145), once it has been read: not while the
	 * tree is still asking, where a blank list is one that loads. */
	if (auto *rows_shown = tree->findChild<QTreeWidget *>()) {
		qtkit_say_when_empty(rows_shown, tree->busy() ? QString()
		                                              : tr("No machine in this estate yet"));
	}
	/* The node's own rows where the list is a node's (10.1129), given to the tree
	 * as they are read and not here: the tree reads them again after each of its
	 * built-ins, and an older copy given at every answer would undo that. What
	 * netcfgd learned is its columns either way. */
	for (const QString &key : node_read ? QStringList() : keys) {
		const ncfg_fleet_row row = rows.value(key);
		fzn_estate_row       peer;
		const QString        alarms = alarmed.value(key.left(16));

		/* No machine of its own said: fuzznet's tree groups such a peer by its
		 * key's first 16 digits, which is how `ncfg holds` names it too. */
		peer.peer = key;
		peer.name = row.host;
		peer.program = QStringLiteral("netcfgd");
		peer.heard_s = row.answered.isValid() ? row.answered.secsTo(now) : -1;
		peer.self = false;
		peer.unlinked = false;
		peer.holds = count_said(held.value(key.left(16)));
		peer.held_until = held.value(key.left(16) + UNTIL_KEY).toLongLong();
		peer.idle_off_s = 0;
		peer.wakeable = false;
		peer.alarms = count_said(alarms);
		peer.worst = alarms.isEmpty() ? QString() : alarms.section(QLatin1Char(' '), 1, 1);
		peers.append(peer);
	}
	if (!node_read) {
		tree->set_rows(peers);
	}
	for (const QString &key : keys) {
		const ncfg_fleet_row row = rows.value(key);
		fzn_estate_state     state = FZN_ESTATE_UNKNOWN;

		if (row.state == QStringLiteral("answering")) {
			state = FZN_ESTATE_OK;
		} else if (row.state.startsWith(QStringLiteral("refused"))) {
			/* It is there and said no: a closed tier, not a dead node. */
			state = FZN_ESTATE_WARNING;
		}
		tree->set_state(key, state_column, state, row.state);
		tree->set_cell(key, connectivity_column, row.connectivity, 0);
		tree->set_cell(key, primary_column, row.primary, 0);
		tree->set_cell(key, links_column, row.links, 0);
		tree->set_cell(key, answered_column,
		               row.answered.isValid() ? row.answered.toString(QStringLiteral("HH:mm:ss"))
		                                      : tr("never"),
		               0);
	}
	const QString summary = keys.isEmpty()
	    ? QStringLiteral("no other nodes in the estate")
	    : QStringLiteral("%1 of %2 nodes answering").arg(answering).arg(keys.size());
	QString said = QStringLiteral(
	    "%1. Each node is asked through this user's host and judged by its own `remote` "
	    "block, once a minute while this tab is in front. A double click moves the window "
	    "there.").arg(summary);
	/* Why the chosen one gave no answer, which in a cell took half a desktop's
	 * width on every row. */
	const QString why = rows.value(chosen_key()).why;

	if (!why.isEmpty()) {
		said += QLatin1Char('\n') + why;
	}
#ifdef Q_OS_ANDROID
	said = summary;
#endif
	if (!action_said.isEmpty()) {
		said += QLatin1Char('\n') + action_said;
	}
	set_note(said);
	emit reported(summary);
}

void ncfg_fleet_view::set_note(const QString &text)
{
	note->setText(text);
}

QString ncfg_fleet_view::key_of(const QString &machine, const QString &peer) const
{
	if (!peer.isEmpty()) {
		return peer;
	}
	/* The peer of the chosen machine that is one of netcfgd's nodes, among the
	 * rows the tree holds (fuzznet sec 2057): a node's machine is its
	 * `host/machine`, a fed row's its key's first 16 digits, and after a
	 * built-in the tree's rows are newer than any read made here. */
	for (const fzn_estate_row &row : tree->peers_of(machine)) {
		if (keys.contains(row.peer)) {
			return row.peer;
		}
	}
	return QString();
}

QString ncfg_fleet_view::chosen_key() const
{
	return key_of(chosen_machine, chosen_peer);
}

QHash<QString, QString> ncfg_fleet_view::read_holds(const QByteArray &out, qint64 now)
{
	QHash<QString, QStringList> tags;
	QHash<QString, QString>     said;
	/* `ncfg holds --json`: the holds as fields, one object each. */
	const QJsonArray holds = QJsonDocument::fromJson(out).object().value(
	    QStringLiteral("holds")).toArray();

	for (const QJsonValue &one : holds) {
		const QJsonObject hold    = one.toObject();
		const QString     machine = hold.value(QStringLiteral("machine")).toString();
		const qint64      from    = hold.value(QStringLiteral("from")).toInteger();
		const qint64      until   = hold.value(QStringLiteral("until")).toInteger();

		/* Standing now: one waiting for its window, or past it, holds nothing. */
		if (machine.size() == 16 && from <= now && until > now) {
			tags[machine] << hold.value(QStringLiteral("tag")).toString();
		}
	}
	for (auto it = tags.constBegin(); it != tags.constEnd(); ++it) {
		said[it.key()] = QStringLiteral("%1: %2").arg(it.value().size()).arg(
		    it.value().join(QStringLiteral(", ")));
	}
	return said;
}

QHash<QString, QString> ncfg_fleet_view::read_alarms(const QByteArray &out)
{
	static const QStringList    worst { QStringLiteral("critical"), QStringLiteral("error"),
		QStringLiteral("warning"), QStringLiteral("note") };
	QHash<QString, int>         count;
	QHash<QString, QString>     shown;
	QHash<QString, qsizetype>   rank;
	QHash<QString, QString>     said;

	for (const QByteArray &raw : out.split('\n')) {
		const QString           line = QString::fromUtf8(raw);
		const qsizetype         colon = line.indexOf(QStringLiteral(": "));
		const QStringList       head = line.left(colon).split(QLatin1Char(' '));
		const qsizetype         level = head.size() == 4 ? worst.indexOf(head[1]) : -1;

		if (colon < 0 || head.size() != 4 || head[0].size() != 16 || level < 0) {
			continue;
		}
		count[head[0]]++;
		if (!rank.contains(head[0]) || level < rank[head[0]]) {
			rank[head[0]] = level;
			shown[head[0]] = QStringLiteral("%1 %2: %3").arg(head[1], head[2], line.mid(colon + 2));
		}
	}
	for (auto it = count.constBegin(); it != count.constEnd(); ++it) {
		said[it.key()] = QStringLiteral("%1: %2").arg(it.value()).arg(shown[it.key()]);
	}
	return said;
}

static QHash<QString, QString> read_holds_now(const QByteArray &out)
{
	const qint64            now = QDateTime::currentSecsSinceEpoch();
	QHash<QString, QString> said = ncfg_fleet_view::read_holds(out, now);
	const QJsonArray        holds = QJsonDocument::fromJson(out).object().value(
	    QStringLiteral("holds")).toArray();

	for (const QJsonValue &one : holds) {
		const QJsonObject hold = one.toObject();
		const QString     machine = hold.value(QStringLiteral("machine")).toString();
		const qint64      from = hold.value(QStringLiteral("from")).toInteger();
		const qint64      until = hold.value(QStringLiteral("until")).toInteger();

		if (machine.size() == 16 && from <= now && until > now &&
		    until > said.value(machine + UNTIL_KEY).toLongLong()) {
			said[machine + UNTIL_KEY] = QString::number(until);
		}
	}
	return said;
}

/* `ncfg holds` and `ncfg alarms` once a round, beside the statuses and not
 * counted among them: a round is over when every node has answered. */
void ncfg_fleet_view::ask_holds()
{
	/* A node's rows carry its holds and alarms: fuzznet's own columns. */
	if (node_path) {
		read_node_rows();
		return;
	}
	ask_column(QStringLiteral("holds --json"), &held, &holds_asked, read_holds_now);
	ask_column(QStringLiteral("alarms"), &alarmed, &alarms_asked, read_alarms);
}

void ncfg_fleet_view::ask_column(const QString &verb, QHash<QString, QString> *into, bool *asked,
                                 QHash<QString, QString> (*read)(const QByteArray &))
{
	if (*asked) {
		return;
	}
	*asked = true;
	auto *process = new QProcess(this);
	auto *limit = new QTimer(process);

	limit->setSingleShot(true);
	limit->setInterval(wait);
	connect(limit, &QTimer::timeout, process, &QProcess::kill);
	connect(process, &QProcess::finished, this,
	        [this, process, into, asked, read](int code, QProcess::ExitStatus how) {
		const QByteArray out = process->readAllStandardOutput();

		process->deleteLater();
		*asked = false;
		/* A failure leaves what was last known: a missed read is not "none". */
		if (how == QProcess::NormalExit && code == 0) {
			*into = read(out);
			draw();
		}
	});
	connect(process, &QProcess::errorOccurred, this, [process, asked](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			process->deleteLater();
			*asked = false;
		}
	});
	process->start(QStringLiteral("ncfg"), verb.split(QLatin1Char(' ')));
	limit->start();
}

bool ncfg_fleet_view::act(const QStringList &arguments, const QByteArray &input)
{
	if (acting) {
		return false;
	}
	acting = true;
	auto *process = new QProcess(this);
	auto *limit = new QTimer(process);

	limit->setSingleShot(true);
	limit->setInterval(ACTION_WAIT);
	connect(limit, &QTimer::timeout, process, &QProcess::kill);
	auto ended = [this, process](bool worked, const QString &said) {
		process->deleteLater();
		acting = false;
		action_said = said;
		ask_holds(); /* a hold or a switch may have changed them */
		draw();
		emit acted(worked, said);
	};
	connect(process, &QProcess::finished, this, [process, ended](int code,
	                                                             QProcess::ExitStatus how) {
		const QString out = QString::fromUtf8(process->readAllStandardOutput()).trimmed();
		const QString err = QString::fromUtf8(process->readAllStandardError()).trimmed();
		const bool    worked = how == QProcess::NormalExit && code == 0;

		/* The last line: `reload --at estate` ends on its count of nodes. */
		const QString said = worked ? out : (err.isEmpty() ? out : err);
		ended(worked, said.isEmpty() ? QStringLiteral("no answer")
		                             : said.section(QLatin1Char('\n'), -1));
	});
	connect(process, &QProcess::errorOccurred, this, [ended](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			ended(false, QStringLiteral("`ncfg` could not be run"));
		}
	});
	process->start(QStringLiteral("ncfg"), arguments);
	/* Written and closed at once: `ncfg` reads to the end of its input, and
	 * nothing of it stays here past this call. */
	if (!input.isEmpty()) {
		process->write(input);
	}
	process->closeWriteChannel();
	limit->start();
	return true;
}

/*
 * `ncfg pair` as root, through what the access tab elevates with, since the node's
 * trust is not grantable. A root child cannot be signalled from here, so closing
 * this leaves it waiting out its code: ten minutes at most, by its own bound.
 */
void ncfg_fleet_view::ask_pair()
{
	const QString elevate = ncfg_access_view::elevator();

	if (elevate.isEmpty()) {
		ncfg_box(QMessageBox::Information, this, QStringLiteral("Pair a phone"),
		                         QStringLiteral("Nothing here can ask for root. In a terminal: "
		                                        "sudo ncfg pair"));
		return;
	}
	QDialog      dialog(this);
	auto        *layout = new QVBoxLayout(&dialog);
	auto        *code = new QLabel(&dialog);
	auto        *said = new QLabel(QStringLiteral("Asking for root..."), &dialog);
	auto        *close = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
	auto        *open_button = close->addButton(QStringLiteral("Open this machine"),
	                                            QDialogButtonBox::ActionRole);
	QProcess     process;
	QByteArray   out;
	QStringList  arguments;

	dialog.setWindowTitle(QStringLiteral("Pair a phone"));
	said->setWordWrap(true);
	open_button->hide();
	layout->addWidget(code, 0, Qt::AlignHCenter);
	layout->addWidget(said);
	layout->addWidget(close);
	connect(close, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
	connect(&process, &QProcess::readyReadStandardOutput, &dialog, [&]() {
		out += process.readAllStandardOutput();
		const QImage image = ncfg_pair_code_image(out, 5);

		if (!image.isNull() && code->pixmap().isNull() && out.contains("FZI1:")) {
			code->setPixmap(QPixmap::fromImage(image));
			said->setText(QStringLiteral("Open the netcfgd app on the phone and scan this. It "
			                             "works once, for ten minutes, and whoever scans it "
			                             "may join, so show it to nobody else."));
		}
	});
	connect(&process, &QProcess::finished, &dialog, [&](int exit_code, QProcess::ExitStatus how) {
		const QString err = QString::fromUtf8(process.readAllStandardError()).trimmed();

		code->clear();
		said->setText(how == QProcess::NormalExit && exit_code == 0
		                  ? QStringLiteral("A device joined.")
		                  : (err.isEmpty() ? QStringLiteral("No code was made.") : err));
		emit acted(exit_code == 0, said->text());
		/* A closed machine is a question for the person, in words they can
		 * answer, rather than a sentence about a config block. */
		if (err.contains(QStringLiteral("ncfg pair open"))) {
			said->setText(QStringLiteral("This machine is not open to phones yet. Opening it "
			                             "lets a phone you pair read and change its network, "
			                             "and restarts netcfgd."));
			open_button->show();
		}
	});
	connect(open_button, &QPushButton::clicked, &dialog, [&]() {
		QStringList opening = arguments;

		opening << QStringLiteral("open");
		open_button->hide();
		said->setText(QStringLiteral("Opening..."));
		out.clear();
		process.disconnect(&dialog);
		process.start(elevate, opening);
		process.waitForFinished(60000);
		said->setText(process.exitCode() == 0
		                  ? QStringLiteral("Open. Close this, and press Pair a phone again.")
		                  : QString::fromUtf8(process.readAllStandardError()).trimmed());
	});
	if (elevate == QStringLiteral("sudo")) {
		arguments << QStringLiteral("-A");
	}
	arguments << QStringLiteral("ncfg") << QStringLiteral("pair");
	process.start(elevate, arguments);
	ncfg_exec(&dialog);
	process.disconnect(&dialog);
	/* Told nothing further: see above. A process we still own is let go of. */
	process.closeReadChannel(QProcess::StandardOutput);
	if (process.state() != QProcess::NotRunning) {
		process.kill();
		process.waitForFinished(1000);
	}
}

bool ncfg_fleet_view::reload_all()
{
	const QStringList arguments { QStringLiteral("reload"), QStringLiteral("--at"),
		QStringLiteral("estate") };

	return act(arguments, QByteArray());
}

bool ncfg_fleet_view::hold_selected(int minutes)
{
	if (chosen_key().isEmpty()) {
		action_said = tr("Choose a node first.");
		draw();
		return false;
	}
	/* The tree's own on a node of the person's own (10.1129), asked off the
	 * window's thread by fuzznet. */
	if (node_path) {
		return minutes > 0 ? tree->keep_up((qint64)minutes * 60) : tree->let_go();
	}
	return tree->ask_action(minutes > 0 ? tr("Keep it up for an hour") : tr("Let it go"));
}

bool ncfg_fleet_view::switch_selected(bool on)
{
	if (chosen_key().isEmpty()) {
		action_said = tr("Choose a node first.");
		draw();
		return false;
	}
	if (node_path) {
		return tree->turn(on);
	}
	return tree->ask_action(on ? tr("Turn on") : tr("Turn off"));
}

size_t ncfg_fleet_view::node_ask(void *context, const char *line, char *reply, size_t reply_cap)
{
	const auto *socket = static_cast<const QByteArray *>(context);
	char        why[256];
	int         silent = 0;

	if (!socket || !line || !reply || reply_cap < 2u) {
		return 0;
	}
	why[0] = '\0';
	if (!ncfg_fuzznet_ask(socket->constData(), line, reply, reply_cap, NODE_WAIT, &silent, why,
	                      sizeof(why))) {
		const QByteArray asked(line);

		/* The verb alone: what follows may be a setting's value. */
		qCInfo(ncfg_fleet_log, "the node at %s did not answer a %s: %s", socket->constData(),
		       asked.left(asked.indexOf(' ')).constData(), why);
		return 0;
	}
	return strnlen(reply, reply_cap - 1u);
}

/*
 * The rows of the person's own node, the same read as the tree makes after each
 * of its built-ins (fuzznet sec 2030), given to it as they land: on a thread of
 * the pool, by the client on the node's socket, one read at a time. A read that
 * fails leaves the last one shown.
 */
void ncfg_fleet_view::read_node_rows()
{
	if (!node_path || node_reading) {
		return;
	}
	node_reading = true;
	QPointer<ncfg_fleet_view> self(this);
	const QByteArray          path = *node_path;

	QThreadPool::globalInstance()->start([self, path]() {
		auto                  client = std::make_unique<fzn_rpc_t>();
		bool                  answered = false;
		QList<fzn_estate_row> got;

		fzn_rpc_init(client.get());
		if ((size_t)path.size() < sizeof(client->node_socket)) {
			memcpy(client->node_socket, path.constData(), (size_t)path.size() + 1u);
			/* On this job's own handle, beside a pane's read of another host
			 * on another: the client is safe across threads so (fuzznet sec
			 * 2090), and no lock is taken. */
			got = fzn_estate_rows(client.get(), &answered);
		}
		const QString why = answered ? QString() : QString::fromUtf8(client->error);

		QMetaObject::invokeMethod(qApp, [self, got, answered, why]() {
			if (!self) {
				return;
			}
			self->node_reading = false;
			if (!answered) {
				qCInfo(ncfg_fleet_log, "the node's rows were not read: %s",
				       why.isEmpty() ? "its socket's path is too long" : qPrintable(why));
				return;
			}
			qCDebug(ncfg_fleet_log, "the node listed %lld rows", (long long)got.size());
			self->node_read = true;
			self->tree->set_rows(got);
			self->draw();
		}, Qt::QueuedConnection);
	});
}

void ncfg_fleet_view::add_verb(const QString &text,
                               std::function<QStringList(const QString &key)> arguments)
{
	tree->add_asked_action(QString(), text,
	    [arguments](const QString &machine, const QString &peer,
	                      const std::atomic<bool> &stop) -> fzn_estate_answer {
		fzn_estate_answer answer;
		/* The peer where the row is one; a machine's row its 16 digits, which
		 * `ncfg` takes as the start of a key, as fuzznet's tree groups a peer
		 * naming no machine by them. Nothing of the window is read here. */
		const QString key = peer.isEmpty() ? machine : peer;

		if (key.isEmpty()) {
			answer.words = tr("no machine is chosen");
			return answer;
		}
		const QStringList asked = arguments(key);
		QProcess      process;
		QElapsedTimer spent;

		process.start(QStringLiteral("ncfg"), asked);
		if (!process.waitForStarted(5000)) {
			answer.words = tr("`ncfg` could not be run");
			return answer;
		}
		process.closeWriteChannel();
		spent.start();
		/* Stopped when the person stops waiting, or at the bound a whole
		 * estate's round may take. */
		while (!process.waitForFinished(200)) {
			if (process.state() == QProcess::NotRunning) {
				break;
			}
			if (stop.load() || spent.elapsed() > ACTION_WAIT) {
				process.kill();
				(void)process.waitForFinished(2000);
				answer.words = stop.load() ? tr("stopped") : tr("no answer in %1 s").arg(ACTION_WAIT / 1000);
				return answer;
			}
		}
		const QString out = QString::fromUtf8(process.readAllStandardOutput()).trimmed();
		const QString err = QString::fromUtf8(process.readAllStandardError()).trimmed();
		const QString said = process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0
		    ? out : (err.isEmpty() ? out : err);

		answer.done = process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0;
		answer.words = said.isEmpty() ? tr("no answer") : said.section(QLatin1Char('\n'), -1);
		/* Said in the window by the tree's on_answered, once it has shown it. */
		return answer;
	});
}

bool ncfg_fleet_view::add_member(const QString &key, const QString &group)
{
	return act(QStringList { QStringLiteral("hosts"), QStringLiteral("member"), key, group },
	           QByteArray());
}

bool ncfg_fleet_view::seal(const QString &group, const QString &key, const QString &value)
{
	const QStringList arguments { QStringLiteral("secret"), QStringLiteral("seal"), group, key };
	QByteArray        input = value.toUtf8() + '\n';
	const bool        started = act(arguments, input);

	input.fill('\0');
	return started;
}

void ncfg_fleet_view::ask_reload()
{
	if (ncfg_box(QMessageBox::Question, this, QStringLiteral("Reload all"),
	        QStringLiteral("Have every node of the estate re-read its configuration?"),
	        QMessageBox::Yes | QMessageBox::No) ==
	    QMessageBox::Yes) {
		(void)reload_all();
	}
}

void ncfg_fleet_view::ask_member()
{
	const QString key = chosen_key();
	bool          given = false;

	if (key.isEmpty()) {
		action_said = QStringLiteral("Select a node first.");
		draw();
		return;
	}
	const QString group = ncfg_ask_text(this, QStringLiteral("Add to group"),
	    QStringLiteral("Group:"), QLineEdit::Normal, QString(), &given);
	if (given && !group.isEmpty()) {
		(void)add_member(key, group);
	}
}

void ncfg_fleet_view::ask_seal()
{
	QDialog dialog(this);
	auto   *form = new QFormLayout(&dialog);
	auto   *group = new QLineEdit(&dialog);
	auto   *key = new QLineEdit(&dialog);
	auto   *value = new QLineEdit(&dialog);
	auto   *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
	                                       &dialog);

	dialog.setWindowTitle(QStringLiteral("Seal a value"));
	value->setEchoMode(QLineEdit::Password);
	form->addRow(QStringLiteral("Group:"), group);
	form->addRow(QStringLiteral("Key:"), key);
	form->addRow(QStringLiteral("Value:"), value);
	form->addRow(buttons);
	connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
	connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
	if (ncfg_exec(&dialog) == QDialog::Accepted) {
		(void)seal(group->text(), key->text(), value->text());
	}
	value->clear();
}

void ncfg_fleet_view::ask_together()
{
	QList<QPair<QString, QString>> machines { { QString(), QString() } };

	for (const QString &key : keys) {
		machines << QPair<QString, QString>(key, rows.value(key).host);
	}
	auto *dialog = new ncfg_together_dialog(machines, this);

	dialog->setAttribute(Qt::WA_DeleteOnClose);
	/* What moved is asked again at once, rather than at the next minute. */
	connect(dialog, &ncfg_together_dialog::ended, this, [this](bool stands) {
		action_said = stands ? QStringLiteral("The change stands on every machine.")
		                     : QStringLiteral("The change does not stand; each machine has what it had.");
		refresh();
		emit acted(stands, action_said);
	});
	ncfg_open(dialog);
}

/* PROGRAM run, what it says shown as it says it: the last word above, the lines it
 * wrote below where it wrote any. Let run for LIMIT ms, the window going on meanwhile. */
static void show_run(QWidget *parent, const QString &name, const QString &title, const QString &asking,
                     const QString &program, const QStringList &arguments, int limit_ms)
{
	auto *dialog = new QDialog(parent);
	auto *layout = new QVBoxLayout(dialog);
	auto *said = new QLabel(asking, dialog);
	auto *text = new QPlainTextEdit(dialog);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
	auto *process = new QProcess(dialog);
	auto *limit = new QTimer(dialog);

	dialog->setObjectName(name);
	dialog->setWindowTitle(title);
	dialog->setAttribute(Qt::WA_DeleteOnClose);
	said->setObjectName(QStringLiteral("run_said"));
	said->setWordWrap(true);
	text->setObjectName(QStringLiteral("run_text"));
	text->setReadOnly(true);
	text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
	text->hide();
	layout->addWidget(said);
	layout->addWidget(text, 1);
	layout->addWidget(buttons);
	QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
	limit->setSingleShot(true);
	QObject::connect(limit, &QTimer::timeout, process, &QProcess::kill);
	QObject::connect(process, &QProcess::finished, dialog,
	                 [said, text, process, limit, limit_ms](int code, QProcess::ExitStatus how) {
		const QString out = QString::fromUtf8(process->readAllStandardOutput());
		QString       why = QString::fromUtf8(process->readAllStandardError()).trimmed();

		limit->stop();
		why.remove(QRegularExpression(QStringLiteral("^ncfg: ")));
		if (how != QProcess::NormalExit) {
			said->setText(QObject::tr("No answer within %n second(s).", nullptr, limit_ms / 1000));
		} else if (code == 0) {
			said->setText(out.trimmed().isEmpty() ? QObject::tr("Done.") : out.trimmed());
			return;
		} else {
			said->setText(why.isEmpty() ? QObject::tr("It did not succeed.") : why);
		}
		if (!out.trimmed().isEmpty()) {
			text->setPlainText(out);
			text->show();
		}
	});
	QObject::connect(process, &QProcess::errorOccurred, dialog, [said, program](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			said->setText(QObject::tr("%1 could not be run, so nothing was done.").arg(program));
		}
	});
	process->start(program, arguments);
	limit->start(limit_ms);
	ncfg_open(dialog);
}

/* `ncfg config compare` over the whole estate (10.1085). */
void ncfg_fleet_view::ask_compare()
{
	show_run(this, QStringLiteral("fleet_compare_dialog"), tr("Compare settings"),
	         tr("Asking every machine for its configuration..."), QStringLiteral("ncfg"),
	         { QStringLiteral("config"), QStringLiteral("compare") }, 120000);
}

/* The file to publish, chosen; then published. */
void ncfg_fleet_view::ask_publish()
{
	const QString file = QFileDialog::getOpenFileName(this, tr("What every machine is to share"), QString(),
	                                                  tr("Configuration (*.conf);;Every file (*)"));

	if (!file.isEmpty()) {
		publish_file(file);
	}
}

/* `ncfg ARGUMENTS` as root, shown as `show_run` shows it; where nothing here can ask for
 * root, the command to type. */
static void show_run_as_root(QWidget *parent, const QString &name, const QString &title, const QString &asking,
                             const QStringList &arguments, int limit_ms)
{
	const QString elevate = ncfg_access_view::elevator();
	QStringList   all;

	if (elevate.isEmpty()) {
		QMessageBox box(QMessageBox::Information, title,
		                QObject::tr("Nothing here can ask for root (no pkexec, no kdesu, no SUDO_ASKPASS). "
		                            "Run this in a terminal instead:\n\nsudo ncfg %1")
		                    .arg(arguments.join(QLatin1Char(' '))),
		                QMessageBox::Close, parent);
		box.setTextFormat(Qt::PlainText);
		(void)ncfg_exec(&box);
		return;
	}
	if (elevate == QStringLiteral("sudo")) {
		all << QStringLiteral("-A");
	}
	all << QStringLiteral("ncfg") << arguments;
	show_run(parent, name, title, asking.arg(elevate), elevate, all, limit_ms);
}

void ncfg_fleet_view::publish_file(const QString &file)
{
	show_run_as_root(this, QStringLiteral("fleet_publish_dialog"), tr("Publish shared settings"),
	                 tr("Asking %1 for root, then handing the file to every machine..."),
	                 { QStringLiteral("config"), QStringLiteral("publish"), file }, 60000);
}

/* What the selected machine may do on the others (10.1088), in the words `remote` has. */
void ncfg_fleet_view::ask_let()
{
	const QString key = chosen_key();

	if (key.isEmpty()) {
		action_said = QStringLiteral("Select a node first.");
		draw();
		return;
	}
	QDialog dialog(this);
	auto   *layout = new QVBoxLayout(&dialog);
	auto   *said = new QLabel(tr("What may %1 do on the estate's other machines? It holds for whoever uses "
	                             "that machine, and each machine's own settings still say the most any other may.")
	                              .arg(rows.value(key).host.isEmpty() ? key.left(16) : rows.value(key).host),
	                          &dialog);
	auto   *choice = new qtkit_combo_box(&dialog);
	auto   *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);

	dialog.setObjectName(QStringLiteral("fleet_let_ask"));
	dialog.setWindowTitle(tr("What it may do"));
	said->setWordWrap(true);
	said->setTextFormat(Qt::PlainText);
	choice->setObjectName(QStringLiteral("let_choice"));
	choice->addItem(tr("What each machine allows (nothing said here)"), QStringLiteral("default"));
	choice->addItem(tr("Nothing"), QStringLiteral("none"));
	choice->addItem(tr("Look, and change nothing"), QStringLiteral("view"));
	choice->addItem(tr("What a laptop's user would: join networks, turn links on and off"), QStringLiteral("laptop"));
	choice->addItem(tr("Everything"), QStringLiteral("admin"));
	/* What holds now is root's to read, so none is shown as if it were it. */
	choice->setPlaceholderText(tr("Choose..."));
	choice->setCurrentIndex(-1);
	buttons->button(QDialogButtonBox::Ok)->setEnabled(false);
	connect(choice, &QComboBox::currentIndexChanged, &dialog, [buttons](int at) {
		buttons->button(QDialogButtonBox::Ok)->setEnabled(at >= 0);
	});
	layout->addWidget(said);
	layout->addWidget(choice);
	layout->addWidget(buttons);
	connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
	connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
	if (ncfg_exec(&dialog) == QDialog::Accepted) {
		let(key, choice->currentData().toString());
	}
}

void ncfg_fleet_view::let(const QString &key, const QString &tier)
{
	show_run_as_root(this, QStringLiteral("fleet_let_dialog"), tr("What it may do"),
	                 tr("Asking %1 for root, then telling the estate..."),
	                 { QStringLiteral("hosts"), QStringLiteral("let"), key, tier }, 60000);
}

void ncfg_fleet_view::open_selected()
{
	const QString key = chosen_key();

	if (!key.isEmpty()) {
		emit opened(key);
	}
}
