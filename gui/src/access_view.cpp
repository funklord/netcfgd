/*
 * access_view.cpp -- the administrator mode described in access_view.h.
 */
#include "access_view.h"

#include "let_in_dialog.h"
#include "in_window.h"
#include "ncfg_connection.h"

#include <qtkit/qtkit_flow_layout.h>

#include <QComboBox>
#include <QFile>
#include <QFormLayout>
#include <QHeaderView>
#include <QFrame>
#include <QLabel>
#include <QProcess>
#include <QPushButton>
#include <QStandardPaths>
#include <QTableWidget>

#include <pwd.h>
#include <unistd.h>
#include <QVBoxLayout>

namespace {

/*
 * The four shapes a principal has, in the order an operator narrows through.
 *
 * `any` is last and is not the default anywhere: it means every process on the
 * machine, and a list that offered it first would be offering it.
 */
/* This machine's people: accounts at or above the first ordinary uid with a
 * login shell, as useradd numbers them. */
QStringList local_accounts()
{
	QStringList names;
	QFile passwd(QStringLiteral("/etc/passwd"));
	if (!passwd.open(QIODevice::ReadOnly)) {
		return names;
	}
	while (!passwd.atEnd()) {
		const QStringList fields = QString::fromLocal8Bit(passwd.readLine()).trimmed()
		                           .split(QLatin1Char(':'));
		bool numeric = false;
		const uint uid = fields.size() >= 7 ? fields[2].toUInt(&numeric) : 0;
		if (!numeric || uid < 1000 || uid == 65534 || fields[6].endsWith(QLatin1String("nologin")) ||
		    fields[6].endsWith(QLatin1String("false"))) {
			continue;
		}
		names << fields[0];
	}
	names.sort();
	return names;
}

void fill(QComboBox *box)
{
	box->addItem(QStringLiteral("root only"), QStringLiteral("root"));
	box->addItem(QStringLiteral("the netcfgd group"), QStringLiteral("group:netcfgd"));
	box->addItem(QStringLiteral("this user"), QString());
	box->addItem(QStringLiteral("anybody"), QStringLiteral("any"));
	box->setEnabled(false);
}

/*
 * Something that can run a command as root, or nothing.
 *
 * Tried in turn rather than hardcoded, because none of these is on every
 * machine and this client has no business requiring a particular desktop.
 * `pkexec` first because it is the one that shows a dialog on a graphical
 * session; `kdesu` because 0118's pattern is KDE's; `sudo -A` only when an
 * askpass helper is configured, since a `sudo` that wants a terminal from a
 * process with none would hang forever with nothing on screen.
 */
} /* namespace */

/*
 * Who is running this, according to the kernel rather than the environment.
 *
 * `$USER` is not identity. It is a string any parent process may set to
 * anything, it survives an `su` that does not reset it, and it is simply
 * absent in some session launches -- while this function's answer decides
 * *whose* name is written into a policy granting access to configure the
 * network. The combo box says `this user`, so writing anything other than this
 * user is the label lying.
 *
 * Measured, all three cases, before this was changed: with `USER=root` the
 * environment says root and `getpwuid(getuid())` says the real account; with
 * `USER` unset the environment says nothing and the kernel still answers. The
 * old code produced `user:root` for the first -- granting a tier to somebody
 * else under a label reading `this user` -- and `user:` for the second, which
 * is refused by `Principal::parse`, but only after the operator has been
 * asked for a root password.
 */
QString ncfg_access_view::current_user()
{
	const struct passwd *entry = getpwuid(getuid());

	if (!entry || !entry->pw_name || !*entry->pw_name) {
		return QString();
	}
	return QString::fromLocal8Bit(entry->pw_name);
}

QString ncfg_access_view::elevator()
{
	if (!QStandardPaths::findExecutable(QStringLiteral("pkexec")).isEmpty()) {
		return QStringLiteral("pkexec");
	}
	if (!QStandardPaths::findExecutable(QStringLiteral("kdesu")).isEmpty()) {
		return QStringLiteral("kdesu");
	}
	const bool askpass = !qEnvironmentVariableIsEmpty("SUDO_ASKPASS");
	const bool have_sudo =
	    !QStandardPaths::findExecutable(QStringLiteral("sudo")).isEmpty();
	if (askpass && have_sudo) {
		return QStringLiteral("sudo");
	}
	return QString();
}

ncfg_access_view::ncfg_access_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "access", [this](const QString &said) { emit reported(said); })
{
	auto *layout = new QVBoxLayout(this);

	/* TDE's RootInfoWidget, which is the other half of its pattern and the
	 * half that is easy to leave out: the *unprivileged* state says so, in a
	 * frame of its own and deliberately without colour. Only the privileged
	 * frame is red, so red keeps meaning one thing. */
	/* **Whatever this connection holds** (10.788): the walk read "require
	 * root" beside "this connection holds: view laptop root" as a
	 * contradiction. It is not one -- who may ask netcfgd for what is uid
	 * 0's alone, outside what even the `root` tier may write when a site has
	 * opened it to a group -- but nothing on the tab said so. */
	notice = new QLabel(
	    QStringLiteral("<b>Changes here require root, whatever this connection holds.</b><br>"
	               "Who may ask netcfgd for what is the machine's root user's to decide, "
	               "and a user or group given the admin tier cannot widen its own reach. "
	               "Click \"Administrator Mode\" to start a "
	               "privileged helper and edit them."),
	    this);
	notice->setTextFormat(Qt::RichText);
	notice->setFrameShape(QFrame::Box);
	notice->setFrameShadow(QFrame::Raised);
	notice->setWordWrap(true);
	layout->addWidget(notice);

	auto *explain = new QLabel(
	    QStringLiteral("Members of the netcfgd group reach netcfgd, and hold what the tiers "
	               "below open to them. A user listed under \"Each user\" holds that "
	               "grant instead, and only a grant with \"estate\" reaches the estate's "
	               "other machines through this one. Changes are written to netcfgd's "
	               "configuration as ordinary text you can read and revert."),
	    this);
	explain->setWordWrap(true);
	layout->addWidget(explain);

	/* The framed part. Everything privileged is inside it and nothing else is,
	 * which is what makes the frame mean something. */
	frame = new QFrame(this);
	frame->setFrameShape(QFrame::Box);
	frame->setFrameShadow(QFrame::Raised);
	/* 2 and 2, as TDE's ConfigModule::runAsRoot sets them. A raised four-pixel
	 * box rather than a flat line, which is what makes it read as a border
	 * around something rather than as a styled widget. */
	frame->setLineWidth(2);
	frame->setMidLineWidth(2);
	auto *form = new QFormLayout(frame);

	view_choice = new qtkit_combo_box(frame);
	laptop_choice = new qtkit_combo_box(frame);
	root_choice = new qtkit_combo_box(frame);
	/* Named so a test can ask for one by name. The alternative is
	 * `findChildren<QComboBox *>().first()`, which returns whichever was
	 * constructed first and is how a probe elsewhere in this project ended up
	 * reading a different table than the one it meant. */
	view_choice->setObjectName(QStringLiteral("access_view"));
	laptop_choice->setObjectName(QStringLiteral("access_laptop"));
	root_choice->setObjectName(QStringLiteral("access_root"));
	fill(view_choice);
	fill(laptop_choice);
	fill(root_choice);
	form->addRow(QStringLiteral("view -- what the network looks like"), view_choice);
	form->addRow(QStringLiteral("laptop -- join, add and forget networks; radio and VPN on and off"),
	    laptop_choice);
	form->addRow(QStringLiteral("admin -- change anything else: this is root on this machine"),
	    root_choice);

	/* Each user's grant (0347): the tier a drop-down of the four, the estate
	 * a check box, the user chosen from this machine's accounts. */
	grants = new QTableWidget(0, 3, frame);
	grants->setObjectName(QStringLiteral("access_users"));
	grants->setHorizontalHeaderLabels({ QStringLiteral("User"), QStringLiteral("Tier"),
	    QStringLiteral("Whole estate") });
	grants->horizontalHeader()->setStretchLastSection(true);
	grants->verticalHeader()->hide();
	grants->setSelectionBehavior(QAbstractItemView::SelectRows);
	grants->setSelectionMode(QAbstractItemView::SingleSelection);
	form->addRow(QStringLiteral("Each user"), grants);
	grant_user = new qtkit_combo_box(frame);
	grant_user->setObjectName(QStringLiteral("access_user_name"));
	grant_user->setEditable(true);
	/* Typed is typed: Qt would finish it with a name that begins so. */
	grant_user->setCompleter(nullptr);
	for (const QString &name : local_accounts()) {
		grant_user->addItem(name);
	}
	grant_user->setCurrentText(QString());
	grant_add = new QPushButton(QStringLiteral("Add &User"), frame);
	grant_add->setObjectName(QStringLiteral("access_user_add"));
	grant_remove = new QPushButton(QStringLiteral("&Remove User"), frame);
	/* Flowing, as the row below does: side by side they made the whole window
	 * wider than a phone, whose tabs are as wide as their widest page. */
	auto *grant_buttons = new qtkit_flow_layout(nullptr, 0);
	grant_buttons->addWidget(grant_user);
	grant_buttons->addWidget(grant_add);
	grant_buttons->addWidget(grant_remove);
	form->addRow(QString(), grant_buttons);
	connect(grant_add, &QPushButton::clicked, this, &ncfg_access_view::add_grant);
	connect(grant_remove, &QPushButton::clicked, this, &ncfg_access_view::remove_grant);
	layout->addWidget(frame);

	note = new QLabel(this);
	note->setWordWrap(true);
	/* Selectable because when nothing can elevate this holds the command to
	 * run, and a command somebody has to retype is a command they get wrong. */
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new qtkit_flow_layout(nullptr, 0);
	unlock_button = new QPushButton(QStringLiteral("&Administrator Mode..."), this);
	leave_button = new QPushButton(QStringLiteral("&Leave Administrator Mode"), this);
	apply_button = new QPushButton(QStringLiteral("Apply"), this);
	apply_button->setObjectName(QStringLiteral("access_apply"));
	apply_button->setEnabled(false);
	buttons->addWidget(unlock_button);
	buttons->addWidget(leave_button);
	buttons->addWidget(apply_button);
	let_in = new QPushButton(QStringLiteral("Let Somebody &In..."), this);
	let_in->setObjectName(QStringLiteral("access_let_in"));
	buttons->addWidget(let_in);
	connect(let_in, &QPushButton::clicked, this, [this]() {
		ncfg_let_in_dialog dialog(this->connection, this);
		ncfg_exec(&dialog);
		emit changed();
	});
	layout->addLayout(buttons);
	layout->addStretch();

	connect(unlock_button, &QPushButton::clicked, this, &ncfg_access_view::unlock);
	connect(leave_button, &QPushButton::clicked, this, [this]() {
		if (remote_editing) {
			set_remote_editing(false);
			note->clear();
		} else {
			stop_helper();
		}
	});
	connect(apply_button, &QPushButton::clicked, this, &ncfg_access_view::apply);

	set_administrator_mode(false);
}

/*
 * **The window closing is the normal way out of administrator mode**, and only
 * the button called `stop_helper`: a helper running as root was left to ~QProcess,
 * which sends a signal an unprivileged client may not send to it, waits, and says
 * `finished` to a view that is already gone. End-of-file is the helper's protocol.
 */
ncfg_access_view::~ncfg_access_view()
{
	stop_helper();
}

void ncfg_access_view::set_administrator_mode(bool live)
{
	administrator = live;

	/* TDE's own method, from ConfigModule::runAsRoot: build a palette *from*
	 * red so every foreground role derives from it, then put the Background
	 * role back to what the parent had. The border comes out red while the
	 * inside keeps the desktop's own colour -- which a `border: 2px solid`
	 * stylesheet cannot do, because it also overrides the frame's children.
	 *
	 * Red only while a privileged helper is running. A border that was always
	 * coloured would say nothing, and one that reddened before anybody
	 * authenticated would say something false. */
	if (live) {
		QPalette red(Qt::red);
		red.setColor(QPalette::Window, palette().color(QPalette::Window));
		frame->setPalette(red);
	} else {
		frame->setPalette(palette());
	}

	view_choice->setEnabled(live);
	laptop_choice->setEnabled(live);
	root_choice->setEnabled(live);
	grants->setEnabled(live);
	grant_user->setEnabled(live);
	grant_add->setEnabled(live);
	grant_remove->setEnabled(live);
	apply_button->setEnabled(live);
	unlock_button->setEnabled(!live);
	leave_button->setEnabled(live);
	/* The unprivileged notice is about a state that is no longer true. */
	notice->setVisible(!live);
}

void ncfg_access_view::stop_helper()
{
	/* Taken into a local and the member cleared *first*, because
	 * `waitForFinished` runs an event loop: the process's own `finished`
	 * signal is delivered inside it, `helper_finished` runs, and it used to
	 * null the member out from under the rest of this function -- which then
	 * dereferenced it and crashed. Found by the headless probe on its first
	 * run, which is the whole reason this path is exercised rather than
	 * assumed. Disconnecting first is the other half: this function is
	 * already doing what that slot would do. */
	QProcess *going = helper;
	if (!going) {
		return;
	}
	helper = nullptr;
	going->disconnect(this);

	/* Closing the write channel is end-of-file to the helper, which is how its
	 * protocol ends. Killing it would work too and would be worse: this is the
	 * path that runs when the client exits normally, so it is the one worth
	 * exercising every time. */
	going->closeWriteChannel();
	if (!going->waitForFinished(5000)) {
		going->kill();
		going->waitForFinished(2000);
	}
	going->deleteLater();
	set_administrator_mode(false);
}

/*
 * Put the machine's current policy into the three editors.
 *
 * **Without this the editors were an empty form that overwrites.** They are
 * filled once in the constructor and left at index 0, which is `root only`, and
 * `apply()` sends all three tiers -- so an operator who opened this tab to
 * change `root` alone sent `set root root <their choice>` and reset the other
 * two. Measured end to end: on a machine with `view = any`, changing only
 * `root` left every non-root client locked out, this window included, with the
 * note reporting success. Recovery needed `sudo ncfg control set` in a
 * terminal.
 *
 * The daemon reports the policy -- `global_view` has drawn all three from
 * `globals()` all along -- so the comment in `refresh()` claiming this client
 * cannot read it was describing the file rather than the socket.
 *
 * **A value the list cannot express gets an entry of its own**, rather than
 * falling back to the first item. `group:wheel` and another user's `user:` are
 * both legal and neither is in the fixed four; selecting `root only` for them
 * would be the same silent overwrite one layer down. An entry that carries the
 * raw value round-trips it unchanged through an Apply that was aimed at a
 * different tier.
 */
void ncfg_access_view::load_policy(const ncfg_globals &globals)
{

	const QString me = QString::fromLocal8Bit(qgetenv("USER"));
	const auto select = [&me](QComboBox *box, const QString &value) {
		if (value.isEmpty()) {
			return;
		}
		/* `this user` is stored as empty data and means whoever is running
		 * this, so it matches only the policy naming that same account. */
		if (!me.isEmpty() && value == QStringLiteral("user:%1").arg(me)) {
			box->setCurrentIndex(box->findData(QString()));
			return;
		}
		const int known = box->findData(value);
		if (known >= 0) {
			box->setCurrentIndex(known);
			return;
		}
		box->insertItem(0, value, value);
		box->setCurrentIndex(0);
	};

	/* Rebuilt rather than adjusted, so a value inserted for one policy does
	 * not accumulate across refreshes. */
	for (QComboBox *box : { view_choice, laptop_choice, root_choice }) {
		const bool was_enabled = box->isEnabled();
		box->clear();
		fill(box);
		box->setEnabled(was_enabled);
	}
	select(view_choice, globals.control_view);
	select(laptop_choice, globals.control_laptop);
	select(root_choice, globals.control_root);

	grants->setRowCount(0);
	loaded_grants.clear();
	for (const QString &grant : globals.control_users) {
		const QStringList words = grant.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		if (words.size() < 2) {
			continue;
		}
		add_grant_row(words[0], words[1], words.size() > 2 && words[2] == QLatin1String("estate"));
		loaded_grants << words[0];
	}
}

void ncfg_access_view::add_grant_row(const QString &user, const QString &tier, bool estate)
{
	const int row = grants->rowCount();
	auto *name = new QTableWidgetItem(user);
	name->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
	auto *whole = new QTableWidgetItem();
	whole->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemIsUserCheckable);
	whole->setCheckState(estate ? Qt::Checked : Qt::Unchecked);
	auto *choice = new qtkit_combo_box(grants);
	for (const char *word : { "none", "view", "laptop", "admin" }) {
		choice->addItem(QString::fromLatin1(word));
	}
	/* `root` is the word 0327 gave the top tier, read as `admin`. */
	const int at = choice->findText(tier == QLatin1String("root") ? QStringLiteral("admin") : tier);
	choice->setCurrentIndex(at >= 0 ? at : 2);
	grants->insertRow(row);
	grants->setItem(row, 0, name);
	grants->setCellWidget(row, 1, choice);
	grants->setItem(row, 2, whole);
}

void ncfg_access_view::add_grant()
{
	const QString user = grant_user->currentText().trimmed();
	if (user.isEmpty()) {
		return;
	}
	for (int row = 0; row < grants->rowCount(); row++) {
		if (grants->item(row, 0)->text() == user) {
			grants->selectRow(row);
			return;
		}
	}
	/* The default a user would follow anyway, so adding one changes nothing
	 * until a tier is chosen. */
	add_grant_row(user, QStringLiteral("laptop"), false);
	grant_user->setCurrentText(QString());
}

void ncfg_access_view::remove_grant()
{
	const int row = grants->currentRow();
	if (row >= 0) {
		grants->removeRow(row);
	}
}

void ncfg_access_view::refresh()
{
	struct access_read {
		bool         policy_ok = false;
		ncfg_globals globals;
		ncfg_tiers_t held = {};
	};
	/* The policy only while the editors are shut. Once `unlock()` has opened
	 * them the operator may have chosen something, and a refresh -- which a
	 * tab switch triggers -- would throw it away. Asked again when the answer
	 * comes, since they may have been opened meanwhile. */
	const bool policy = !view_choice->isEnabled();

	read.start<access_read>(QString(), [policy](ncfg_connection &reader) {
		access_read got;
		QString     error;

		if (policy) {
			got.policy_ok = reader.globals(&got.globals, &error);
		}
		got.held = reader.tiers();
		return got;
	}, [this](const access_read &got) {
		if (got.policy_ok && !view_choice->isEnabled()) {
			load_policy(got.globals);
		}
		show_tiers(got.held);
	});
}

void ncfg_access_view::show_tiers(const ncfg_tiers_t &held)
{
	/* The tiers by the names the rows above give them: the third is `admin`
	 * there and on the global tab, and this line alone called it `root`, the
	 * word the notice uses for the machine's own superuser. */
	QStringList tiers;
	if (held.view) {
		tiers << QStringLiteral("view");
	}
	if (held.laptop) {
		tiers << QStringLiteral("laptop");
	}
	if (held.root) {
		tiers << QStringLiteral("admin");
	}
	const QString summary = tr("this connection holds: %1").arg(tiers.join(QStringLiteral(", ")));

	/* What this connection was granted, which is the question somebody on this
	 * tab is asking. The policy itself lives in a file this client cannot read
	 * -- it is root's -- so the honest thing to show is the answer the daemon
	 * gave at the handshake rather than a guess at the file. */
	note->setText(held.view || held.laptop || held.root
	              ? summary
	              : QStringLiteral("this connection holds nothing, which is what a "
	                       "default install gives an ordinary user"));
	/* Decided on the machine itself, and by an admin of it. */
	const bool here = connection->node().isEmpty();
	let_in->setEnabled(here && held.root);
	let_in->setToolTip(!here ? QStringLiteral("Who may log in to a machine is decided on it.")
	    : held.root ? QStringLiteral("Somebody outside your own machines sees this one's network, by "
	                                 "a name, a password and a code you give them.")
	                : QStringLiteral("This needs the `admin` tier."));
	emit reported(note->text());
}

void ncfg_access_view::set_remote_editing(bool live)
{
	remote_editing = live;
	grants->setEnabled(live);
	grant_user->setEnabled(live);
	grant_add->setEnabled(live);
	grant_remove->setEnabled(live);
	apply_button->setEnabled(live);
	unlock_button->setEnabled(!live);
	leave_button->setEnabled(live);
}

void ncfg_access_view::unlock()
{
	if (helper || remote_editing) {
		return;
	}
	/* **Another host's policy is not this machine's to write.** The editors
	 * hold what that host said; a helper here would write it into this
	 * machine's configuration. Its grants are set there instead (10.1025). */
	if (!connection->node().isEmpty()) {
		set_remote_editing(true);
		note->setText(QStringLiteral(
		    "Editing the grants of host %1. Each is sent there, and that host "
		    "takes it only from a host its `remote` block gives admin; through "
		    "this machine, only an admin whose grant reaches the estate may send "
		    "it. Its three tiers are set on that machine.").arg(connection->node().left(16)));
		return;
	}

	const QString elevate = elevator();
	if (elevate.isEmpty()) {
		note->setText(QStringLiteral(
		    "nothing here can ask for root (no pkexec, no kdesu, no SUDO_ASKPASS). "
		    "Run this in a terminal instead:\n\nsudo ncfg control set --view ... "
		    "--laptop ... --root ..."));
		return;
	}

	/* The editors stay shut until a helper reports uid 0. Opening them first
	 * and asking afterwards is a form that lies about what it can do: nothing
	 * typed into it could be committed. This is 0120's whole point. */
	QStringList arguments;
	if (elevate == QStringLiteral("sudo")) {
		arguments << QStringLiteral("-A");
	}
	arguments << QStringLiteral("ncfg") << QStringLiteral("control")
	          << QStringLiteral("helper");

	helper = new QProcess(this);
	connect(helper, &QProcess::readyReadStandardOutput, this, &ncfg_access_view::helper_spoke);
	connect(helper, &QProcess::finished, this, &ncfg_access_view::helper_finished);
	note->setText(QStringLiteral("asking %1 for root...").arg(elevate));
	unlock_button->setEnabled(false);
	helper->start(elevate, arguments);
}

void ncfg_access_view::helper_spoke()
{
	while (helper && helper->canReadLine()) {
		const QString line = QString::fromUtf8(helper->readLine()).trimmed();

		if (line.startsWith(QStringLiteral("ready "))) {
			/* The uid the helper actually got, not the one asking implied.
			 * An elevator that silently did nothing would otherwise leave a
			 * red frame around an unprivileged process, which is the single
			 * thing this frame must never mean. */
			const uint uid = line.section(QStringLiteral("uid="), 1).toUInt();
			if (uid != 0) {
				note->setText(QStringLiteral(
				    "the helper started but is running as uid %1, not root, so "
				    "nothing here can be changed. Administrator mode was not "
				    "entered.").arg(uid));
				stop_helper();
				return;
			}
			set_administrator_mode(true);
			note->setText(QStringLiteral(
			    "Administrator mode. A helper is running as root; this window is "
			    "not. `this user` writes your own username, `anybody` means every "
			    "process on the machine. Leaving stops the helper."));
			continue;
		}
		if (line.startsWith(QStringLiteral("ok "))) {
			note->setText(QStringLiteral(
			    "written to %1. netcfgd applies it when it next reads its "
			    "configuration; a member of a group has to log out and back in "
			    "first. Reconnect this client afterwards.").arg(line.mid(3)));
			emit changed();
			continue;
		}
		if (line.startsWith(QStringLiteral("error "))) {
			/* The helper's own words. It refuses a policy that would not
			 * compile and says why, and replacing that with "failed" would
			 * throw away the sentence that says what to do. */
			note->setText(line.mid(6));
			continue;
		}
	}
}

void ncfg_access_view::helper_finished()
{
	QProcess *gone = helper;
	if (!gone) {
		return;
	}
	helper = nullptr;

	/* It went away on its own -- a refused password, a missing `ncfg`, a kill.
	 * Whatever the reason, root is no longer held, so the frame must stop
	 * claiming it is. */
	const bool was_live = administrator;
	const QString said = QString::fromUtf8(gone->readAllStandardError()).trimmed();
	gone->deleteLater();
	set_administrator_mode(false);

	if (!said.isEmpty()) {
		note->setText(said);
	} else if (!was_live) {
		note->setText(QStringLiteral("administrator mode was not entered"));
	}
}

void ncfg_access_view::send_next_grant()
{
	if (grants_to_send.isEmpty()) {
		note->setText(grants_refused.isEmpty()
		              ? QStringLiteral("sent to host %1; it applies them when it next reads "
		                               "its configuration.").arg(connection->node().left(16))
		              : grants_refused.join(QLatin1Char('\n')));
		apply_button->setEnabled(remote_editing);
		emit changed();
		return;
	}
	const QStringList arguments = grants_to_send.takeFirst();
	auto             *process = new QProcess(this);

	connect(process, &QProcess::finished, this,
	        [this, process, arguments](int code, QProcess::ExitStatus how) {
		const QString said = QString::fromUtf8(process->readAllStandardError()).trimmed();

		process->deleteLater();
		if (how != QProcess::NormalExit || code != 0) {
			grants_refused << QStringLiteral("%1: %2").arg(arguments.value(2),
			                                               said.isEmpty() ? QStringLiteral("refused") : said);
		}
		send_next_grant();
	});
	connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError what) {
		if (what == QProcess::FailedToStart) {
			process->deleteLater();
			grants_to_send.clear();
			grants_refused << QStringLiteral("`ncfg` could not be run");
			send_next_grant();
		}
	});
	process->start(QStringLiteral("ncfg"), arguments);
}

void ncfg_access_view::apply()
{
	if (remote_editing) {
		const QString host = connection->node();
		QStringList   kept;

		grants_to_send.clear();
		grants_refused.clear();
		for (int row = 0; row < grants->rowCount(); row++) {
			const QString user = grants->item(row, 0)->text();
			const auto   *choice = qobject_cast<QComboBox *>(grants->cellWidget(row, 1));
			QStringList   arguments { QStringLiteral("control"), QStringLiteral("user"), user,
				choice ? choice->currentText() : QStringLiteral("laptop") };

			if (grants->item(row, 2)->checkState() == Qt::Checked) {
				arguments << QStringLiteral("estate");
			}
			grants_to_send << (arguments << QStringLiteral("--at") << host);
			kept << user;
		}
		for (const QString &user : loaded_grants) {
			if (!kept.contains(user)) {
				grants_to_send << QStringList { QStringLiteral("control"), QStringLiteral("user"),
					user, QStringLiteral("default"), QStringLiteral("--at"), host };
			}
		}
		loaded_grants = kept;
		apply_button->setEnabled(false);
		note->setText(QStringLiteral("sending..."));
		send_next_grant();
		return;
	}
	if (!helper || !administrator) {
		return;
	}

	const QString me = current_user();
	/* The `this user` row carries no value, because the username is not known
	 * until now and hardcoding one at construction would be wrong the moment
	 * somebody switches user. */
	const auto chosen = [&me](QComboBox *box) {
		const QString value = box->currentData().toString();
		if (!value.isEmpty()) {
			return value;
		}
		return QStringLiteral("user:%1").arg(me);
	};

	if (me.isEmpty()) {
		const bool wants_me = view_choice->currentData().toString().isEmpty()
		                  || laptop_choice->currentData().toString().isEmpty()
		                  || root_choice->currentData().toString().isEmpty();
		if (wants_me) {
			note->setText(QStringLiteral(
			    "this account has no name in the password database, so `this user` "
			    "cannot be written. Choose `anybody`, or use `group:netcfgd` from a "
			    "terminal."));
			return;
		}
	}

	/* Three typed principals and a verb. No path, no config text, nothing the
	 * helper has to parse as a file -- the same rule `wifi_add` follows, and
	 * for the same reason: a config file may name a hook, which runs as
	 * root. */
	QString command = QStringLiteral("set %1 %2 %3\n")
	                  .arg(chosen(view_choice), chosen(laptop_choice), chosen(root_choice));
	QStringList kept;
	for (int row = 0; row < grants->rowCount(); row++) {
		const QString user = grants->item(row, 0)->text();
		const auto *choice = qobject_cast<QComboBox *>(grants->cellWidget(row, 1));
		const bool estate = grants->item(row, 2)->checkState() == Qt::Checked;
		command += QStringLiteral("user %1 %2%3\n")
		           .arg(user, choice ? choice->currentText() : QStringLiteral("laptop"),
		               estate ? QStringLiteral(" estate") : QString());
		kept << user;
	}
	for (const QString &user : loaded_grants) {
		if (!kept.contains(user)) {
			command += QStringLiteral("user %1 default\n").arg(user);
		}
	}
	loaded_grants = kept;
	helper->write(command.toUtf8());
	note->setText(QStringLiteral("writing..."));
}

