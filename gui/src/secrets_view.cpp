/*
 * secrets_view.cpp -- the credentials table described in secrets_view.h.
 *
 * The table itself is `ncfg_table_view`, shared with every other list here.
 * What is left is this view's subject: the three states a credential can be
 * in, and which of them means something is broken right now.
 */
#include "secrets_view.h"

#include "counted.h"
#include "in_window.h"
#include "ncfg_connection.h"
#include "table_view.h"

#include <QMessageBox>
#include <QInputDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

/* Words rather than a tick, because "stored" and "not stored" are not
 * opposites here: whether anything *refers* to it changes what each one
 * means. */
QString state_of(const ncfg_secret_row &secret)
{
	if (!secret.stored) {
		return QStringLiteral("MISSING");
	}
	if (secret.used_by.isEmpty()) {
		return QStringLiteral("stored, unused");
	}
	return QStringLiteral("stored");
}

} /* namespace */

ncfg_secrets_view::ncfg_secrets_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "secrets", [this](const QString &said) { emit reported(said); })
{
	QStringList columns;
	columns << QStringLiteral("name") << QStringLiteral("state") << QStringLiteral("used by");
	table = new ncfg_table_view(columns, QStringLiteral("secrets_note"), this);

	/* **`root`, and the protocol says that is all that guards it** -- so the
	 * button is off where the connection does not hold it, rather than
	 * offering an action that will be refused. The tooltip says which tier,
	 * because a greyed control with no reason is indistinguishable from a
	 * broken one (0092). */
	forget_button = new QPushButton(QStringLiteral("forget"), this);
	forget_button->setObjectName(QStringLiteral("forget_secret"));
	forget_button->setEnabled(false);
	root_held = connection->tiers().root != 0;
	if (!root_held) {
		forget_button->setToolTip(
		    QStringLiteral("removing a credential needs the `admin` tier, which this "
		               "connection does not have"));
	}
	table->add_control(forget_button);

	/* **Storing the one the configuration is missing** (10.807). Since 10.796
	 * a missing credential stops an apply before it starts, and the only way
	 * to mend it from here was a terminal. The value is asked for in a
	 * password field and goes to `secret_put` at once, which is what the
	 * network, access point and device dialogs already do (10.782, 10.805). */
	store_button = new QPushButton(QStringLiteral("store..."), this);
	store_button->setObjectName(QStringLiteral("store_secret"));
	store_button->setEnabled(false);
	if (!root_held) {
		store_button->setToolTip(
		    QStringLiteral("storing a credential needs the admin tier, which this "
		               "connection does not have"));
	}
	table->add_control(store_button);

	/* **Shown to `root`, on this machine, and to nobody else** (0328). Off
	 * with a reason everywhere else rather than offered and refused: the
	 * daemon would refuse a remote node whatever its `remote` block opens. */
	show_button = new QPushButton(QStringLiteral("show..."), this);
	show_button->setObjectName(QStringLiteral("show_secret"));
	show_button->setEnabled(false);
	if (!root_held) {
		show_button->setToolTip(
		    QStringLiteral("showing a credential needs the admin tier, which this "
		               "connection does not have"));
	} else if (!connection->node().isEmpty()) {
		show_button->setToolTip(
		    QStringLiteral("a credential is shown only on the machine that holds it, "
		               "never to another node of the estate"));
	}
	table->add_control(show_button);

	connect(forget_button, &QPushButton::clicked, this, &ncfg_secrets_view::forget_selected);
	connect(store_button, &QPushButton::clicked, this, &ncfg_secrets_view::store_selected);
	connect(show_button, &QPushButton::clicked, this, &ncfg_secrets_view::show_selected);
	connect(table, &ncfg_table_view::selection_changed, this, [this, connection]() {
		const int row = table->selected_row();
		/* **Only a stored one, and only with the tier.** A row that is
		 * MISSING is a name the configuration refers to and the store does
		 * not hold: there is no file to remove, and a button that looked
		 * live for it would be offering to fix the wrong half of the fault.
		 */
		const bool stored = row >= 0 && row < shown.size() && shown.at(row).stored;
		forget_button->setEnabled(stored && root_held);
		/* And the other half: a MISSING row is what `store` mends. A stored
		 * one is replaced by forgetting it first, so a value nobody else has
		 * is never overwritten by a click (0042). */
		store_button->setEnabled(row >= 0 && row < shown.size() && !stored &&
		                         root_held);
		show_button->setEnabled(stored && root_held &&
		                        connection->node().isEmpty());
	});

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);
}

void ncfg_secrets_view::forget_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size()) {
		return;
	}
	const ncfg_secret_row secret = shown.at(row);

	/* **Two questions in one, and which one it is depends on the row.** A
	 * credential nothing refers to is the tidy case this view exists to
	 * surface. One that something still refers to is a network that will stop
	 * joining, so the question names what refers to it rather than warning in
	 * the abstract -- and it is still offered, because rotating a credential
	 * means removing the old one while the reference stays.
	 *
	 * 0042 is why the wording is blunt: a private key nobody has a copy of
	 * cannot be got back, and the protocol adds no second question of its own. */
	QString question = QStringLiteral("Forget the credential \"%1\"?").arg(secret.name);
	if (secret.used_by.isEmpty()) {
		question += QStringLiteral(
		    "\n\nNothing in the configuration refers to it. The value is gone for good; "
		    "netcfgd never held a copy anywhere else.");
	} else {
		question += QStringLiteral(
		    "\n\nIt is still referred to by %1, which will stop working until a new "
		    "value is stored under the same name. The value is gone for good.")
		        .arg(secret.used_by);
	}

	QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"), question,
	            QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}

	QString error;
	if (!connection->secret_delete(secret.name, &error)) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	/* The refresh first, then the sentence, for the reason the wifi view's
	 * forget learned: `refresh` writes its own summary and would overwrite
	 * this one within a turn of the event loop. */
	refresh();
	const QString said = QStringLiteral("forgot the credential \"%1\"").arg(secret.name);
	emit reported(said);
	said_after_read = said;
}

void ncfg_secrets_view::store_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size() || shown.at(row).stored) {
		return;
	}
	const ncfg_secret_row secret = shown.at(row);
	bool given = false;
	const QString value = ncfg_ask_text(this, QStringLiteral("netcfgd"),
	    QStringLiteral("The value for \"%1\", which %2 refers to:")
	        .arg(secret.name, secret.used_by.isEmpty() ? QStringLiteral("the configuration")
	                                                  : secret.used_by),
	    QLineEdit::Password, QString(), &given);
	if (!given || value.isEmpty()) {
		return;
	}
	QString error;
	if (!connection->secret_put(secret.name, value, false, &error)) {
		table->show_error(error);
		emit reported(error);
		return;
	}
	refresh();
	said_after_read = QStringLiteral("stored the credential \"%1\"").arg(secret.name);
	emit reported(said_after_read);
}

void ncfg_secrets_view::show_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= shown.size()) {
		return;
	}
	const ncfg_secret_row secret = shown.at(row);
	QString value;
	QString error;

	if (!connection->secret_get(secret.name, &value, &error)) {
		emit reported(error);
		ncfg_box(QMessageBox::Warning, this, QStringLiteral("Credential"), error);
		return;
	}
	/* Rich text said outright, with both strings escaped: a passphrase may
	 * hold `<`, and a box left to guess the format would drop it. */
	QMessageBox box(QMessageBox::Information, QStringLiteral("Credential"), QString(),
	                QMessageBox::Close, this);
	box.setObjectName(QStringLiteral("secret_value"));
	box.setTextFormat(Qt::RichText);
	box.setText(QStringLiteral("The value stored as \"%1\":<br><br><tt>%2</tt>")
	                .arg(secret.name.toHtmlEscaped(), value.toHtmlEscaped()));
	box.setTextInteractionFlags(Qt::TextSelectableByMouse);
	value.fill(QChar(0));
	emit reported(QStringLiteral("showed the credential \"%1\"").arg(secret.name));
	ncfg_exec(&box);
}

namespace {

/* What the secrets view read, off the window's thread (10.1110). */
struct secrets_read {
	bool ok = false;
	QList<ncfg_secret_row> found;
	/* Whether the connection holds `root`, asked with the list: a `hello`
	 * of its own, which the buttons used to ask on every click. */
	bool root = false;
	QString error;
};

} /* namespace */

void ncfg_secrets_view::refresh()
{
	read.start<secrets_read>(QString(), [](ncfg_connection &reader) {
		secrets_read got;

		got.ok = reader.secrets(&got.found, &got.error);
		got.root = reader.tiers().root != 0;
		return got;
	}, [this](const secrets_read &got) {
		root_held = got.root;
		show_read(got.ok, got.found, got.error);
		/* The person's act is said after the count the read draws, as when
		 * this read was made before the sentence (10.1110). */
		if (!said_after_read.isEmpty()) {
			emit reported(said_after_read);
			said_after_read.clear();
		}
	});
}

void ncfg_secrets_view::show_read(bool ok, const QList<ncfg_secret_row> &found, const QString &error)
{
	if (!ok) {
		table->show_error(error);
		emit reported(error);
		return;
	}

	shown = found;
	int missing = 0;
	QList<QStringList> rows;
	for (const ncfg_secret_row &secret : found) {
		if (!secret.stored) {
			missing++;
		}
		QStringList cells;
		cells << secret.name;
		cells << state_of(secret);
		cells << (secret.used_by.isEmpty() ? QStringLiteral("nothing") : secret.used_by);
		rows << cells;
	}
	table->show_rows(rows);

	if (rows.isEmpty()) {
		table->set_note(QStringLiteral(
		    "This machine holds no credentials and its configuration refers to none. A "
		    "passphrase typed in a network's or a device's dialog is stored here, and the "
		    "configuration refers to it as @secret:NAME."));
		emit reported(QStringLiteral("no secrets"));
		return;
	}

	/* The count of missing ones leads, because it is the one number here that
	 * means something is broken right now. */
	table->set_note(
	    missing ? QStringLiteral(
	                  "%1 referred to by the configuration and not stored. A network whose "
	                  "passphrase is missing never joins, and it fails with an error about "
	                  "the radio rather than about the credential -- choose it and press "
	                  "store. A stored value is shown only to root on this machine, by show.")
	                  .arg(missing)
	            : QStringLiteral(
	                  "Values are not in this table; root on this machine may show one. "
	                  "`stored, unused` is a credential left behind after whatever referred "
	                  "to it was deleted; choose it and press forget."));
	emit reported(missing ? QStringLiteral("%1, %2 missing").arg(ncfg_counted(rows.size(), "secret", "secrets")).arg(missing)
	                      : ncfg_counted(rows.size(), "secret", "secrets"));
}
