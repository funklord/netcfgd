/*
 * host_list_dialog.cpp -- the editor described in host_list_dialog.h.
 */
#include "host_list_dialog.h"
#include "fixed_name.h"
#include "in_window.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <qtkit/qtkit_fit.h>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

QString ncfg_host_list_block(const ncfg_host_list_row &list)
{
	QStringList quoted;
	for (const QString &one : list.mac) {
		quoted << QStringLiteral("\"%1\"").arg(one);
	}
	QString block = QStringLiteral("host_list \"%1\" {\n").arg(list.name);
	/* An empty list is written with no key rather than `mac = []`: both
	 * compile to nothing, and the shorter says so. */
	if (!quoted.isEmpty()) {
		block += QStringLiteral("\tmac = [%1]\n").arg(quoted.join(QStringLiteral(", ")));
	}
	/* Its addresses (10.1005), where it has some. */
	QStringList addresses;
	for (const QString &one : list.addresses) {
		addresses << QStringLiteral("\"%1\"").arg(one);
	}
	if (!addresses.isEmpty()) {
		block += QStringLiteral("\taddress = [%1]\n").arg(addresses.join(QStringLiteral(", ")));
	}
	/* Its files and their pins (10.1017), written back as they were read: a
	 * save from this dialog must not drop what it does not edit. */
	for (int key = 0; key < 2; key++) {
		const QStringList &values = key ? list.sha256 : list.files;
		QStringList        quoted_values;

		for (const QString &one : values) {
			quoted_values << QStringLiteral("\"%1\"").arg(one);
		}
		if (!quoted_values.isEmpty()) {
			block += QStringLiteral("\t%1 = [%2]\n")
			             .arg(key ? QStringLiteral("sha256") : QStringLiteral("file"),
			                 quoted_values.join(QStringLiteral(", ")));
		}
	}
	return block + QStringLiteral("}\n");
}

ncfg_host_list_dialog::ncfg_host_list_dialog(ncfg_connection *connection,
    const ncfg_host_list_row &existing, QWidget *parent)
    : QDialog(parent), connection(connection), before(existing.name)
{
	setWindowTitle(before.isEmpty() ? QStringLiteral("New host list")
	                                : QStringLiteral("Host list %1").arg(before));
	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();

	name = new QLineEdit(existing.name, this);
	name->setObjectName(QStringLiteral("host_list_name"));
	name->setPlaceholderText(QStringLiteral("family -- named as @host_list:family"));
	ncfg_fix_name(name, !before.isEmpty(), QStringLiteral("host list"));
	form->addRow(QStringLiteral("name"), name);

	members = new QPlainTextEdit(existing.mac.join(QLatin1Char('\n')), this);
	members->setObjectName(QStringLiteral("host_list_members"));
	members->setPlaceholderText(QStringLiteral(
	    "One station per line: 00:11:22:33:44:55, or aa:bb:cc:* for a manufacturer"));
	members->setToolTip(QStringLiteral(
	    "A manufacturer prefix is taken everywhere. On an access point's allow list it "
	    "lets in the stations with that prefix that were ever seen, here or elsewhere "
	    "in the estate; one never seen stays out."));
	form->addRow(QStringLiteral("stations"), members);
	/* 10.1005: what a firewall rule's `from` or `to` naming the list matches. */
	addresses = new QPlainTextEdit(existing.addresses.join(QLatin1Char('\n')), this);
	addresses->setObjectName(QStringLiteral("host_list_addresses"));
	addresses->setPlaceholderText(QStringLiteral(
	    "One address or network per line: 10.0.0.20, 2001:db8::/48"));
	addresses->setToolTip(QStringLiteral(
	    "A firewall rule naming the list in from or to matches these."));
	form->addRow(QStringLiteral("addresses"), addresses);
	/* 10.1017: shown and kept, not edited -- a path the daemon reads as root
	 * is root's to name, in the configuration. */
	files = existing.files;
	pins = existing.sha256;
	if (!files.isEmpty()) {
		auto *read = new QLabel(files.join(QLatin1Char('\n')), this);
		read->setObjectName(QStringLiteral("host_list_files"));
		read->setTextInteractionFlags(Qt::TextSelectableByMouse);
		read->setWordWrap(true);
		read->setToolTip(QStringLiteral(
		    "Read into the firewall's sets when it is applied. Naming a file is root's, "
		    "in the configuration; saving here keeps these as they are."));
		form->addRow(QStringLiteral("files"), read);
	}
	/* In an area that scrolls: with a finger's sizes (10.1149) its fields no
	 * longer fit what a phone's keyboard leaves of the page (10.1144). */
	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("host_list_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	QPushButton *save = buttons->addButton(QStringLiteral("Save"), QDialogButtonBox::AcceptRole);
	save->setObjectName(QStringLiteral("host_list_save"));
	if (!before.isEmpty()) {
		QPushButton *drop = buttons->addButton(QStringLiteral("delete"),
		    QDialogButtonBox::DestructiveRole);
		drop->setObjectName(QStringLiteral("host_list_remove"));
		connect(drop, &QPushButton::clicked, this, &ncfg_host_list_dialog::remove);
	}
	/* A list with files is the configuration's to change, as root: the
	 * daemon takes a `file` from no other caller, so a Save here would be
	 * refused every time (0120). Shown, and not offered. */
	if (!files.isEmpty()) {
		members->setReadOnly(true);
		addresses->setReadOnly(true);
		save->setEnabled(false);
		note->setText(QStringLiteral(
		    "This list reads files, which the daemon reads as root, so it is changed "
		    "in /etc/netcfgd as root and not here."));
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save, &QPushButton::clicked, this, &ncfg_host_list_dialog::submit);
	layout->addWidget(buttons);
	resize(480, 360);
}

void ncfg_host_list_dialog::submit()
{
	ncfg_host_list_row list;
	list.name = name->text().trimmed();
	list.mac = members->toPlainText().split(QRegularExpression(QStringLiteral("[,\\s]+")),
	    Qt::SkipEmptyParts);
	/* Checked by the compiler, which names the line (10.1005). */
	list.addresses = addresses->toPlainText().split(
	    QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
	list.files = files;
	list.sha256 = pins;

	/* A name becomes a file name and a word other blocks quote, so it is
	 * held to the plain characters both can carry. */
	static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9_.-]+$"));
	if (!plain.match(list.name).hasMatch()) {
		note->setText(QStringLiteral("a list needs a name of letters, digits, `.`, `_` or "
		              "`-`: it is how other blocks name it"));
		return;
	}
	static const QRegularExpression station(QStringLiteral("^[0-9A-Fa-f:*]+$"));
	for (const QString &one : list.mac) {
		if (!station.match(one).hasMatch()) {
			note->setText(QStringLiteral("\"%1\" is not a station address").arg(one));
			return;
		}
	}

	QString error;
	if (!connection->config_put(QStringLiteral("host_list-%1").arg(list.name),
	        ncfg_host_list_block(list), true, &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("wrote host_list-%1: netcfgd re-read its configuration. Run "
	              "apply to make the machine match it.")
	              .arg(list.name);
	accept();
}

void ncfg_host_list_dialog::remove()
{
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	    QStringLiteral("Delete the host list \"%1\"?\n\nAn access point or firewall rule that "
	                   "still names it keeps the configuration from compiling, so netcfgd "
	                   "refuses the delete until nothing does.")
	        .arg(before),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->config_delete(QStringLiteral("host_list-%1").arg(before), &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("removed host_list-%1: netcfgd re-read its configuration.")
	              .arg(before);
	accept();
}
