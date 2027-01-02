/*
 * devices_view.cpp -- the hardware table described in devices_view.h.
 */
#include "devices_view.h"
#include "vpn_sign_in.h"

#include "hand_written.h"
#include "device_dialog.h"
#include "in_window.h"
#include "ncfg_connection.h"
#include "table_view.h"
#include "tunnel_device_dialog.h"

extern "C" {
#include "ncfg_ovpn.h"
#include "ncfg_wgquick.h"
}

#include <qtkit/qtkit_sheet.h>

#include <QAction>
#include <QFile>
#include <QFileDialog>
#include <QHash>
#include <QInputDialog>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>

ncfg_devices_view::ncfg_devices_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "devices", [this](const QString &said) { emit reported(said); })
{
	/* What it is called, what kind of thing it is, whether the kernel has it,
	 * whether netcfgd manages it, what extra policy it carries, and the two
	 * facts the kernel reports about the adapter itself. */
	QStringList columns;
	columns << QStringLiteral("device") << QStringLiteral("kind")
	        << QStringLiteral("present") << QStringLiteral("managed")
	        << QStringLiteral("policy") << QStringLiteral("mac")
	        << QStringLiteral("mtu")
	        /* "A device is the hardware" (the note below): who made it and
	         * what it is (10.1035), from the link of its name. */
	        << QStringLiteral("hardware");
	table = new ncfg_table_view(columns, QStringLiteral("devices_note"), this);
	table->say_when_empty(tr("No device on this machine"));

	configure_button = new QPushButton(QStringLiteral("configure"), this);
	configure_button->setObjectName(QStringLiteral("configure_device"));
	configure_button->setEnabled(false);
	table->add_control(configure_button);
	/* **Where a virtual link is made.** A bridge, a bond, a VLAN, a veth pair:
	 * each is a link netcfgd creates rather than finds, and until this existed
	 * the only way to ask for one was to write the block by hand. */
	new_button = new QPushButton(QStringLiteral("new device..."), this);
	new_button->setObjectName(QStringLiteral("new_device"));
	table->add_control(new_button);
	/* **One button for what is done to a VPN now and then**: a button for each
	 * made the page taller than a phone's window. */
	auto *vpn_button = new QPushButton(tr("VPN..."), this);
	vpn_button->setObjectName(QStringLiteral("vpn_menu"));
	table->add_control(vpn_button);
	auto *vpn_menu = new QMenu(tr("VPN"), this);
	/* What a VPN's provider hands out is a file, and not the fields of a device. */
	QAction *add_vpn_action = vpn_menu->addAction(tr("add a VPN..."));
	add_vpn_action->setObjectName(QStringLiteral("add_vpn"));
	QAction *work_vpn_action = vpn_menu->addAction(tr("add a workplace's VPN..."));
	work_vpn_action->setObjectName(QStringLiteral("add_work_vpn"));
	work_vpn_action->setToolTip(tr("AnyConnect, GlobalProtect, Fortinet, Pulse, Juniper or F5: a server and "
	                               "a login"));
	tunnel_device_action = vpn_menu->addAction(tr("let a device in..."));
	tunnel_device_action->setObjectName(QStringLiteral("tunnel_device"));
	tunnel_device_action->setToolTip(tr("Add a phone or a laptop to a WireGuard tunnel this "
	                                    "machine serves"));
	tunnel_device_action->setEnabled(false);
	remove_vpn_action = vpn_menu->addAction(tr("remove VPN"));
	remove_vpn_action->setObjectName(QStringLiteral("tunnel_remove"));
	remove_vpn_action->setEnabled(false);
	vpn_menu->setToolTipsVisible(true);
	connect(vpn_button, &QPushButton::clicked, this, [vpn_button, vpn_menu]() {
		qtkit_popup_menu(vpn_menu, vpn_button,
		    vpn_button->mapToGlobal(QPoint(0, vpn_button->height())));
	});
	connect(add_vpn_action, &QAction::triggered, this, &ncfg_devices_view::add_vpn);
	connect(work_vpn_action, &QAction::triggered, this, &ncfg_devices_view::add_work_vpn);
	connect(tunnel_device_action, &QAction::triggered, this,
	    &ncfg_devices_view::add_tunnel_device);
	connect(remove_vpn_action, &QAction::triggered, this, &ncfg_devices_view::remove_vpn);
	/* **Where a tunnel is brought up.** An IPsec tunnel's connection is
	 * strongSwan's (0325), and until this the only way to ask for it from
	 * netcfgd was `ncfg tunnel up` in a terminal. The device row is the
	 * tunnel's, so the control is here rather than in a tab of its own. */
	tunnel_up_button = new QPushButton(QStringLiteral("bring up"), this);
	tunnel_up_button->setObjectName(QStringLiteral("tunnel_up"));
	tunnel_up_button->setEnabled(false);
	table->add_control(tunnel_up_button);
	tunnel_down_button = new QPushButton(QStringLiteral("take down"), this);
	tunnel_down_button->setObjectName(QStringLiteral("tunnel_down"));
	tunnel_down_button->setEnabled(false);
	table->add_control(tunnel_down_button);

	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);
	layout->addWidget(table);

	connect(configure_button, &QPushButton::clicked, this,
	    &ncfg_devices_view::configure_selected);
	connect(new_button, &QPushButton::clicked, this, &ncfg_devices_view::new_device);
	connect(table, &ncfg_table_view::activated, this,
	    &ncfg_devices_view::configure_selected);
	connect(tunnel_up_button, &QPushButton::clicked, this, &ncfg_devices_view::tunnel_up);
	connect(tunnel_down_button, &QPushButton::clicked, this, &ncfg_devices_view::tunnel_down);
	connect(table, &ncfg_table_view::selection_changed, this,
	    &ncfg_devices_view::selection_changed);
}

void ncfg_devices_view::selection_changed()
{
	configure_button->setEnabled(table->selected_row() >= 0);
	/* By the document's kind, which is what the daemon judges too: a tunnel
	 * the document does not describe has no connection to ask for. */
	const QString kind = table->selected_cell(1);
	const bool tunnel = kind == QStringLiteral("xfrm") || kind == QStringLiteral("wireguard") ||
	                    kind == QStringLiteral("openvpn") || kind == QStringLiteral("openconnect");
	tunnel_up_button->setEnabled(tunnel);
	tunnel_down_button->setEnabled(tunnel);
	tunnel_device_action->setEnabled(kind == QStringLiteral("wireguard"));
	/* strongSwan's is not a file's that was added here. */
	remove_vpn_action->setEnabled(tunnel && kind != QStringLiteral("xfrm"));
}

void ncfg_devices_view::tunnel_up()
{
	set_tunnel(true);
}

void ncfg_devices_view::tunnel_down()
{
	set_tunnel(false);
}

void ncfg_devices_view::set_tunnel(bool activate)
{
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}
	QString error;
	if (activate) {
		for (const ncfg_device_row &device : rows) {
			if (device.name != name || !device.by_person) {
				continue;
			}
			/* Signing in is what turns this one on. */
			if (ncfg_vpn_sign_in::run(connection, name, this, &error)) {
				error = tr("signed in to %1").arg(name);
			}
			if (!error.isEmpty()) {
				emit reported(error);
			}
			refresh();
			return;
		}
	}
	if (!connection->set_tunnel(name, activate, &error)) {
		/* The daemon's words, which name the device and the reason. */
		emit reported(error);
		return;
	}
	/* An IPsec tunnel is asked of strongSwan, and its addresses in `links`
	 * say when it is up. A WireGuard or OpenVPN one netcfgd holds with a
	 * `switch` and has applied before answering (0329). */
	if (table->selected_cell(1) == QStringLiteral("xfrm")) {
		emit reported(activate
		        ? QStringLiteral("asked strongSwan to bring %1 up").arg(name)
		        : QStringLiteral("asked strongSwan to take %1 down").arg(name));
		return;
	}
	emit reported(activate ? QStringLiteral("turned %1 on").arg(name)
	                       : QStringLiteral("turned %1 off").arg(name));
}

namespace {

/* What the devices view read, off the window's thread (10.1110). */
struct devices_read {
	bool                   ok = false;
	QString                error;
	QList<ncfg_device_row> rows;
	/* The cards; empty where that read failed, which costs a column only. */
	QList<ncfg_link_row>   links;
};

} /* namespace */

void ncfg_devices_view::refresh()
{
	read.start<devices_read>(QString(), [](ncfg_connection &reader) {
		devices_read got;

		got.ok = reader.devices(&got.rows, &got.error);
		if (got.ok && !reader.links(&got.links, nullptr)) {
			got.links.clear();
		}
		return got;
	}, [this](const devices_read &got) {
		rows = got.rows;
		if (!got.ok) {
			/* The daemon's own words: a refusal names the tier that would
			 * have been needed (0013), and replacing that with "could not
			 * load" throws away the one sentence that says what to do about
			 * it. */
			table->show_error(got.error);
			emit reported(got.error);
			return;
		}
		show_devices(got.links);
	});
}

void ncfg_devices_view::show_devices(const QList<ncfg_link_row> &links)
{
	/* The cards, by link name. */
	QHash<QString, ncfg_link_row> cards;
	for (const ncfg_link_row &link : links) {
		cards.insert(link.name, link);
	}
	QList<QStringList> drawn;
	QStringList        tips;
	int described = 0;
	for (const ncfg_device_row &device : rows) {
		QStringList cells;
		cells << device.name;
		/* The document's kind, and `--` where there is no block: the kernel's
		 * own kind belongs to the link and is in the links tab. An empty cell
		 * would read as a value this program failed to fetch. */
		cells << (device.kind.isEmpty() ? QStringLiteral("--") : device.kind);
		cells << (device.present ? QStringLiteral("yes") : QStringLiteral("no"));
		/* **Only for a device the document describes.** Managing is what
		 * netcfgd does unless a block says otherwise, so printing `yes`
		 * against an adapter nobody has configured would claim a decision
		 * nobody made. */
		cells << (!device.configured ? QString()
		        : device.managed     ? QStringLiteral("yes")
		                             : QStringLiteral("no"));
		cells << device.policy;
		cells << device.mac;
		cells << (device.mtu > 0 ? QString::number(device.mtu) : QString());
		QString full;
		cells << (cards.contains(device.name) ? ncfg_link_hardware_shown(cards.value(device.name), &full)
		                                      : QString());
		tips << full;
		drawn << cells;
		if (device.configured) {
			described++;
		}
	}
	table->show_rows(drawn);
	for (int row = 0; row < tips.size(); row++) {
		table->set_cell_tip(row, 7, tips.at(row));
	}
	/* A VPN that is not up says why first, where somebody who pressed `bring up` looks. */
	QStringList note;
	for (const ncfg_device_row &device : rows) {
		const QString said = ncfg_vpn_said_shown(device);
		if (!said.isEmpty()) {
			note << tr("%1: %2").arg(device.name, said);
		}
	}
	note << QStringLiteral("%1 device(s), %2 described by the configuration. "
	            "A device is the hardware; what it carries is in `links`.")
	        .arg(drawn.size())
	        .arg(described);
	table->set_note(note.join(QLatin1Char('\n')));
}

void ncfg_devices_view::add_work_vpn()
{
	ncfg_device_dialog dialog(connection, QString(), this);

	dialog.choose_kind(QStringLiteral("openconnect"));
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	emit changed();
	refresh();
}

void ncfg_devices_view::new_device()
{
	ncfg_device_dialog dialog(connection, QString(), this);
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	emit changed();
	refresh();
}

void ncfg_devices_view::add_vpn()
{
	const QString path = QFileDialog::getOpenFileName(this,
	    tr("the file of the VPN's provider"), QString(),
	    tr("WireGuard or OpenVPN (*.conf *.ovpn);;everything (*)"));
	if (!path.isEmpty()) {
		add_vpn_file(path);
	}
}

void ncfg_devices_view::add_vpn_file(const QString &path)
{
	QFile file(path);
	if (!file.open(QIODevice::ReadOnly)) {
		emit reported(tr("could not read %1").arg(path));
		return;
	}
	/* One byte more than is taken, so that a longer file is refused, not cut. */
	QByteArray text = file.read(NCFG_OVPN_MAX + 1);
	if (text.size() > int(NCFG_OVPN_MAX)) {
		emit reported(tr("%1 is longer than the 65536 bytes a VPN's file may have").arg(path));
		return;
	}
	char    held[16];
	QString name;
	if (ncfg_wgquick_name_of(path.toUtf8().constData(), held, sizeof(held))) {
		name = QString::fromUtf8(held);
	} else {
		name = ncfg_ask_text(this, tr("add a VPN"),
		    tr("a name for it, at most fifteen letters, digits, - and _"),
		    QLineEdit::Normal, QString(), nullptr)
		           .trimmed();
		if (name.isEmpty()) {
			return;
		}
	}
	/* What a file netcfgd keeps may not have, left out where the VPN does without
	 * it and somebody says so (10.1157). Anything else is refused further on. */
	char which[256];
	if (!text.contains('\0') && ncfg_ovpn_is(text.constData())) {
		char *without = ncfg_ovpn_without(text.constData(), which, sizeof(which));
		if (without) {
			text = QByteArray(without);
			for (volatile char *at = without; *at; at++) {
				*at = '\0';
			}
			free(without);
			QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
			    tr("This VPN's file has openvpn run scripts, or keep a log of its own, which netcfgd "
			       "does not allow a file it keeps: %1.\n\nnetcfgd sets the DNS and the routes "
			       "itself. Add the VPN without these lines?").arg(QString::fromUtf8(which)),
			    QMessageBox::Cancel | QMessageBox::Yes, this);
			box.setDefaultButton(QMessageBox::Cancel);
			if (ncfg_exec(&box) != QMessageBox::Yes) {
				return;
			}
		}
	}
	/* An OpenVPN file may leave the login to a console, and netcfgd has none. */
	QString user;
	QString password;
	if (ncfg_ovpn_is(text.constData()) && ncfg_ovpn_asks_login(text.constData())) {
		user = ncfg_ask_text(this, tr("add a VPN"), tr("This VPN asks for a login. Your name there:"),
		    QLineEdit::Normal, QString(), nullptr);
		if (user.isEmpty()) {
			return;
		}
		password = ncfg_ask_text(this, tr("add a VPN"), tr("The password for \"%1\":").arg(user),
		    QLineEdit::Password, QString(), nullptr);
		if (password.isEmpty()) {
			return;
		}
	}
	QString left_out;
	QString error;
	if (!connection->add_tunnel(name, text, user, password, &left_out, &error)) {
		emit reported(error);
		return;
	}
	emit reported(tr("added %1, which is off: `bring up` turns it on%2")
	        .arg(name, left_out.isEmpty() ? QString() : QStringLiteral(" -- ") + left_out));
	emit changed();
	refresh();
}

void ncfg_devices_view::add_tunnel_device()
{
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}
	ncfg_tunnel_device_dialog dialog(connection, name, this);
	(void)ncfg_exec(&dialog);
	if (dialog.added()) {
		emit reported(tr("added a device to %1. Run apply to let it in.").arg(name));
		emit changed();
		refresh();
	}
}

void ncfg_devices_view::remove_vpn()
{
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	    tr("Remove the VPN \"%1\"?\n\nIt is turned off, and its file, its keys and its login "
	       "are deleted.").arg(name),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->remove_tunnel(name, &error)) {
		emit reported(error);
		return;
	}
	emit reported(tr("removed %1; its device goes with the next apply").arg(name));
	emit changed();
	refresh();
}

void ncfg_devices_view::configure_selected()
{
	const QString name = table->selected_cell(0);
	if (name.isEmpty()) {
		return;
	}

	ncfg_device_dialog dialog(connection, name, this);
	for (const ncfg_device_row &device : rows) {
		if (device.name == name && device.configured &&
		    connection->written_by_hand(QStringLiteral("device-%1").arg(name))) {
			ncfg_show_read_only(&dialog, QStringLiteral("`device %1`").arg(name));
			break;
		}
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	emit changed();
	refresh();
}
