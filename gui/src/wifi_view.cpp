/*
 * wifi_view.cpp -- the wifi tab described in wifi_view.h.
 */
#include "wifi_view.h"

#include "hand_written.h"
#include "access_point_dialog.h"
#include "in_window.h"
#include "join_network.h"
#include "network_dialog.h"

#include "add_network_dialog.h"
#include "layout.h"
#include "ncfg_connection.h"
#include "share_dialog.h"
#include "button_dialog.h"
#include "campus_dialog.h"
#include "wifi_code_dialog.h"
#include "wifi_import_dialog.h"
#include "station_fit.h"
#ifdef NCFG_WIFI_SCAN
#include "scan_dialog.h"
#endif
extern "C" {
#include "ncfg_wifi_code.h"
}

#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_list.h>
#include <qtkit/qtkit_style.h>

#include <QFileDialog>
#include <QFile>
#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStringDecoder>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace {

/* Signal, then name, then whether it can be joined. An operator scanning a room
 * reads strength first and the daemon already sorted by it, so the table keeps
 * the order it arrived in rather than sorting again on a column of its own. */
const char *const column_titles[] = {
	"signal", "network", "security", "configured", "channel", "bssid"
};
constexpr int column_count = static_cast<int>(sizeof(column_titles) / sizeof(column_titles[0]));

/* The document's own columns. `metric` keeps its direction in the cell rather
 * than being left a bare number: it is a route metric, so lower wins, and the
 * surprise is worth spending a word on. There used to be a `priority` beside it
 * running the other way, and each column had to be explained in terms of the
 * other -- 0154 collapsed them, and this is what that looks like from here. */
const char *const saved_column_titles[] = {
	"network", "security", "credential", "metric", "autoconnect", "in range"
};

/* What this machine *offers*, which is the other half of wifi. `on air` is the
 * observation and the rest is the document: an access point that is configured
 * and not running is the state an operator is looking for when the network
 * they set up is not there. */
const char *const ap_column_titles[] = {
	"access point", "radio", "security", "band", "channel", "on air"
};
constexpr int ap_column_count =
    static_cast<int>(sizeof(ap_column_titles) / sizeof(ap_column_titles[0]));
constexpr int saved_column_count =
    static_cast<int>(sizeof(saved_column_titles) / sizeof(saved_column_titles[0]));

/*
 * The 2.4 and 5 GHz channel an MHz figure names.
 *
 * Presentation, so it is on this side of the seam: the daemon reports the
 * frequency because that is the fact, and "channel 6" is what the label on
 * somebody's router says. Anything outside the two bands this knows is shown as
 * its frequency rather than guessed at -- 6 GHz numbering is a third rule and
 * inventing it here would print a confident wrong answer.
 */
QString channel_of(int mhz)
{
	if (mhz >= 2412 && mhz <= 2472) {
		return QString::number((mhz - 2407) / 5);
	}
	if (mhz == 2484) {
		return QStringLiteral("14");
	}
	if (mhz >= 5160 && mhz <= 5885) {
		return QString::number((mhz - 5000) / 5);
	}
	return QStringLiteral("%1 MHz").arg(mhz);
}

} /* namespace */

ncfg_wifi_view::ncfg_wifi_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection),
      read(connection, this, "wifi", [this](const QString &said) { emit reported(said); }),
      status_read(connection, this, "wifi status", [this](const QString &said) { emit reported(said); }),
      scan_read(connection, this, "wifi scan"),
      join_read(connection, this, "wifi join")
{
	auto *layout = new QVBoxLayout(this);

	auto *controls = new qtkit_flow_layout(nullptr, 0);
	interfaces = new qtkit_combo_box(this);
	controls->addWidget(ncfg_labelled(QStringLiteral("interface"), interfaces, this));

	scan_button = new QPushButton(QStringLiteral("scan"), this);
	join_button = new QPushButton(QStringLiteral("join"), this);
	add_button = new QPushButton(QStringLiteral("add"), this);
	hidden_button = new QPushButton(QStringLiteral("hidden network..."), this);
	hidden_button->setObjectName(QStringLiteral("add_hidden"));
	leave_button = new QPushButton(QStringLiteral("disconnect"), this);
	activate_button = new QPushButton(QStringLiteral("activate radio"), this);
	activate_button->setObjectName(QStringLiteral("activate_radio"));
	controls->addWidget(scan_button);
	controls->addWidget(join_button);
	controls->addWidget(add_button);
	controls->addWidget(hidden_button);
#ifdef NCFG_WIFI_SCAN
	auto *from_code_button = new QPushButton(tr("scan a code..."), this);
	from_code_button->setObjectName(QStringLiteral("scan_code"));
	connect(from_code_button, &QPushButton::clicked, this, &ncfg_wifi_view::scan_code);
	controls->addWidget(from_code_button);
#endif
	/* What a university gives out, which is how eduroam is joined safely (10.1188). */
	auto *campus_button = new QPushButton(tr("university's file..."), this);
	campus_button->setObjectName(QStringLiteral("campus_file"));
	connect(campus_button, &QPushButton::clicked, this, &ncfg_wifi_view::choose_campus);
	controls->addWidget(campus_button);
	controls->addWidget(leave_button);
	switch_button = new QPushButton(tr("turn Wi-Fi off"), this);
	switch_button->setObjectName(QStringLiteral("wifi_switch"));
	switch_button->setToolTip(tr("Every Wi-Fi radio of this machine, as flight mode does it."));
	switch_button->setEnabled(false);
	connect(switch_button, &QPushButton::clicked, this, &ncfg_wifi_view::switch_wifi);
	controls->addWidget(switch_button);
	controls->addWidget(activate_button);
	layout->addLayout(controls);

	status = new QLabel(this);
	/* Selectable because it carries the daemon's refusals, and a sentence
	 * naming the tier somebody lacks is one they will want to paste. */
	status->setTextInteractionFlags(Qt::TextSelectableByMouse);
	/* Wrapped, because unwrapped its whole text is the tab's minimum width:
	 * the supplicant's refusal widened the window from 1400 pixels to 1514,
	 * past the screen it was on (10.781). */
	status->setWordWrap(true);
	layout->addWidget(status);

	/* Above the table and hard to miss, because what it says explains every
	 * other thing on this tab behaving oddly. An operator whose scans fail
	 * intermittently has no way to guess that two daemons are taking the
	 * radio in turns, and netcfgd has known it all along -- it says so in
	 * every plan, where a wifi tab never looks. */
	contention = new QLabel(this);
	contention->setObjectName(QStringLiteral("contention"));
	contention->setWordWrap(true);
	contention->setTextInteractionFlags(Qt::TextSelectableByMouse);
	contention->setVisible(false);
	layout->addWidget(contention);

	table = new QTableWidget(0, column_count, this);
	/* Why the list is empty (10.1145): not scanned, or nothing heard. Where
	 * the radio could not be read the status line says why, and this nothing. */
	qtkit_say_when_empty(table, tr("Not scanned yet: \"scan\" lists the networks in range"));
	QStringList headers;
	for (int i = 0; i < column_count; i++) {
		headers << QString::fromLatin1(column_titles[i]);
	}
	table->setHorizontalHeaderLabels(headers);
	table->verticalHeader()->setVisible(false);
	table->setSelectionBehavior(QAbstractItemView::SelectRows);
	table->setSelectionMode(QAbstractItemView::SingleSelection);
	table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	table->horizontalHeader()->setStretchLastSection(true);
	/* **The scan gets the room** (10.776): with the three tables stretched
	 * alike, a laptop-sized window showed two networks of the six in range
	 * while the access points this machine offers -- none, on most laptops --
	 * kept a third of the tab. What is in range is what somebody opens this
	 * tab to see, then what they saved, then what this machine serves. */
	layout->addWidget(table, 3);
	/* And five rows at the least, because a stretch only shares out height
	 * the window has spare, and at a laptop's size it has none: measured on
	 * an 880 by 560 window, the weights alone moved the scan from two rows to
	 * three. Three where there is a finger: there five made the tab 459
	 * pixels at the least, and with the tabs and lines round it the window
	 * 677, past the bottom of a phone's screen (10.1136). */
	const int least_rows = qtkit_finger() ? 3 : 5;
	table->setMinimumHeight(table->horizontalHeader()->sizeHint().height() +
	                        least_rows * table->verticalHeader()->defaultSectionSize() +
	                        2 * table->frameWidth());

	/* Below the scan and clearly its own list, because the two answer
	 * different questions: the table above is what is around this machine,
	 * and this is what the configuration holds. Keeping them in one table
	 * with a flag would mean a saved network out of range had no row. */
	auto *saved_controls = new qtkit_flow_layout(nullptr, 0);
	saved_controls->addWidget(new QLabel(QStringLiteral("saved networks"), this));
	edit_button = new QPushButton(QStringLiteral("view / change"), this);
	edit_button->setObjectName(QStringLiteral("edit_saved"));
	edit_button->setEnabled(false);
	/* **The mirror of "add", and this table had none.** A list a client can
	 * add to and never remove from left the operator with
	 * `ncfg config rm wifi-<id>` -- netcfgd's own filing, which a client is
	 * not supposed to know (0127) and nobody would guess. `wifi_forget` is
	 * the verb, and this is the button (0172). */
	forget_button = new QPushButton(QStringLiteral("forget"), this);
	forget_button->setObjectName(QStringLiteral("forget_saved"));
	forget_button->setEnabled(false);
	manual_button = new QPushButton(QStringLiteral("add by hand"), this);
	manual_button->setObjectName(QStringLiteral("add_manually"));
	/* What somebody gives a guest: the network as a code (10.1156). */
	code_button = new QPushButton(tr("show as a code..."), this);
	code_button->setObjectName(QStringLiteral("code_saved"));
	code_button->setEnabled(false);
	saved_controls->addWidget(edit_button);
	saved_controls->addWidget(code_button);
	saved_controls->addWidget(forget_button);
	/* "By hand" rather than "add", because the button above the scan table is
	 * also called add and does something different: that one adds what the
	 * scan found, and this one writes a network that need not be in range. */
	saved_controls->addWidget(manual_button);
	/* The networks NetworkManager had before netcfgd was here (10.1187). */
	auto *import_button = new QPushButton(tr("from other programs..."), this);
	import_button->setObjectName(QStringLiteral("import_saved"));
	connect(import_button, &QPushButton::clicked, this, &ncfg_wifi_view::import_saved);
	saved_controls->addWidget(import_button);
	layout->addLayout(saved_controls);

	saved_table = new QTableWidget(0, saved_column_count, this);
	QStringList saved_headers;
	for (int i = 0; i < saved_column_count; i++) {
		saved_headers << QString::fromLatin1(saved_column_titles[i]);
	}
	saved_table->setObjectName(QStringLiteral("saved_networks"));
	saved_table->setHorizontalHeaderLabels(saved_headers);
	saved_table->verticalHeader()->setVisible(false);
	saved_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	saved_table->setSelectionMode(QAbstractItemView::SingleSelection);
	saved_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	saved_table->horizontalHeader()->setStretchLastSection(true);
	layout->addWidget(saved_table, 2);

	/* A third list, below the saved networks and clearly its own: a saved
	 * network is somewhere this machine joins and an access point is a network
	 * it runs. hostapd's configuration is netcfgd's to generate, and until
	 * this there was no way to see one, let alone write one. */
	auto *ap_controls = new qtkit_flow_layout(nullptr, 0);
	ap_controls->addWidget(new QLabel(QStringLiteral("access points this machine offers"),
	    this));
	ap_edit_button = new QPushButton(QStringLiteral("view / change"), this);
	ap_edit_button->setObjectName(QStringLiteral("edit_access_point"));
	ap_edit_button->setEnabled(false);
	ap_new_button = new QPushButton(QStringLiteral("new access point..."), this);
	ap_new_button->setObjectName(QStringLiteral("new_access_point"));
	/* The access point with all that makes it a way to the internet (10.1163);
	 * the button after it writes the access point alone. */
	auto *share_button = new QPushButton(tr("share the internet..."), this);
	share_button->setObjectName(QStringLiteral("share_internet"));
	share_button->setToolTip(tr("Runs a wifi whose devices use the internet through this machine: "
	                            "a name, a password, and whether they are guests."));
	ap_controls->addWidget(share_button);
	ap_code_button = new QPushButton(tr("show as a code..."), this);
	ap_code_button->setObjectName(QStringLiteral("code_access_point"));
	ap_code_button->setEnabled(false);
	ap_controls->addWidget(ap_edit_button);
	ap_controls->addWidget(ap_code_button);
	ap_join_button = new QPushButton(tr("join by a button..."), this);
	ap_join_button->setObjectName(QStringLiteral("button_access_point"));
	ap_join_button->setToolTip(tr("Lets in a printer or a smart plug, which has a button and no "
	                              "keyboard. The access point has to say it may."));
	ap_join_button->setEnabled(false);
	ap_controls->addWidget(ap_join_button);
	ap_controls->addWidget(ap_new_button);
	layout->addLayout(ap_controls);

	ap_table = new QTableWidget(0, ap_column_count, this);
	QStringList ap_headers;
	for (int i = 0; i < ap_column_count; i++) {
		ap_headers << QString::fromLatin1(ap_column_titles[i]);
	}
	ap_table->setObjectName(QStringLiteral("access_points"));
	ap_table->setHorizontalHeaderLabels(ap_headers);
	ap_table->verticalHeader()->setVisible(false);
	ap_table->setSelectionBehavior(QAbstractItemView::SelectRows);
	ap_table->setSelectionMode(QAbstractItemView::SingleSelection);
	ap_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
	ap_table->horizontalHeader()->setStretchLastSection(true);
	layout->addWidget(ap_table, 1);

	connect(ap_edit_button, &QPushButton::clicked, this,
	    &ncfg_wifi_view::edit_access_point);
	connect(ap_new_button, &QPushButton::clicked, this, &ncfg_wifi_view::new_access_point);
	connect(share_button, &QPushButton::clicked, this, &ncfg_wifi_view::share_internet);
	connect(ap_table, &QTableWidget::doubleClicked, this,
	    &ncfg_wifi_view::edit_access_point);
	connect(ap_table, &QTableWidget::itemSelectionChanged, this,
	    [this]() {
		    ap_edit_button->setEnabled(ap_table->currentRow() >= 0);
		    ap_code_button->setEnabled(ap_table->currentRow() >= 0);
		    ap_join_button->setEnabled(ap_table->currentRow() >= 0);
	    });
	connect(code_button, &QPushButton::clicked, this, &ncfg_wifi_view::show_code);
	connect(ap_code_button, &QPushButton::clicked, this, &ncfg_wifi_view::show_access_point_code);
	connect(ap_join_button, &QPushButton::clicked, this, &ncfg_wifi_view::let_in_by_button);

	connect(edit_button, &QPushButton::clicked, this, &ncfg_wifi_view::edit_selected);
	connect(forget_button, &QPushButton::clicked, this, &ncfg_wifi_view::forget_selected);
	connect(manual_button, &QPushButton::clicked, this, &ncfg_wifi_view::add_manually);
	/* Double-click opens it too. A table of settings that cannot be opened by
	 * double-clicking a row is one an operator tries to double-click. */
	connect(saved_table, &QTableWidget::doubleClicked, this, &ncfg_wifi_view::edit_selected);
	connect(saved_table, &QTableWidget::itemSelectionChanged, this, [this]() {
		const bool chosen = saved_table->currentRow() >= 0;
		edit_button->setEnabled(chosen);
		code_button->setEnabled(chosen);
		forget_button->setEnabled(chosen);
	});

	connect(scan_button, &QPushButton::clicked, this, &ncfg_wifi_view::scan);
	connect(join_button, &QPushButton::clicked, this, &ncfg_wifi_view::join);
	connect(add_button, &QPushButton::clicked, this, &ncfg_wifi_view::add);
	connect(hidden_button, &QPushButton::clicked, this, &ncfg_wifi_view::add_hidden);
	connect(leave_button, &QPushButton::clicked, this, &ncfg_wifi_view::leave);
	connect(activate_button, &QPushButton::clicked, this, &ncfg_wifi_view::activate);
	connect(table, &QTableWidget::itemSelectionChanged, this,
	    &ncfg_wifi_view::selection_changed);
	connect(interfaces, &QComboBox::currentTextChanged, this, [this]() { update_status(); });

	selection_changed();
}

QString ncfg_wifi_view::chosen_interface() const
{
	return interfaces->currentText();
}

/*
 * The document's networks, and which of them the last scan saw.
 *
 * "In range" is cross-referenced rather than asked for: the daemon already
 * marks a scanned access point with the network id that configures it, so the
 * two lists join on that. It is left blank rather than saying "no" when no
 * scan has been run, because "not in range" and "nobody looked" are different
 * facts and a table that spelled them the same way would be the sort of
 * confident wrong answer this program avoids elsewhere.
 */
void ncfg_wifi_view::show_access_points(bool ok)
{
	if (!ok) {
		/* Not fatal to the tab, for the reason the saved list is not: a
		 * refusal here is usually a tier this caller lacks, and the scan half
		 * still works. */
		ap_table->setRowCount(0);
		return;
	}

	ap_table->setRowCount(offered.size());
	for (int row = 0; row < offered.size(); row++) {
		const ncfg_access_point_config &point = offered.at(row);
		/* **What hostapd took, where it differs from what was asked.** A
		 * channel can be refused and hostapd then chooses; an access point
		 * beaconing somewhere other than where the block put it is exactly
		 * what somebody is looking for when the network is not where they
		 * expect. */
		const QString where = point.channel > 0 ? QString::number(point.channel)
		                                        : QStringLiteral("auto");
		const QString taken = point.running && point.started_channel > 0
		        && point.started_channel != point.channel
		    ? QStringLiteral("%1 (on %2)").arg(where).arg(point.started_channel)
		    : where;
		const QString air = point.running
		    ? (point.answering ? QStringLiteral("yes") : QStringLiteral("started, silent"))
		    : QStringLiteral("no");
		QStringList cells;
		cells << point.id << point.device << point.security
		      << (point.band.isEmpty() ? QStringLiteral("auto") : point.band) << taken
		      << air;
		for (int column = 0; column < ap_column_count; column++) {
			ap_table->setItem(row, column, new QTableWidgetItem(cells.at(column)));
		}
	}
	ap_table->resizeColumnsToContents();
}

void ncfg_wifi_view::edit_access_point()
{
	const int row = ap_table->currentRow();
	if (row < 0 || row >= offered.size()) {
		return;
	}
	ncfg_access_point_dialog dialog(connection, offered.at(row), this);
	if (connection->written_by_hand(QStringLiteral("access-point-%1").arg(offered.at(row).id))) {
		ncfg_show_read_only(&dialog,
		    QStringLiteral("`access_point \"%1\"`").arg(offered.at(row).id));
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}

void ncfg_wifi_view::new_access_point()
{
	ncfg_access_point_dialog dialog(connection, ncfg_access_point_config(), this);
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}

void ncfg_wifi_view::share_internet()
{
	ncfg_share_dialog dialog(connection, this);

	connect(&dialog, &ncfg_share_dialog::changed, this, [this]() {
		refresh();
		emit changed();
	});
	(void)ncfg_exec(&dialog);
}

void ncfg_wifi_view::show_saved()
{
	if (!saved_ok) {
		/* Not fatal to the tab: the scan half still works, and a
		 * refusal here is usually a tier this caller lacks. */
		saved_table->setRowCount(0);
		return;
	}

	saved_table->setRowCount(saved.size());
	for (int row = 0; row < saved.size(); row++) {
		const ncfg_saved_network_row &network = saved.at(row);

		QString range;
		if (!scanned.isEmpty()) {
			range = QStringLiteral("no");
			for (const ncfg_access_point_row &point : scanned) {
				if (!point.configured.isEmpty() && point.configured == network.id) {
					range = QStringLiteral("yes");
					break;
				}
			}
		}

		/*
		 * **Dots rather than nothing, because "no credential" and "a
		 * credential you cannot see" are different facts and a blank cell
		 * spells them the same way.** An operator looking at a network that
		 * will not join needs to know whether one was ever configured.
		 *
		 * `configured` and not `stored`: this is the document's reference, and
		 * whether `secrets/<name>` exists is an observed fact nothing here has
		 * asked for. A network written without its passphrase looks exactly
		 * like one written with it, which is the case 0031 answers by asking
		 * an agent -- and is worth showing, once netcfgd is asked.
		 */
		const QString credential = network.credential.isEmpty()
		                   ? QStringLiteral("none needed")
		                   : QStringLiteral("\u2022\u2022\u2022\u2022");

		const QString cells[] = {
			network.name.isEmpty() ? network.id : network.name,
			network.security,
			credential,
			/* Negative is "the document ranks this against nothing", which is
			 * not the same as 0 -- 0 is the strongest metric there is. */
			network.metric >= 0
			    ? QStringLiteral("%1 (lower wins)").arg(network.metric)
			    : QString(),
			network.autoconnect ? QStringLiteral("yes") : QStringLiteral("no"),
			range,
		};
		for (int column = 0; column < saved_column_count; column++) {
			auto *item = new QTableWidgetItem(cells[column]);
			/* The reference in a tooltip rather than a column: it is what an
			 * operator needs when a credential is wrong and noise the rest of
			 * the time. */
			if (column == 2 && !network.credential.isEmpty()) {
				/* The reference as written: `@secret:NAME` built from the
				 * name called a keyring passphrase a file (10.628). */
				item->setToolTip(QStringLiteral("configured as %1 -- whether "
				         "that secret is stored is not shown here")
				             .arg(network.credential_reference.isEmpty()
				                     ? QStringLiteral("@secret:%1").arg(network.credential)
				                     : network.credential_reference));
			}
			saved_table->setItem(row, column, item);
		}
	}
	mark_left_out();
	saved_table->resizeColumnsToContents();
}

/*
 * **Where netcfgd's own station holds the radio, a saved 802.1X network it
 * cannot join is not joined at all** -- there is no wpa_supplicant beside it.
 * The planner says so in the banner above, by network id; this puts it on the
 * network's own row, where somebody looks for why one of theirs never joins.
 * Decided by the window's copy of the station's rule (station_fit.h), from
 * what the row already carries, so a refresh asks nothing more.
 */
void ncfg_wifi_view::mark_left_out()
{
	for (int row = 0; row < saved.size() && row < saved_table->rowCount(); row++) {
		QTableWidgetItem *item = saved_table->item(row, 1);
		if (!item) {
			continue;
		}
		const ncfg_saved_network_row &network = saved.at(row);
		const QString why = station_holds && network.security == QLatin1String("eap")
		                        ? ncfg_station_leaves_out(ncfg_eap_shape_of(network))
		                        : QString();
		item->setText(why.isEmpty() ? network.security
		                            : tr("%1 -- not joined by netcfgd's station").arg(network.security));
		item->setToolTip(why.isEmpty() ? QString()
		                               : tr("This network %1. On this radio nothing else joins "
		                                    "it; a radio with `backend = \"wpa_supplicant\"` "
		                                    "would.")
		                                     .arg(why));
	}
}

void ncfg_wifi_view::edit_network(const ncfg_saved_network_row &existing)
{
	ncfg_network_dialog dialog(connection, existing, this);
	if (!existing.id.isEmpty() &&
	    connection->written_by_hand(QStringLiteral("wifi-%1").arg(existing.id))) {
		ncfg_show_read_only(&dialog, QStringLiteral("`network \"%1\"`").arg(existing.id));
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	/* The document changed, so the saved list and anything showing a plan are
	 * both stale. */
	refresh();
	emit changed();
}

void ncfg_wifi_view::edit_selected()
{
	const int row = saved_table->currentRow();
	if (row < 0 || row >= saved.size()) {
		return;
	}
	edit_network(saved.at(row));
}

void ncfg_wifi_view::show_code()
{
	const int row = saved_table->currentRow();
	if (row < 0 || row >= saved.size()) {
		return;
	}
	const ncfg_saved_network_row &one = saved.at(row);
	ncfg_shared_network network;
	network.name = one.id;
	network.ssid = one.ssid;
	network.security = one.security;
	/* A login's is that person's own, and never anybody else's to have. */
	network.reference = one.security == QLatin1String("psk") ? one.credential_reference : QString();
	network.hidden = one.hidden;
	ncfg_wifi_code_dialog dialog(connection, network, this);
	ncfg_exec(&dialog);
}

void ncfg_wifi_view::show_access_point_code()
{
	const int row = ap_table->currentRow();
	if (row < 0 || row >= offered.size()) {
		return;
	}
	const ncfg_access_point_config &one = offered.at(row);
	ncfg_shared_network network;
	network.name = one.id;
	network.ssid = one.ssid;
	network.security = one.security;
	/* `radius`'s credential is the one it shares with its server. */
	network.reference = one.security == QLatin1String("psk") ? one.credential : QString();
	network.hidden = one.hidden;
	network.keys = one.keys;
	ncfg_wifi_code_dialog dialog(connection, network, this);
	ncfg_exec(&dialog);
}

void ncfg_wifi_view::let_in_by_button()
{
	const int row = ap_table->currentRow();

	if (row < 0 || row >= offered.size()) {
		return;
	}
	const ncfg_access_point_config &one = offered.at(row);
	if (!one.join_button) {
		emit reported(tr("\"%1\" does not let a device join by its button. \"view / change\" has "
		    "the choice, \"a device may join by its button\".").arg(one.id));
		return;
	}
	ncfg_button_dialog dialog(connection, one.device, one.id, this);
	(void)ncfg_exec(&dialog);
}

#ifdef NCFG_WIFI_SCAN
void ncfg_wifi_view::scan_code()
{
	ncfg_scan_dialog dialog(this);
	if (ncfg_exec(&dialog) == QDialog::Accepted) {
		take_code(dialog.code());
	}
}
#endif

void ncfg_wifi_view::take_code(const QByteArray &text)
{
	ncfg_wifi_code_t code;
	char             why[NCFG_ERROR_MAX] = "";

	if (!ncfg_wifi_code_read(text.constData(), (size_t)text.size(), &code, why, sizeof(why))) {
		status->setText(QString::fromUtf8(why));
		emit reported(QString::fromUtf8(why));
		return;
	}
	const QByteArray ssid(reinterpret_cast<const char *>(code.ssid), (int)code.ssid_size);
	const QString    hex = QString::fromLatin1(ssid.toHex());
	/* As a scan's row is named: the text it is, or its bytes said to be bytes. */
	QStringDecoder   decode(QStringDecoder::Utf8);
	QString          shown = decode(ssid);
	if (decode.hasError()) {
		shown = QStringLiteral("hex:") + hex;
	}
	ncfg_add_network_dialog dialog(connection, hex, shown, code.security != NCFG_WIFI_CODE_OPEN, false,
	                               this);
	dialog.fill(QString::fromUtf8(code.passphrase),
	            code.security == NCFG_WIFI_CODE_WPA3 ? QStringLiteral("wpa3") : QString(),
	            code.hidden != 0);
	ncfg_wifi_code_wipe(&code);
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	refresh();
	emit changed();
	begin_join(hex, dialog.chosen_id(), shown);
}

void ncfg_wifi_view::choose_campus()
{
	const QString path = QFileDialog::getOpenFileName(this,
	    tr("The file your university gives out"), QString(),
	    tr("Wifi of a university (*.eap-config *.xml);;All files (*)"));
	if (path.isEmpty()) {
		return;
	}
	QFile file(path);
	if (!file.open(QIODevice::ReadOnly)) {
		emit reported(tr("could not read %1").arg(path));
		return;
	}
	/* One byte more than is taken, so that a longer file is refused, not cut. */
	take_campus(file.read(NCFG_EAP_CONFIG_MAX + 1));
}

void ncfg_wifi_view::take_campus(const QByteArray &text)
{
	ncfg_campus_dialog dialog(connection, text, this);

	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	refresh();
	emit changed();
	begin_join(dialog.ssid_hex(), QString(), dialog.network());
}

/*
 * Forget the selected network, having asked first.
 *
 * **Asked, because this is the only control on the tab that destroys
 * something.** Every other button here is undone by pressing another one; a
 * forgotten network has to be typed in again and its passphrase with it. The
 * question names the network rather than saying "are you sure", so a misread
 * selection is visible in the question itself, and Cancel is the default.
 *
 * **What happens to the credential is said, not promised.** The daemon removes
 * it when nothing else refers to it and keeps it when something does, so this
 * says "unless something else still refers to one" -- a flat "and its
 * passphrase" would be a claim this side cannot make.
 *
 * `refresh` rather than `update_saved`, so the scan table's in-range marks are
 * recomputed too: a row that has just stopped being configured must stop being
 * drawn as configured.
 */
void ncfg_wifi_view::forget_selected()
{
	const int row = saved_table->currentRow();
	if (row < 0 || row >= saved.size()) {
		return;
	}
	const QString id = saved.at(row).id;
	const QString question =
	    QStringLiteral("Forget the network \"%1\"?\n\nIts configuration goes, and its stored "
	               "credential with it unless something else still refers to one.")
	        .arg(id);
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"), question,
	            QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}

	QString error;
	if (!connection->wifi_forget(id, &error)) {
		status->setText(error);
		emit reported(error);
		return;
	}
	/* **The refresh first, and the sentence after it.** The other order is
	 * the obvious one and loses: `refresh` writes its own line about the
	 * radio, so an operator who pressed forget saw the outcome for as long as
	 * one turn of the event loop and then a status line about something else.
	 * Found by a probe reading the status after the click and getting
	 * `radio0: COMPLETED on ...`. */
	refresh();
	/* **And the scan's rows that named it** (10.786). The `configured`
	 * column comes from the last scan, so after a forget it still named the
	 * network and `join` stayed offered for it -- a refresh did not clear it,
	 * only another scan. What the forget changed is known here exactly, so
	 * it is put right without asking the radio again. */
	for (int row = 0; row < scanned.size() && row < table->rowCount(); row++) {
		if (scanned.at(row).configured == id) {
			scanned[row].configured.clear();
			if (QTableWidgetItem *cell = table->item(row, 3)) {
				cell->setText(QString());
			}
		}
	}
	selection_changed();
	const QString said = QStringLiteral("forgot \"%1\"").arg(id);
	status->setText(said);
	emit reported(said);
	/* The refresh draws later now (10.1110), and says it again after. */
	said_after_read = said;
}

void ncfg_wifi_view::add_hidden()
{
	QString ssid_hex;
	QString shown;
	bool secured = false;
	bool enterprise = false;
	bool owe = false;
	if (!ncfg_ask_hidden_network(this, &ssid_hex, &shown, &secured, &enterprise, &owe)) {
		return;
	}
	ncfg_add_network_dialog dialog(connection, ssid_hex, shown, secured, enterprise, this);
	dialog.set_hidden();
	if (owe) {
		dialog.set_owe();
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	refresh();
	emit changed();
	begin_join(ssid_hex, dialog.chosen_id(), shown);
}

/*
 * **Adding a network joins it, here as in the tray** (10.774). The tray has
 * since 10.652; this window's `add` wrote the block, re-scanned and stopped,
 * so somebody who picked the cafe and typed its passphrase was left on the
 * network they were on, with a `join` button to find. nm-applet, plasma-nm
 * and GNOME's panel all connect on that one act, and nothing here argued for
 * the second step: a block `wifi_add` wrote is one the operator asked to use.
 */
void ncfg_wifi_view::begin_join(const QString &ssid, const QString &id, const QString &label)
{
	added_ssid = ssid;
	added_id = id;
	added_label = label;
	added_looks = 0;
	const QString said = QStringLiteral("joining %1...").arg(label);
	status->setText(said);
	emit reported(said);
	join_added();
}

void ncfg_wifi_view::join_added()
{
	const QString interface = chosen_interface();
	if (added_ssid.isEmpty() || interface.isEmpty()) {
		added_ssid.clear();
		return;
	}
	/* The write is answered before the watcher has re-read the
	 * configuration, and `wifi_connect` joins only networks the loaded
	 * document names -- so look among the saved ones, and ask again shortly
	 * while it is not there. Twenty looks half a second apart, the tray's
	 * bound, after which the operator is told where it is. */
	struct join_answer {
		bool                          ok = false;
		QList<ncfg_saved_network_row> saved;
		QString                       error;
	};
	/* The look off the window's thread (10.1110); the join itself, the
	 * person's own act, on it. */
	join_read.start<join_answer>(added_ssid, [](ncfg_connection &reader) {
		join_answer got;

		got.ok = reader.saved_networks(&got.saved, &got.error);
		return got;
	}, [this](const join_answer &got) {
		join_looked(got.ok ? QString() : got.error, got.saved);
	});
}

void ncfg_wifi_view::join_looked(const QString &error, const QList<ncfg_saved_network_row> &saved)
{
	const QString interface = chosen_interface();
	if (added_ssid.isEmpty() || interface.isEmpty()) {
		added_ssid.clear();
		return;
	}
	QString found;
	for (const ncfg_saved_network_row &network : saved) {
		if (network.ssid == added_ssid && (added_id.isEmpty() || network.id == added_id)) {
			found = network.id;
			break;
		}
	}
	if (found.isEmpty() && ++added_looks < 20) {
		QTimer::singleShot(500, this, &ncfg_wifi_view::join_added);
		return;
	}
	const QString label = added_label;
	added_ssid.clear();
	if (found.isEmpty()) {
		const QString said =
		    error.isEmpty()
		        ? QStringLiteral("%1 was added and is not loaded yet; join it from the "
		                         "list once it is").arg(label)
		        : error;
		status->setText(said);
		emit reported(said);
		return;
	}
	QString refused;
	if (!ncfg_join_network(connection, this, interface, found, &refused)) {
		status->setText(refused);
		emit reported(refused);
		return;
	}
	update_status();
}

void ncfg_wifi_view::import_saved()
{
	ncfg_wifi_import_dialog dialog(connection, this);

	(void)ncfg_exec(&dialog);
	if (!dialog.outcome().isEmpty()) {
		emit reported(dialog.outcome());
		emit changed();
		refresh();
	}
}

void ncfg_wifi_view::add_manually()
{
	edit_network(ncfg_saved_network_row());
}

/* What a refresh of the tab read, off the window's thread (10.1110). */
struct ncfg_wifi_read {
	bool                            saved_ok = false;
	QList<ncfg_saved_network_row>   saved;
	bool                            offered_ok = false;
	QList<ncfg_access_point_config> offered;
	bool                            links_ok = false;
	QString                         error;
	QStringList                     radios;
	/* The radio this read is of: the one chosen when it was asked, where it
	 * is still there, else the first, as the box comes to choose. */
	QString                         chosen;
	ncfg_radio_row                  chosen_radio;
	bool                            status_ok = false;
	ncfg_wifi_status_row            state;
	QString                         status_error;
	bool                            plan_ok = false;
	ncfg_plan_data                  plan;
};

void ncfg_wifi_view::refresh()
{
	const QString previous = chosen_interface();

	read.start<ncfg_wifi_read>(previous, [previous](ncfg_connection &reader) {
		ncfg_wifi_read       got;
		QString              ignored;
		QList<ncfg_link_row> rows;

		got.saved_ok = reader.saved_networks(&got.saved, &ignored);
		got.offered_ok = reader.access_points(&got.offered, &ignored);
		got.links_ok = reader.links(&rows, &got.error);
		if (got.links_ok) {
			QString in_use;

			for (const ncfg_link_row &link : std::as_const(rows)) {
				if (link.wireless) {
					got.radios << link.name;
				}
				if (link.main_radio) {
					in_use = link.name;
				}
			}
			got.chosen = got.radios.contains(previous) ? previous : in_use;
		}
		/* Which radios netcfgd has been given, which is not the same question
		 * as which radios exist. */
		QList<ncfg_radio_row> known;
		if (!got.chosen.isEmpty() && reader.radios(&known, &ignored)) {
			for (const ncfg_radio_row &radio : std::as_const(known)) {
				if (radio.name == got.chosen) {
					got.chosen_radio = radio;
				}
			}
		}
		if (got.chosen_radio.activated) {
			got.status_ok = reader.wifi_status(got.chosen, &got.state, &got.status_error);
		}
		const QString banner = got.links_ok ? got.chosen : previous;
		if (!banner.isEmpty()) {
			got.plan_ok = reader.plan(&got.plan, &ignored);
		}
		return got;
	}, [this](const ncfg_wifi_read &got) { show_wifi(got); });
}

void ncfg_wifi_view::show_wifi(const ncfg_wifi_read &got)
{
	saved = got.saved;
	saved_ok = got.saved_ok;
	show_saved();
	offered = got.offered;
	show_access_points(got.offered_ok);

	if (!got.links_ok) {
		status->setText(got.error);
		emit reported(got.error);
		/* **Everything that decides what the buttons offer is below this, and
		 * this return used to reach none of it.** Three of the four ways out
		 * of `refresh` call `selection_changed` and this one did not, so a
		 * daemon that stopped answering -- or refused `links` for want of the
		 * view tier -- left `scan`, `join`, `leave` and `add` enabled
		 * exactly as the last good refresh had them, pointing at a radio this
		 * view can no longer see. */
		reachable = false;
		table->setRowCount(0);
		qtkit_say_when_empty(table, QString());
		chosen_radio = ncfg_radio_row();
		show_contention(got.plan_ok, got.plan);
		selection_changed();
		return;
	}
	reachable = true;

	/* Rebuilt only when it actually changed, so that re-selecting does not
	 * fight an operator who has just picked the second radio. Quietly: what
	 * the radio is doing was read with the list. */
	QStringList current;
	for (int i = 0; i < interfaces->count(); i++) {
		current << interfaces->itemText(i);
	}
	if (current != got.radios) {
		const QSignalBlocker quiet(interfaces);

		interfaces->clear();
		interfaces->addItems(got.radios);
		interfaces->setCurrentIndex(qMax(0, got.radios.indexOf(got.chosen)));
	} else if (chosen_interface() != got.chosen) {
		/* Another radio chosen while this was read: its answer is the
		 * other's. Read again, for the one in the box. */
		qCInfo(pane_read_log(), "the wifi tab was read for %s and %s is chosen now; read again",
		       qUtf8Printable(got.chosen), qUtf8Printable(chosen_interface()));
		refresh();
		return;
	}

	if (got.radios.isEmpty()) {
		table->setRowCount(0);
		qtkit_say_when_empty(table, QString());
		/* The same sentence the TUI uses, deliberately: one condition, one
		 * wording, whichever client the operator happens to be in. */
		const QString none = QStringLiteral("no wireless device on this machine");
		status->setText(none);
		emit reported(none);
		chosen_radio = ncfg_radio_row();
		show_contention(got.plan_ok, got.plan);
		selection_changed();
		return;
	}

	/* A radio nobody has activated used to leave this view saying "no
	 * wireless device in the configuration" and stopping, which described the
	 * problem to somebody standing in front of the fix. */
	chosen_radio = got.chosen_radio;

	if (!chosen_radio.activated) {
		/* Nobody's radio, so not the station's either. */
		if (station_holds) {
			station_holds = false;
			mark_left_out();
		}
		table->setRowCount(0);
		qtkit_say_when_empty(table, QString());
		const QString line =
		    QStringLiteral("%1: %2").arg(chosen_interface(), chosen_radio.state());
		status->setText(line);
		emit reported(line);
		show_contention(got.plan_ok, got.plan);
		selection_changed();
	} else {
		show_status(got.status_ok, got.state, got.status_error);
		show_contention(got.plan_ok, got.plan);
		selection_changed();
	}
	if (!said_after_read.isEmpty()) {
		status->setText(said_after_read);
		emit reported(said_after_read);
		said_after_read.clear();
	}
	if (scan_after_read) {
		scan_after_read = false;
		if (chosen_radio.activated) {
			scan();
		}
	}
}

/* What the planner says about this radio, which is where netcfgd records that
 * something else is managing it.
 *
 * Read out of the plan rather than asked for separately. netcfgd works this
 * out for every apply -- `contention.rs` reads the files NetworkManager and
 * systemd-networkd leave in /run -- and a second route to the same answer is
 * the drift this tree keeps finding.
 *
 * A failure to read the plan leaves the banner alone rather than clearing it:
 * "I could not check" is not "there is no other manager", and the second is
 * what an empty banner says.
 */
void ncfg_wifi_view::show_contention(bool ok, const ncfg_plan_data &plan)
{
	const QString interface = chosen_interface();
	if (interface.isEmpty()) {
		contention->setVisible(false);
		return;
	}
	if (!ok) {
		return;
	}

	/* **Every warning about this radio, not the first one.**
	 *
	 * This took whichever warning came first and stopped. On a machine with
	 * anything else to say about the radio -- a configured network and no
	 * supplicant running is enough -- the claim this banner exists for was
	 * therefore hidden behind an unrelated line, and the one message that
	 * explains every other thing on the tab behaving oddly was the one an
	 * operator could not see. Found by `live_wifi` failing once the GUI's live
	 * probes could run at all.
	 *
	 * The planner's own sentences, in its order, and its remedy after each.
	 * Rewording either would put a second description of one condition in a
	 * second place. */
	QStringList said;
	for (const ncfg_note_row &warning : plan.warnings) {
		if (warning.interface != interface) {
			continue;
		}
		QString text = warning.message;
		if (!warning.remedy.isEmpty()) {
			text += QStringLiteral("\n\nTo hand it over: %1").arg(warning.remedy);
		}
		said << text;
	}
	contention->setText(said.join(QStringLiteral("\n\n")));
	contention->setVisible(!said.isEmpty());
}

void ncfg_wifi_view::update_status()
{
	const QString interface = chosen_interface();
	if (interface.isEmpty()) {
		return;
	}
	struct status_answer {
		bool                 ok = false;
		ncfg_wifi_status_row state;
		QString              error;
	};
	status_read.start<status_answer>(interface, [interface](ncfg_connection &reader) {
		status_answer got;

		got.ok = reader.wifi_status(interface, &got.state, &got.error);
		return got;
	}, [this, interface](const status_answer &got) {
		/* Of a radio no longer chosen: the box has moved on. */
		if (interface != chosen_interface()) {
			return;
		}
		show_status(got.ok, got.state, got.error);
	});
}

void ncfg_wifi_view::show_status(bool ok, const ncfg_wifi_status_row &state, const QString &error)
{
	if (!ok) {
		status->setText(error);
		emit reported(error);
		return;
	}

	/* Composed once, on the row, because the tray draws the same line. A
	 * join 802.1X refused is in it, in the station's words. */
	const QString line = state.summary();
	status->setText(line);
	emit reported(line);

	wifi_off = !state.blocked.isEmpty();
	switch_button->setText(wifi_off ? tr("turn Wi-Fi on") : tr("turn Wi-Fi off"));
	switch_button->setEnabled(true);

	const bool holds = !state.own_station.isEmpty();
	if (holds != station_holds) {
		station_holds = holds;
		mark_left_out();
		saved_table->resizeColumnsToContents();
	}
}

void ncfg_wifi_view::scan()
{
	looks = 0;
	look_on();
}

void ncfg_wifi_view::look_on()
{
	const QString interface = chosen_interface();
	if (interface.isEmpty()) {
		return;
	}

	/* As long as the radio takes, off the window's thread (10.1110): it used
	 * to stand still for the whole of it with "scanning" painted by hand. */
	struct scan_answer {
		bool                         done = false;
		QList<ncfg_access_point_row> points;
		QString                      stale;
		QString                      error;
		bool                         plan_ok = false;
		ncfg_plan_data               plan;
	};
	scan_button->setEnabled(false);
	status->setText(QStringLiteral("scanning %1...").arg(interface));
	scan_read.start<scan_answer>(interface, [interface](ncfg_connection &reader) {
		scan_answer got;

		got.done = reader.wifi_scan(interface, &got.points, &got.stale, &got.error);
		/* The banner, for a scan that failed: see below. */
		if (!got.done) {
			QString ignored;

			got.plan_ok = reader.plan(&got.plan, &ignored);
		}
		return got;
	}, [this, interface](const scan_answer &got) {
		scan_button->setEnabled(true);
		/* Of a radio no longer chosen: its rows are not this one's. */
		if (interface != chosen_interface()) {
			selection_changed();
			return;
		}
		show_scan(interface, got.done, got.points, got.stale, got.error, got.plan_ok, got.plan);
	});
}

void ncfg_wifi_view::show_scan(const QString &interface, bool done,
                               const QList<ncfg_access_point_row> &points, const QString &stale,
                               const QString &error, bool plan_ok, const ncfg_plan_data &plan)
{
	if (!done) {
		scanned.clear();
		table->setRowCount(0);
		qtkit_say_when_empty(table, QString());
		/* **The moment contention actually bites.** Another manager taking
		 * the interface out of the supplicant makes the control socket vanish
		 * for that window, and netcfgd's refusal is then "is wpa_supplicant
		 * running?" -- true, and the wrong question. An operator whose scans
		 * fail every other attempt has no way to guess two daemons are taking
		 * the radio in turns, so the banner is re-read here and its sentence
		 * put after the refusal.
		 */
		show_contention(plan_ok, plan);
		QString said = error;
		if (contention->isVisible()) {
			said += QStringLiteral("\n\n%1").arg(contention->text());
		}
		status->setText(said);
		emit reported(said);
		selection_changed();
		return;
	}

	scanned = points;
	/* The saved list carries an "in range" column derived from this scan, so
	 * it is stale the moment a new one lands. Recomputed here rather than
	 * left until the next refresh, because the operator who just pressed
	 * scan is the one reading it. */
	show_saved();
	qtkit_say_when_empty(table, tr("No network heard in this scan"));
	table->setRowCount(points.size());
	int joinable = 0;
	for (int row = 0; row < points.size(); row++) {
		const ncfg_access_point_row &point = points.at(row);
		if (point.joinable()) {
			joinable++;
		}
		const QString cells[column_count] = {
			/* The strength first, on NM's curve, and the dBm beside it
			 * for whoever is placing an access point (10.775). */
			QStringLiteral("%1%  (%2 dBm)")
			    .arg(ncfg_signal_percent(point.signal))
			    .arg(point.signal),
			point.display,
			/* Four words, not two. "secured" on a corporate network
			 * tells an operator to look for a passphrase they do not
			 * have; naming 802.1X says what will be asked for. And
			 * "open" on a network doing opportunistic wireless
			 * encryption is wrong in the other direction -- it asks
			 * for nothing and is still encrypted, so it needs its own
			 * kind of block. 0227. */
			point.enterprise ? QStringLiteral("enterprise")
			         : point.secured ? QStringLiteral("secured")
			                 : point.owe ? QStringLiteral("owe")
			                         : QStringLiteral("open"),
			/* Empty rather than "no": the column answers "which network
			 * block is this" and a word invented for the absent case
			 * would read as a block called "no". */
			point.configured,
			channel_of(point.frequency),
			point.bssid,
		};
		for (int column = 0; column < column_count; column++) {
			auto *item = new QTableWidgetItem(cells[column]);
			if (!point.joinable()) {
				/* Greyed rather than hidden. An access point this
				 * client cannot join is still something the
				 * operator is looking for, and the reason it is
				 * grey is the sentence under the table. */
				item->setForeground(palette().brush(QPalette::Disabled,
				                   QPalette::Text));
			}
			table->setItem(row, column, item);
		}
	}
	table->resizeColumnsToContents();
	table->horizontalHeader()->setStretchLastSection(true);

	/* **"Found nothing" and "could not scan" are different answers**, and an
	 * empty table shown as the first when it is the second is the whole reason
	 * the daemon computes this. It attaches to the supplicant's events before
	 * asking, waits for the completion event, and says here when it did not
	 * arrive -- the radio was busy, the interface went down, the scan outlasted
	 * its patience. The list is then the *previous* scan's.
	 *
	 * First in the sentence rather than appended, for the reason the command
	 * line prints it above the table: a caveat read after the rows is one the
	 * operator has already acted on. */
	QString summary;
	/* **Asked again by itself, twice at the most**: a radio with 6 GHz has more
	 * to look through than netcfgd waits for, and what it found was there for
	 * the next press of `scan` and not for this one. Asking joins the sweep
	 * that is already under way (project.md 10.972). */
	const bool unfinished = stale.contains(QStringLiteral("did not finish within"));
	if (unfinished && looks < 2) {
		looks++;
		summary = QStringLiteral("%1 is still looking; these are what it knew before").arg(interface);
		QTimer::singleShot(200, this, &ncfg_wifi_view::look_on);
	} else if (!stale.isEmpty()) {
		summary = QStringLiteral("%1: these are the previous scan's results -- %2")
		                  .arg(interface, stale);
		if (!points.isEmpty()) {
			summary += QStringLiteral(" (%1 access points, %2 configured)")
			                   .arg(points.size())
			                   .arg(joinable);
		}
	} else if (points.isEmpty()) {
		summary = QStringLiteral("%1 found nothing").arg(interface);
	} else {
		summary = QStringLiteral("%1: %2 access points, %3 configured -- for one that is not, "
		                 "`add` asks for its passphrase")
		                  .arg(interface)
		                  .arg(points.size())
		                  .arg(joinable);
	}
	status->setText(summary);
	emit reported(summary);
	selection_changed();
}

void ncfg_wifi_view::join()
{
	const int row = table->currentRow();
	const QString interface = chosen_interface();
	if (row < 0 || interface.isEmpty()) {
		return;
	}
	/* The network's id, read back out of the column that holds it. The join
	 * is by id and never by SSID: that is what keeps this inside the `wifi`
	 * tier, and it is why an unconfigured row has nothing to send. */
	const QTableWidgetItem *item = table->item(row, 3);
	const QString network = item ? item->text() : QString();
	if (network.isEmpty()) {
		return;
	}

	QString error;
	if (!ncfg_join_network(connection, this, interface, network, &error)) {
		status->setText(error);
		emit reported(error);
		return;
	}
	update_status();
}

void ncfg_wifi_view::switch_wifi()
{
	QString error;

	if (!connection->wifi_switch(wifi_off, &error)) {
		status->setText(error);
		emit reported(error);
		return;
	}
	/* The daemon hears the switch itself a moment later, and tells. */
	switch_button->setEnabled(false);
	status->setText(wifi_off ? tr("Wi-Fi is turned on") : tr("Wi-Fi is turned off"));
	QTimer::singleShot(1000, this, &ncfg_wifi_view::update_status);
}

void ncfg_wifi_view::leave()
{
	const QString interface = chosen_interface();
	if (interface.isEmpty()) {
		return;
	}

	QString error;
	if (!connection->wifi_disconnect(interface, &error)) {
		status->setText(error);
		emit reported(error);
		return;
	}
	update_status();
}

void ncfg_wifi_view::selection_changed()
{
	/* A radio this view can act on, which needs netcfgd to have answered:
	 * the combo keeps its entries across a blip so the operator's choice
	 * survives, and they are not something to offer actions against while
	 * nothing can be asked about them. */
	const bool have_radio = reachable && !chosen_interface().isEmpty();
	const int row = table->currentRow();
	const QTableWidgetItem *configured = row >= 0 ? table->item(row, 3) : nullptr;

	/* Everything wireless needs a radio netcfgd has been *given*, not merely
	 * one that exists: scanning goes over a supplicant's control socket, and
	 * netcfgd runs no supplicant on a radio nobody activated. Enabling these
	 * anyway would teach the boundary one failure at a time, which is what the
	 * `join` button below already refuses to do. */
	const bool usable = have_radio && chosen_radio.activated;

	/* Offered only where activating could work. A radio another manager holds
	 * is one netcfgd declines to take while that manager runs, so the button
	 * would do nothing -- the status line says who to stop instead. */
	activate_button->setVisible(have_radio && !chosen_radio.activated);
	activate_button->setEnabled(have_radio && !chosen_radio.activated
	                && !chosen_radio.supplicant);

	scan_button->setEnabled(usable);
	leave_button->setEnabled(usable);
	if (!have_radio) {
		switch_button->setEnabled(false);
	}
	/* Enabled only for a row that names a `network` block. The button is the
	 * honest place to express 0013's boundary: offering it and answering with
	 * a refusal would teach the operator the rule one failure at a time. */
	const bool joinable = configured && !configured->text().isEmpty();
	join_button->setEnabled(usable && joinable);
	/* The mirror image: `add` is for a row that has *no* block yet. A row with
	 * one is already configured, and offering to add it again would be
	 * offering the refusal the daemon gives by name. */
	add_button->setEnabled(usable && row >= 0 && !joinable);
	/* Writing a block needs no radio and no scan, only a daemon to write it. */
	hidden_button->setEnabled(reachable);
}

/* Hand the chosen radio to netcfgd, and look at what it can see.
 *
 * The scan follows immediately because activating is only ever a step towards
 * it -- an operator who pressed this wants the list, not a second button. */
void ncfg_wifi_view::activate()
{
	const QString interface = chosen_interface();
	if (interface.isEmpty()) {
		return;
	}

	QString error;
	if (!connection->set_radio(interface, true, &error)) {
		status->setText(error);
		emit reported(error);
		return;
	}

	/* Once the read after it has drawn: whether the radio is netcfgd's is
	 * what that read says. */
	scan_after_read = true;
	refresh();
}

void ncfg_wifi_view::add()
{
	const int row = table->currentRow();
	if (row < 0) {
		return;
	}
	/* Straight off the selected row rather than retyped. The hex is what the
	 * radio actually saw, and a network whose name does not render as text is
	 * exactly the one somebody would type wrongly. */
	const QTableWidgetItem *shown = table->item(row, 1);
	if (!shown || row >= scanned.size()) {
		return;
	}
	/* From the scan row rather than from the cell it was rendered into. The
	 * text is display vocabulary and reading it back is a comparison that
	 * breaks the moment the word changes -- which it just did, when
	 * `enterprise` became a third value the column can hold. */
	const ncfg_access_point_row &point = scanned.at(row);

	/* **An OWE network is told apart from an open one.** `secured` is false
	 * for both, and the open block this dialog used to write does not
	 * associate with an access point doing opportunistic wireless
	 * encryption -- that is `key_mgmt=OWE` with management frame protection
	 * required. `wifi_add` can say `owe` now, where 0227 found it could not. */
	ncfg_add_network_dialog dialog(connection, point.ssid, shown->text(), point.secured,
	                   point.enterprise, this);
	if (point.owe) {
		dialog.set_owe();
	}
	if (ncfg_exec(&dialog) != QDialog::Accepted) {
		return;
	}
	/* Re-scan rather than patching the row: the daemon has re-read its
	 * configuration, so `configured` has changed for this access point and
	 * possibly for others, and asking is cheaper than being clever. */
	/* Copied first: the scan rebuilds the table, and with it the item and
	 * the row the two below were read from. */
	const QString ssid = point.ssid;
	const QString label = shown->text();
	scan();
	begin_join(ssid, dialog.chosen_id(), label);
}
