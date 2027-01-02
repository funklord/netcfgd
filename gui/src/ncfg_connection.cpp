/*
 * ncfg_connection.cpp -- the conversion described in ncfg_connection.h.
 *
 * Everything here is the same three lines: ask the C layer, turn its structs
 * into Qt types, free them. There is no walking of JSON in this file and there
 * must not be one again -- the models are below the seam (gui/project.md sec 3)
 * and the reason they moved is that three more screens would have made the
 * walking the pattern.
 */
#include "ncfg_connection.h"

#include "settle_wait.h"

extern "C" {
#include "ncfg_fuzznet.h"
#include "ncfg_ovpn.h"
#include "ncfg_wgadd.h"
#include "ncfg_wgquick.h"
}

#include <cstdlib>
#include <QCoreApplication>
#include <QDateTime>
#include <QCryptographicHash>
#include <QFile>
#include <QLoggingCategory>
#include <QMutex>
#include <QMutexLocker>

#include <cstdlib>
#include <cstring>

#include <QRegularExpression>

namespace {

/*
 * A C string from the model structs into a QString.
 *
 * UTF-8 because the reader below the seam has already unescaped into it,
 * surrogate pairs included -- so this is a decode of known-good bytes rather
 * than a place that has to be careful. NULL becomes empty rather than
 * asserting: a field the daemon did not send is a field a screen leaves blank,
 * and crashing a client over it would be the worse answer.
 */
QString from_c(const char *text)
{
	return text ? QString::fromUtf8(text) : QString();
}

/*
 * What a device is doing, in one word.
 *
 * netcfgd reports `up` and `carrier` separately, and the difference is the
 * whole of "no cable" versus "not configured" -- 0011 and the shim's device
 * states both turn on it, so flattening them into "up" here would throw away
 * the distinction an operator most needs at a glance.
 *
 * The flattening happens on this side of the seam and not below it because
 * "down" and "no cable" are words for a person to read. client/ keeps the two
 * booleans, which is the fact; this picks the word, which is presentation.
 */
QString state_of(const ncfg_link_t &link)
{
	if (!link.up) {
		return QStringLiteral("down");
	}
	if (!link.carrier) {
		return QStringLiteral("no cable");
	}
	return QStringLiteral("up");
}

ncfg_note_row note_of(const ncfg_note_t &note)
{
	ncfg_note_row row;

	row.message = from_c(note.message);
	row.interface = from_c(note.interface);
	row.detail = from_c(note.detail);
	row.remedy = from_c(note.remedy);
	row.consent = from_c(note.consent);
	row.field = from_c(note.field);
	row.desired = from_c(note.desired);
	row.observed = from_c(note.observed);
	return row;
}

void notes_into(const ncfg_note_t *items, size_t count, QList<ncfg_note_row> *out)
{
	for (size_t i = 0; i < count; i++) {
		out->append(note_of(items[i]));
	}
}

} /* namespace */

QString ncfg_link_state_shown(const ncfg_link_row &link)
{
	if (link.speed <= 0 || link.state != QLatin1String("up")) {
		return link.state;
	}
	QString shown = QStringLiteral("%1, %2 Mb/s").arg(link.state).arg(link.speed);
	if (link.duplex == QLatin1String("half")) {
		shown += QStringLiteral(" half");
	}
	return shown;
}

QString ncfg_link_hardware_shown(const ncfg_link_row &link, QString *full)
{
	/* The database's company names carry their legal form -- "Broadcom Inc.
	 * and subsidiaries", "Intel Corporation" -- which a column has no room
	 * for and a reader does not need; the tooltip keeps them whole. */
	QString vendor = link.vendor;
	static const char *const forms[] = { " Inc. and subsidiaries", " Technologies", " Corporation",
		" Semiconductor Corp.", " Semiconductor Co., Ltd.", " Co., Ltd.", " Corp.", " Inc.",
		", Inc.", " Ltd.", " GmbH", " AG" };
	for (const char *form : forms) {
		if (vendor.endsWith(QLatin1String(form))) {
			vendor.chop(static_cast<int>(strlen(form)));
			break;
		}
	}
	/* A model the database qualifies with the board it sits on keeps the
	 * chip: "NetXtreme BCM5715 Gigabit Ethernet (NC326i ...)". */
	QString model = link.model;
	const int board = model.indexOf(QStringLiteral(" ("));
	if (board > 0) {
		model.truncate(board);
	}
	if (full) {
		QStringList said;
		if (!link.vendor.isEmpty()) {
			said << link.vendor;
		}
		if (!link.model.isEmpty()) {
			said << link.model;
		}
		if (!link.driver.isEmpty()) {
			said << QStringLiteral("driver %1").arg(link.driver);
		}
		*full = said.join(QStringLiteral("\n"));
	}
	return QStringList { vendor, model }.filter(QRegularExpression(QStringLiteral("."))).join(
	    QLatin1Char(' '));
}

QString ncfg_link_in_use_shown(const ncfg_link_row &link, QString *full)
{
	if (link.in_use.isEmpty()) {
		if (full) {
			full->clear();
		}
		return QString();
	}
	/* Each line is `WHAT for|from ADDRESS`, or `and N more`: the cell counts
	 * each WHAT, the tooltip keeps the lines. */
	const QStringList uses = link.in_use.split(QStringLiteral("; "), Qt::SkipEmptyParts);
	QStringList       kinds;
	QList<int>        counts;
	for (const QString &use : uses) {
		int at = use.indexOf(QStringLiteral(" for "));
		if (at < 0) {
			at = use.indexOf(QStringLiteral(" from "));
		}
		if (at < 0) {
			if (!counts.isEmpty() && use.startsWith(QStringLiteral("and "))) {
				counts.last() += use.mid(4).section(QLatin1Char(' '), 0, 0).toInt();
			}
			continue;
		}
		const QString kind = use.left(at);
		const int     known = kinds.indexOf(kind);
		if (known < 0) {
			kinds << kind;
			counts << 1;
		} else {
			counts[known]++;
		}
	}
	QStringList shown;
	for (int i = 0; i < kinds.size(); i++) {
		shown << (counts.at(i) > 1 ? QStringLiteral("%1 (%2)").arg(kinds.at(i)).arg(counts.at(i))
		                           : kinds.at(i));
	}
	if (full) {
		*full = uses.join(QLatin1Char('\n')) +
		    QStringLiteral("\n\nnetcfgd will not disrupt this link while it is in use, unless an "
		                   "apply names it with --allow-disruption.");
	}
	return shown.join(QStringLiteral(", "));
}

QString ncfg_link_addresses_shown(const ncfg_link_row &link)
{
	if (link.delegated.isEmpty()) {
		return link.addresses;
	}
	const QString delegated = QStringLiteral("delegated %1").arg(link.delegated);
	return link.addresses.isEmpty() ? delegated
	                                : QStringLiteral("%1; %2").arg(link.addresses, delegated);
}

QString ncfg_config_quoted(const QString &text)
{
	QString out = text;

	out.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
	out.replace(QLatin1Char('"'), QStringLiteral("\\\""));
	out.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
	out.replace(QLatin1Char('\t'), QStringLiteral("\\t"));
	return QStringLiteral("\"%1\"").arg(out);
}

QString ncfg_link_held_off_shown(const ncfg_link_row &link)
{
	if (link.held_off == QLatin1String("place")) {
		return QCoreApplication::translate("ncfg_link", "not needed at %1").arg(link.held_off_at);
	}
	if (link.held_off == QLatin1String("sign_in")) {
		return QCoreApplication::translate("ncfg_link", "waits until %1 is signed in").arg(link.held_off_at);
	}
	return link.held_off.isEmpty() ? QString()
	                               : QCoreApplication::translate("ncfg_link", "waits for a network");
}

QString ncfg_wifi_status_row::summary() const
{
	/* The supplicant's word is kept where it says something: `COMPLETED` is
	 * its own for being on a network, which is what a person asks. */
	const QString word = state == QLatin1String("COMPLETED") ? QStringLiteral("connected") : state;
	QString       line = QStringLiteral("%1: %2").arg(interface, word);
	if (!display.isEmpty()) {
		line += QStringLiteral(" %1 %2").arg(word == state ? QStringLiteral("on") : QStringLiteral("to"),
		                                     display);
	}
	if (!display.isEmpty() && network.isEmpty()) {
		line += QStringLiteral(" -- not from any network block");
	} else if (!network.isEmpty() && network != display) {
		line += QStringLiteral(" (%1)").arg(network);
	}
	/* Last, and whatever else the line says: a radio that is switched off
	 * reads as one in range of nothing, and this is the only difference. */
	if (!blocked.isEmpty()) {
		line += QStringLiteral(" -- %1").arg(blocked);
	}
	/* Who holds the radio, where it is netcfgd itself: joined, that is all
	 * there is to say; otherwise its own sentence is the reason, which a bare
	 * `DISCONNECTED` is not. */
	if (!own_station.isEmpty()) {
		line += state == QLatin1String("COMPLETED")
		            ? QStringLiteral(" -- by netcfgd's own station")
		            : QStringLiteral(" -- netcfgd's own station: %1").arg(own_station);
	}
	/* What `SCANNING` cannot say: the supplicant stopped trying, which is
	 * credentials or settings and not distance -- a network out of range is
	 * absent from a scan, never disabled (0192). */
	if (!given_up.isEmpty()) {
		line += QStringLiteral(" -- gave up on %1 after repeated failures, usually a wrong "
		                       "passphrase")
		            .arg(given_up.join(QStringLiteral(", ")));
	}
	return line;
}

namespace {

const QLoggingCategory &read_log()
{
	static const QLoggingCategory category("netcfgd.gui.read", QtInfoMsg);

	return category;
}

/* Kept for the next read: more is a client per thread of the pool, and a pane
 * reads one thing at a time. */
constexpr int READERS_KEPT = 4;

} /* namespace */

struct ncfg_readers {
	QMutex                 lock;
	quint64                opened = 0;
	QList<ncfg_client_t *> idle;

	~ncfg_readers()
	{
		for (ncfg_client_t *one : std::as_const(idle)) {
			ncfg_client_close(one);
		}
	}
};

ncfg_connection::ncfg_connection(QObject *parent)
    : QObject(parent), readers(std::make_shared<ncfg_readers>())
{
}

void ncfg_connection::readers_moved()
{
	QList<ncfg_client_t *> closing;

	{
		const QMutexLocker held(&readers->lock);

		readers->opened++;
		closing.swap(readers->idle);
	}
	for (ncfg_client_t *one : std::as_const(closing)) {
		ncfg_client_close(one);
	}
}

quint64 ncfg_connection::opened_count() const
{
	const QMutexLocker held(&readers->lock);

	return readers->opened;
}

ncfg_connection::reader_spec ncfg_connection::reader() const
{
	reader_spec spec;

	spec.readers = readers;
	spec.opened = opened_count();
	if (!client) {
		return spec;
	}
	spec.path = path;
	spec.node = node_key;
	if (!node_key.isEmpty()) {
		char       socket[1100];
		int        via_root = 0;
		const auto key = node_key.toUtf8();

		/* The shared record, read here on the window's thread. */
		if (ncfg_fuzznet_route_for(key.constData(), socket, sizeof(socket), &via_root)) {
			spec.route = QByteArray(socket);
			spec.via_root = via_root != 0;
		}
	}
	return spec;
}

bool ncfg_connection::read_with(const reader_spec &spec,
                                const std::function<void(ncfg_connection &)> &read)
{
	ncfg_client_t *used = nullptr;
	char           message[NCFG_ERROR_MAX] = "";

	if (spec.readers) {
		const QMutexLocker held(&spec.readers->lock);

		if (spec.readers->opened == spec.opened && !spec.readers->idle.isEmpty()) {
			used = spec.readers->idle.takeLast();
		}
	}
	if (!used && !spec.node.isEmpty() && !spec.route.isEmpty()) {
		const QByteArray key = spec.node.toUtf8();

		/* No settle wait: that draws a window, and a read writes nothing. */
		used = ncfg_client_open_at(key.constData(), message, sizeof(message));
		ncfg_client_set_route(used, spec.route.constData(), spec.via_root ? 1 : 0);
	} else if (!used && spec.node.isEmpty() && !spec.path.isEmpty()) {
		const QByteArray at = spec.path.toUtf8();

		used = ncfg_client_open(at.constData(), message, sizeof(message));
	} else if (!used && !spec.node.isEmpty()) {
		(void)snprintf(message, sizeof(message), "no way to that host is known");
	}
	if (!used && (!spec.path.isEmpty() || !spec.node.isEmpty())) {
		qCWarning(read_log, "a reader for %s could not be opened: %s",
		          qUtf8Printable(spec.node.isEmpty() ? spec.path : spec.node.left(16)), message);
	}

	ncfg_connection reading;

	reading.client = used;
	reading.path = spec.path;
	reading.node_key = spec.node;
	/* **One status for the whole read** (10.1122): a pane that reads its links,
	 * the inventory and the link sets read the status three times, and across
	 * the estate each is a call of the host per page, one after another. */
	ncfg_client_hold_status(used, 1);
	read(reading);
	used = reading.client;
	reading.client = nullptr;
	if (!used) {
		return false;
	}
	const unsigned answered = ncfg_client_hold_status(used, 0);

	if (answered > 1) {
		qCDebug(read_log, "a read of %s took %u statuses from one",
		        qUtf8Printable(spec.node.isEmpty() ? spec.path : spec.node.left(16)), answered);
	}
	/* Back for the next read, unless it broke or the connection moved since. */
	bool kept = false;

	if (spec.readers && !ncfg_client_broken(used)) {
		const QMutexLocker held(&spec.readers->lock);

		if (spec.readers->opened == spec.opened && spec.readers->idle.size() < READERS_KEPT) {
			spec.readers->idle.append(used);
			kept = true;
		}
	}
	if (!kept) {
		ncfg_client_close(used);
	}
	return true;
}

ncfg_connection::~ncfg_connection()
{
	close();
}

bool ncfg_connection::is_open() const
{
	return client != nullptr && !ncfg_client_broken(client);
}

bool ncfg_connection::reopen_if_broken(QString *error)
{
	/* **Three ways to return false and they are not the same answer**, which
	 * is why each says which it was. This threw the reason away -- `QString
	 * ignored` -- and `reconnect` then failed three checks with nothing to go
	 * on but `not connected` from a later call, which is the message for a
	 * null client and says nothing about why reopening did not work. The
	 * caller in the window ignores all of this and is unaffected; the test is
	 * the reader that needed it. */
	if (client == nullptr && lost.isNull()) {
		if (error) {
			*error = QStringLiteral("there is no connection to reopen");
		}
		return false;
	}
	if (client != nullptr && !ncfg_client_broken(client)) {
		if (error) {
			*error = QStringLiteral("the connection is not broken, so it is left alone");
		}
		return false;
	}
	/* The same path as it was opened on -- **copied**, not passed by
	 * reference. `open` closes first, so the dead client goes with it, and
	 * `close` clears `path`: handing it `path` directly hands it a reference
	 * to the member it is about to empty, so the reopen asked for an empty
	 * path and got `ncfg_client_default_socket()` instead of the socket this
	 * connection was living on. On a machine with no daemon at the default
	 * path that fails, which is how the test caught it; on a machine running
	 * netcfgd it SUCCEEDS, against the system daemon rather than the one the
	 * caller named, and the test passes.
	 *
	 * The error goes to the caller rather than into a local nobody reads: a
	 * failure here leaves no client at all, so a later `links()` says `not
	 * connected` and says nothing about the reopen -- which is the whole
	 * reason this function has an error out-parameter.
	 *
	 * Both halves of this were found separately, one on each branch, and each
	 * fixed only its own: the copy without passing the error on, and the error
	 * passed on without the copy. */
	/*
	 * **And kept where the reopen fails** (10.1076). The daemon may be looked for
	 * while it starts over, as at every upgrade, and a failed `open` leaves neither
	 * client nor path: from then on there was nothing to reopen, and the window and
	 * the tray said `not connected` until they were started again.
	 */
	const bool    at_node = client ? !node_key.isEmpty() : lost_node;
	const QString where = client ? (at_node ? node_key : path) : lost;

	if (at_node ? open_at(where, error) : open(where, error)) {
		return true;
	}
	lost = where;
	lost_node = at_node;
	return false;
}

bool ncfg_connection::open_at(const QString &key, QString *error)
{
	const QByteArray requested = key.toUtf8();

	close();

	char message[NCFG_ERROR_MAX];

	/* Local is the default and needs no node; asking for a host is what starts
	 * one (10.735). One that did not start is not this call's refusal: opening
	 * reaches nothing yet, and the first request says what was wrong. */
	(void)ncfg_fuzznet_user_host(NCFG_FUZZNET_HOST_USE, message, sizeof(message));
	client = ncfg_client_open_at(requested.constData(), message, sizeof(message));
	ncfg_client_set_waiting(client, settle_wait, nullptr);
	if (!client) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	node_key = QString::fromUtf8(requested);
	return true;
}

QString ncfg_connection::node() const
{
	/* Also while it does not answer: no key means this machine, and the window
	 * would take a host that went away for it. */
	return client || !lost_node || lost.isNull() ? node_key : lost;
}

bool ncfg_connection::open(const QString &socket_path, QString *error)
{
	/*
	 * **Copied before `close()`, because the caller may have handed us our own
	 * member.** `close()` clears `path`, so a `socket_path` that aliased it was
	 * emptied underneath this function, the empty string made `ncfg_client_open`
	 * fall back to the default socket, and a client opened on any other path
	 * reconnected to `/run/netcfgd/netcfgd.sock` instead of where it had been.
	 *
	 * `reopen_if_broken` copies into a local now as well, so no caller in this
	 * file still passes the member by reference. This copy stays because it is
	 * the one that holds for a caller who does: the hazard belongs to taking a
	 * reference and then calling `close()`, which is this function's doing
	 * rather than any caller's.
	 *
	 * It presented as a reconnect that did not happen: `reconnect` failed three
	 * checks and the only message available was `not connected`, from a later
	 * call, because a failed `open` has already closed the old client.
	 */
	const QByteArray requested = socket_path.toUtf8();

	close();

	char message[NCFG_ERROR_MAX];

	client = ncfg_client_open(requested.isEmpty() ? nullptr : requested.constData(), message,
	              sizeof(message));
	if (!client) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	path = QString::fromUtf8(ncfg_client_socket_path(client));
	return true;
}

void ncfg_connection::close()
{
	/* What the readers held was of the connection being closed. */
	if (readers) {
		readers_moved();
	}
	if (client) {
		ncfg_client_close(client);
		client = nullptr;
	}
	path.clear();
	node_key.clear();
	lost = QString();
}

QString ncfg_connection::where() const
{
	/* The whole key, never an abbreviation another node could share: this is
	 * the line that says whose network the window changes. */
	const QString key = node();

	return !key.isEmpty() ? QStringLiteral("host %1").arg(key) : client || lost.isNull() ? path : lost;
}

/*
 * How far this machine has got, and through what -- asked rather than derived.
 *
 * **This screen used to work it out.** So did the TDE tray, in its own
 * transcription; so did the NetworkManager shim, in a coarser vocabulary; and
 * the text interface had no notion at all. 0146 settled what the rungs mean and
 * did not settle where they are computed, so four copies drifted. 0243 moved
 * the rule into the daemon and left this to render it.
 */
/* Whether a row survives the filter.
 *
 * Split from the drawing so the rule can be checked without a daemon, a
 * window or a row -- which is the only way its two awkward cases get
 * exercised at all.
 *
 * **An empty category shows in every filter, not in none.** It means a daemon
 * older than this window, and a row that vanishes because two programs
 * disagree about its kind is the worst outcome here: an operator concludes an
 * interface has gone away. Erring towards showing it costs one row in a
 * filtered list and nothing else.
 */
/* How the `configured` flag reads in a cell.
 *
 * **Words rather than a tick or a blank**, because the column has three states
 * and only two of them are the flag. "yes" is a link the document names, "no"
 * is one the machine has that nobody asked for -- a container bridge, a card
 * another manager owns -- and an *empty* cell is a daemon too old to say. A
 * blank standing for "no" would make the third indistinguishable from the
 * second, which is the same collapse `presence` exists to avoid one column
 * over.
 *
 * **And a port is neither** (10.943): a bridge's or bond's port has no
 * `interface` block, so the flag is false, yet netcfgd joins it and raises it.
 * "no" put a LAN bridge's own ports beside `docker0`; it says whose port it
 * is instead.
 */
QString ncfg_configured_word(bool configured, const QString &master)
{
	if (configured) {
		return QStringLiteral("yes");
	}
	if (!master.isEmpty()) {
		return QStringLiteral("port of %1").arg(master);
	}
	return QStringLiteral("no");
}

bool ncfg_link_shows(const QString &category, const QString &wanted)
{
	if (wanted.isEmpty() || wanted == QStringLiteral("all")) {
		return true;
	}
	if (category.isEmpty()) {
		return true;
	}
	return category == wanted;
}

QString ncfg_link_subject(const QList<ncfg_inventory_row> &rows, const QString &name)
{
	for (const ncfg_inventory_row &row : rows) {
		if (row.name != name) {
			continue;
		}
		/* Trust the row, but only when it says something. A daemon older than
		 * this window fills no subject, and an empty one is not a third kind
		 * of block -- it is silence, and silence has to fall through to the
		 * default rather than open an editor for nothing. */
		if (!row.subject.isEmpty()) {
			return row.subject;
		}
		break;
	}
	/* **Interface, for a row that is not in the inventory at all.** That is
	 * what the list holds when the daemon gave none: the kernel's links,
	 * every one of which is an interface. Defaulting the other way would
	 * offer a network editor for `eth0`. */
	return QStringLiteral("interface");
}

QString ncfg_linkset_standing(const QList<ncfg_linkset_row> &sets, const QString &name)
{
	for (const ncfg_linkset_row &known : sets) {
		if (known.name != name) {
			continue;
		}
		/* **"nothing usable" rather than blank.** A group whose members have
		 * all failed is the state an operator most needs to see, and an empty
		 * cell reads as a value the program failed to fetch. */
		return known.active.isEmpty()
		    ? QStringLiteral("nothing usable")
		    : QStringLiteral("using %1").arg(known.active);
	}
	/* A group the daemon did not report on: older than this window, or a row
	 * drawn from a configuration the daemon has not read yet. Nothing is
	 * claimed, which is not the same as nothing being usable. */
	return QString();
}

QString ncfg_linkset_why(const QList<ncfg_linkset_row> &sets, const QString &name)
{
	for (const ncfg_linkset_row &known : sets) {
		if (known.name != name) {
			continue;
		}
		QStringList lost;
		for (const ncfg_linkset_member_row &member : known.members) {
			if (member.name == known.active || member.ineligible.isEmpty()) {
				continue;
			}
			lost << QStringLiteral("%1 %2").arg(member.name, member.ineligible);
		}
		const QString because = lost.isEmpty()
		    ? QStringLiteral("every other member is ready")
		    : lost.join(QStringLiteral(", "));
		return known.active.isEmpty()
		    ? QStringLiteral("\"%1\" has nothing it can use: %2").arg(name, because)
		    : QStringLiteral("\"%1\" is using %2; %3").arg(name, known.active, because);
	}
	return QStringLiteral("netcfgd reports nothing about \"%1\". A group it has not read "
	              "yet, or a daemon older than this window.")
	    .arg(name);
}

bool ncfg_connection::connectivity(ncfg_connectivity_row *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_connectivity_row();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_connectivity_t answer = {};
	char message[NCFG_ERROR_MAX];

	if (!ncfg_client_connectivity(client, &answer, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	out->rung = answer.rung;
	out->connected = answer.connected;
	out->portal_interface = QString::fromUtf8(answer.portal_interface);
	out->portal_url = QString::fromUtf8(answer.portal_url);
	out->step = from_c(answer.step);
	out->what = from_c(answer.what);
	out->advice = from_c(answer.advice);
	out->interface = from_c(answer.interface);
	out->label = from_c(answer.label);
	out->wireless = answer.wireless;
	ncfg_connectivity_free(&answer);
	return true;
}

/* Every link this machine has or has been told about.
 *
 * An empty answer is a daemon older than this window, not a machine with no
 * links -- the caller falls back to `links()` rather than drawing nothing.
 */
bool ncfg_connection::inventory(QList<ncfg_inventory_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_inventory_t found = {};
	char message[NCFG_ERROR_MAX];

	if (!ncfg_client_inventory(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < found.count; i++) {
		ncfg_inventory_row row;
		row.name = from_c(found.items[i].name);
		row.category = from_c(found.items[i].category);
		row.presence = from_c(found.items[i].presence);
		row.configured = found.items[i].configured != 0;
		row.subject = from_c(found.items[i].subject);
		row.carrier = from_c(found.items[i].carrier);
		row.sets = from_c(found.items[i].sets);
		row.master = from_c(found.items[i].master);
		*out << row;
	}
	ncfg_inventory_free(&found);
	return true;
}

bool ncfg_connection::linksets(QList<ncfg_linkset_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_linksets_t found = {};
	char message[NCFG_ERROR_MAX];

	if (!ncfg_client_linksets(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < found.count; i++) {
		ncfg_linkset_row row;
		row.name = from_c(found.items[i].name);
		row.active = from_c(found.items[i].active);
		row.interface = from_c(found.items[i].interface);
		for (size_t j = 0; j < found.items[i].count; j++) {
			ncfg_linkset_member_row member;
			member.name = from_c(found.items[i].members[j].name);
			member.interface = from_c(found.items[i].members[j].interface);
			member.ineligible = from_c(found.items[i].members[j].ineligible);
			member.metric = found.items[i].members[j].metric;
			row.members << member;
		}
		*out << row;
	}
	ncfg_linksets_free(&found);
	return true;
}

bool ncfg_connection::links(QList<ncfg_link_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_links_t links = {};
	char message[NCFG_ERROR_MAX];

	if (!ncfg_client_links(client, &links, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < links.count; i++) {
		const ncfg_link_t &link = links.items[i];
		ncfg_link_row row;

		row.name = from_c(link.name);
		/* An empty kind is what the kernel reports for a real NIC, and
		 * the shim already learned not to guess from the name -- `eth0`
		 * is a convention, not a fact. */
		row.kind = from_c(link.kind);
		row.category = from_c(link.category);
		if (row.kind.isEmpty()) {
			row.kind = QStringLiteral("device");
		}
		row.state = state_of(link);
		row.speed = link.speed;
		row.duplex = from_c(link.duplex);
		row.mac = from_c(link.mac);
		row.vendor = from_c(link.vendor);
		row.model = from_c(link.model);
		row.driver = from_c(link.driver);
		row.in_use = from_c(link.in_use);
		row.addresses = from_c(link.addresses);
		row.delegated = from_c(link.delegated);
		row.held_off = from_c(link.held_off);
		row.held_off_at = from_c(link.held_off_at);
		row.default_route = link.default_route != 0;
		row.mtu = link.mtu;
		row.wireless = link.wireless != 0;
		row.main_radio = link.main_radio != 0;
		row.network = from_c(link.network);
		out->append(row);
	}

	ncfg_links_free(&links);
	return true;
}

bool ncfg_connection::plan(ncfg_plan_data *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_plan_data();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_plan_t plan = {};
	char message[NCFG_ERROR_MAX];

	if (!ncfg_client_plan_of(client, &plan, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < plan.action_count; i++) {
		const ncfg_action_t &action = plan.actions[i];
		ncfg_action_row row;

		row.id = action.id;
		row.op = from_c(action.op);
		row.interface = from_c(action.interface);
		row.field = from_c(action.field);
		row.desired = from_c(action.desired);
		row.observed = from_c(action.observed);
		row.reversible = action.reversible != 0;
		out->actions.append(row);
	}

	notes_into(plan.warnings, plan.warning_count, &out->warnings);
	notes_into(plan.refusals, plan.refusal_count, &out->refusals);
	notes_into(plan.stranded, plan.stranded_count, &out->stranded);

	ncfg_client_plan_free(&plan);
	return true;
}

bool ncfg_connection::apply(unsigned confirm_seconds, const ncfg_consent_rows &consent,
                QList<ncfg_record_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_journal_t journal = {};
	char message[NCFG_ERROR_MAX];

	/* The Qt strings have to outlive the call, so the byte arrays are held
	 * here and only pointers into them go into the C struct. Building the
	 * pointer array from temporaries would hand the C layer memory that had
	 * already gone -- and the failure would be an operator consenting to a
	 * name nobody typed. */
	QList<QByteArray> disrupt_bytes;
	QList<QByteArray> strand_bytes;
	QList<const char *> disrupt;
	QList<const char *> strand;
	for (const QString &name : consent.disrupt) {
		disrupt_bytes.append(name.toUtf8());
	}
	for (const QString &name : consent.strand) {
		strand_bytes.append(name.toUtf8());
	}
	for (const QByteArray &name : disrupt_bytes) {
		disrupt.append(name.constData());
	}
	for (const QByteArray &name : strand_bytes) {
		strand.append(name.constData());
	}

	const ncfg_consent_t given = {
		disrupt.isEmpty() ? nullptr : disrupt.constData(),
		static_cast<size_t>(disrupt.size()),
		strand.isEmpty() ? nullptr : strand.constData(),
		static_cast<size_t>(strand.size()),
	};

	if (!ncfg_client_apply(client, confirm_seconds, consent.isEmpty() ? nullptr : &given,
	               &journal, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < journal.count; i++) {
		const ncfg_record_t &record = journal.items[i];
		ncfg_record_row row;

		row.id = record.id;
		row.op = from_c(record.op);
		row.interface = from_c(record.interface);
		row.outcome = from_c(record.outcome);
		row.detail = from_c(record.detail);
		out->append(row);
	}

	ncfg_client_journal_free(&journal);
	return true;
}

ncfg_tiers_t ncfg_connection::tiers()
{
	ncfg_tiers_t held = {};
	char message[NCFG_ERROR_MAX];

	if (!client || !ncfg_client_tiers(client, &held, message, sizeof(message))) {
		// Nothing granted, which the caller reads as "could not tell" rather
		// than as "not allowed" -- see the header.
		return ncfg_tiers_t{};
	}
	return held;
}

unsigned ncfg_connection::confirm_default()
{
	unsigned seconds = 0;
	char message[NCFG_ERROR_MAX];

	if (!client || !ncfg_client_confirm_default(client, &seconds, message, sizeof(message))) {
		// Could not ask -- an older daemon, or one that refused `show`. Zero,
		// and the dialog keeps its own default, which is the same answer as a
		// machine that names none.
		return 0;
	}
	return seconds;
}

bool ncfg_connection::wifi_add(const QString &ssid, const QString &id,
                   const QString &passphrase, const QString &proto, bool hidden,
                   const eap_request *eap, QString *error, bool owe)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	/* Held here so the pointers below outlive the call. Temporaries would be
	 * gone before the C layer read them, and one of them is a passphrase. */
	const QByteArray ssid_bytes = ssid.toUtf8();
	const QByteArray id_bytes = id.toUtf8();
	const QByteArray passphrase_bytes = passphrase.toUtf8();
	const QByteArray proto_bytes = proto.toUtf8();

	ncfg_network_t network = {};
	network.ssid = ssid_bytes.constData();
	/* Empty means "not given" rather than "given as empty": the daemon
	 * derives an id from the ssid, and applies its own defaults, and a client
	 * sending empty strings would be inventing answers on its behalf. */
	network.id = id.isEmpty() ? nullptr : id_bytes.constData();
	network.passphrase = passphrase.isEmpty() ? nullptr : passphrase_bytes.constData();
	network.proto = proto.isEmpty() ? nullptr : proto_bytes.constData();
	network.hidden = hidden ? 1 : 0;
	network.metric = -1;
	network.owe = owe ? 1 : 0;

	/* Held at this scope for the same reason as the members above: the C
	 * layer reads the pointers during the call, and a QByteArray built inside
	 * the `if` would be gone before it did. */
	QByteArray  method_bytes;
	QByteArray  identity_bytes;
	QByteArray  anonymous_bytes;
	QByteArray  phase2_bytes;
	QByteArray  ca_cert_bytes;
	QByteArray  client_cert_bytes;
	QByteArray  server_bytes;
	QByteArray  ca_bytes;
	ncfg_eap_t  eap_fields = {};
	if (eap) {
		method_bytes = eap->method.toUtf8();
		identity_bytes = eap->identity.toUtf8();
		anonymous_bytes = eap->anonymous_identity.toUtf8();
		phase2_bytes = eap->phase2.toUtf8();
		ca_cert_bytes = eap->ca_cert.toUtf8();
		client_cert_bytes = eap->client_cert.toUtf8();

		eap_fields.method = method_bytes.constData();
		eap_fields.identity = identity_bytes.constData();
		/* Empty means "not given" rather than "given as empty", the same
		 * distinction the members above draw: an empty string sent as a
		 * value is this window answering on the operator's behalf. */
		eap_fields.anonymous_identity =
		    eap->anonymous_identity.isEmpty() ? nullptr : anonymous_bytes.constData();
		eap_fields.phase2 = eap->phase2.isEmpty() ? nullptr : phase2_bytes.constData();
		eap_fields.ca_cert = eap->ca_cert.isEmpty() ? nullptr : ca_cert_bytes.constData();
		eap_fields.client_cert =
		    eap->client_cert.isEmpty() ? nullptr : client_cert_bytes.constData();
		server_bytes = eap->server_names.toUtf8();
		ca_bytes = eap->ca_certificate.toUtf8();
		eap_fields.domain_suffix_match = eap->server_names.isEmpty() ? nullptr : server_bytes.constData();
		eap_fields.ca_certificate = eap->ca_certificate.isEmpty() ? nullptr : ca_bytes.constData();
		network.eap = &eap_fields;
	}

	if (!ncfg_client_wifi_add(client, &network, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::secret_put(const QString &name, const QString &value, bool replace,
                QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	/* Held so the pointers outlive the call, as wifi_add() does, and one of
	 * them is a credential. */
	const QByteArray name_bytes = name.toUtf8();
	const QByteArray value_bytes = value.toUtf8();

	if (!ncfg_client_secret_put(client, name_bytes.constData(), value_bytes.constData(),
	              replace ? 1 : 0, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

QString ncfg_dns_row::summary() const
{
	if (mode.isEmpty() || mode == QStringLiteral("none")) {
		return QStringLiteral(
		    "not managed by netcfgd -- whatever wrote /etc/resolv.conf still owns it");
	}
	if (!managing) {
		return QStringLiteral("%1, not in effect yet").arg(mode);
	}
	QString line = mode;
	if (!servers.isEmpty()) {
		line += QStringLiteral(" -- %1").arg(servers.join(QStringLiteral(", ")));
	}
	return line;
}

bool ncfg_connection::saved_networks(QList<ncfg_saved_network_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_saved_networks_t networks = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_saved_networks(client, &networks, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < networks.count; i++) {
		ncfg_saved_network_row row;
		row.id = QString::fromUtf8(networks.items[i].id ? networks.items[i].id : "");
		row.name = QString::fromUtf8(networks.items[i].name ? networks.items[i].name : "");
		row.ssid = QString::fromUtf8(networks.items[i].ssid ? networks.items[i].ssid : "");
		row.security =
		    QString::fromUtf8(networks.items[i].security ? networks.items[i].security : "");
		row.proto = QString::fromUtf8(networks.items[i].proto ? networks.items[i].proto : "");
		row.credential = QString::fromUtf8(
		    networks.items[i].credential ? networks.items[i].credential : "");
		row.metric = networks.items[i].metric;
		row.autoconnect = networks.items[i].autoconnect != 0;
		row.hidden = networks.items[i].hidden != 0;
		row.metered = networks.items[i].metered != 0;
		row.bssid = from_c(networks.items[i].bssid);
		row.roam = networks.items[i].roam != 0;
		row.roam_signal = networks.items[i].roam_signal;
		row.roam_interval = networks.items[i].roam_interval;
		row.roam_slow_interval = networks.items[i].roam_slow_interval;
		for (size_t at = 0; at < networks.items[i].route_count; at++) {
			ncfg_route_row route;
			route.destination = from_c(networks.items[i].routes[at].destination);
			route.via = from_c(networks.items[i].routes[at].via);
			route.metric = networks.items[i].routes[at].metric;
			route.src = from_c(networks.items[i].routes[at].src);
			route.table = networks.items[i].routes[at].table;
			route.onlink = networks.items[i].routes[at].onlink != 0;
			row.routes << route;
		}
		row.dns_mode = from_c(networks.items[i].dns.mode);
		row.dns_servers = from_c(networks.items[i].dns.server_text);
		row.dns_search = from_c(networks.items[i].dns.search);
		row.dns_domains = from_c(networks.items[i].dns.domains);
		row.dns_transport = from_c(networks.items[i].dns.transport);
		row.dns_dnssec = from_c(networks.items[i].dns.dnssec);
		row.dns_host_mode = from_c(networks.items[i].dns.host_mode);
		row.credential_reference = from_c(networks.items[i].credential_reference);
		row.eap_method = from_c(networks.items[i].eap_method);
		row.identity = from_c(networks.items[i].identity);
		row.anonymous_identity = from_c(networks.items[i].anonymous_identity);
		row.phase2 = from_c(networks.items[i].phase2);
		row.domain_suffix_match = from_c(networks.items[i].domain_suffix_match);
		row.ca_cert = from_c(networks.items[i].ca_cert);
		row.client_cert = from_c(networks.items[i].client_cert);
		row.private_key = from_c(networks.items[i].private_key);
		row.unmodelled = from_c(networks.items[i].unmodelled);
		row.hook_count = int(networks.items[i].hook_count);
		for (size_t at = 0; at < networks.items[i].source_count; at++) {
			ncfg_address_source_row source;
			source.source = from_c(networks.items[i].sources[at].source);
			source.address = from_c(networks.items[i].sources[at].address);
			source.options = from_c(networks.items[i].sources[at].options);
			row.sources << source;
		}
		out->append(row);
	}
	ncfg_saved_networks_free(&networks);
	return true;
}

bool ncfg_connection::dns(ncfg_dns_row *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_dns_row();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_dns_t answer = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_dns(client, &answer, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	out->mode = QString::fromUtf8(answer.mode ? answer.mode : "");
	for (size_t i = 0; i < answer.server_count; i++) {
		out->servers << QString::fromUtf8(answer.servers[i] ? answer.servers[i] : "");
	}
	for (size_t i = 0; i < answer.search_count; i++) {
		out->search << QString::fromUtf8(answer.search[i] ? answer.search[i] : "");
	}
	out->domains = QString::fromUtf8(answer.domains ? answer.domains : "");
	out->transport = QString::fromUtf8(answer.transport ? answer.transport : "");
	out->dnssec = QString::fromUtf8(answer.dnssec ? answer.dnssec : "");
	out->managing = answer.managing != 0;
	out->unmodelled = QString::fromUtf8(answer.unmodelled ? answer.unmodelled : "");
	ncfg_dns_free(&answer);
	return true;
}

bool ncfg_connection::config_put(const QString &name, const QString &text, bool replace,
    QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_config_put(client, name.toUtf8().constData(), text.toUtf8().constData(),
	    replace ? 1 : 0, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::config_put_confirmed(const QString &name, const QString &text, bool replace,
    unsigned seconds, QString *error)
{
	char message[NCFG_ERROR_MAX] = "not connected";

	if (client && ncfg_client_config_put_confirmed(client, name.toUtf8().constData(),
	        text.toUtf8().constData(), replace ? 1 : 0, seconds, message, sizeof(message))) {
		return true;
	}
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::log(QList<ncfg_log_row> *out, QString *error)
{
	char               message[NCFG_ERROR_MAX] = "not connected";
	ncfg_log_entries_t found = {};

	out->clear();
	if (!client || !ncfg_client_log(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_log_entry_t &one = found.items[i];

		out->append({ one.at_ms, QString::fromUtf8(one.level), QString::fromUtf8(one.subsystem),
		    QString::fromUtf8(one.text) });
	}
	ncfg_log_entries_free(&found);
	return true;
}

bool ncfg_connection::traffic(ncfg_traffic_look *out, QString *error)
{
	char                   message[NCFG_ERROR_MAX] = "not connected";
	ncfg_traffic_devices_t found = {};

	*out = ncfg_traffic_look();
	if (!client || !ncfg_client_traffic(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->over_ms = found.over_ms;
	out->uncounted = found.uncounted;
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_traffic_device_t &one = found.items[i];

		out->devices.append({ QString::fromUtf8(one.address), QString::fromUtf8(one.mac),
		    QString::fromUtf8(one.name), one.down, one.up, one.connections });
	}
	ncfg_traffic_devices_free(&found);
	return true;
}

bool ncfg_connection::firewall_import(ncfg_firewall_import_rows *out, QString *error)
{
	char          message[NCFG_ERROR_MAX] = "not connected";
	ncfg_import_t found = {};

	*out = ncfg_firewall_import_rows();
	if (!client || !ncfg_client_firewall_import(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->text = QString::fromUtf8(found.text ? found.text : "");
	out->name = QString::fromUtf8(found.name ? found.name : "firewall");
	for (size_t i = 0; i < found.left_count; i++) {
		out->left << QStringLiteral("%1\n    %2").arg(QString::fromUtf8(found.left[i]),
		    QString::fromUtf8(found.left_why[i]));
	}
	for (size_t i = 0; i < found.note_count; i++) {
		out->notes << QString::fromUtf8(found.notes[i]);
	}
	ncfg_import_free(&found);
	return true;
}

bool ncfg_connection::probe_put(const QString &name, const QString &text, bool replace,
    QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_probe_put(client, name.toUtf8().constData(), text.toUtf8().constData(),
	    replace ? 1 : 0, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::probes(QList<ncfg_probe_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_probes_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_probes(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < found.count; i++) {
		ncfg_probe_row row;
		row.name = from_c(found.items[i].name);
		row.directory = from_c(found.items[i].directory);
		row.text = from_c(found.items[i].text);
		row.editable = found.items[i].editable != 0;
		out->append(row);
	}
	ncfg_client_probes_free(&found);
	return true;
}

bool ncfg_connection::profile_delete(const QString &name, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray which = name.toUtf8();
	if (!ncfg_client_profile_delete(client, which.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::profile_set(const QString &name, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray chosen = name.toUtf8();
	/* An empty name is "stop using a profile", which the client spells as no
	 * name at all rather than as an empty one. */
	const char *which = name.isEmpty() ? nullptr : chosen.constData();
	if (!ncfg_client_profile_set(client, which, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

QStringList ncfg_connection::link_names()
{
	QList<ncfg_link_row> rows;
	QString              ignored;
	QStringList          out;

	if (links(&rows, &ignored)) {
		for (const ncfg_link_row &row : rows) {
			out << row.name;
		}
	}
	return out;
}

QStringList ncfg_connection::stored_secret_references()
{
	QList<ncfg_secret_row> rows;
	QString                ignored;
	QStringList            out;

	if (secrets(&rows, &ignored)) {
		for (const ncfg_secret_row &row : rows) {
			if (row.stored) {
				out << QStringLiteral("@secret:%1").arg(row.name);
			}
		}
	}
	out.sort();
	return out;
}

QStringList ncfg_connection::own_station_radios()
{
	QList<ncfg_device_row> rows;
	QString                ignored;
	QStringList            out;

	if (!devices(&rows, &ignored)) {
		return out;
	}
	for (const ncfg_device_row &row : rows) {
		ncfg_device_config config;
		if (row.policy == QLatin1String("wifi") && device_config(row.name, &config, &ignored) &&
		    config.wifi_backend == QLatin1String("netcfgd")) {
			out << row.name;
		}
	}
	return out;
}

bool ncfg_connection::secrets(QList<ncfg_secret_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_secrets_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_secrets(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_secret_row row;
		row.name = from_c(found.items[i].name);
		row.stored = found.items[i].stored != 0;
		row.used_by = from_c(found.items[i].used_by);
		out->append(row);
	}
	ncfg_secrets_free(&found);
	return true;
}

bool ncfg_connection::profile_save(const QString &name, bool replace, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	const QByteArray as_bytes = name.toUtf8();
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_profile_save(client, as_bytes.constData(), replace ? 1 : 0, message,
	        sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

QString ncfg_vpn_said_shown(const ncfg_device_row &device, bool *refused)
{
	const QString ended = QStringLiteral("ended ");
	const QString waits = QStringLiteral("waiting: ");

	if (refused) {
		*refused = device.said.startsWith(ended);
	}
	if (device.said.startsWith(QStringLiteral("ended sign-in: "))) {
		return QCoreApplication::translate("ncfg_vpn", "somebody has to sign in");
	}
	if (device.said.startsWith(ended)) {
		return device.said.mid(device.said.indexOf(QLatin1Char(':')) + 2);
	}
	if (device.said.startsWith(waits)) {
		return QCoreApplication::translate("ncfg_vpn", "trying again: %1").arg(device.said.mid(waits.size()));
	}
	return device.said == QStringLiteral("joining") ? QCoreApplication::translate("ncfg_vpn", "signing in")
	                                                : QString();
}

bool ncfg_connection::devices(QList<ncfg_device_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_devices_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_devices(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_device_row row;
		row.name = from_c(found.items[i].name);
		row.present = found.items[i].present != 0;
		row.configured = found.items[i].configured != 0;
		row.kind = from_c(found.items[i].kind);
		row.managed = found.items[i].managed != 0;
		row.mac = from_c(found.items[i].mac);
		row.mtu = found.items[i].mtu;
		row.policy = from_c(found.items[i].policy);
		row.said = from_c(found.items[i].said);
		row.by_person = found.items[i].by_person != 0;
		*out << row;
	}
	ncfg_devices_free(&found);
	return true;
}

QString ncfg_login_row::name() const
{
	const QString own = QStringLiteral("login:");
	return principal.startsWith(own) ? principal.mid(own.size()) : principal;
}

QString ncfg_login_row::others() const
{
	char rest[NCFG_LOGIN_ATTRIBUTES_MAX + 1u];

	return ncfg_login_with_vlan(attributes.toUtf8().constData(), 0, rest, sizeof(rest))
	    ? QString::fromUtf8(rest) : attributes;
}

bool ncfg_login_row::principal_for(const QString &typed, QString *out)
{
	char whole[NCFG_LOGIN_PRINCIPAL_MAX + 1u];

	if (!ncfg_login_principal(typed.toUtf8().constData(), whole, sizeof(whole))) {
		return false;
	}
	*out = QString::fromUtf8(whole);
	return true;
}

/* The daemon's fuzznet node beside the socket this window is open on. */
static bool login_socket(const QString &path, const QString &node, QByteArray *out,
    QString *error)
{
	char run[512];
	char socket[512];
	QString why;

	if (!node.isEmpty()) {
		why = QStringLiteral("the logins are the whole estate's, and this window is open on "
		                     "another host: open this machine to manage them");
	} else if (path.isEmpty()) {
		why = QStringLiteral("not connected");
	} else if (!ncfg_fuzznet_run_dir_of(path.toUtf8().constData(), run, sizeof(run)) ||
	    !ncfg_fuzznet_daemon_socket(run, socket, sizeof(socket))) {
		why = QStringLiteral("no fuzznet node is known beside %1").arg(path);
	} else {
		*out = QByteArray(socket);
		return true;
	}
	if (error) {
		*error = why;
	}
	return false;
}

/* A request's answer, its sentence handed on. */
static bool login_said(int done, const char *message, QString *error)
{
	if (!done && error) {
		*error = QString::fromUtf8(message);
	}
	return done != 0;
}

bool ncfg_connection::logins(QList<ncfg_login_row> *out, QString *error)
{
	QByteArray    socket;
	ncfg_login_t *found = nullptr;
	size_t        count = 0;
	char          message[NCFG_ERROR_MAX] = "";

	out->clear();
	if (!login_socket(path, node_key, &socket, error) ||
	    !login_said(ncfg_login_list(socket.constData(), &found, &count, message,
	                    sizeof(message)), message, error)) {
		return false;
	}
	for (size_t at = 0; at < count; at++) {
		ncfg_login_row row;
		long           vlan = 0;

		row.principal = QString::fromUtf8(found[at].principal);
		row.attributes = QString::fromUtf8(found[at].attributes);
		row.vlan = ncfg_login_vlan(found[at].attributes, &vlan) ? static_cast<int>(vlan) : 0;
		*out << row;
	}
	free(found);
	return true;
}

bool ncfg_connection::login_save(const ncfg_login_row &login, QString *error)
{
	QByteArray socket;
	char       attributes[NCFG_LOGIN_ATTRIBUTES_MAX + 1u];
	char       message[NCFG_ERROR_MAX] = "";

	if (!login_socket(path, node_key, &socket, error)) {
		return false;
	}
	if (!ncfg_login_with_vlan(login.attributes.toUtf8().constData(), login.vlan, attributes,
	        sizeof(attributes))) {
		return login_said(0, "the attributes do not fit", error);
	}
	return login_said(ncfg_login_set(socket.constData(), login.principal.toUtf8().constData(),
	                      attributes, message, sizeof(message)), message, error);
}

bool ncfg_connection::login_password(const QString &principal, const QString &password,
    QString *error)
{
	QByteArray socket;
	QByteArray secret = password.toUtf8();
	char       message[NCFG_ERROR_MAX] = "";
	bool       done;

	if (!login_socket(path, node_key, &socket, error)) {
		return false;
	}
	done = login_said(ncfg_login_password(socket.constData(), principal.toUtf8().constData(),
	                      secret.constData(), message, sizeof(message)), message, error);
	secret.fill('\0');
	return done;
}

bool ncfg_connection::login_remove(const QString &principal, QString *error)
{
	QByteArray socket;
	char       message[NCFG_ERROR_MAX] = "";

	return login_socket(path, node_key, &socket, error) &&
	    login_said(ncfg_login_remove(socket.constData(), principal.toUtf8().constData(), message,
	                   sizeof(message)), message, error);
}

bool ncfg_connection::login_devices(QList<ncfg_login_device_row> *out, QString *error)
{
	QByteArray                socket;
	ncfg_login_certificate_t *found = nullptr;
	size_t                    count = 0;
	char                      message[NCFG_ERROR_MAX] = "";

	out->clear();
	if (!login_socket(path, node_key, &socket, error) ||
	    !login_said(ncfg_login_certificate_list(socket.constData(), &found, &count, message,
	                    sizeof(message)), message, error)) {
		return false;
	}
	for (size_t at = 0; at < count; at++) {
		ncfg_login_device_row row;

		row.principal = QString::fromUtf8(found[at].principal);
		row.print = QString::fromUtf8(found[at].print);
		row.label = QString::fromUtf8(found[at].label);
		*out << row;
	}
	free(found);
	return true;
}

bool ncfg_connection::login_device_add(const QString &principal, const QString &file,
    const QString &label, QString *error)
{
	static const int most = 16384; /* as `ncfg login certificate add` reads */
	QByteArray       socket;
	QByteArray       der(most, '\0');
	QFile            source(file);
	char             message[NCFG_ERROR_MAX] = "";

	if (!login_socket(path, node_key, &socket, error)) {
		return false;
	}
	if (!source.open(QIODevice::ReadOnly)) {
		return login_said(0, qPrintable(QStringLiteral("cannot read %1: %2")
		                                    .arg(file, source.errorString())), error);
	}
	const QByteArray text = source.read(most);
	const size_t     length = ncfg_login_certificate_der(text.constData(),
	        static_cast<size_t>(text.size()), reinterpret_cast<unsigned char *>(der.data()),
	        static_cast<size_t>(der.size()));
	if (!length) {
		return login_said(0, "that file holds no certificate: it takes the device's own, as PEM "
		                     "(a `BEGIN CERTIFICATE` block) or DER, and not a .p12", error);
	}
	der.truncate(static_cast<int>(length));
	const QByteArray print = QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex();
	return login_said(ncfg_login_certificate_set(socket.constData(),
	                      principal.toUtf8().constData(), print.constData(),
	                      label.toUtf8().constData(), message, sizeof(message)), message, error);
}

bool ncfg_connection::login_password_askable()
{
	QByteArray              socket;
	ncfg_login_authority_t *found = nullptr;
	size_t                  count = 0;
	size_t                  counted = 0;
	char                    message[NCFG_ERROR_MAX] = "";

	if (!login_socket(path, node_key, &socket, nullptr) ||
	    !ncfg_login_authorities(socket.constData(), &found, &count, &counted, message,
	        sizeof(message))) {
		return true;
	}
	const bool at_hand = ncfg_login_authority_at_hand(found, count) != 0;
	free(found);
	return at_hand;
}

bool ncfg_connection::login_device_remove(const QString &print, QString *error)
{
	QByteArray socket;
	char       message[NCFG_ERROR_MAX] = "";

	return login_socket(path, node_key, &socket, error) &&
	    login_said(ncfg_login_certificate_remove(socket.constData(), print.toUtf8().constData(),
	                   message, sizeof(message)), message, error);
}

bool ncfg_connection::stations(const QString &interface, QList<ncfg_station_row> *out,
    QString *policy, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (policy) {
		policy->clear();
	}
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_stations_t found = {};
	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();
	if (!ncfg_client_ap_stations(client, name.constData(), &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	if (policy) {
		*policy = from_c(found.access_control);
	}
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_station_t &one = found.items[i];
		ncfg_station_row row;

		row.address = from_c(one.address);
		row.hostname = from_c(one.hostname);
		row.ipv4 = from_c(one.ipv4);
		row.user = from_c(one.user);
		row.authorized = one.authorized != 0;
		row.listed = one.listed != 0;
		row.has_signal = one.has_signal != 0;
		row.signal = one.signal;
		row.connected_seconds = one.has_connected ? one.connected_seconds : -1;
		row.inactive_msec = one.has_inactive ? one.inactive_msec : -1;
		row.rx_bytes = one.has_rx ? one.rx_bytes : -1;
		row.tx_bytes = one.has_tx ? one.tx_bytes : -1;
		*out << row;
	}
	ncfg_stations_free(&found);
	return true;
}

bool ncfg_connection::access_points(QList<ncfg_access_point_config> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_access_points_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_access_points(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_access_point_config row;
		row.id = from_c(found.items[i].id);
		row.name = from_c(found.items[i].name);
		row.ssid = from_c(found.items[i].ssid);
		row.device = from_c(found.items[i].device);
		row.security = from_c(found.items[i].security);
		row.credential = from_c(found.items[i].credential);
		row.proto = from_c(found.items[i].proto);
		if (row.proto == QLatin1String("wpa2_wpa3")) {
			row.proto.clear();
		}
		row.band = from_c(found.items[i].band);
		row.regdom = from_c(found.items[i].regdom);
		row.channel = found.items[i].channel;
		row.hidden = found.items[i].hidden != 0;
		row.acl_policy = from_c(found.items[i].acl_policy);
		row.stations = from_c(found.items[i].stations);
		row.running = found.items[i].running != 0;
		row.answering = found.items[i].answering != 0;
		row.started_band = from_c(found.items[i].started_band);
		row.started_channel = found.items[i].started_channel;
		row.width = found.items[i].width;
		row.neighbour_reports = found.items[i].neighbour_reports != 0;
		row.wds = found.items[i].wds != 0;
		row.isolate_stations = found.items[i].isolate_stations != 0;
		row.join_button = found.items[i].join_button != 0;
		row.steering = found.items[i].steering != 0;
		row.steering_signal = found.items[i].steering_signal;
		row.steering_band = found.items[i].steering_band != 0;
		row.fast_roaming = found.items[i].fast_roaming != 0;
		row.mobility_domain = from_c(found.items[i].mobility_domain);
		row.roaming_key = from_c(found.items[i].roaming_key);
		row.radius_server = from_c(found.items[i].radius_server);
		row.radius_port = found.items[i].radius_port;
		row.radius_vlans = from_c(found.items[i].radius_vlans);
		row.client_ca = from_c(found.items[i].client_ca);
		for (size_t k = 0; k < found.items[i].key_count; k++) {
			row.keys << QStringList { from_c(found.items[i].keys[k].name),
				from_c(found.items[i].keys[k].passphrase), from_c(found.items[i].keys[k].zone) };
		}
		for (size_t n = 0; n < found.items[i].neighbour_count; n++) {
			row.neighbours << qMakePair(from_c(found.items[i].neighbours[n].bssid),
			                    found.items[i].neighbours[n].channel);
		}
		row.unmodelled = from_c(found.items[i].unmodelled);
		*out << row;
	}
	ncfg_access_points_free(&found);
	return true;
}

bool ncfg_connection::device_config(const QString &device, ncfg_device_config *out,
    QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_device_config();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_device_config_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_device_config(client, device.toUtf8().constData(), &found, message,
	        sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	out->present = found.present != 0;
	out->managed = found.managed != 0;
	out->on_unmanage = from_c(found.on_unmanage);
	out->kind = from_c(found.kind);
	out->members = from_c(found.members);
	out->stp = found.stp != 0;
	out->vlan_filtering = found.vlan_filtering != 0;
	out->bond_mode = from_c(found.bond_mode);
	out->miimon = found.miimon;
	out->bond_primary = from_c(found.bond_primary);
	out->forward_delay = found.forward_delay;
	out->hello_time = found.hello_time;
	out->max_age = found.max_age;
	out->ageing_time = found.ageing_time;
	out->bridge_priority = found.bridge_priority;
	out->parent = from_c(found.parent);
	out->vlan_id = found.vlan_id;
	out->vlan_protocol = from_c(found.vlan_protocol);
	out->peer = from_c(found.peer);
	out->macvlan_mode = from_c(found.macvlan_mode);
	out->vrf_table = found.vrf_table;
	out->tunnel_mode = from_c(found.tunnel_mode);
	out->tunnel_rule = from_c(found.tunnel_rule);
	out->local = from_c(found.local);
	out->remote = from_c(found.remote);
	out->vxlan_id = found.vxlan_id;
	out->port = found.port;
	out->ttl = found.ttl;
	out->tunnel_key = found.tunnel_key;
	out->private_key = from_c(found.private_key);
	out->username = from_c(found.username);
	out->password = from_c(found.password);
	out->service = from_c(found.service);
	out->ac = from_c(found.ac);
	out->config = from_c(found.config);
	out->owner = from_c(found.owner);
	out->group = from_c(found.group);
	out->tun_mode = from_c(found.tun_mode);
	out->xfrm_if_id = found.xfrm_if_id;
	out->report_writer = from_c(found.report_writer);
	out->xfrm_connection = from_c(found.xfrm_connection);
	out->xfrm_child = from_c(found.xfrm_child);
	out->server = from_c(found.server);
	out->vpn_protocol = from_c(found.vpn_protocol);
	out->server_pin = from_c(found.server_pin);
	out->ca_cert = from_c(found.ca_cert);
	out->client_cert = from_c(found.client_cert);
	out->key_file = from_c(found.key_file);
	out->phy = from_c(found.phy);
	out->qdisc_kind = from_c(found.qdisc_kind);
	out->qdisc_default = from_c(found.qdisc_default);
	for (size_t i = 0; i < found.qdisc_class_count; i++) {
		ncfg_device_config::qdisc_class one;
		one.name = from_c(found.qdisc_classes[i].name);
		one.parent = from_c(found.qdisc_classes[i].parent);
		one.rate_bits = found.qdisc_classes[i].rate_bits;
		one.ceil_bits = found.qdisc_classes[i].ceil_bits;
		one.priority = found.qdisc_classes[i].priority;
		one.queue = from_c(found.qdisc_classes[i].queue);
		out->qdisc_classes << one;
	}
	out->bandwidth_bits = found.bandwidth_bits;
	out->ingress_bandwidth_bits = found.ingress_bandwidth_bits;
	out->master = from_c(found.master);
	out->master_by_members = found.master_by_members != 0;
	out->isolated = found.isolated != 0;
	/* Runs of consecutive ids with the same flags become one row, so
	 * `20-30` comes back as written rather than as eleven. A pvid is never
	 * a range -- the language refuses one -- so it stays alone. */
	for (size_t i = 0; i < found.bridge_vlan_count;) {
		const ncfg_bridge_vlan_entry_t &first = found.bridge_vlans[i];
		size_t last = i;
		while (!first.pvid && last + 1 < found.bridge_vlan_count &&
		       !found.bridge_vlans[last + 1].pvid &&
		       found.bridge_vlans[last + 1].untagged == first.untagged &&
		       found.bridge_vlans[last + 1].vid == found.bridge_vlans[last].vid + 1) {
			last++;
		}
		ncfg_bridge_vlan_row row;
		row.vids = last == i ? QString::number(first.vid)
		                     : QStringLiteral("%1-%2").arg(first.vid)
		                           .arg(found.bridge_vlans[last].vid);
		row.pvid = first.pvid != 0;
		row.untagged = first.untagged != 0;
		out->vlans << row;
		i = last + 1;
	}
	out->listen_port = found.listen_port;
	out->fwmark = found.fwmark;
	for (size_t i = 0; i < found.peer_count; i++) {
		ncfg_wg_peer_row peer;
		peer.name = from_c(found.peers[i].name);
		peer.public_key = from_c(found.peers[i].public_key);
		peer.endpoint = from_c(found.peers[i].endpoint);
		peer.allowed_ips = from_c(found.peers[i].allowed_ips);
		peer.preshared_key = from_c(found.peers[i].preshared_key);
		peer.keepalive = found.peers[i].keepalive;
		out->peers << peer;
	}
	out->mtu = found.mtu;
	out->mac = from_c(found.mac);
	out->autoneg = static_cast<int>(found.autoneg);
	out->speed = found.speed;
	out->duplex = from_c(found.duplex);
	out->wol = from_c(found.wol);
	out->rx_ring = found.rx_ring;
	out->tx_ring = found.tx_ring;
	out->gro = static_cast<int>(found.gro);
	out->gso = static_cast<int>(found.gso);
	out->tso = static_cast<int>(found.tso);
	out->rx_checksum = static_cast<int>(found.rx_checksum);
	out->tx_checksum = static_cast<int>(found.tx_checksum);
	out->has_wifi = found.has_wifi != 0;
	out->wifi_backend = from_c(found.wifi_backend);
	out->wifi_autoconnect = found.wifi_autoconnect != 0;
	out->powersave = from_c(found.powersave);
	out->mac_policy = from_c(found.mac_policy);
	out->scan_randomization = found.scan_randomization != 0;
	out->wds = found.wds != 0;
	out->regdom = from_c(found.regdom);
	out->portal_check = from_c(found.portal_check);
	out->has_modem = found.has_modem != 0;
	out->sim = from_c(found.sim);
	out->apn = from_c(found.apn);
	out->sim_pin = from_c(found.sim_pin);
	out->resolvers = from_c(found.resolvers);
	out->roaming = from_c(found.roaming);
	out->unmodelled = from_c(found.unmodelled);
	ncfg_device_config_free(&found);
	return true;
}

bool ncfg_connection::interface_config(const QString &interface, ncfg_interface_config *out,
    QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_interface_config();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_interface_config_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_interface_config(client, interface.toUtf8().constData(), &found, message,
	        sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	out->present = found.present != 0;
	for (size_t i = 0; i < found.source_count; i++) {
		ncfg_address_source_row source;
		source.source = from_c(found.sources[i].source);
		source.address = from_c(found.sources[i].address);
		source.options = from_c(found.sources[i].options);
		out->sources << source;
	}
	for (size_t i = 0; i < found.route_count; i++) {
		ncfg_route_row route;
		route.destination = from_c(found.routes[i].destination);
		route.via = from_c(found.routes[i].via);
		route.metric = found.routes[i].metric;
		route.src = from_c(found.routes[i].src);
		route.table = found.routes[i].table;
		route.onlink = found.routes[i].onlink != 0;
		out->routes << route;
	}
	out->dns.mode = from_c(found.dns.mode);
	out->dns.servers = from_c(found.dns.server_text);
	out->dns.search = from_c(found.dns.search);
	out->dns.domains = from_c(found.dns.domains);
	out->dns.transport = from_c(found.dns.transport);
	out->dns.dnssec = from_c(found.dns.dnssec);
	out->dns.host_mode = from_c(found.dns.host_mode);
	out->on_drift = from_c(found.on_drift);
	out->preference = found.preference;
	out->enabled = found.enabled != 0;
	out->forwarding = found.forwarding != 0;
	out->nat = found.nat != 0;
	out->clamp_mss = found.clamp_mss != 0;
	out->probe_command = from_c(found.probe_command);
	out->probe_args = from_c(found.probe_args);
	out->probe_interval = found.probe_interval;
	out->probe_timeout = found.probe_timeout;
	out->probe_down_after = found.probe_down_after;
	out->probe_up_after = found.probe_up_after;
	out->probe_hold_down = found.probe_hold_down;
	out->probe_require_lease = found.probe_require_lease;
	out->dhcp_server = found.dhcp_server != 0;
	out->dhcp_range = from_c(found.dhcp_range);
	out->dhcp_lease = found.dhcp_lease;
	out->dhcp_dns = from_c(found.dhcp_dns);
	out->dhcp_dns_forward = found.dhcp_dns_forward != 0;
	out->dhcp_dns_intercept = found.dhcp_dns_intercept != 0;
	out->dhcp_gateway = from_c(found.dhcp_gateway);
	out->dhcp_domain = from_c(found.dhcp_domain);
	out->dhcp_ntp = from_c(found.dhcp_ntp);
	out->dhcp_boot_file = from_c(found.dhcp_boot_file);
	out->dhcp_boot_server = from_c(found.dhcp_boot_server);
	out->dhcp_tftp_server = from_c(found.dhcp_tftp_server);
	out->dhcp_wpad = from_c(found.dhcp_wpad);
	out->dhcp_range6 = from_c(found.dhcp_range6);
	out->dhcp_relay = from_c(found.dhcp_relay);
	out->dhcp_block = from_c(found.dhcp_block);
	for (size_t i = 0; i < found.dhcp_option_count; i++) {
		ncfg_interface_config::dhcp_option one;
		one.name = from_c(found.dhcp_options[i].name);
		one.code = found.dhcp_options[i].code;
		one.kind = from_c(found.dhcp_options[i].kind);
		one.value = from_c(found.dhcp_options[i].value);
		out->dhcp_options << one;
	}
	for (size_t i = 0; i < found.reservation_count; i++) {
		ncfg_interface_config::reservation one;
		one.name = from_c(found.reservations[i].name);
		one.mac = from_c(found.reservations[i].mac);
		one.address = from_c(found.reservations[i].address);
		out->reservations << one;
	}
	for (size_t i = 0; i < found.port_forward_count; i++) {
		ncfg_interface_config::forward one;
		one.name = from_c(found.port_forwards[i].name);
		one.protocol = from_c(found.port_forwards[i].protocol);
		one.port = found.port_forwards[i].port;
		one.port_last = found.port_forwards[i].port_last;
		one.to = from_c(found.port_forwards[i].to);
		one.to_port = found.port_forwards[i].to_port;
		one.hairpin = found.port_forwards[i].hairpin;
		one.from = from_c(found.port_forwards[i].from);
		out->port_forwards << one;
	}
	out->dot1x = found.dot1x != 0;
	out->dot1x_method = from_c(found.dot1x_method);
	out->dot1x_identity = from_c(found.dot1x_identity);
	out->dot1x_anonymous_identity = from_c(found.dot1x_anonymous_identity);
	out->dot1x_phase2 = from_c(found.dot1x_phase2);
	out->dot1x_domain_suffix_match = from_c(found.dot1x_domain_suffix_match);
	out->dot1x_ca_cert = from_c(found.dot1x_ca_cert);
	out->dot1x_client_cert = from_c(found.dot1x_client_cert);
	out->dot1x_private_key = from_c(found.dot1x_private_key);
	out->dot1x_password = from_c(found.dot1x_password);
	out->ipv6_token = from_c(found.ipv6_token);
	out->zone = from_c(found.zone);
	out->data_limit = from_c(found.data_limit);
	out->data_limit_day = found.data_limit_day;
	out->away_from = from_c(found.away_from).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
	out->nat_address = from_c(found.nat_address);
	out->nat_ipv4_only = from_c(found.nat_family) == QLatin1String("ipv4");
	out->guard = from_c(found.guard);
	out->advertise = found.advertise != 0;
	out->advertise_backend = from_c(found.advertise_backend);
	out->advertise_prefixes = from_c(found.advertise_prefixes);
	out->advertise_managed = found.advertise_managed != 0;
	out->advertise_other = found.advertise_other != 0;
	out->advertise_dns = found.advertise_dns != 0;
	out->advertise_lifetime = found.advertise_lifetime;
	out->unmodelled = from_c(found.unmodelled);
	ncfg_interface_config_free(&found);
	return true;
}

bool ncfg_connection::globals(ncfg_globals *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_globals();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_globals_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_globals(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->networking = from_c(found.networking);
	out->profile = from_c(found.profile);
	out->regdom = from_c(found.regdom);
	out->upnp_uplink = from_c(found.upnp_uplink);
	out->upnp_lan = from_c(found.upnp_lan);
	out->iptv_uplink = from_c(found.iptv_uplink);
	out->iptv_lan = from_c(found.iptv_lan).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->ipv6_relay_uplink = from_c(found.ipv6_relay_uplink);
	out->ipv6_relay_lan = from_c(found.ipv6_relay_lan).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->mdns_between = from_c(found.mdns_between).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->flow_offload = from_c(found.flow_offload);
	out->locked = from_c(found.locked).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->connectivity_requires = from_c(found.connectivity_requires);
	out->connectivity_ignore =
	    from_c(found.connectivity_ignore).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->in_use_nfs = found.in_use_nfs;
	out->in_use_ssh = found.in_use_ssh;
	out->in_use_estate = found.in_use_estate;
	out->hostname = from_c(found.hostname);
	out->on_drift = from_c(found.on_drift);
	out->confirm = found.confirm;
	out->control_view = from_c(found.control_view);
	out->control_laptop = from_c(found.control_laptop);
	out->control_root = from_c(found.control_root);
	out->control_users =
	    from_c(found.control_users).split(QStringLiteral(", "), Qt::SkipEmptyParts);
	out->remote_view = found.remote_view != 0;
	out->remote_laptop = found.remote_laptop != 0;
	out->remote_root = found.remote_root != 0;
	out->remote_visitors = from_c(found.remote_visitors);
	ncfg_globals_free(&found);
	return true;
}

bool ncfg_connection::rules(QList<ncfg_rule_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_rules_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_rules(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_rule_row row;
		row.id = from_c(found.items[i].id);
		row.priority = found.items[i].priority;
		row.family = from_c(found.items[i].family);
		row.selector = from_c(found.items[i].selector);
		row.from = from_c(found.items[i].from);
		row.to = from_c(found.items[i].to);
		row.iif = from_c(found.items[i].iif);
		row.oif = from_c(found.items[i].oif);
		row.fwmark = found.items[i].fwmark;
		row.fwmask = found.items[i].fwmask;
		row.suppress_prefixlength = found.items[i].suppress_prefixlength;
		row.l3mdev = found.items[i].l3mdev != 0;
		row.invert = found.items[i].invert != 0;
		row.action = from_c(found.items[i].action);
		row.table = from_c(found.items[i].table);
		out->append(row);
	}
	ncfg_rules_free(&found);
	return true;
}

/* A rate kept as bytes a second, `B<bytes>/1s` with `@dst` after it for a
 * meter keyed on the destination (10.1009, 10.1010), written as the language
 * writes the rate -- `5mbit`; anything else as it is. */
static QString rate_of_bytes(const QString &stored)
{
	static const struct {
		const char *suffix;
		qint64      factor;
	} units[] = { { "gbit", 1'000'000'000 }, { "mbit", 1'000'000 }, { "kbit", 1'000 },
		{ "bit", 1 } };

	if (!stored.startsWith(QLatin1Char('B'))) {
		return stored;
	}
	const qint64 bits = stored.mid(1, stored.indexOf(QLatin1Char('/')) - 1).toLongLong() * 8;
	for (const auto &unit : units) {
		if (bits > 0 && bits % unit.factor == 0) {
			return QString::number(bits / unit.factor) + QString::fromLatin1(unit.suffix);
		}
	}
	return stored;
}

static QStringList firewall_list(const char *joined)
{
	return from_c(joined).split(QStringLiteral(", "), Qt::SkipEmptyParts);
}

static ncfg_firewall_chain_row firewall_chain(const ncfg_firewall_chain_entry_t &chain)
{
	ncfg_firewall_chain_row row;

	row.policy = from_c(chain.policy);
	for (size_t i = 0; i < chain.slot_count; i++) {
		ncfg_firewall_slot_row slot;

		slot.name = from_c(chain.slot_list[i].name);
		slot.action = from_c(chain.slot_list[i].action);
		slot.match = from_c(chain.slot_list[i].match);
		slot.timeout = chain.slot_list[i].timeout;
		row.slot_list << slot;
	}
	for (size_t i = 0; i < chain.rule_count; i++) {
		const ncfg_firewall_entry_t &entry = chain.rules[i];
		ncfg_firewall_rule_row       rule;

		rule.name = from_c(entry.name);
		rule.action = from_c(entry.action);
		rule.protocol = from_c(entry.protocol);
		for (const QString &port : firewall_list(entry.ports)) {
			if (port.contains(QLatin1Char('-'))) {
				rule.port_ranges << port;
			} else {
				rule.ports << port.toInt();
			}
		}
		rule.from = firewall_list(entry.from);
		rule.to = firewall_list(entry.to);
		rule.interface = from_c(entry.interface);
		rule.out_interface = from_c(entry.out_interface);
		rule.states = firewall_list(entry.states);
		rule.stations = firewall_list(entry.stations);
		rule.hours = from_c(entry.hours);
		rule.days = firewall_list(entry.days);
		rule.translated = entry.translated != 0;
		rule.over = from_c(entry.over);
		/* Bytes a second (10.1009, 10.1010), `B<bytes>/1s[@dst]` in the
		 * document: shown as the rate the language writes, and for `over`
		 * who it is counted per. */
		rule.over_by_destination = rule.over.endsWith(QLatin1String("@dst"));
		rule.over = rate_of_bytes(rule.over);
		rule.log = entry.log != 0;
		rule.reset = entry.reset != 0;
		for (const QString &type : firewall_list(entry.icmp_types)) {
			rule.icmp_types << type.toInt();
		}
		rule.not_from = firewall_list(entry.not_from);
		rule.not_to = firewall_list(entry.not_to);
		rule.not_ports = firewall_list(entry.not_ports);
		rule.not_interfaces = firewall_list(entry.not_interfaces);
		rule.not_out_interfaces = firewall_list(entry.not_out_interfaces);
		rule.not_mac = firewall_list(entry.not_mac);
		for (const QString &type : firewall_list(entry.not_icmp_types)) {
			rule.not_icmp_types << type.toInt();
		}
		rule.not_protocols = firewall_list(entry.not_protocols);
		rule.source_ports = firewall_list(entry.source_ports);
		rule.not_source_ports = firewall_list(entry.not_source_ports);
		rule.reject_with = from_c(entry.reject_with);
		rule.to_type = from_c(entry.to_type);
		rule.tcp_flags = firewall_list(entry.tcp_flags);
		rule.not_tcp_flags = firewall_list(entry.not_tcp_flags);
		rule.limit = rate_of_bytes(from_c(entry.limit));
		rule.connections_over = (int)entry.connections_over;
		rule.user = from_c(entry.user);
		rule.group = from_c(entry.group);
		rule.not_users = firewall_list(entry.not_users);
		rule.not_groups = firewall_list(entry.not_groups);
		rule.mark = from_c(entry.mark);
		rule.ct_mark = from_c(entry.ct_mark);
		rule.dscp = (int)entry.dscp;
		rule.set_mark = from_c(entry.set_mark);
		rule.set_class = from_c(entry.set_class);
		rule.jump = from_c(entry.jump);
		rule.set_ct_mark = from_c(entry.set_ct_mark);
		rule.restore_mark = entry.restore_mark != 0;
		rule.save_mark = entry.save_mark != 0;
		rule.set_dscp = (int)entry.set_dscp;
		rule.notrack = entry.notrack != 0;
		rule.spoofed = entry.spoofed != 0;
		rule.limit_over = rate_of_bytes(from_c(entry.limit_over));
		row.rules << rule;
	}
	return row;
}

bool ncfg_connection::firewall(ncfg_firewall_settings *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_firewall_settings();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_firewall_config_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_firewall(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->present = found.present != 0;
	out->presets = firewall_list(found.presets);
	out->replaces = firewall_list(found.replaces);
	out->input = firewall_chain(found.input);
	out->forward = firewall_chain(found.forward);
	out->output = firewall_chain(found.output);
	out->has_prerouting = found.has_prerouting != 0;
	out->has_postrouting = found.has_postrouting != 0;
	if (out->has_prerouting) {
		out->prerouting = firewall_chain(found.prerouting);
	}
	if (out->has_postrouting) {
		out->postrouting = firewall_chain(found.postrouting);
	}
	for (size_t i = 0; i < found.chain_count; i++) {
		ncfg_firewall_settings::own_chain one;
		one.name = from_c(found.chains[i].name);
		one.chain = firewall_chain(found.chains[i].chain);
		out->own_chains << one;
	}
	ncfg_firewall_config_free(&found);
	return true;
}

bool ncfg_connection::host_lists(QList<ncfg_host_list_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_host_lists_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_host_lists(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_host_list_row row;
		row.name = from_c(found.items[i].name);
		row.mac = firewall_list(found.items[i].mac);
		row.addresses = firewall_list(found.items[i].addresses);
		row.files = firewall_list(found.items[i].file);
		row.sha256 = firewall_list(found.items[i].sha256);
		out->append(row);
	}
	ncfg_host_lists_free(&found);
	return true;
}

bool ncfg_connection::zones(QList<ncfg_zone_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_zones_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_zones(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_zone_row row;
		row.name = from_c(found.items[i].name);
		row.reach = firewall_list(found.items[i].reach);
		row.client_limit = from_c(found.items[i].client_limit);
		row.hosts = firewall_list(found.items[i].hosts);
		row.clients = firewall_list(found.items[i].clients);
		out->append(row);
	}
	ncfg_zones_free(&found);
	return true;
}

static QStringList string_rows(char **items, size_t count)
{
	QStringList rows;

	for (size_t at = 0; at < count; at++) {
		rows << from_c(items[at]);
	}
	return rows;
}

bool ncfg_connection::managed_switches(QList<ncfg_managed_switch_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	ncfg_managed_switches_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_managed_switches(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_managed_switch_entry_t &sw = found.items[i];
		ncfg_managed_switch_row row;

		row.name = from_c(sw.name);
		row.address = from_c(sw.address);
		row.port = sw.port;
		row.snmp_version = from_c(sw.snmp_version);
		row.snmp_user = from_c(sw.snmp_user);
		row.snmp_auth = from_c(sw.snmp_auth);
		row.snmp_privacy = from_c(sw.snmp_privacy);
		row.auth_secret = from_c(sw.auth_secret);
		row.privacy_secret = from_c(sw.privacy_secret);
		row.community_secret = from_c(sw.community_secret);
		row.has_system_name = sw.system_name != nullptr;
		row.system_name = from_c(sw.system_name);
		row.has_location = sw.location != nullptr;
		row.location = from_c(sw.location);
		row.has_contact = sw.contact != nullptr;
		row.contact = from_c(sw.contact);
		row.vlans = string_rows(sw.vlans, sw.vlan_count);
		row.vlan_names = string_rows(sw.vlan_names, sw.vlan_name_count);
		row.management_vlan = sw.management_vlan;
		row.uplinks = string_rows(sw.uplinks, sw.uplink_count);
		for (size_t at = 0; at < sw.port_count; at++) {
			ncfg_switch_port_block_row port;

			port.name = from_c(sw.ports[at].name);
			port.has_alias = sw.ports[at].alias != nullptr;
			port.alias = from_c(sw.ports[at].alias);
			port.enabled = sw.ports[at].enabled;
			port.poe = sw.ports[at].poe;
			row.ports << port;
		}
		row.save = sw.save != 0;
		row.observed = sw.observed != 0;
		row.reachable = sw.reachable != 0;
		row.note = from_c(sw.note);
		row.age = sw.age;
		row.object_id = from_c(sw.object_id);
		row.seen_system_name = from_c(sw.seen_system_name);
		row.seen_location = from_c(sw.seen_location);
		row.seen_contact = from_c(sw.seen_contact);
		row.standard_vlans = sw.standard_vlans != 0;
		row.save_known = from_c(sw.save_known);
		row.seen_vlans = string_rows(sw.seen_vlans, sw.seen_vlan_count);
		row.seen_vlan_names = string_rows(sw.seen_vlan_names, sw.seen_vlan_name_count);
		for (size_t at = 0; at < sw.seen_port_count; at++) {
			ncfg_switch_port_seen_row port;

			port.name = from_c(sw.seen_ports[at].name);
			port.alias = from_c(sw.seen_ports[at].alias);
			port.enabled = sw.seen_ports[at].enabled;
			port.link = sw.seen_ports[at].link;
			port.poe = sw.seen_ports[at].poe;
			port.pvid = sw.seen_ports[at].pvid;
			row.seen_ports << port;
		}
		for (size_t at = 0; at < sw.neighbour_count; at++) {
			ncfg_switch_neighbour_row heard;

			heard.port = from_c(sw.neighbours[at].port);
			heard.system_name = from_c(sw.neighbours[at].system_name);
			heard.port_id = from_c(sw.neighbours[at].port_id);
			heard.port_description = from_c(sw.neighbours[at].port_description);
			heard.chassis = from_c(sw.neighbours[at].chassis);
			row.neighbours << heard;
		}
		row.neighbours_note = from_c(sw.neighbours_note);
		out->append(row);
	}
	ncfg_managed_switches_free(&found);
	return true;
}

bool ncfg_connection::unifis(QList<ncfg_unifi_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	ncfg_unifis_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_unifis(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_unifi_entry_t &u = found.items[i];
		ncfg_unifi_row row;

		row.name = from_c(u.name);
		row.url = from_c(u.url);
		row.api_key = from_c(u.api_key);
		row.certificate = from_c(u.certificate);
		row.site = from_c(u.site);
		for (size_t at = 0; at < u.vlan_count; at++) {
			ncfg_unifi_vlan_row vlan;

			vlan.name = from_c(u.vlans[at].name);
			vlan.id = u.vlans[at].id;
			vlan.enabled = u.vlans[at].enabled;
			row.vlans << vlan;
		}
		for (size_t at = 0; at < u.access_point_count; at++) {
			const ncfg_unifi_access_point_block_t &point = u.access_points[at];
			ncfg_unifi_access_point_row one;

			one.name = from_c(point.name);
			one.vlan = from_c(point.vlan);
			one.bands = string_rows(point.bands, point.band_count);
			one.enabled = point.enabled;
			one.hidden = point.hidden;
			one.fast_roaming = point.fast_roaming;
			one.steering = point.steering;
			one.isolate_stations = point.isolate_stations;
			one.security = from_c(point.security);
			one.passphrase = from_c(point.passphrase);
			one.proto = from_c(point.proto);
			row.access_points << one;
		}
		row.observed = u.observed != 0;
		row.reached = u.reached != 0;
		row.problem = from_c(u.problem);
		row.version = from_c(u.version);
		row.certificate_matches = u.certificate_matches;
		row.presented = from_c(u.presented);
		for (size_t at = 0; at < u.network_count; at++) {
			ncfg_unifi_network_seen_row network;

			network.name = from_c(u.networks[at].name);
			network.management = from_c(u.networks[at].management);
			network.vlan_id = u.networks[at].vlan_id;
			network.enabled = u.networks[at].enabled != 0;
			row.networks << network;
		}
		for (size_t at = 0; at < u.broadcast_count; at++) {
			const ncfg_unifi_broadcast_seen_t &seen = u.broadcasts[at];
			ncfg_unifi_broadcast_seen_row one;

			one.name = from_c(seen.name);
			one.security = from_c(seen.security);
			one.vlan = from_c(seen.vlan);
			one.bands = from_c(seen.bands);
			one.enabled = seen.enabled != 0;
			one.hidden = seen.hidden != 0;
			one.steering = seen.steering != 0;
			one.isolate_stations = seen.isolate_stations != 0;
			one.fast_roaming = seen.fast_roaming != 0;
			one.passphrase_matches = seen.passphrase_matches;
			row.broadcasts << one;
		}
		for (size_t at = 0; at < u.device_count; at++) {
			const ncfg_unifi_device_seen_t &seen = u.devices[at];
			ncfg_unifi_device_seen_row one;

			one.name = from_c(seen.name);
			one.model = from_c(seen.model);
			one.mac_address = from_c(seen.mac_address);
			one.address = from_c(seen.address);
			one.state = from_c(seen.state);
			one.firmware = from_c(seen.firmware);
			one.firmware_updatable = seen.firmware_updatable != 0;
			row.devices << one;
		}
		row.devices_problem = from_c(u.devices_problem);
		row.owned = string_rows(u.owned, u.owned_count);
		row.private_read = u.private_read != 0;
		row.private_note = from_c(u.private_note);
		for (size_t at = 0; at < u.radio_count; at++) {
			const ncfg_unifi_radio_seen_t &seen = u.radios[at];
			ncfg_unifi_radio_seen_row one;

			one.device = from_c(seen.device);
			one.device_name = from_c(seen.device_name);
			one.radio = from_c(seen.radio);
			one.band = from_c(seen.band);
			one.channel = seen.channel;
			one.clients = seen.clients;
			one.utilisation = seen.utilisation;
			row.radios << one;
		}
		for (size_t at = 0; at < u.bssid_count; at++) {
			const ncfg_unifi_bssid_seen_t &seen = u.bssids[at];
			ncfg_unifi_bssid_seen_row one;

			one.device = from_c(seen.device);
			one.device_name = from_c(seen.device_name);
			one.bssid = from_c(seen.bssid);
			one.essid = from_c(seen.essid);
			one.radio = from_c(seen.radio);
			one.band = from_c(seen.band);
			one.channel = seen.channel;
			one.clients = seen.clients;
			row.bssids << one;
		}
		for (size_t at = 0; at < u.port_count; at++) {
			const ncfg_unifi_port_seen_t &seen = u.ports[at];
			ncfg_unifi_port_seen_row one;

			one.device = from_c(seen.device);
			one.device_name = from_c(seen.device_name);
			one.port = seen.port;
			one.name = from_c(seen.name);
			one.link = seen.link;
			one.speed = seen.speed;
			one.poe_capable = seen.poe_capable;
			one.poe_mode = from_c(seen.poe_mode);
			one.poe_watts = from_c(seen.poe_watts);
			one.networks_from = from_c(seen.networks_from);
			one.native = from_c(seen.native);
			one.tagging = from_c(seen.tagging);
			one.tagged = string_rows(seen.tagged, seen.tagged_count);
			one.excluded = string_rows(seen.excluded, seen.excluded_count);
			row.ports << one;
		}
		out->append(row);
	}
	ncfg_unifis_free(&found);
	return true;
}

bool ncfg_connection::unifi_fingerprint(const QString &url, QString *certificate, QString *error)
{
	char  message[NCFG_ERROR_MAX] = "not connected";
	char *found = nullptr;

	if (client && ncfg_client_unifi_fingerprint(client, url.toUtf8().constData(), &found, message,
	        sizeof(message))) {
		if (certificate) {
			*certificate = from_c(found);
		}
		free(found);
		return true;
	}
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::firewall_elsewhere(ncfg_firewall_elsewhere_rows *out, QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_firewall_elsewhere_rows();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	ncfg_firewall_elsewhere_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_firewall_elsewhere(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	const auto lines = [](char **list, size_t count) {
		QStringList result;
		for (size_t i = 0; i < count; i++) {
			result << QString::fromUtf8(list[i] ? list[i] : "");
		}
		return result;
	};
	out->neighbours = lines(found.neighbours, found.neighbour_count);
	out->input_droppers = lines(found.input_droppers, found.input_dropper_count);
	out->forward_droppers = lines(found.forward_droppers, found.forward_dropper_count);
	out->legacy4 = lines(found.legacy4, found.legacy4_count);
	out->legacy6 = lines(found.legacy6, found.legacy6_count);
	ncfg_firewall_elsewhere_free(&found);
	return true;
}

bool ncfg_connection::firewall_counts(QHash<QString, ncfg_firewall_count_row> *out,
    QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_firewall_counts_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_firewall_counts(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_firewall_count_row row;
		row.packets = found.items[i].packets;
		row.bytes = found.items[i].bytes;
		/* A slot under `chain/slot:NAME`, which no rule's name can be
		 * mistaken for since the view asks for it by that key. */
		if (found.items[i].slot) {
			row.members = firewall_list(found.items[i].members);
			out->insert(QStringLiteral("%1/slot:%2").arg(from_c(found.items[i].chain),
			                from_c(found.items[i].name)),
			    row);
			continue;
		}
		/* The language's chain, a raw or mangle one named for its hook
		 * (0346), as the view asks. */
		QString chain = from_c(found.items[i].chain);
		if (chain == QLatin1String("mangle-prerouting") ||
		    chain == QLatin1String("raw-prerouting")) {
			chain = QStringLiteral("prerouting");
		} else if (chain == QLatin1String("mangle-postrouting")) {
			chain = QStringLiteral("postrouting");
		} else if (chain == QLatin1String("raw-output")) {
			chain = QStringLiteral("output");
		} else if (chain.startsWith(QLatin1String("chain-"))) {
			/* A chain of the firewall's own, by its name (10.1011). */
			chain = chain.mid(6);
		}
		out->insert(QStringLiteral("%1/%2").arg(chain, from_c(found.items[i].name)), row);
	}
	ncfg_firewall_counts_free(&found);
	return true;
}

bool ncfg_connection::leases(QList<ncfg_lease_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_leases_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_leases(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_lease_row row;
		row.interface = from_c(found.items[i].interface);
		row.address = from_c(found.items[i].address);
		row.mac = from_c(found.items[i].mac);
		row.hostname = from_c(found.items[i].hostname);
		row.expires = found.items[i].expires;
		out->append(row);
	}
	ncfg_leases_free(&found);
	return true;
}

bool ncfg_connection::reservations(QList<ncfg_reserved_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_reservations_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_reservations(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_reserved_row row;
		row.interface = from_c(found.items[i].interface);
		row.name = from_c(found.items[i].name);
		row.mac = from_c(found.items[i].mac);
		row.address = from_c(found.items[i].address);
		out->append(row);
	}
	ncfg_reservations_free(&found);
	return true;
}

bool ncfg_connection::upnp_mappings(QList<ncfg_mapping_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_mappings_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_upnp_mappings(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_mapping_row row;
		row.protocol = from_c(found.items[i].protocol);
		row.external_port = found.items[i].external_port;
		row.address = from_c(found.items[i].address);
		row.internal_port = found.items[i].internal_port;
		row.expires = found.items[i].expires;
		row.description = from_c(found.items[i].description);
		out->append(row);
	}
	ncfg_mappings_free(&found);
	return true;
}

bool ncfg_connection::block_lists(QList<ncfg_block_list_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_block_lists_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_block_lists(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_block_list_row row;
		row.name = from_c(found.items[i].name);
		row.domain = from_c(found.items[i].domain);
		row.file = from_c(found.items[i].file);
		row.url = from_c(found.items[i].url);
		row.allow = from_c(found.items[i].allow);
		out->append(row);
	}
	ncfg_block_lists_free(&found);
	return true;
}

bool ncfg_connection::dns_records(QList<ncfg_dns_record_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_dns_records_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_dns_records(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_dns_record_entry_t &one = found.items[i];
		ncfg_dns_record_row            row;
		row.name = from_c(one.name);
		row.address = from_c(one.address);
		row.cname = from_c(one.cname);
		row.mx = from_c(one.mx);
		row.preference = one.preference;
		row.txt = from_c(one.txt);
		row.srv = from_c(one.srv);
		row.port = one.port;
		row.priority = one.priority;
		row.weight = one.weight;
		row.forward = from_c(one.forward);
		out->append(row);
	}
	ncfg_dns_records_free(&found);
	return true;
}

bool ncfg_connection::meshes(QList<ncfg_mesh_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_meshes_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_meshes(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_mesh_row row;
		row.id = from_c(found.items[i].id);
		row.device = from_c(found.items[i].device);
		row.channel = found.items[i].channel;
		row.band = from_c(found.items[i].band);
		row.security = from_c(found.items[i].security);
		row.credential = from_c(found.items[i].credential);
		row.unmodelled = from_c(found.items[i].unmodelled);
		out->append(row);
	}
	ncfg_meshes_free(&found);
	return true;
}

bool ncfg_connection::bluetooth(QList<ncfg_bluetooth_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_bluetooths_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_bluetooth(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_bluetooth_row row;
		row.id = from_c(found.items[i].id);
		row.address = from_c(found.items[i].address);
		row.profile = from_c(found.items[i].profile);
		row.autoconnect = found.items[i].autoconnect != 0;
		out->append(row);
	}
	ncfg_bluetooths_free(&found);
	return true;
}

bool ncfg_connection::hook_scripts(QList<ncfg_hook_script> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_hook_scripts_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_hook_scripts(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_hook_script row;
		row.interface = from_c(found.items[i].interface);
		row.network = from_c(found.items[i].network);
		row.phase = from_c(found.items[i].phase);
		row.path = from_c(found.items[i].path);
		row.text = from_c(found.items[i].text);
		row.readable = found.items[i].readable != 0;
		out->append(row);
	}
	ncfg_client_hook_scripts_free(&found);
	return true;
}

bool ncfg_connection::hooks(QList<ncfg_hook_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_hooks_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_hooks(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < found.count; i++) {
		ncfg_hook_row row;
		row.interface = from_c(found.items[i].interface);
		row.phase = from_c(found.items[i].phase);
		row.path = from_c(found.items[i].path);
		out->append(row);
	}
	ncfg_client_hooks_free(&found);
	return true;
}

bool ncfg_connection::modems(QList<ncfg_modem_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_modems_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_modems(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < found.count; i++) {
		ncfg_modem_row row;
		row.device = from_c(found.items[i].device);
		row.selected = from_c(found.items[i].selected);
		row.apn = from_c(found.items[i].apn);
		row.cycle_pending = found.items[i].cycle_pending != 0;
		row.roaming = from_c(found.items[i].roaming);
		for (size_t j = 0; j < found.items[i].card_count; j++) {
			ncfg_sim_card card;
			card.source = from_c(found.items[i].cards[j].source);
			card.iccid = from_c(found.items[i].cards[j].iccid);
			row.cards << card;
		}
		for (size_t j = 0; j < found.items[i].sim_count; j++) {
			row.sim << from_c(found.items[i].sim[j]);
		}
		out->append(row);
	}
	ncfg_modems_free(&found);
	return true;
}

bool ncfg_connection::profiles(QList<ncfg_profile_row> *out, QString *chosen, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (chosen) {
		chosen->clear();
	}
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_profiles_t found = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_profiles(client, &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < found.count; i++) {
		ncfg_profile_row row;
		row.name = from_c(found.items[i].name);
		row.shipped = found.items[i].shipped != 0;
		row.about = from_c(found.items[i].about);
		out->append(row);
	}
	if (chosen) {
		*chosen = from_c(found.chosen);
	}
	ncfg_profiles_free(&found);
	return true;
}

bool ncfg_connection::radios(QList<ncfg_radio_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_radios_t radios = {};
	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_radios(client, &radios, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	for (size_t i = 0; i < radios.count; i++) {
		ncfg_radio_row row;
		row.name = QString::fromUtf8(radios.items[i].interface);
		row.activated = radios.items[i].activated != 0;
		row.supplicant = radios.items[i].supplicant != 0;
		out->append(row);
	}
	ncfg_radios_free(&radios);
	return true;
}

bool ncfg_connection::set_radio(const QString &interface, bool activate, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();
	if (!ncfg_client_radio_set(client, name.constData(), activate ? 1 : 0, message,
	              sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::make_uplink(QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_uplink_make(client, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::wifi_share(const QString &name, const QString &password, bool guests,
    unsigned seconds, QString *error)
{
	char message[NCFG_ERROR_MAX] = "not connected";

	if (client && ncfg_client_wifi_share(client, name.toUtf8().constData(),
	        password.toUtf8().constData(), guests ? 1 : 0, nullptr, seconds, message,
	        sizeof(message))) {
		return true;
	}
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::wake(const QString &device, const QString &interface, QString *error)
{
	char             message[NCFG_ERROR_MAX] = "not connected";
	const QByteArray where = interface.toUtf8();

	if (client && ncfg_client_wake(client, device.toUtf8().constData(),
	        where.isEmpty() ? nullptr : where.constData(), message, sizeof(message))) {
		return true;
	}
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::wifi_import(bool take, const QStringList &names,
    QList<ncfg_saved_elsewhere_row> *out, QString *error)
{
	char                        message[NCFG_ERROR_MAX] = "not connected";
	ncfg_saved_elsewhere_list_t found = { nullptr, 0 };
	QList<QByteArray>           kept;
	QList<const char *>         asked;

	for (const QString &name : names) {
		kept << name.toUtf8();
	}
	for (const QByteArray &name : kept) {
		asked << name.constData();
	}
	if (!client || !ncfg_client_wifi_import(client, take ? 1 : 0, asked.constData(),
	        (size_t)asked.size(), &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->clear();
	for (size_t i = 0; i < found.count; i++) {
		const ncfg_saved_elsewhere_t &one = found.items[i];

		*out << ncfg_saved_elsewhere_row { from_c(one.name), from_c(one.from), from_c(one.security),
			from_c(one.state), from_c(one.why) };
	}
	ncfg_saved_elsewhere_free(&found);
	return true;
}

bool ncfg_connection::wifi_button(const QString &interface, bool press, QString *state,
    QString *station, QString *error)
{
	char message[NCFG_ERROR_MAX] = "not connected";
	char what[32] = "";
	char who[64] = "";

	if (client && ncfg_client_wifi_button(client, interface.toUtf8().constData(), press ? 1 : 0,
	        what, sizeof(what), who, sizeof(who), message, sizeof(message))) {
		*state = QString::fromUtf8(what);
		*station = QString::fromUtf8(who);
		return true;
	}
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::is_broken() const
{
	return !client || ncfg_client_broken(client);
}

bool ncfg_connection::let_visitor_in(const QString &name, ncfg_let_in *out, QString *error)
{
	char                  message[NCFG_ERROR_MAX] = "";
	const QByteArray      called = name.toUtf8();
	ncfg_visitor_answer_t answer;

	*out = ncfg_let_in();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	if (!ncfg_client_visitor_let(client, name.isEmpty() ? nullptr : called.constData(), &answer,
	        message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	out->done = answer.done != 0;
	out->name = QString::fromUtf8(answer.name);
	out->password = QString::fromUtf8(answer.password);
	out->code = QString::fromUtf8(answer.code);
	out->note = QString::fromUtf8(answer.note);
	out->why = QString::fromUtf8(answer.why);
	ncfg_visitor_answer_free(&answer);
	return true;
}

bool ncfg_connection::set_slot_member(const QString &slot, const QString &address, bool add,
    const QString &lifetime, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}
	char             message[NCFG_ERROR_MAX];
	const QByteArray name = slot.toUtf8();
	const QByteArray member = address.toUtf8();
	const QByteArray life = lifetime.toUtf8();
	if (!ncfg_client_slot_set(client, name.constData(), member.constData(), add ? 1 : 0,
	        lifetime.isEmpty() ? nullptr : life.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::add_tunnel(const QString &name, const QByteArray &text, const QString &user,
    const QString &password, QString *left_out, QString *error)
{
	ncfg_wgquick_t   tunnel;
	char             why[NCFG_ERROR_MAX] = "";
	size_t           stored = 0;
	const QByteArray called = name.toUtf8();
	const QByteArray who = user.toUtf8();
	const QByteArray word = password.toUtf8();

	if (text.contains('\0') ||
	    !(ncfg_ovpn_is(text.constData())
	            ? ncfg_ovpn_take(called.constData(), text.constData(),
	                  user.isEmpty() ? nullptr : who.constData(),
	                  user.isEmpty() ? nullptr : word.constData(), &tunnel, why, sizeof(why))
	            : ncfg_wgquick_read(called.constData(), text.constData(), &tunnel, why, sizeof(why)))) {
		if (!why[0]) {
			*error = tr("This is no VPN's file: it is not text.");
			return false;
		}
		*error = QString::fromUtf8(why);
		return false;
	}
	/* The keys first, which the configuration is refused without, and away again
	 * where it is refused with them. Never over one that is there. */
	bool ok = true;
	while (ok && stored < tunnel.secret_count) {
		ok = secret_put(QString::fromUtf8(tunnel.secrets[stored].name),
		    QString::fromUtf8(tunnel.secrets[stored].value), false, error);
		stored += ok ? 1 : 0;
	}
	ok = ok && config_put(name, QString::fromUtf8(tunnel.text), false, error);
	while (!ok && stored > 0) {
		QString ignored;
		(void)secret_delete(QString::fromUtf8(tunnel.secrets[--stored].name), &ignored);
	}
	if (left_out) {
		*left_out = QString::fromUtf8(tunnel.notes).trimmed();
	}
	ncfg_wgquick_free(&tunnel);
	return ok;
}

/* The order `ncfg tunnel remove` has: off first, since what is in no configuration
 * goes only with the next apply and would carry everything until then; then its
 * switch, which would name no interface; then itself; then what it kept. */
bool ncfg_connection::remove_tunnel(const QString &name, QString *error)
{
	if (written_by_hand(name)) {
		*error = tr("\"%1\" was not added as a file here, so its configuration is taken away "
		            "where it was written.").arg(name);
		return false;
	}
	const QString changed = QStringLiteral("tunnel-%1").arg(name);
	if (!set_tunnel(name, false, error) ||
	    (!written_by_hand(changed) && !config_delete(changed, error)) || !config_delete(name, error) ||
	    !secret_delete(name, error) || !secret_delete(QStringLiteral("%1.login").arg(name), error)) {
		return false;
	}
	/* Absent is success, so each that it can have had is asked for. */
	for (int peer = 1; peer <= 64; peer++) {
		if (!secret_delete(QStringLiteral("%1-psk%2").arg(name).arg(peer), error)) {
			return false;
		}
	}
	return true;
}

QString ncfg_connection::outside_address()
{
	QList<ncfg_link_row> found;
	char                 held[64];
	if (!links(&found, nullptr)) {
		return QString();
	}
	for (const ncfg_link_row &link : found) {
		if (ncfg_wgadd_public(link.addresses.toUtf8().constData(), held, sizeof(held))) {
			return QString::fromUtf8(held);
		}
	}
	return QString();
}

bool ncfg_connection::add_tunnel_device(const QString &tunnel, const QString &name,
    const unsigned char *secret, const unsigned char *open_key, const QString &endpoint, const QString &dns, bool everything, QString *config,
    QString *addresses, QString *error)
{
	ncfg_device_config     device;
	QList<ncfg_config_row> files;
	QByteArray             key;
	QByteArray             own;
	QByteArray             taken;
	char                   why[NCFG_ERROR_MAX] = "";

	if (!device_config(tunnel, &device, error) || !configs(&files, error)) {
		return false;
	}
	for (const ncfg_wg_peer_row &peer : device.peers) {
		if (peer.name == name) {
			*error = tr("%1 has a device called \"%2\" already.").arg(tunnel, name);
			return false;
		}
		taken += ' ' + peer.allowed_ips.toUtf8();
	}
	ncfg_links_t found = {};
	if (!ncfg_client_links(client, &found, why, sizeof(why))) {
		*error = QString::fromUtf8(why);
		return false;
	}
	for (size_t at = 0; at < found.count; at++) {
		if (from_c(found.items[at].name) == tunnel) {
			key = found.items[at].public_key;
			own = found.items[at].addresses;
		}
	}
	ncfg_links_free(&found);

	const QByteArray called = name.toUtf8();
	const QByteArray reached = endpoint.toUtf8();
	const QByteArray resolvers = dns.toUtf8();
	ncfg_wgadd_t     made = {};
	ncfg_wgadd_ask_t ask = {};
	ask.name = called.constData();
	ask.public_key = key.constData();
	ask.listen_port = device.listen_port;
	ask.addresses = own.constData();
	ask.taken = taken.constData();
	ask.endpoint = reached.constData();
	ask.dns = resolvers.constData();
	ask.everything = everything ? 1 : 0;
	bool ok = ncfg_wgadd_make(&ask, secret, open_key, &made, why, sizeof(why));
	if (!ok) {
		*error = QString::fromUtf8(why);
		return false;
	}
	/* Into the text it is in, so that all else there stays as it is; and only one
	 * of netcfgd's own clients wrote, the rest being somebody's by hand (section 9.4). */
	ok = false;
	*error = tr("%1 is written by hand in a configuration file, which this leaves as it is. On that "
	            "machine, `ncfg tunnel device %1 NAME` adds a device to it.").arg(tunnel);
	for (const ncfg_config_row &row : files) {
		if (row.name != tunnel && row.name != QStringLiteral("device-%1").arg(tunnel)) {
			continue;
		}
		char *text = ncfg_wgadd_into(row.text.toUtf8().constData(), tunnel.toUtf8().constData(),
		    called.constData(), made.peer, why, sizeof(why));
		if (text) {
			ok = config_put(row.name, QString::fromUtf8(text), true, error);
			free(text);
			break;
		}
	}
	if (ok) {
		*config = QString::fromUtf8(made.config);
		*addresses = QString::fromUtf8(made.addresses);
	}
	ncfg_wgadd_free(&made);
	return ok;
}

bool ncfg_connection::set_tunnel(const QString &interface, bool activate, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();
	if (!ncfg_client_tunnel_set(client, name.constData(), activate ? 1 : 0, message,
	              sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::wifi_scan(const QString &interface, QList<ncfg_access_point_row> *out,
                QString *stale, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (stale) {
		stale->clear();
	}

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_scan_t scan = {};
	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();

	if (!ncfg_client_wifi_scan(client, name.constData(), &scan, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	if (stale) {
		*stale = from_c(scan.stale);
	}

	for (size_t i = 0; i < scan.count; i++) {
		const ncfg_access_point_t &point = scan.items[i];
		ncfg_access_point_row row;

		row.bssid = from_c(point.bssid);
		row.ssid = from_c(point.ssid);
		row.name = from_c(point.name);
		row.named = point.named != 0;
		row.configured = from_c(point.configured);
		row.frequency = point.frequency;
		row.signal = point.signal;
		row.secured = point.secured != 0;
		row.enterprise = point.enterprise != 0;
		row.owe = point.owe != 0;
		/* Rendered below the seam, not here. The three cases -- text,
		 * `(hidden)`, `hex:<ssid>` -- are vocabulary every client has to
		 * share, and this file held a fourth spelling of them until it
		 * moved down. What is left is a copy. */
		row.display = from_c(point.display);
		out->append(row);
	}

	ncfg_scan_free(&scan);
	return true;
}

bool ncfg_connection::wifi_status(const QString &interface, ncfg_wifi_status_row *out,
                  QString *error)
{
	if (!out) {
		return false;
	}
	*out = ncfg_wifi_status_row();

	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	ncfg_wifi_status_t status = {};
	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();

	if (!ncfg_client_wifi_status(client, name.constData(), &status, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}

	out->interface = from_c(status.interface);
	out->state = from_c(status.state);
	out->bssid = from_c(status.bssid);
	out->network = from_c(status.network);
	out->blocked = from_c(status.blocked);
	out->own_station = from_c(status.own_station);
	for (size_t i = 0; i < status.not_trying_count; i++) {
		const ncfg_not_trying_t &one = status.not_trying[i];
		if (!strstr(one.flags, "TEMP-DISABLED")) {
			continue;
		}
		out->given_up.append(one.name[0] ? from_c(one.name)
		                                 : QStringLiteral("hex:%1").arg(from_c(one.ssid)));
	}
	out->display = from_c(status.name);
	if (out->display.isEmpty() && status.ssid[0] != '\0') {
		out->display = QStringLiteral("hex:%1").arg(from_c(status.ssid));
	}

	ncfg_wifi_status_free(&status);
	return true;
}

bool ncfg_connection::wifi_connect(const QString &interface, const QString &network,
                   QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();
	const QByteArray id = network.toUtf8();

	if (!ncfg_client_wifi_connect(client, name.constData(), id.constData(), message,
	                  sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::wifi_disconnect(const QString &interface, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();

	if (!ncfg_client_wifi_disconnect(client, name.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::wifi_switch(bool on, QString *error)
{
	char       message[NCFG_ERROR_MAX] = "not connected";
	const bool done = client && ncfg_client_wifi_switch(client, on, message, sizeof(message));

	if (!done && error) {
		*error = QString::fromUtf8(message);
	}
	return done;
}

bool ncfg_connection::password_refused(const QString &error)
{
	return ncfg_client_wifi_password_refused(error.toUtf8().constData()) != 0;
}

bool ncfg_connection::wifi_password(const QString &id, const QString &password, QString *error)
{
	char       message[NCFG_ERROR_MAX] = "not connected";
	QByteArray value = password.toUtf8();
	const bool done = client && ncfg_client_wifi_password(client, id.toUtf8().constData(),
	    value.constData(), message, sizeof(message));

	value.fill('\0');
	if (!done && error) {
		*error = QString::fromUtf8(message);
	}
	return done;
}

bool ncfg_connection::wifi_forget(const QString &id, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray which = id.toUtf8();

	if (!ncfg_client_wifi_forget(client, which.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::secret_delete(const QString &name, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray which = name.toUtf8();

	if (!ncfg_client_secret_delete(client, which.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::secret_get(const QString &name, QString *value, QString *error)
{
	if (!value) {
		return false;
	}
	value->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	char *found = nullptr;
	const QByteArray which = name.toUtf8();

	if (!ncfg_client_secret_get(client, which.constData(), &found, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	*value = QString::fromUtf8(found);
	ncfg_client_secret_value_free(found);
	return true;
}

bool ncfg_connection::configs(QList<ncfg_config_row> *out, QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	ncfg_configs_t answer;

	if (!ncfg_client_configs(client, &answer, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	for (size_t i = 0; i < answer.count; i++) {
		ncfg_config_row row;
		row.name = QString::fromUtf8(answer.items[i].name ? answer.items[i].name : "");
		row.file = QString::fromUtf8(answer.items[i].file ? answer.items[i].file : "");
		row.text = QString::fromUtf8(answer.items[i].text ? answer.items[i].text : "");
		row.removable = answer.items[i].removable != 0;
		out->append(row);
	}
	ncfg_configs_free(&answer);
	return true;
}

/* What a call that failed said. */
static bool failed_with(const char *message, QString *error)
{
	if (error) {
		*error = QString::fromUtf8(message);
	}
	return false;
}

bool ncfg_connection::config_history(QList<ncfg_past_config_row> *out, bool *undo, QString *error)
{
	char                message[NCFG_ERROR_MAX] = "not connected";
	ncfg_past_configs_t answer = {};

	out->clear();
	*undo = false;
	if (!client || !ncfg_client_config_history(client, &answer, message, sizeof(message))) {
		return failed_with(message, error);
	}
	*undo = answer.undo != 0;
	for (size_t i = 0; i < answer.count; i++) {
		ncfg_past_config_row row;

		row.number = answer.items[i].number;
		row.time = answer.items[i].time;
		row.who = QString::fromUtf8(answer.items[i].who);
		row.files = QString::fromUtf8(answer.items[i].files)
		                .split(QLatin1Char('\n'), Qt::SkipEmptyParts);
		out->append(row);
	}
	ncfg_past_configs_free(&answer);
	return true;
}

bool ncfg_connection::config_difference(qint64 number, const QByteArray &backup, QString *out,
    QString *error)
{
	char            message[NCFG_ERROR_MAX] = "not connected";
	ncfg_snapshot_t now = {};
	ncfg_snapshot_t then = {};

	const bool read = client
	    && (number > 0 ? ncfg_client_config_snapshot(client, number, &then, nullptr, message, sizeof(message))
	                   : ncfg_snapshot_untar(backup.constData(), static_cast<size_t>(backup.size()), &then,
	                                         message, sizeof(message)))
	    && ncfg_client_config_snapshot(client, 0, &now, nullptr, message, sizeof(message));
	char *text = read ? ncfg_snapshot_difference(&now, &then) : nullptr;

	if (text) {
		*out = QString::fromUtf8(text);
	} else if (read) {
		(void)snprintf(message, sizeof(message), "out of memory");
	}
	free(text);
	ncfg_snapshot_free(&now);
	ncfg_snapshot_free(&then);
	return text ? true : failed_with(message, error);
}

bool ncfg_connection::config_backup(QByteArray *out, QStringList *left_out, QString *error)
{
	char            message[NCFG_ERROR_MAX] = "not connected";
	ncfg_snapshot_t now = {};
	char           *left = nullptr;
	char           *bytes = nullptr;
	size_t          length = 0;

	if (client && ncfg_client_config_snapshot(client, 0, &now, &left, message, sizeof(message))) {
		if (now.count == 0) {
			(void)snprintf(message, sizeof(message), "there is no configuration there to back up");
		} else {
			bytes = ncfg_snapshot_tar(&now, QDateTime::currentSecsSinceEpoch(), &length, message,
			                          sizeof(message));
		}
	}
	const bool made = bytes != nullptr;
	if (made) {
		*out = QByteArray(bytes, static_cast<qsizetype>(length));
		*left_out = QString::fromUtf8(left).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
	}
	free(bytes);
	free(left);
	ncfg_snapshot_free(&now);
	return made ? true : failed_with(message, error);
}

bool ncfg_connection::config_restore(qint64 number, const QByteArray &backup, unsigned seconds,
    QString *error)
{
	char            message[NCFG_ERROR_MAX] = "not connected";
	ncfg_snapshot_t then = {};
	const bool      done = client
	    && (number > 0 || ncfg_snapshot_untar(backup.constData(), static_cast<size_t>(backup.size()), &then,
	                                          message, sizeof(message)))
	    && ncfg_client_config_restore(client, number, &then, seconds, message, sizeof(message));

	ncfg_snapshot_free(&then);
	return done ? true : failed_with(message, error);
}

bool ncfg_connection::written_by_hand(const QString &drop_in)
{
	QList<ncfg_config_row> files;
	if (!configs(&files, nullptr)) {
		return false;
	}
	const QString file = QStringLiteral("conf.d/%1.conf").arg(drop_in);
	for (const ncfg_config_row &row : files) {
		if (row.name == drop_in || row.file == file) {
			return false;
		}
	}
	return true;
}

bool ncfg_connection::config_delete(const QString &name, QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray which = name.toUtf8();

	if (!ncfg_client_config_delete(client, which.constData(), message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

static void explain_rows(ncfg_explanation_t *answer, QList<ncfg_explain_row> *out)
{
	for (size_t i = 0; i < answer->count; i++) {
		ncfg_explain_row row;
		row.topic = QString::fromUtf8(answer->items[i].topic ? answer->items[i].topic : "");
		row.detail = QString::fromUtf8(answer->items[i].detail ? answer->items[i].detail : "");
		row.source = QString::fromUtf8(answer->items[i].source ? answer->items[i].source : "");
		out->append(row);
	}
	ncfg_client_explanation_free(answer);
}

bool ncfg_connection::explain_slow(QList<ncfg_explain_row> *out, bool *looking, QString *error)
{
	char               message[NCFG_ERROR_MAX] = "not connected";
	ncfg_explanation_t answer;
	int                begun = 0;

	out->clear();
	*looking = false;
	if (!client || !ncfg_client_explain_slow(client, &answer, &begun, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	explain_rows(&answer, out);
	*looking = begun != 0;
	return true;
}

bool ncfg_connection::explain(const QString &interface, QList<ncfg_explain_row> *out,
                  QString *error)
{
	if (!out) {
		return false;
	}
	out->clear();
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	const QByteArray name = interface.toUtf8();
	ncfg_explanation_t answer;

	if (!ncfg_client_explain(client, name.constData(), &answer, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	explain_rows(&answer, out);
	return true;
}

bool ncfg_connection::confirm(QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_confirm(client, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}

bool ncfg_connection::revert(QString *error)
{
	if (!client) {
		if (error) {
			*error = QStringLiteral("not connected");
		}
		return false;
	}

	char message[NCFG_ERROR_MAX];
	if (!ncfg_client_revert(client, message, sizeof(message))) {
		if (error) {
			*error = QString::fromUtf8(message);
		}
		return false;
	}
	return true;
}
