/*
 * pair_page.h -- the first thing a phone shows (doc/journal.md 10.720, 10.1122).
 *
 * The holder, 2026-11-05: on a phone, pairing by QR code is the first thing a
 * person does, because it is the main platform for this use, and files do not
 * move easily to a phone, nor does auth data between apps. So what joins a
 * phone is one code, fuzznet's invite, read off the host's screen: no file, and
 * nothing asked of another app. The code says where the host is too, which is
 * how a phone finds one. It is about 150 characters, so typing it is for a phone
 * with no camera and somebody patient; a short code would need a PAKE (fuzznet's
 * sec 896).
 *
 * **The joining is fuzznet's `fzn_pair_view`** (its sec 2004): the code typed,
 * pasted or read by the camera, the node asked, and the join seen. This page is
 * what netcfgd puts around it: its title and its words, and the login at
 * somebody else's machine, which is netcfgd's own -- the code its owner gave
 * them, a name and a password, logged in there until the app closes, and the
 * next time the machine offered here by name (10.1049).
 *
 * **Nothing here asks the node on the window's thread** (10.1104). fuzznet's
 * view asks on threads of its own (its sec 2042), and the callback given it,
 * which is safe there, is told so; the host the window opens on is read off
 * that thread too.
 *
 * Nothing else of the app is reachable until this is done: a phone that is no
 * member of an estate has nothing to look at.
 */
#ifndef NCFG_GUI_PAIR_PAGE_H
#define NCFG_GUI_PAIR_PAGE_H

#include <QByteArray>
#include <QString>
#include <QWidget>

class QLabel;
class QPushButton;
class fzn_pair_view;

class ncfg_pair_page : public QWidget {
	Q_OBJECT

public:
	/* `socket` is this device's node. */
	explicit ncfg_pair_page(const QString &socket, QWidget *parent = nullptr);

	/* A code, however it came: one that logs in to somebody else's machine
	 * (10.1049) asks for the name and password, any other is handed to
	 * fuzznet's view, which joins with it or says why not. fuzznet's view
	 * offers every code typed or read here first. Public so a probe can hand
	 * one in without a camera. */
	void take_code(const QByteArray &code);

	/* fuzznet's view, for a probe to read what it says. */
	fzn_pair_view *pairing() const { return pair; }

	/* The host this node has joined, or empty. Asks the node: not for the
	 * window's thread. */
	static QString joined_host(const QString &socket);

	/* What the node is asked through, for fuzznet's view: the line asked of
	 * the socket `context` names (a QByteArray). Safe on any thread. */
	static size_t ask(void *context, const char *line, char *reply, size_t reply_cap);

signals:
	/* Joined, and the node back up: `host` is what `open_at` wants. */
	void paired(const QString &host);
	/* Back pressed, or the window closed, with nothing paired. */
	void left();

protected:
	void closeEvent(QCloseEvent *event) override;

private:
	void joined();
	void busy(bool on);
	void log_in(const QString &code);

	QString        socket_path;
	fzn_pair_view *pair;
	QLabel        *visit_line;
	QPushButton   *visit;
};

/* The host to open: this node's, or, where it has none, what a person pairs in
 * the page this shows. Empty when they closed it. */
QString ncfg_phone_host(const QString &socket);

#endif
