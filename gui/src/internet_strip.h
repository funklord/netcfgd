/*
 * internet_strip.h -- what keeps the machine from the internet, above the tabs
 * (project.md 10.1151, 10.1152).
 *
 * WHO IT IS FOR
 *   Somebody whose pages do not load and who knows no networking. The tabs
 *   answer "what is this interface doing"; this answers "why is there no
 *   internet" with the first broken step and what to do about it, in the
 *   daemon's words, and opens a network's sign-in page where that is what is
 *   wanted. A phone has no tray, so there it is the one place that says so.
 *
 * WHEN IT IS THERE
 *   While something is seen broken, and not otherwise: a strip that said
 *   "nothing is wrong" would be there all day. `explain()` is the same answer
 *   asked for, the honest "nothing seen, and this was not checked" included.
 */
#ifndef NCFG_INTERNET_STRIP_H
#define NCFG_INTERNET_STRIP_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QFrame>
#include <QString>

class QLabel;
class QPushButton;
class QTimer;

class ncfg_internet_strip : public QFrame {
	Q_OBJECT

public:
	explicit ncfg_internet_strip(ncfg_connection *connection, QWidget *parent = nullptr);

	/* Asks the daemon again and shows what it says. */
	void refresh();
	/* What it shows for an answer; public so that a test can say one. */
	void show_state(const ncfg_connectivity_row &state);
	/* The answer in a box, whatever it is. */
	void explain();
	/* The two paragraphs, and "" where there is nothing to say of. */
	static QString words(const ncfg_connectivity_row &state, const QString &elsewhere);

private:
	void show_answer(const ncfg_connectivity_row &state);

	ncfg_connection *connection;
	ncfg_pane_read   read;
	/* The box's own read, so that the strip's does not take its place. */
	ncfg_pane_read   asked;
	QLabel          *text;
	QPushButton     *sign_in;
	QTimer          *again;
	QString          page;
};

#endif /* NCFG_INTERNET_STRIP_H */
