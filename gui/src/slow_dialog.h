/*
 * slow_dialog.h -- why is the internet slow, in words (project.md 10.1195).
 */
#ifndef NCFG_SLOW_DIALOG_H
#define NCFG_SLOW_DIALOG_H

#include "ncfg_connection.h"
#include "pane_read.h"

#include <QDialog>

class QLabel;
class QPushButton;
class QTimer;

class ncfg_slow_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_slow_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

	/* An answer as the text has it: a paragraph to each cause, then the numbers. Plain. */
	static QString words(const QList<ncfg_explain_row> &facts);

private:
	void ask();
	void begin();

	QLabel        *text;
	QPushButton   *again;
	QTimer        *later;
	int            tries = 0;
	ncfg_pane_read read;
};

#endif /* NCFG_SLOW_DIALOG_H */
