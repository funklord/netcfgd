/*
 * draft_dialog.h -- a first configuration, from how this machine runs now.
 *
 * A fresh install reads no configuration, and the window said so and stopped
 * there: the way on was `ncfg draft write` in a terminal, which is no way for
 * somebody who does not know networking. This shows what `ncfg draft` would
 * write -- each interface as it is now, nothing changed -- and keeps it on the
 * person's word, as root through what asks for root here (project.md 10.1087).
 */
#ifndef NCFG_DRAFT_DIALOG_H
#define NCFG_DRAFT_DIALOG_H

#include <QDialog>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QProcess;

class ncfg_draft_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_draft_dialog(QWidget *parent = nullptr);
	/* What the last step said, for a test and for the status line. */
	QString said() const;

signals:
	/* `ncfg draft write` ended: whether it kept the configuration. */
	void kept(bool written);

private:
	void read_draft();
	void keep();

	QLabel         *saying;
	QPlainTextEdit *text;
	QPushButton    *keep_button;
	QProcess       *running = nullptr;
};

#endif /* NCFG_DRAFT_DIALOG_H */
