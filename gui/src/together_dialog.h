/*
 * together_dialog.h -- one change on several machines at the same moment, from the fleet
 * tab (`ncfg together`, doc/decision/0349).
 *
 * One drop-in, by its name: each machine ticked gets a page with what it has under that
 * name now, read by `ncfg config get --at`, to change. "Change them together" hands the
 * pages to `ncfg together`, which asks each machine first whether it could, has all of
 * them make it at the same moment, and keeps it only where every one has it.
 *
 * **`ncfg`'s own command, run as a child**, for the fleet tab's reason: a machine off the
 * air would hold the window. What it says is shown as it says it, a line for a machine.
 */
#ifndef NCFG_TOGETHER_DIALOG_H
#define NCFG_TOGETHER_DIALOG_H

#include <QDialog>
#include <QList>
#include <QPair>
#include <QString>
#include <QTemporaryDir>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTabWidget;

class ncfg_together_dialog : public QDialog {
	Q_OBJECT

public:
	/* Each machine by `--at`'s word for it, an empty one for this machine, and what it is
	 * called. */
	ncfg_together_dialog(const QList<QPair<QString, QString>> &machines, QWidget *parent = nullptr);

	/* What `ncfg together` said, its last word: a probe's. */
	QString said() const;

signals:
	/* `ncfg together` has ended, and whether the change stands. */
	void ended(bool stands);

private:
	void load();
	void load_next();
	void go();
	void enable();

	struct machine {
		QString         at;
		QString         name;
		QCheckBox      *chosen = nullptr;
		QPlainTextEdit *text = nullptr;
		bool            absent = false;
	};
	QList<machine>  machines;
	QLineEdit      *drop_in;
	QSpinBox       *in;
	QTabWidget     *pages;
	QPushButton    *load_button;
	QPushButton    *go_button;
	QLabel         *note;
	QTemporaryDir   folder;
	int             loading = -1;
	bool            running = false;
	QString         last;
};

#endif /* NCFG_TOGETHER_DIALOG_H */
