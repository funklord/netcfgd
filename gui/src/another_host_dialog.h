/*
 * another_host_dialog.h -- which other machine, and how it is reached.
 *
 * Two codes lead to another machine, and somebody given one is not asked which
 * it is: `FZI1:` from `ncfg pair` joins that machine's estate (10.735), and
 * `FZL1:` from `ncfg visitor let` logs in there by a name and a password, and
 * makes the two nothing to each other (10.1049). One that let this person in
 * before is chosen from a list, and then only the password is asked for.
 *
 * The dialog asks and decides nothing: `ncfg_visit_login` and `ncfg join` do.
 */
#ifndef NCFG_ANOTHER_HOST_DIALOG_H
#define NCFG_ANOTHER_HOST_DIALOG_H

#include <QComboBox>
#include <QDialog>
#include <QList>
#include <QString>

extern "C" {
#include "ncfg_fuzznet.h"
}

class QFormLayout;
class QLabel;
class QLineEdit;
class QPushButton;

class ncfg_another_host_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_another_host_dialog(QWidget *parent = nullptr);

	/* The machines that let this person in before. May arrive while the dialog
	 * is open. */
	void set_known(const QList<ncfg_visited_t> &machines);
	/* A code already given, as by a phone's camera. */
	void set_code(const QString &text);
	/* The first of the machines from before, where there is one. */
	void choose_known() { known->setCurrentIndex(known->count() > 1 ? 1 : 0); }

	/* The code, or the key of a machine from before. */
	QString where() const;
	/* Whether that is logged in to rather than joined. */
	bool visits() const;
	/* Both empty to go in by this person's own key. */
	QString login_name() const;
	QString password() const;

private slots:
	void sort_out();

private:
	QFormLayout *form;
	QComboBox   *known;
	QLineEdit   *code;
	QLineEdit   *name;
	QLineEdit   *word;
	QLabel      *note;
	QPushButton *go;
};

#endif
