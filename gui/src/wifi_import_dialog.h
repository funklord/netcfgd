/*
 * wifi_import_dialog.h -- the wireless networks NetworkManager or another program saved on
 * the machine, taken over with their passphrases (10.1187).
 *
 * Each that can be taken is a box, ticked; those here already and those that cannot be are
 * told below, with why. The passphrases are read by the daemon and never come here.
 */
#ifndef NCFG_WIFI_IMPORT_DIALOG_H
#define NCFG_WIFI_IMPORT_DIALOG_H

#include <QDialog>
#include <QStringList>

class QLabel;
class QPushButton;
class QVBoxLayout;
class ncfg_connection;
class ncfg_word_checks;

class ncfg_wifi_import_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_wifi_import_dialog(ncfg_connection *connection, QWidget *parent = nullptr);

	/* What was taken, a sentence; empty for nothing. */
	QString outcome() const { return summary; }

private slots:
	void take();

private:
	void ask(bool taking, const QStringList &names);

	ncfg_connection  *connection;
	QString           summary;
	QLabel           *heading;
	QVBoxLayout      *place;
	ncfg_word_checks *offered = nullptr;
	QLabel           *rest;
	QPushButton      *take_button;
};

#endif /* NCFG_WIFI_IMPORT_DIALOG_H */
