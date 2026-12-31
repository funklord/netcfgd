/*
 * scan_dialog.h -- a network's code, read by the phone's camera or from a
 * picture (project.md 10.1156).
 *
 * The camera and the reader are fuzznet's, as the pairing page's are; what is
 * netcfgd's is what is asked of a code, `client/ncfg_wifi_code.c`. A code that is
 * no network's, or one netcfgd would not join, is said and looked past: the
 * camera goes on until one is read, the person leaves, or a minute has gone.
 *
 * Accepted, `code()` is the text of one that reads; joining is not done here.
 */
#ifndef NCFG_SCAN_DIALOG_H
#define NCFG_SCAN_DIALOG_H

#include <QByteArray>
#include <QDialog>

class QImage;
class QLabel;
class QPushButton;
class QTimer;
class fzn_camera_feed;
class fzn_qr_frame_reader;

class ncfg_scan_dialog : public QDialog {
	Q_OBJECT

public:
	explicit ncfg_scan_dialog(QWidget *parent = nullptr);
	~ncfg_scan_dialog() override;

	/* A picture, from the camera or a file: true where a network was read off
	 * it, and the dialog is then accepted. Public so a test can hand one in. */
	bool take_picture(const QImage &picture);
	QByteArray code() const { return found; }

private:
	void start_camera();
	void stop_camera();
	void choose_picture();

	QByteArray           found;
	QLabel              *preview;
	QLabel              *note;
	QPushButton         *camera_button;
	QTimer              *bound;
	fzn_camera_feed     *camera;
	fzn_qr_frame_reader *reader;
};

#endif /* NCFG_SCAN_DIALOG_H */
