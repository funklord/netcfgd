/*
 * scan_dialog.cpp -- the dialog described in scan_dialog.h.
 */
#include "scan_dialog.h"

#include <gui/camera_feed.h>
#include <gui/qr_frame.h>
extern "C" {
#include "ncfg_wifi_code.h"
}

#include <QDialogButtonBox>
#include <QFileDialog>
#include <QImage>
#include <QImageReader>
#include <QLabel>
#include <QLoggingCategory>
#include <QPixmap>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

Q_LOGGING_CATEGORY(ncfg_scan_log, "netcfgd.gui.scan", QtInfoMsg)

/* The camera's, before it stops by itself: as fuzznet's pairing view's. */
static const int scan_for_ms = 60000;
/* A picture from a file, at most: a phone's camera makes 4000 by 3000. */
static const int picture_side_max = 2000;

ncfg_scan_dialog::ncfg_scan_dialog(QWidget *parent) : QDialog(parent)
{
	auto *layout = new QVBoxLayout(this);

	setWindowTitle(tr("Scan a network's code"));
	preview = new QLabel(this);
	preview->setObjectName(QStringLiteral("scan_preview"));
	preview->setAlignment(Qt::AlignCenter);
	preview->setMinimumSize(240, 180);
	preview->setAccessibleName(tr("What the camera sees"));
	layout->addWidget(preview, 1);
	note = new QLabel(this);
	note->setObjectName(QStringLiteral("scan_note"));
	/* A code's own words may be in it. */
	note->setTextFormat(Qt::PlainText);
	note->setWordWrap(true);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	camera_button = buttons->addButton(tr("Use the camera"), QDialogButtonBox::ActionRole);
	camera_button->setObjectName(QStringLiteral("scan_camera"));
	auto *file = buttons->addButton(tr("Scan a picture..."), QDialogButtonBox::ActionRole);
	file->setObjectName(QStringLiteral("scan_file"));
	layout->addWidget(buttons);
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(camera_button, &QPushButton::clicked, this, &ncfg_scan_dialog::start_camera);
	connect(file, &QPushButton::clicked, this, &ncfg_scan_dialog::choose_picture);

	reader = new fzn_qr_frame_reader;
	camera = new fzn_camera_feed(
	    this,
	    [this](const QImage &frame) {
		    preview->setPixmap(QPixmap::fromImage(frame).scaled(preview->size(), Qt::KeepAspectRatio));
		    (void)take_picture(frame);
	    },
	    [this]() {
		    qCInfo(ncfg_scan_log, "the camera stopped: %s", qPrintable(camera->why()));
		    stop_camera();
		    note->setText(camera->why());
	    });
	camera->set_gray(true);
	camera->set_back(true);
	bound = new QTimer(this);
	bound->setSingleShot(true);
	bound->setInterval(scan_for_ms);
	connect(bound, &QTimer::timeout, this, [this]() {
		stop_camera();
		note->setText(tr("No code was seen in a minute, so the camera is off again."));
	});
	/* However it is left, the camera is off. */
	connect(this, &QDialog::finished, this, [this]() { stop_camera(); });
	start_camera();
}

ncfg_scan_dialog::~ncfg_scan_dialog()
{
	delete camera;
	delete reader;
}

void ncfg_scan_dialog::start_camera()
{
	if (!camera->start()) {
		qCInfo(ncfg_scan_log, "no camera to scan with: %s", qPrintable(camera->why()));
		camera_button->setEnabled(fzn_camera_feed::built());
		note->setText(camera->why());
		return;
	}
	bound->start();
	camera_button->setEnabled(false);
	note->setText(tr("Point the camera at the network's code."));
}

void ncfg_scan_dialog::stop_camera()
{
	bound->stop();
	camera->stop();
	camera_button->setEnabled(fzn_camera_feed::built());
}

bool ncfg_scan_dialog::take_picture(const QImage &picture)
{
	/* The frames that follow the one that was read. */
	if (!found.isEmpty()) {
		return false;
	}
	/* Room for one too long, so that it is refused as that. */
	const QByteArray text = reader->read(picture, 4096);
	ncfg_wifi_code_t code;
	char             why[256] = "";

	if (text.isEmpty()) {
		return false;
	}
	const bool ok = ncfg_wifi_code_read(text.constData(), (size_t)text.size(), &code, why, sizeof(why)) != 0;
	ncfg_wifi_code_wipe(&code);
	if (!ok) {
		note->setText(ncfg_wifi_code_is(text.constData(), (size_t)text.size())
		                  ? QString::fromUtf8(why)
		                  : tr("That code is for something else. A network's code is what a router's "
		                       "label or another phone's \"share\" shows."));
		return false;
	}
	qCInfo(ncfg_scan_log, "read a network's code");
	found = text;
	accept();
	return true;
}

void ncfg_scan_dialog::choose_picture()
{
	stop_camera();
	const QString path = QFileDialog::getOpenFileName(this, tr("A picture of the code"), QString(),
	                                                  tr("Pictures (*.png *.jpg *.jpeg *.webp);;All files (*)"));
	if (path.isEmpty()) {
		return;
	}
	QImageReader source(path);
	source.setAutoTransform(true);
	const QSize size = source.size();
	if (size.width() > picture_side_max || size.height() > picture_side_max) {
		source.setScaledSize(size.scaled(picture_side_max, picture_side_max, Qt::KeepAspectRatio));
	}
	const QImage picture = source.read();
	if (picture.isNull()) {
		note->setText(tr("That picture could not be read: %1").arg(source.errorString()));
		return;
	}
	/* Cleared, so that a picture with no code in it is told from one whose code
	 * was refused in its own words. */
	note->clear();
	if (!take_picture(picture) && note->text().isEmpty()) {
		note->setText(tr("No code was found in that picture."));
	}
}
