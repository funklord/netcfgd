/*
 * layout.h -- one window, in a desktop or a mobile shape (doc/journal.md 10.736).
 *
 * The phone and the desktop run the same window (gui/project.md section 1: no
 * lite client). What differs falls in two kinds, and they are kept apart here
 * because only one of them is a choice:
 *
 *   THE LAYOUT, `ncfg_layout`: how the same things are shown. The device's by
 *   default, `--layout` over it, so a small Linux machine can have the mobile one
 *   and all of it can be tested with no phone.
 *
 *   THE DEVICE, `ncfg_device_has_local`: what is there at all. Compiled in, not a
 *   mode: an Android phone has no root node of its own and no `ncfg`, so it opens
 *   on a prompt for a host, and nothing a preference says can give it either.
 */
#ifndef NCFG_GUI_LAYOUT_H
#define NCFG_GUI_LAYOUT_H

#include <QLabel>
#include <QObject>
#include <QString>

enum class ncfg_layout {
	desktop,
	mobile,
};

/* Compiled in, as bbq-predictor's is: asking the screen guesses wrong on a
 * desktop with a touchscreen, and a preference is better evidence than pixels. */
ncfg_layout ncfg_layout_for_device();

/* "desktop" or "mobile"; anything else, "auto" among them, is the device's. */
ncfg_layout ncfg_layout_resolve(const QString &preference);

/* Whether this machine has a netcfgd of its own to open. */
constexpr bool ncfg_device_has_local()
{
#ifdef Q_OS_ANDROID
	return false;
#else
	return true;
#endif
}

class QLineEdit;
class QWidget;

/* A label and its field as one piece, for a row that flows (10.990): left to
 * the flow, "output" ended one line and its box began the next. */
QWidget *ncfg_labelled(const QString &label, QWidget *field, QWidget *parent);

/* A field as wide as the words it shows when empty, up to a phone's width. A
 * flow gives a field the width it asks for rather than the window's spare
 * room, which cut "SE -- blank to follow the machine" to "SE -- blank to
 * foll..." on a desktop that had the room (10.990). */
void ncfg_wide_enough(QLineEdit *field);

/*
 * **A line naming a host, which wraps even inside the key** (10.990). It holds
 * the whole key, as it must, and a label wraps only between words: so on a
 * phone the key was the window's minimum width and the window ran off the
 * screen. Spaces, zero-width or soft, would let it wrap and spoil the key for
 * whoever copied it. So this draws its text breaking between words where it
 * can and anywhere where it cannot, and copies it whole, by its Copy action,
 * in place of selecting it with the mouse. The window's line and the apply
 * dialog's (10.992).
 */
class ncfg_wrapping_label : public QLabel {
public:
	explicit ncfg_wrapping_label(QWidget *parent);

	bool  hasHeightForWidth() const override;
	int   heightForWidth(int width) const override;
	QSize minimumSizeHint() const override;
	QSize sizeHint() const override;

protected:
	void paintEvent(QPaintEvent *event) override;

private:
	/* The text's height at this width, as `paintEvent` draws it. */
	int laid_out(int width) const;
};

/*
 * Every dialog fits the mobile layout (10.728). The dialogs are the desktop's, but
 * a form's labels took half of a phone's width and left the fields behind a scroll
 * bar, in a window narrower than the screen. So what changes is how each is shown,
 * in one place, rather than forty dialogs knowing: filling the screen, with each
 * label over its field. Installed on the application.
 *
 * And the window itself (10.990): a page is as wide as its widest row, and on a
 * hull phone the window ran off the right of the screen, tabs and sentences cut,
 * because a combo box was as wide as its longest choice, a sentence did not wrap,
 * and a form put its labels beside its fields. So on the mobile layout every label
 * wraps, every combo box is ten characters wide however long its choices, and the
 * window's forms put their labels over their fields as the dialogs' do.
 */
class ncfg_mobile_fit : public QObject {
public:
	explicit ncfg_mobile_fit(QObject *parent = nullptr);

protected:
	bool eventFilter(QObject *watched, QEvent *event) override;
};

#endif
