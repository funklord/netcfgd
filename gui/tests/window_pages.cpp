/*
 * window_pages.cpp -- a phone's dialogs, boxes and menus make no window
 * (in_window.h). What is counted is windows, since one more is what ends the
 * app under a screen reader; that it does is tests/hull/phone/reader.sh's.
 */
#include <QApplication>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDialogButtonBox>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QPointer>
#include <QPushButton>
#include <QTableWidget>
#include <QElapsedTimer>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWindow>
#include <cstdio>

#include "in_window.h"
#include <qtkit/qtkit_start.h>
#include <qtkit/qtkit_back_key.h>

static int failures = 0;

static void check(bool good, const char *what)
{
	printf("window_pages: %-62s %s\n", what, good ? "ok" : "FAILED");
	failures += good ? 0 : 1;
}

static int windows()
{
	int up = 0;

	for (QWidget *top : QApplication::topLevelWidgets()) {
		up += top->isVisible() ? 1 : 0;
	}
	return up;
}

/* Run once the loop that `ncfg_exec` starts is up. */
template <typename what> static void soon(what &&then)
{
	QTimer::singleShot(50, qApp, std::forward<what>(then));
}

static void back(QWidget *window)
{
	for (const QEvent::Type type : {QEvent::KeyPress, QEvent::KeyRelease}) {
		QKeyEvent event(type, Qt::Key_Back, Qt::NoModifier);
		QApplication::sendEvent(window->windowHandle(), &event);
	}
}

int main(int argc, char **argv)
{
	QApplication application(argc, argv);

	/* A hang fails rather than stays. */
	QTimer::singleShot(30000, &application, []() {
		printf("window_pages: FAILED, still waiting after 30 s\n");
		fflush(stdout);
		_Exit(1);
	});
	qtkit_set_in_window(true);
	qtkit_start(application);
	const qtkit_back_key closes(application, ncfg_close_in_window);

	QMainWindow window;
	auto       *inside = new QWidget(&window);
	auto       *column = new QVBoxLayout(inside);
	auto       *field = new QLineEdit(QStringLiteral("words"), inside);
	auto       *table = new QTableWidget(1, 1, inside);

	table->setItem(0, 0, new QTableWidgetItem(QStringLiteral("cell")));
	column->addWidget(field);
	column->addWidget(table);
	window.setCentralWidget(inside);
	window.resize(400, 700);
	window.show();
	field->setFocus();
	const int before = windows();

	/* ---- a dialog, and a box over it. */
	QDialog dialog(inside);
	auto   *form = new QVBoxLayout(&dialog);
	auto   *pick = new qtkit_combo_box(&dialog);

	pick->addItems({QStringLiteral("one"), QStringLiteral("two")});
	form->addWidget(pick);
	bool box_said_yes = false, up = false, alone = false, fills = false, kept = false;
	soon([&]() {
		up = dialog.isVisible() && windows() == before;
		alone = !inside->isVisible();
		fills = dialog.size() == window.contentsRect().size();
		soon([&]() {
			/* The box is over the dialog, which is hidden and still open. */
			for (QPushButton *button : window.findChildren<QPushButton *>()) {
				auto *box = qobject_cast<QMessageBox *>(button->window() == &window
				        ? button->parentWidget()->parentWidget() : nullptr);
				if (box && button == box->button(QMessageBox::Yes)) {
					kept = windows() == before && !dialog.isVisible();
					button->click();
					return;
				}
			}
			dialog.reject();
		});
		box_said_yes = ncfg_box(QMessageBox::Question, &dialog, QStringLiteral("t"),
		                        QStringLiteral("sure?"), QMessageBox::Yes | QMessageBox::No,
		                        QMessageBox::No) == QMessageBox::Yes;
		dialog.accept();
	});
	const int result = ncfg_exec(&dialog);
	check(up, "a dialog is a page, and no window is made");
	check(fills, "  it fills the window");
	check(alone, "  what it covers is hidden, so a reader cannot reach it");
	check(kept, "  a box over it makes none either");
	check(box_said_yes, "  and its answer comes back");
	check(result == QDialog::Accepted, "  the dialog under it was not ended by that");
	check(inside->isVisible() && !dialog.isVisible(), "  closed, the window is as it was");
	check(dialog.parentWidget() == inside, "  and the dialog with who it belongs to");
	check(!dialog.isWindow() && !dialog.windowHandle(), "  which makes no window for it, shown or not");
	check(window.focusWidget() == field, "  and the focus where it was");

	/* ---- Back, for a dialog and a sheet over it. */
	bool sheet_up = false, sheet_first = false;
	soon([&]() {
		pick->showPopup();
		sheet_up = qtkit_open_sheet() && windows() == before;
		back(&window);
		sheet_first = !qtkit_open_sheet() && dialog.isVisible();
		back(&window);
	});
	check(ncfg_exec(&dialog) == QDialog::Rejected, "Back cancels the dialog");
	check(sheet_up, "  a drop-down list is a sheet, and no window");
	check(sheet_first, "  and Back closes that first");
	check(window.isVisible() && inside->isVisible(), "  the window stays");

	/* ---- one that is not waited for, and deletes itself. */
	QPointer<QDialog> opened(new QDialog(inside));
	opened->setAttribute(Qt::WA_DeleteOnClose);
	ncfg_open(opened);
	check(opened->isVisible() && windows() == before && !inside->isVisible(),
	      "an opened dialog is a page too");
	opened->accept();
	QApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
	QApplication::processEvents();
	check(!opened && inside->isVisible(), "  and is gone once closed");

	/* ---- a dialog with a title is headed by it, and its arrow is its Close (10.1145). */
	QDialog titled(inside);
	auto   *titled_column = new QVBoxLayout(&titled);
	auto   *titled_buttons = new QDialogButtonBox(QDialogButtonBox::Close, &titled);
	titled_column->addWidget(titled_buttons);
	QObject::connect(titled_buttons, &QDialogButtonBox::rejected, &titled, &QDialog::reject);
	titled.setWindowTitle(QStringLiteral("Seal a value[*]"));
	bool headed = false, said = false, follows = false, one_way = false, own = false;
	soon([&]() {
		auto *title = window.findChild<QLabel *>(QStringLiteral("qtkit_heading_title"));
		auto *arrow = window.findChild<QToolButton *>(QStringLiteral("qtkit_heading_back"));
		headed = title && arrow && arrow->isVisible() && arrow->width() >= 48 && arrow->height() >= 48 &&
		         !arrow->accessibleName().isEmpty();
		said = title && title->text() == QStringLiteral("Seal a value");
		titled.setWindowTitle(QStringLiteral("Seal a value -- on host"));
		follows = title && title->text() == QStringLiteral("Seal a value -- on host");
		one_way = !titled_buttons->button(QDialogButtonBox::Close)->isVisible();
		if (arrow) {
			arrow->click();
		} else {
			titled.accept();
		}
	});
	check(ncfg_exec(&titled) == QDialog::Rejected, "a titled page's arrow closes it as Cancel would");
	check(headed, "  over it, a finger's size, named for a reader");
	check(said, "  its title the dialog's, less the star's place");
	check(follows, "  and follows it");
	check(one_way, "  its own Close hidden while it is a page");
	check(!titled_buttons->button(QDialogButtonBox::Close)->isHidden(), "  and back once it is not");
	check(!window.findChild<QWidget *>(QStringLiteral("qtkit_heading")) ||
	          !window.findChild<QWidget *>(QStringLiteral("qtkit_heading"))->isVisible(),
	      "  the heading gone with the page");
	titled.setProperty("qtkit_own_heading", true);
	soon([&]() {
		own = !window.findChild<QWidget *>(QStringLiteral("qtkit_heading")) ||
		      !window.findChild<QWidget *>(QStringLiteral("qtkit_heading"))->isVisible();
		titled.reject();
	});
	(void)ncfg_exec(&titled);
	check(own, "a dialog with a heading of its own gets none");

	/* ---- what is asked for in one line. */
	bool given = false;
	soon([&]() {
		for (QLineEdit *line : window.findChildren<QLineEdit *>()) {
			if (line != field && line->isVisible()) {
				line->setText(QStringLiteral("typed"));
			}
		}
		for (QDialog *one : window.findChildren<QDialog *>()) {
			if (one->isVisible()) {
				one->accept();
			}
		}
	});
	const QString typed = ncfg_ask_text(inside, QStringLiteral("t"), QStringLiteral("name:"),
	                                    QLineEdit::Normal, QString(), &given);
	check(given && typed == QStringLiteral("typed"), "a line asked for comes back");

	/* ---- the menus Qt opens by itself. */
	for (QWidget *pressed : {static_cast<QWidget *>(field), table->viewport()}) {
		bool listed = false;
		bool looked = false;
		soon([&]() {
			looked = true;
			listed = qtkit_open_sheet() && windows() == before;
			if (qtkit_open_sheet()) {
				qtkit_open_sheet()->close();
			} else if (QWidget *popup = QApplication::activePopupWidget()) {
				popup->close();
			}
		});
		QContextMenuEvent held(QContextMenuEvent::Mouse, QPoint(5, 5), pressed->mapToGlobal(QPoint(5, 5)));
		QApplication::sendEvent(pressed, &held);
		/* A menu opened without waiting returns at once: wait for the look. */
		QElapsedTimer waited;
		waited.start();
		while (!looked && waited.elapsed() < 2000) {
			QApplication::processEvents(QEventLoop::AllEvents, 50);
		}
		check(listed, pressed == field ? "a field's menu is a sheet" : "a table's menu is a sheet");
	}

	/* ---- and on a desktop, a window as ever. */
	qtkit_set_in_window(false);
	bool    apart = false;
	QDialog plain(inside);
	soon([&]() {
		apart = plain.isWindow() && windows() == before + 1;
		plain.reject();
	});
	(void)ncfg_exec(&plain);
	check(apart, "on a desktop a dialog is a window");

	printf("window_pages: %s\n", failures ? "some checks FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
