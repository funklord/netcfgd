/*
 * in_window.cpp -- see in_window.h.
 */
#include "in_window.h"

#include <QApplication>
#include <QContextMenuEvent>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPointer>
#include <QTextEdit>
#include <QVBoxLayout>

#include <memory>

namespace {

class page;
QList<page *> pages;

/*
 * One dialog over a whole window. What it covers is hidden meanwhile, not
 * only covered: a screen reader walks a window's children whether or not
 * something lies over them, and would read out, and press, what is behind.
 *
 * The dialog is inside this and never hidden itself, since hiding a QDialog
 * ends its exec(): a page over this one hides this.
 */
class page : public QWidget {
public:
	page(QWidget *over, QDialog *asked)
	    : QWidget(over), host(over), dialog(asked), owner(asked->parentWidget()),
	      focused(over->focusWidget())
	{
		auto *column = new QVBoxLayout(this);

		setAutoFillBackground(true);
		for (QObject *child : host->children()) {
			auto *widget = qobject_cast<QWidget *>(child);
			if (widget && widget != this && !widget->isWindow() && !widget->isHidden()) {
				covered << widget;
			}
		}
		dialog->setParent(this, Qt::Widget);
		/* Until its own show(), which does more than its parent's would. */
		dialog->hide();
		/* A box is a sentence and its buttons, and keeps its size. */
		if (qobject_cast<QMessageBox *>(dialog)) {
			column->addWidget(dialog, 0, Qt::AlignCenter);
		} else {
			column->setContentsMargins(0, 0, 0, 0);
			column->addWidget(dialog);
		}
		/* Or its show() would place it as a window beside its parent. */
		dialog->setAttribute(Qt::WA_Moved);
		host->installEventFilter(this);
		pages << this;
		fit();
		raise();
		show();
		for (const QPointer<QWidget> &widget : covered) {
			widget->hide();
		}
	}
	~page() override { pages.removeOne(this); }

	/*
	 * The dialog back with who it belongs to, and the window as it was.
	 *
	 * **Not a window again**, which is what its own flags would make it: Qt
	 * makes a native one for it there and then, and on Android destroying one
	 * that was never shown takes the main window's surface off its count. At
	 * none, Qt answers no screen reader: the app was up and silent from the
	 * first dialog closed (6.12, QAndroidPlatformOpenGLWindow::clearSurface).
	 */
	void leave()
	{
		if (left) {
			return;
		}
		left = true;
		pages.removeOne(this);
		if (dialog) {
			dialog->setParent(owner, Qt::Widget);
			/* Or it comes up among its owner's own widgets with them. */
			dialog->hide();
		}
		for (const QPointer<QWidget> &widget : covered) {
			if (widget) {
				widget->show();
			}
		}
		hide();
		if (focused) {
			focused->setFocus();
		}
		deleteLater();
	}

	QPointer<QDialog> shown() const { return dialog; }

protected:
	bool eventFilter(QObject *watched, QEvent *event) override
	{
		/* The margins are how far Android's bars and keyboard lie over the
		 * window, and they come and go while a page is open. */
		if (watched == host &&
		    (event->type() == QEvent::Resize || event->type() == QEvent::ContentsRectChange)) {
			fit();
		}
		return QWidget::eventFilter(watched, event);
	}

private:
	void fit() { setGeometry(host->contentsRect()); }

	QWidget                 *host;
	QPointer<QDialog>        dialog;
	QPointer<QWidget>        owner;
	QPointer<QWidget>        focused;
	QList<QPointer<QWidget>> covered;
	bool                     left = false;
};

/* The window `dialog` is to be a page of, or none. */
QWidget *window_for(const QDialog *dialog)
{
	QWidget *parent = dialog->parentWidget();

	if (!qtkit_in_window() || !parent || !parent->window()->isVisible()) {
		return nullptr;
	}
	return parent->window();
}

} // namespace

int ncfg_exec(QDialog *dialog)
{
	QWidget *window = window_for(dialog);

	/* A question quotes names, and they are shown as they are written. What is to be
	 * styled says so: Qt guesses, and guesses by what the name holds. */
	if (auto *box = qobject_cast<QMessageBox *>(dialog); box && box->textFormat() == Qt::AutoText) {
		box->setTextFormat(Qt::PlainText);
	}
	if (!window) {
		return dialog->exec();
	}
	const QPointer<page> over(new page(window, dialog));
	const int            result = dialog->exec();

	if (over) {
		over->leave();
	}
	return result;
}

void ncfg_open(QDialog *dialog)
{
	QWidget *window = window_for(dialog);

	if (!window) {
		dialog->open();
		return;
	}
	auto *over = new page(window, dialog);
	QObject::connect(dialog, &QDialog::finished, over, [over]() { over->leave(); });
	dialog->show();
}

QMessageBox::StandardButton ncfg_box(QMessageBox::Icon icon, QWidget *parent, const QString &title,
                                     const QString &text, QMessageBox::StandardButtons buttons,
                                     QMessageBox::StandardButton usual)
{
	QMessageBox box(icon, title, text, buttons, parent);

	box.setDefaultButton(usual);
	/* Back, which presses no button, is 0: NoButton, and so not a yes. */
	return static_cast<QMessageBox::StandardButton>(ncfg_exec(&box));
}

void ncfg_about(QWidget *parent, const QString &title, const QString &text)
{
	if (qtkit_in_window()) {
		QMessageBox box(QMessageBox::NoIcon, title, text, QMessageBox::Ok, parent);

		box.setTextFormat(Qt::RichText);
		(void)ncfg_exec(&box);
	} else {
		QMessageBox::about(parent, title, text);
	}
}

static QString ask(QInputDialog *dialog, const QString &title, const QString &label, bool *ok)
{
	dialog->setWindowTitle(title);
	dialog->setLabelText(label);
	const bool said = ncfg_exec(dialog) == QDialog::Accepted;

	if (ok) {
		*ok = said;
	}
	return said ? dialog->textValue() : QString();
}

QString ncfg_ask_text(QWidget *parent, const QString &title, const QString &label,
                      QLineEdit::EchoMode echo, const QString &text, bool *ok)
{
	QInputDialog dialog(parent);

	dialog.setInputMode(QInputDialog::TextInput);
	dialog.setTextEchoMode(echo);
	dialog.setTextValue(text);
	return ask(&dialog, title, label, ok);
}

QString ncfg_ask_item(QWidget *parent, const QString &title, const QString &label,
                      const QStringList &items, int current, bool editable, bool *ok)
{
	QInputDialog dialog(parent);

	/* A list in the dialog where a drop-down would be a window. */
	dialog.setOption(QInputDialog::UseListViewForComboBoxItems, qtkit_in_window() && !editable);
	dialog.setComboBoxItems(items);
	dialog.setComboBoxEditable(editable);
	dialog.setTextValue(items.value(current));
	return ask(&dialog, title, label, ok);
}

bool ncfg_close_in_window()
{
	if (QWidget *sheet = qtkit_open_sheet()) {
		sheet->close();
		return true;
	}
	if (!pages.isEmpty() && pages.last()->shown()) {
		pages.last()->shown()->reject();
		return true;
	}
	return false;
}

bool ncfg_in_window_menus::eventFilter(QObject *watched, QEvent *event)
{
	auto *widget = qobject_cast<QWidget *>(watched);

	if (event->type() != QEvent::ContextMenu || !widget || !qtkit_in_window()) {
		return QObject::eventFilter(watched, event);
	}
	std::unique_ptr<QMenu> menu;

	if (widget->contextMenuPolicy() == Qt::ActionsContextMenu) {
		menu = std::make_unique<QMenu>();
		menu->addActions(widget->actions());
	} else if (auto *line = qobject_cast<QLineEdit *>(widget)) {
		menu.reset(line->createStandardContextMenu());
	} else if (auto *plain = qobject_cast<QPlainTextEdit *>(widget->parentWidget())) {
		menu.reset(plain->createStandardContextMenu());
	} else if (auto *rich = qobject_cast<QTextEdit *>(widget->parentWidget())) {
		menu.reset(rich->createStandardContextMenu());
	} else if (auto *label = qobject_cast<QLabel *>(widget)) {
		/* Selectable text has a menu of Qt's own that it gives nobody. */
		return label->textInteractionFlags() != Qt::NoTextInteraction;
	} else {
		return false;
	}
	if (menu && !menu->isEmpty()) {
		qtkit_exec_menu(menu.get(), widget, QCursor::pos());
	}
	return true;
}
