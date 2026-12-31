/*
 * in_window.cpp -- see in_window.h.
 */
#include "in_window.h"

#include <QAbstractButton>
#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QPointer>
#include <QPushButton>
#include <QVBoxLayout>

#include "qtkit/qtkit_fit.h"

namespace {

Q_LOGGING_CATEGORY(in_window_log, "netcfgd.gui.in_window", QtInfoMsg)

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
			if (!widget || widget == this || widget->isWindow()) {
				continue;
			}
			if (!widget->isHidden()) {
				covered << widget;
			} else if (!is_page(widget)) {
				away << widget;
				widget->installEventFilter(this);
			}
		}
		/* The field the dialog gave the focus to before it was shown, which
		 * Qt forgets as it is made a widget of this. */
		chosen = dialog->focusWidget();
		dialog->setParent(this, Qt::Widget);
		/* Until its own show(), which does more than its parent's would. */
		dialog->hide();
		dialog->installEventFilter(this);
		/* A box is a sentence and its buttons, and keeps its size. */
		if (qobject_cast<QMessageBox *>(dialog)) {
			column->addWidget(dialog, 0, Qt::AlignCenter);
		} else {
			column->setContentsMargins(0, 0, 0, 0);
			column->setSpacing(0);
			head();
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
		for (const QPointer<QWidget> &button : closes) {
			if (button) {
				button->show();
			}
		}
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
		/* Once: shown again as a page over it goes, the focus is what it was
		 * when that one opened (leave()). */
		if (watched == dialog && event->type() == QEvent::Show) {
			dialog->removeEventFilter(this);
			take_focus();
		}
		/* The margins are how far Android's bars lie over the window, Qt's
		 * safe area, and the keyboard makes the window lower (10.1144): both
		 * come and go while a page is open. */
		if (watched == host &&
		    (event->type() == QEvent::Resize || event->type() == QEvent::ContentsRectChange)) {
			fit();
		}
		/* **What had made way for the keyboard comes back behind the page**
		 * (10.1150): a dialog opened while a field was written in, and qtkit
		 * shows the toolbar as the keyboard goes, for a screen reader to read
		 * behind the dialog. Covered as the rest; from the event loop, as it
		 * is still being shown. */
		if (event->type() == QEvent::Show && away.contains(qobject_cast<QWidget *>(watched))) {
			QMetaObject::invokeMethod(this, [this]() { cover_what_came_back(); }, Qt::QueuedConnection);
		}
		return QWidget::eventFilter(watched, event);
	}

private:
	static bool is_page(const QWidget *widget)
	{
		for (const page *one : std::as_const(pages)) {
			if (one == widget) {
				return true;
			}
		}
		return false;
	}

	void cover_what_came_back()
	{
		if (left) {
			return;
		}
		for (const QPointer<QWidget> &widget : std::as_const(away)) {
			if (widget && !widget->isHidden()) {
				qCDebug(in_window_log, "the %s \"%s\", shown behind a page, is hidden until the page goes",
				        widget->metaObject()->className(), qPrintable(widget->objectName()));
				if (!covered.contains(widget)) {
					covered << widget;
				}
				widget->hide();
			}
		}
	}

	void fit() { setGeometry(host->contentsRect()); }

	/*
	 * **Its title, and an arrow to close it by, over the dialog** (10.1145).
	 * Android draws neither, and on a phone the dialog is the whole window:
	 * nothing said what it was, and only Back closed one with no Cancel.
	 * qtkit's heading for a dialog that is a page (`qtkit_give_heading`), in
	 * the dialog's layout over all of it; none over a dialog that says
	 * `qtkit_own_heading`, nor one with no title or no layout. Shown as a
	 * page again it has the one it was given.
	 *
	 * **The arrow is its Close**: a Close of the dialog's own (a button box's,
	 * or a button that says `ncfg_closes`) is hidden while it is a page, so
	 * that there is one way out and not two side by side. qtkit's leaves
	 * them: this is ours.
	 */
	void head()
	{
		QWidget *heading = dialog->findChild<QWidget *>(QStringLiteral("qtkit_heading"),
		                                                Qt::FindDirectChildrenOnly);
		const bool wanted = !dialog->windowTitle().isEmpty() &&
		                    !dialog->property("qtkit_own_heading").toBool();
		/* Given when it was a page before: shown again only where it still
		 * would be given. */
		if (heading && heading->property("qtkit_given_heading").toBool()) {
			heading->setVisible(wanted);
			if (!wanted) {
				heading = nullptr;
			}
		} else if (heading) {
			/* One of its own by that name, which stands as it is. */
			heading = nullptr;
		} else {
			heading = qtkit_give_heading(dialog);
		}
		if (!heading) {
			qCDebug(in_window_log, "the %s as a page with no heading: %s",
			        dialog->metaObject()->className(),
			        dialog->windowTitle().isEmpty()                    ? "it has no title"
			        : dialog->property("qtkit_own_heading").toBool() ? "it has its own"
			                                                           : "qtkit gave it none");
			return;
		}

		QList<QAbstractButton *> own;
		for (QDialogButtonBox *box : dialog->findChildren<QDialogButtonBox *>()) {
			if (QPushButton *close = box->button(QDialogButtonBox::Close)) {
				own << close;
			}
		}
		for (QAbstractButton *button : dialog->findChildren<QAbstractButton *>()) {
			if (button->property("ncfg_closes").toBool()) {
				own << button;
			}
		}
		for (QAbstractButton *button : own) {
			if (!button->isHidden()) {
				button->hide();
				closes << button;
			}
		}
		qCDebug(in_window_log, "the %s as a page, headed \"%s\", %lld Close of its own hidden for the arrow",
		        dialog->metaObject()->className(), qPrintable(dialog->windowTitle()),
		        qlonglong(closes.size()));
	}

	/*
	 * **The focus into the dialog as it is shown** (10.1128). A window's own
	 * show() gives it the focus; a widget's does not, and what had it -- the
	 * button that opened the dialog, which a finger's tap gives the focus
	 * (qtkit's word_committer) -- was hidden under this while nothing in the
	 * dialog could be seen yet to take it on. So it stayed with the hidden
	 * button, and on a phone what was typed next went nowhere: the visitor's
	 * login was refused for an empty name. The field the dialog chose,
	 * otherwise the first that takes the focus by Tab.
	 */
	void take_focus()
	{
		QWidget *now = QApplication::focusWidget();

		if (chosen && chosen->isVisibleTo(dialog) && chosen->isEnabled()) {
			if (now != chosen) {
				qCDebug(in_window_log, "the focus to %s, which the %s chose, from %s",
				        qPrintable(chosen->objectName()), dialog->metaObject()->className(),
				        now ? now->metaObject()->className() : "nothing");
				chosen->setFocus(Qt::OtherFocusReason);
			}
			return;
		}
		if (now && dialog->isAncestorOf(now) && now->isVisible()) {
			return;
		}
		for (QWidget *next = dialog->nextInFocusChain(); next && next != dialog;
		     next = next->nextInFocusChain()) {
			if (dialog->isAncestorOf(next) && next->isVisibleTo(dialog) && next->isEnabled() &&
			    (next->focusPolicy() & Qt::TabFocus)) {
				qCDebug(in_window_log, "the focus to the %s's first field, %s, from %s",
				        dialog->metaObject()->className(), next->metaObject()->className(),
				        now ? now->metaObject()->className() : "nothing");
				next->setFocus(Qt::TabFocusReason);
				return;
			}
		}
		qCDebug(in_window_log, "the %s has nothing to take the focus", dialog->metaObject()->className());
	}

	QWidget                 *host;
	QPointer<QDialog>        dialog;
	QPointer<QWidget>        owner;
	QPointer<QWidget>        focused;
	QPointer<QWidget>        chosen;
	QList<QPointer<QWidget>> covered;
	QList<QPointer<QWidget>> away;
	QList<QPointer<QWidget>> closes;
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
