/*
 * plain_words.cpp -- a name from outside is shown as it is written, in the window's
 * questions and labels: a network called `<b>x</b>` came to the screen as a bold x.
 */
#include "../src/in_window.h"

#include <qtkit/qtkit_plain.h>

#include <QApplication>
#include <QLabel>
#include <QMessageBox>
#include <QTimer>

#include <cstdio>
#include <functional>

static int failures;

static void check(bool condition, const char *what)
{
	fprintf(stderr, "%-68s %s\n", what, condition ? "ok" : "FAILED");
	failures += condition ? 0 : 1;
}

/* What the box that comes up next has for a format; it is then closed. */
static Qt::TextFormat format_of_next(const std::function<void()> &shows)
{
	Qt::TextFormat seen = Qt::AutoText;

	QTimer::singleShot(200, qApp, [&seen]() {
		if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
			seen = box->textFormat();
			box->done(0);
		}
	});
	shows();
	return seen;
}

int main(int argc, char **argv)
{
	QApplication  app(argc, argv);
	const QString name = QStringLiteral("<b>x</b><img src='/etc/x.png'>");

	qtkit_show_words_as_written(app);
	QLabel quoting(name);
	quoting.show();
	check(quoting.textFormat() == Qt::PlainText, "a label quoting a name shows its every character");
	QLabel styled(QStringLiteral("<b>root</b> only"));
	styled.setTextFormat(Qt::RichText);
	styled.show();
	check(styled.textFormat() == Qt::RichText, "  and one that asked to be styled is");
	check(format_of_next([&name]() {
		(void)ncfg_box(QMessageBox::Question, nullptr, QStringLiteral("netcfgd"),
		               QStringLiteral("Forget %1?").arg(name));
	}) == Qt::PlainText, "a question does too");
	check(format_of_next([&name]() {
		QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"), name);
		(void)ncfg_exec(&box);
	}) == Qt::PlainText, "  also one made by hand");
	check(format_of_next([&name]() {
		QMessageBox box(QMessageBox::Warning, QStringLiteral("netcfgd"), name);
		box.setTextFormat(Qt::RichText);
		(void)ncfg_exec(&box);
	}) == Qt::RichText, "  and one that asked to be styled is");
	if (failures == 0) {
		fprintf(stderr, "plain_words: all checks passed\n");
	}
	return failures ? 1 : 0;
}
