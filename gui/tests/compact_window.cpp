/*
 * compact.cpp -- the heights a window's rows and margins get (10.1067).
 *
 * A mouse's are asserted as well as a finger's: a test that knew only the
 * second is how a desktop's window came to be laid out for one (harmonization.md).
 * Which there is, is settled before the first widget, so the finger's half is
 * this program run again with the word `finger`.
 */
#include "../src/compact.h"

#include <QApplication>
#include <QHeaderView>
#include <QProcess>
#include <QTableWidget>
#include <QTest>
#include <QVBoxLayout>

#include <cstdio>

static int failures;

static void check(bool ok, const char *what, int measured)
{
	fprintf(stderr, "compact: %-58s %s (%d)\n", what, ok ? "ok" : "FAILED", measured);
	failures += ok ? 0 : 1;
}

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);
	const bool   finger = argc > 1 && qstrcmp(argv[1], "finger") == 0;

	if (finger) {
		(void)QTest::createTouchDevice();
	}
	ncfg_compact(app);

	QWidget window;
	auto   *layout = new QVBoxLayout(&window);
	auto   *table = new QTableWidget(3, 2, &window);
	layout->addWidget(table);
	window.show();
	QCoreApplication::processEvents();

	const int text = table->fontMetrics().height();
	const int row = table->rowHeight(0);
	const int margin = layout->contentsMargins().top();
	if (finger) {
		check(row >= 30, "a finger's row is Qt's", row);
		check(margin > 4, "  and so is the margin", margin);
		return failures ? 1 : 0;
	}
	check(row >= text && row <= text + 8, "a mouse's row is as tall as its text", row);
	check(margin == 4, "  with four pixels round the layout", margin);
	failures += QProcess::execute(QCoreApplication::applicationFilePath(),
	    { QStringLiteral("finger") }) == 0 ? 0 : 1;
	fprintf(stderr, failures ? "compact: %d check(s) FAILED\n" : "compact: all checks passed\n",
	    failures);
	return failures ? 1 : 0;
}
