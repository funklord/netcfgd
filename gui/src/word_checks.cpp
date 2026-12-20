/*
 * word_checks.cpp -- the row described in word_checks.h.
 */
#include "word_checks.h"

#include <qtkit/qtkit_flow_layout.h>

#include <QCheckBox>

ncfg_word_checks::ncfg_word_checks(const QStringList &words, const QString &object,
    QWidget *parent)
    : QWidget(parent), words(words)
{
	/* A flow, so eight boxes wrap on a phone rather than widening the
	 * dialog (10.990). */
	auto *row = new qtkit_flow_layout(this, 0);

	for (const QString &word : words) {
		auto *box = new QCheckBox(word, this);
		box->setObjectName(QStringLiteral("%1_%2").arg(object, word));
		row->addWidget(box);
		boxes << box;
	}
	setObjectName(object);
}

QStringList ncfg_word_checks::chosen() const
{
	QStringList out;

	/* In the order the document wrote them, where it did -- a list whose order
	 * is its meaning, or only its author's, comes back as written -- and a
	 * word ticked since in the order of the boxes. */
	for (const QString &one : order) {
		const qsizetype at = words.indexOf(one);
		if ((at >= 0 && boxes[at]->isChecked()) || (at < 0 && kept.contains(one))) {
			out << one;
		}
	}
	for (int at = 0; at < boxes.size(); at++) {
		if (boxes[at]->isChecked() && !out.contains(words[at])) {
			out << words[at];
		}
	}
	return out;
}

void ncfg_word_checks::set_chosen(const QStringList &chosen)
{
	kept.clear();
	order = chosen;
	for (int at = 0; at < boxes.size(); at++) {
		boxes[at]->setChecked(chosen.contains(words[at]));
	}
	for (const QString &one : chosen) {
		if (!words.contains(one)) {
			kept << one;
		}
	}
}
