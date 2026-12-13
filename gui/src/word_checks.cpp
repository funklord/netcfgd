/*
 * word_checks.cpp -- the row described in word_checks.h.
 */
#include "word_checks.h"

#include <qtkit/flow_layout.h>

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

	for (int at = 0; at < boxes.size(); at++) {
		if (boxes[at]->isChecked()) {
			out << words[at];
		}
	}
	return out + kept;
}

void ncfg_word_checks::set_chosen(const QStringList &chosen)
{
	kept.clear();
	for (int at = 0; at < boxes.size(); at++) {
		boxes[at]->setChecked(chosen.contains(words[at]));
	}
	for (const QString &one : chosen) {
		if (!words.contains(one)) {
			kept << one;
		}
	}
}
