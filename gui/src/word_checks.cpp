#include "word_checks.h"

#include <QCheckBox>

ncfg_word_checks::ncfg_word_checks(const QStringList &words, const QString &object, QWidget *parent)
    : qtkit_word_checks(words, parent)
{
	for (const QString &word : words) {
		box(word)->setObjectName(QStringLiteral("%1_%2").arg(object, word));
	}
	setObjectName(object);
}
