/*
 * word_checks.h -- a closed set of words as a row of check boxes.
 *
 * Where the language takes any subset of a few fixed words -- a rule's
 * `days`, its `tcp_flags` -- a line to type them into asks a person to know
 * the spelling and lets them misspell it, which the compiler then refuses on
 * Save (the holder, 2026-12-13: text fields where there should be choosers).
 * One box a word, in the language's order; what is ticked is the list, in
 * that order, and an empty list is none. A word the document holds that is
 * not one of these is kept, so a load and a save change nothing.
 *
 * qtkit's, since qtkit took this one in (its *Fields*, dirigent 12): this
 * adds only the names its boxes go by.
 */
#ifndef NCFG_WORD_CHECKS_H
#define NCFG_WORD_CHECKS_H

#include <qtkit/qtkit_field.h>

#include <QStringList>

class ncfg_word_checks : public qtkit_word_checks {
public:
	/* `object` names each box `OBJECT_WORD`, so a test can tick one. */
	ncfg_word_checks(const QStringList &words, const QString &object, QWidget *parent = nullptr);
};

#endif /* NCFG_WORD_CHECKS_H */
