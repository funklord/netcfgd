/*
 * portal_words.h -- a network that wants a sign-in first, in one set of words
 * (project.md 10.1029, 10.1151).
 *
 * The tray said it alone, and a phone has no tray. The window says it too, and
 * takes the words from here so that the two never tell one thing two ways.
 * Header-only, for `hand_written.h`'s reason: every test lists its sources by
 * hand.
 */
#ifndef NCFG_PORTAL_WORDS_H
#define NCFG_PORTAL_WORDS_H

#include "ncfg_connection.h"

#include <QCoreApplication>
#include <QDesktopServices>
#include <QString>
#include <QUrl>

class ncfg_portal_words {
	Q_DECLARE_TR_FUNCTIONS(ncfg_portal_words)

public:
	/* What opens the page. */
	static QString sign_in() { return tr("Sign in to this network..."); }
	/* After what the machine is on, in the tray's line. */
	static QString first() { return tr("this network wants you to sign in first"); }
	/* The whole of it, by the network's name where it has one. */
	static QString wanted(const ncfg_connectivity_row &state)
	{
		return tr("%1 wants you to sign in before anything gets through.")
		    .arg(state.label.isEmpty() ? state.portal_interface : state.label);
	}
	static QString in_menu()
	{
		return tr("\"%1\" in this menu opens its page.").arg(sign_in());
	}
	/* Whether an address is a web page's. It is the configuration's, and
	 * another host's where the window is on one, so nothing else that a desktop
	 * would open -- a file, a program's own scheme -- goes through here. */
	static bool is_page(const QString &url)
	{
		const QUrl page(url, QUrl::StrictMode);

		return page.isValid() && !page.host().isEmpty() &&
		    (page.scheme() == QLatin1String("http") || page.scheme() == QLatin1String("https"));
	}
	static bool open(const QString &url)
	{
		return is_page(url) && QDesktopServices::openUrl(QUrl(url, QUrl::StrictMode));
	}
};

#endif /* NCFG_PORTAL_WORDS_H */
