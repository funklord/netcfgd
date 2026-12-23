/*
 * station_fit.h -- whether netcfgd's own station would join an 802.1X network,
 * and what to say where it would not.
 *
 * A radio with `wifi { backend = "netcfgd" }` is joined by netcfgd itself
 * (0348), which since 10.1105 does PEAP with MSCHAPv2, TTLS with PAP and
 * EAP-TLS, and only against a CA. Everything else is wpa_supplicant's -- and on
 * such a radio there is no wpa_supplicant, so the network is not joined at all.
 * The planner says so after a save; the dialogs need to say it **before**, while
 * the field that decides it is under somebody's hand.
 *
 * **A copy of the daemon's rule, and the daemon's is the authority.** The rule
 * is `ncfg_station_eap_fits` in c/src/backend/station/enterprise.c; no request
 * asks it of a network not yet written, so the window carries the same few
 * tests, in the same order, and the wifi tab shows the planner's own sentence
 * once the network is saved. A change there is a change here.
 */
#ifndef NCFG_STATION_FIT_H
#define NCFG_STATION_FIT_H

#include <QString>
#include <QStringList>

struct ncfg_saved_network_row;

/* An 802.1X network as the document writes it: each certificate a path or an
 * `@secret:` reference, the password a reference; empty where unset. */
struct ncfg_eap_shape {
	QString method; /* "peap", "ttls", "tls" or "pwd" */
	QString phase2;
	QString ca_cert;
	QString password;
	QString client_cert;
	QString private_key;
};

/* A saved network's 802.1X settings in that shape; all empty for a network
 * that is not 802.1X. */
ncfg_eap_shape ncfg_eap_shape_of(const ncfg_saved_network_row &network);

/*
 * Why netcfgd's station would not join this network, as a clause that follows
 * "this network", or empty where it would. The first reason only, as the daemon
 * gives one. `no_ca`, where given, is set when the reason is that no CA is
 * named -- the one a dialog explains, since its cost is not obvious.
 */
QString ncfg_station_leaves_out(const ncfg_eap_shape &eap, bool *no_ca = nullptr);

/*
 * The sentence a dialog shows for `reason` on `radios`, the radios netcfgd's
 * own station drives; empty where either is. Says that such a radio joins
 * nothing else, which is what makes it matter, and what would: for a missing
 * CA, why the station refuses what wpa_supplicant would do.
 */
QString ncfg_station_note(const QStringList &radios, const QString &reason, bool no_ca);

#endif /* NCFG_STATION_FIT_H */
