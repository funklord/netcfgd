/*
 * ncfg_eap_config.h -- a university's wifi, from the `.eap-config` file it hands out.
 *
 * eduroam's CAT (cat.eduroam.org) and its relatives give out one XML file saying which
 * network, which way of signing in, which server is the real one and who signed its
 * certificate. Typed in by hand the last two are what people leave out, and then any access
 * point calling itself eduroam is given their password (project.md 10.1188). Read by
 * `ncfg wifi add --eap-config` and by the window, here for the reason `ncfg_client.h` gives.
 *
 * WHAT IS READ IS SOMEBODY ELSE'S
 *   The file came by mail or from a web page. So it is bounded, a DOCTYPE is refused with all
 *   it could declare, nothing outside the file is ever fetched, and what cannot be done safely
 *   is refused in words: one that names no certificate, or that wants a certificate of one's
 *   own.
 */
#ifndef NCFG_EAP_CONFIG_H
#define NCFG_EAP_CONFIG_H

#include <stddef.h>

/* A university's logo is in it, so more than its words need. */
#define NCFG_EAP_CONFIG_MAX (1024u * 1024u)
#define NCFG_EAP_CONFIG_TEXT_MAX 256u

typedef struct {
	/* The network, and how many more the file names. */
	char   ssid[33];
	size_t other_ssids;
	/* As `wifi_add` spells them: peap, ttls or pwd, and the inner method. */
	char   method[8];
	char   phase2[24];
	/* Who one is outside the tunnel; empty where the file does not say. */
	char   anonymous_identity[NCFG_EAP_CONFIG_TEXT_MAX];
	/* What a user name ends in there, without the `@`; empty where it does not say. */
	char   realm[NCFG_EAP_CONFIG_TEXT_MAX];
	/* In a file made for one person. */
	char   username[NCFG_EAP_CONFIG_TEXT_MAX];
	char   password[NCFG_EAP_CONFIG_TEXT_MAX];
	/* The names the server's certificate may have, `;` between them. */
	char   server_names[NCFG_EAP_CONFIG_TEXT_MAX * 4u];
	/* Who signed it, as PEM; allocated. NULL for `pwd`, which has no certificate. */
	char  *ca_pem;
	/* Whose file it is, and where they help; empty where it does not say. */
	char   provider[NCFG_EAP_CONFIG_TEXT_MAX];
	char   helpdesk[NCFG_EAP_CONFIG_TEXT_MAX];
} ncfg_eap_config_file_t;

/* TEXT, SIZE bytes, read into OUT. 0 with a reason; OUT is then empty. */
int ncfg_eap_config_read(const char *text, size_t size, ncfg_eap_config_file_t *out, char *err,
    size_t err_size);

/*
 * GIVEN as the user name that place knows: with its realm where GIVEN has none. 0 with a
 * reason where it is another realm's, which would be turned away there.
 */
int ncfg_eap_config_identity(const ncfg_eap_config_file_t *file, const char *given, char *out,
    size_t out_size, char *err, size_t err_size);

/* Emptied, a password in it wiped. */
void ncfg_eap_config_free(ncfg_eap_config_file_t *file);

#endif /* NCFG_EAP_CONFIG_H */
