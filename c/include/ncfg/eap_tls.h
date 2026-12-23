/*
 * The TLS tunnel EAP's TLS-carrying methods run (`ncfg/eap.h`'s `ncfg_eap_tunnel_t`),
 * on Mbed TLS (project.md 10.1105): TLS 1.2 as a client, the server's certificate
 * checked against the configured CA and server name, the keys exported for the MSK,
 * and what each method runs inside the tunnel -- nothing for EAP-TLS, PAP's
 * attributes for TTLS, EAP-MSCHAPv2 for PEAP.
 *
 * `eap_tls.c` is, with `crypto.c` and `sae_crypto.c`, a file that sees Mbed TLS.
 *
 * THE ATTACKS IT IS WRITTEN AGAINST
 *   **No server is believed unchecked**: a tunnel is made only with a CA, and the
 *   certificate must chain to it; where a server name is given, the leaf must
 *   carry it or a name it ends in at a label (decision 0206). The password goes
 *   only into a tunnel so checked. **The inner method is ours**: PEAP's inner EAP
 *   asking for anything but MSCHAPv2 ends the exchange.
 */
#ifndef NCFG_EAP_TLS_H
#define NCFG_EAP_TLS_H

#include "ncfg/eap.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
	uint8_t        method;      /* NCFG_EAP_TYPE_TLS, _TTLS or _PEAP */
	/* The CA's certificates, PEM or DER, as read from their file. Required. */
	const uint8_t *ca;
	size_t         ca_length;
	/* The name the server's certificate must carry, or end in at a label; NULL for any. */
	const char    *server_name;
	/* EAP-TLS: this side's certificate and key, PEM or DER. */
	const uint8_t *client_cert;
	size_t         client_cert_length;
	const uint8_t *private_key;
	size_t         private_key_length;
	/* TTLS and PEAP: the inner identity and password. */
	const char    *identity;
	const char    *password;
	size_t         password_length;
} ncfg_eap_tls_settings_t;

typedef struct ncfg_eap_tls ncfg_eap_tls_t;

/* A tunnel for SETTINGS, which it copies; NULL with WHY where it cannot be made --
 * no CA, a certificate or key that does not parse, a method it does not run. */
ncfg_eap_tls_t *ncfg_eap_tls_new(const ncfg_eap_tls_settings_t *settings, char *why, size_t why_size);
void ncfg_eap_tls_free(ncfg_eap_tls_t *tls);
/* The tunnel as `ncfg_eap_peer_init` takes it, valid while TLS lives. */
void ncfg_eap_tls_tunnel(ncfg_eap_tls_t *tls, ncfg_eap_tunnel_t *out);
/* Why the last step failed, for the station's log. */
const char *ncfg_eap_tls_why(const ncfg_eap_tls_t *tls);

#endif
