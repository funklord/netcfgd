/*
 * ncfg_wifi_code.h -- a wireless network as the code a phone's camera reads.
 *
 * `WIFI:T:WPA;S:name;P:passphrase;H:true;;`, which is what iOS and Android join
 * from. Written by `ncfg wifi code` and the window's *show as a code...*, and read by the
 * window where it can scan one (project.md 10.1156). Here for the reason
 * `ncfg_client.h` gives: the two clients write the same code the same way.
 *
 * WHAT IS WRITTEN FOR WPA3
 *   `T:WPA`, for either generation. iOS reads no `T:SAE`, and an Android that
 *   can do SAE takes `WPA` to mean both. `SAE` is read, since Android writes it.
 *
 * WHAT IS READ IS SOMEBODY ELSE'S
 *   A code is on a wall. So it is bounded, a field said twice is refused, a
 *   control character is refused, and what is a login (802.1X) or WEP is refused
 *   in words rather than taken for a passphrase. The name may be any other bytes:
 *   an SSID is octets.
 */
#ifndef NCFG_WIFI_CODE_H
#define NCFG_WIFI_CODE_H

#include <stddef.h>

/* The longest code read: a full name and passphrase, each byte escaped, is under
 * 400, and the rest is room for fields this does not use. */
#define NCFG_WIFI_CODE_MAX 1024u
#define NCFG_WIFI_CODE_SSID_MAX 32u
/* wpa_supplicant's own bound on an SAE password is 128; WPA2's is 63. */
#define NCFG_WIFI_CODE_PASSPHRASE_MAX 128u

typedef enum {
	NCFG_WIFI_CODE_OPEN,
	NCFG_WIFI_CODE_WPA, /* a passphrase, whichever generation */
	NCFG_WIFI_CODE_WPA3 /* a passphrase, and never WPA2 */
} ncfg_wifi_code_security_t;

typedef struct {
	unsigned char ssid[NCFG_WIFI_CODE_SSID_MAX];
	size_t        ssid_size;
	int           security; /* ncfg_wifi_code_security_t */
	int           hidden;
	char          passphrase[NCFG_WIFI_CODE_PASSPHRASE_MAX + 1u];
} ncfg_wifi_code_t;

/* Whether TEXT claims to be one, so that a camera can say "another kind". */
int ncfg_wifi_code_is(const char *text, size_t size);

/* TEXT, SIZE bytes, read into OUT. 0 with a reason, which never quotes the
 * passphrase; OUT is then empty. */
int ncfg_wifi_code_read(const char *text, size_t size, ncfg_wifi_code_t *out, char *err,
    size_t err_size);

/* The code for FROM, of at most OUT_SIZE bytes with its NUL. 0 with a reason
 * where a phone could not read it: a name that is not text. */
int ncfg_wifi_code_write(const ncfg_wifi_code_t *from, char *out, size_t out_size, char *err,
    size_t err_size);

/* The passphrase in it, gone. */
void ncfg_wifi_code_wipe(ncfg_wifi_code_t *code);

#endif /* NCFG_WIFI_CODE_H */
