/*
 * Fast transition's elements and exchanges (`ft.h`, project.md 10.1112 and 10.1113), as a
 * stranger in radio range sends them: each input under FT-PSK, management frames as they
 * come, and again under FT-SAE, management frames protected and hash to element's RSNXE.
 *
 * WHY THIS DESERVES A TARGET OF ITS OWN
 *   The authentication and reassociation answers come from the air into the root
 *   daemon before anything about them is proved, and FT's 4-way reads two elements
 *   more out of message 3. 0348 asks for it: no parser of frames is enabled that was
 *   not fuzzed.
 *
 * WHAT IS PUT IN THE WAY, AND WHAT IS NOT
 *   As `eapol_key.c`: a hash the same for everything, a MIC of zeros, unwrapping that
 *   copies -- so what lies behind the cryptography is reached as though the access
 *   point itself were the attacker.
 *
 * THE INPUT
 *   Three parts, each behind two bytes of length: the authentication answer's elements,
 *   the reassociation answer's, and the association answer's elements for a first
 *   association; then key frames, each behind two bytes of length, for its 4-way. Each
 *   part is also read alone by every element reader.
 *
 * THE INVARIANTS WORTH ASSERTING
 *   What is written fits its buffer. A reassociation answer is taken at most once,
 *   however many come: the second is refused (KRACK's FT case). A group key's number is
 *   1 to 3, a management one's 4 or 5. No key comes out of an exchange that did not stand.
 *   Under FT-PSK no management key is taken; under FT-SAE nothing stands without one.
 */
#include "fuzz.h"

#include "ncfg/ft.h"
#include "ncfg/wpa.h"

#include <stdlib.h>
#include <string.h>

static int same_hash(void *context, const uint8_t *key, size_t key_length, const uint8_t *data, size_t length,
    uint8_t out[20])
{
	(void)context;
	(void)key;
	(void)key_length;
	(void)data;
	(void)length;
	memset(out, 0, 20);
	return 1;
}

static int same_hash256(void *context, const uint8_t *key, size_t key_length, const uint8_t *data,
    size_t length, uint8_t out[32])
{
	(void)context;
	(void)key;
	(void)key_length;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0; /* the last byte is read: a length too long is the sanitizer's */
	}
	memset(out, 0, 32);
	return 1;
}

static int same_digest(void *context, const uint8_t *data, size_t length, uint8_t out[32])
{
	(void)context;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0;
	}
	memset(out, 0, 32);
	return 1;
}

static int same_cmac(void *context, const uint8_t key[16], const uint8_t *data, size_t length, uint8_t out[16])
{
	(void)context;
	(void)key;
	if (length > 0u && (data[0] ^ data[length - 1u]) == 0xff) {
		out[0] = 0;
	}
	memset(out, 0, 16);
	return 1;
}

static int copied(void *context, const uint8_t key[16], const uint8_t *wrapped, size_t length, uint8_t *out)
{
	(void)context;
	(void)key;
	memcpy(out, wrapped, length - 8u);
	return 1;
}

static int no_passphrase(void *context, const char *passphrase, size_t passphrase_length, const uint8_t *ssid,
    size_t ssid_length, uint8_t out[NCFG_WPA_PMK_LEN])
{
	(void)context;
	(void)passphrase;
	(void)passphrase_length;
	(void)ssid;
	(void)ssid_length;
	memset(out, 0, NCFG_WPA_PMK_LEN);
	return 1;
}

static int zeros(void *context, uint8_t *out, size_t length)
{
	(void)context;
	memset(out, 0, length);
	return 1;
}

static const ncfg_wpa_crypto_t crypto = { same_hash, copied, no_passphrase, zeros, NULL, same_hash256, same_cmac,
	same_digest };

/* Every reader of elements over one part. */
static void read_all(const uint8_t *data, size_t length)
{
	ncfg_ft_elements_t parts;
	ncfg_ft_element_t  element;
	const uint8_t     *name = NULL;
	static const uint8_t beacon[] = { 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f,
		0xac, 4, 0, 0 };
	char               why[256];

	(void)ncfg_ft_element_read(data, length, &element);
	(void)ncfg_ft_rsn_name(data, length, &name);
	(void)ncfg_ft_rsn_same(data, length, beacon, sizeof(beacon));
	int                management;

	(void)ncfg_wpa_offered_ft(data, length, NCFG_WPA_AKM_FT_PSK, &management, why, sizeof(why));
	(void)ncfg_wpa_offered_ft(data, length, NCFG_WPA_AKM_FT_SAE, &management, why, sizeof(why));
	(void)ncfg_wpa_offered_ft(data, length, NCFG_WPA_AKM_FT_8021X, &management, why, sizeof(why));
	if (ncfg_ft_elements_read(data, length, &parts)) {
		if (parts.ft) {
			(void)ncfg_ft_element_read(parts.ft, parts.ft_length, &element);
		}
		if (parts.rsn) {
			(void)ncfg_ft_rsn_name(parts.rsn, parts.rsn_length, &name);
			(void)ncfg_ft_rsn_same(parts.rsn, parts.rsn_length, beacon, sizeof(beacon));
		}
	}
}

/* The next part behind two bytes of length, or 0 where there is none. */
static int part(const uint8_t **data, size_t *length, const uint8_t **out, size_t *out_length)
{
	size_t size;

	if (*length < 2u) {
		return 0;
	}
	size = (size_t)(*data)[0] << 8 | (*data)[1];
	if (size > *length - 2u) {
		return 0;
	}
	*out = *data + 2;
	*out_length = size;
	*data += 2u + size;
	*length -= 2u + size;
	return 1;
}

/* One input's exchanges under WAY, the beacon BEACON. */
static void run(const ncfg_wpa_ft_way_t *way, const uint8_t *beacon, size_t beacon_length, const unsigned char *data,
    size_t length)
{
	static const uint8_t psk[NCFG_WPA_PMK_LEN];
	static const uint8_t own[6] = { 2, 0, 0, 0, 0, 1 };
	static const uint8_t target[6] = { 2, 0, 0, 0, 0, 2 };
	static const uint8_t mobility[NCFG_FT_MOBILITY_LEN] = { 54, 3, 1, 0xff, 0 };
	static const uint8_t ssid[] = "roam";
	static const uint8_t r0kh[] = "netcfgd-01ff";
	const uint8_t       *auth = NULL;
	const uint8_t       *reassoc = NULL;
	const uint8_t       *assoc = NULL;
	size_t               auth_length = 0;
	size_t               reassoc_length = 0;
	size_t               assoc_length = 0;
	uint8_t              elements[NCFG_FT_ELEMENTS_MAX];
	ncfg_ft_root_t       root;
	ncfg_ft_t            ft;
	ncfg_ft_group_t      group;
	char                 why[256];
	size_t               written;

	if (!part(&data, &length, &auth, &auth_length) || !part(&data, &length, &reassoc, &reassoc_length) ||
	    !part(&data, &length, &assoc, &assoc_length)) {
		return;
	}
	if (!ncfg_ft_root(&crypto, way, psk, ssid, sizeof(ssid) - 1u, mobility, r0kh, sizeof(r0kh) - 1u, own, &root)) {
		abort(); /* nothing of the input in it: the fixed root must be made */
	}
	/* The transition: its answers taken at most once each. */
	written = ncfg_ft_begin(&ft, &crypto, &root, target, elements, sizeof(elements), why, sizeof(why));
	if (written == 0u || written > sizeof(elements)) {
		abort();
	}
	if (ncfg_ft_answered(&ft, auth, auth_length, why, sizeof(why))) {
		if (ft.request_length == 0u || ft.request_length > sizeof(ft.request)) {
			abort();
		}
		if (ncfg_ft_finished(&ft, reassoc, reassoc_length, &group, why, sizeof(why))) {
			if (group.gtk_index < 1u || group.gtk_index > 3u || group.ft_length > sizeof(group.ft) ||
			    (group.management && group.igtk_index != 4u && group.igtk_index != 5u) ||
			    (way->management && !group.management)) {
				abort();
			}
		}
		if (ncfg_ft_finished(&ft, reassoc, reassoc_length, &group, why, sizeof(why))) {
			abort(); /* an answer taken twice: KRACK */
		}
	}
	ncfg_ft_forget(&ft);
	/* A first association: its answer's FT element, then the 4-way's frames. */
	{
		ncfg_ft_elements_t parts;
		ncfg_wpa_t         wpa;
		ncfg_wpa_outcome_t out;
		uint8_t            pmk_r1[NCFG_WPA_PMK_LEN];
		uint8_t            r1_name[NCFG_FT_NAME_LEN];
		static const uint8_t r1kh[6] = { 2, 0, 0, 0, 0, 2 };

		if (!ncfg_ft_elements_read(assoc, assoc_length, &parts) || !parts.ft || !parts.mobility ||
		    !ncfg_ft_r1(&crypto, &root, r1kh, pmk_r1, r1_name) ||
		    !ncfg_wpa_begin_ft(&wpa, &crypto, way, pmk_r1, r1_name, own, target, beacon, beacon_length,
		        parts.mobility, parts.ft, parts.ft_length)) {
			ncfg_ft_root_forget(&root);
			return;
		}
		while (length >= 2u) {
			const uint8_t *frame = NULL;
			size_t         frame_length = 0;

			if (!part(&data, &length, &frame, &frame_length)) {
				break;
			}
			ncfg_wpa_receive(&wpa, frame, frame_length, &out);
			if (!out.said || out.reply_length > sizeof(out.reply)) {
				abort();
			}
			if ((out.pairwise || out.group) && out.verdict != NCFG_WPA_ANSWER) {
				abort();
			}
			if (out.management && !way->management) {
				abort(); /* FT-PSK here protects no management frames, so takes no such key */
			}
			if (out.pairwise && way->management && !out.management) {
				abort(); /* FT-SAE's message 3 stands only with the management key */
			}
			if (out.group && (out.gtk_index < 1u || out.gtk_index > 3u)) {
				abort();
			}
		}
		ncfg_wpa_forget(&wpa);
	}
	ncfg_ft_root_forget(&root);
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	static const uint8_t beacon_psk[] = { 0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f,
		0xac, 4, 0, 0 };
	/* SAE's and FT-SAE's, protected management frames capable. */
	static const uint8_t beacon_sae[] = { 0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f,
		0xac, 8, 0, 0x0f, 0xac, 9, 0x80, 0 };
	static const ncfg_wpa_ft_way_t by_psk = { NCFG_WPA_AKM_FT_PSK, 0, { 0 }, 0 };
	static const ncfg_wpa_ft_way_t by_sae = { NCFG_WPA_AKM_FT_SAE, 1, { 244, 1, 0x20 }, 3 };
	const uint8_t                 *at = data;
	size_t                         left = length;
	const uint8_t                 *one;
	size_t                         one_length;
	int                            parts = 0;

	/* Each part read alone by every reader, and the whole as the parts. */
	while (parts < 3 && part(&at, &left, &one, &one_length)) {
		read_all(one, one_length);
		parts++;
	}
	if (parts < 3) {
		read_all(data, length);
		return 0;
	}
	run(&by_psk, beacon_psk, sizeof(beacon_psk), data, length);
	run(&by_sae, beacon_sae, sizeof(beacon_sae), data, length);
	return 0;
}
