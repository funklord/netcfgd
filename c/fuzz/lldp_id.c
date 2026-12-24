/*
 * An LLDP chassis or port ID from a switch's LLDP agent, as text
 * (ncfg_msw_lldp_id_text, project.md 10.1118): what an agent sends is up to
 * 255 octets of anything under a subtype of its choosing, and the text is
 * printed on a terminal. The invariants: the text ends inside its buffer,
 * whatever that buffer's size, and holds no control character.
 *
 * Input: one octet of flags (bit 0: a chassis ID, else a port ID; bits 1..7:
 * the buffer's size less one, so 1..128 as well as the full one), one octet
 * of subtype, then the ID's octets.
 */
#include "fuzz.h"

#include "ncfg/managed_switch.h"

#include <stdlib.h>
#include <string.h>

static void check_text(const char *text, size_t size)
{
	size_t at;

	for (at = 0; at < size && text[at]; at++) {
		if ((unsigned char)text[at] < 0x20u || (unsigned char)text[at] > 0x7eu) {
			abort(); /* nothing a terminal would act on */
		}
	}
	if (at == size) {
		abort(); /* and it ends inside its buffer */
	}
}

int ncfg_fuzz_one(const unsigned char *data, size_t length)
{
	char   full[NCFG_MSW_LLDP_ID_MAX];
	char  *small;
	size_t size;
	int    chassis;

	if (length < 2u || length > 2u + 255u) {
		return 0;
	}
	chassis = data[0] & 1u;
	size = (size_t)(data[0] >> 1) + 1u;
	ncfg_msw_lldp_id_text(chassis, data[1], data + 2, length - 2u, full, sizeof(full));
	check_text(full, sizeof(full));
	small = malloc(size);
	if (!small) {
		return 0;
	}
	ncfg_msw_lldp_id_text(chassis, data[1], data + 2, length - 2u, small, size);
	check_text(small, size);
	free(small);
	return 0;
}
