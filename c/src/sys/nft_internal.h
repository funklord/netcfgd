/*
 * nft_internal.h -- what nft.c lends the files beside it.
 *
 * nft.c builds every message netcfgd's table is made of, and nft_list.c
 * (10.1017) builds the sets a host list's files fill; the two share how a
 * message is framed and an attribute put, and nothing else.
 */
#ifndef NCFG_SYS_NFT_INTERNAL_H
#define NCFG_SYS_NFT_INTERNAL_H

#include "ncfg/buf.h"

#include <stddef.h>
#include <stdint.h>

/* One nfnetlink message of `kind` into `out`, `attrs` its attributes. */
int ncfg_nft_build_message(ncfg_buf_t *out, uint16_t kind, uint16_t flags, uint32_t seq,
    uint8_t family, const ncfg_buf_t *attrs, char *err, size_t err_size);

/* A 32-bit attribute, in network order as nf_tables takes every one. */
void ncfg_nft_put_be32(ncfg_buf_t *out, uint16_t kind, uint32_t value);

#endif /* NCFG_SYS_NFT_INTERNAL_H */
