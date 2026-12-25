/*
 * swconfig_ports.h -- a switch's name and port list as a document writes
 * them, "switch0" and "0 2 3 4 6t", apart from the swconfig requests that
 * carry them.
 *
 * The compiler reads this text in a `swconfig` block, the planner compares
 * it and the backend sends it, so it is the model's (0263): the compiler may
 * not include a header the kernel's module owns (project.md 10.1124).
 */
#ifndef NCFG_SWCONFIG_PORTS_H
#define NCFG_SWCONFIG_PORTS_H

#include <stddef.h>
#include <stdint.h>

/* IFNAMSIZ, for the switch's name and the alias the driver gives. */
#define NCFG_SWCONFIG_NAME_MAX 16u

/* More than any switch swconfig drives has: the MT7628's has 7, ar8327 7. */
#define NCFG_SWCONFIG_PORTS_MAX 32u

typedef struct {
	uint32_t id;
	int      tagged;
} ncfg_swconfig_port_t;

typedef struct {
	ncfg_swconfig_port_t ports[NCFG_SWCONFIG_PORTS_MAX];
	size_t               count;
} ncfg_swconfig_ports_t;

/*
 * A port list as OpenWrt writes it: numbers, a `t` after a tagged one, apart
 * by spaces -- "0 2 3 4 6t". Each port once, below NCFG_SWCONFIG_PORTS_MAX.
 * `format` writes the same, ports in the order held.
 */
int ncfg_swconfig_ports_parse(const char *text, ncfg_swconfig_ports_t *out, char *err,
    size_t err_size);
void ncfg_swconfig_ports_format(const ncfg_swconfig_ports_t *ports, char *out, size_t out_size);

/* The same ports, tagged alike, in any order. */
int ncfg_swconfig_ports_equal(const ncfg_swconfig_ports_t *a, const ncfg_swconfig_ports_t *b);

#endif
