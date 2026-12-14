/*
 * hardware.c -- who made a link's card and what it is (project.md 10.1035).
 *
 * The holder, 2026-12-14: "When listing devices and links we should have a
 * mfg/vendor/model column." A link with a card behind it -- sysfs's
 * `class/net/NAME/device` -- gets the card's vendor, model and driver; a
 * virtual one (a bridge, a tunnel, a VLAN) has no card and gets nothing.
 *
 * **Names from udev's record of the card, keyed by its bus address**
 * (`/run/udev/data/+pci:0000:05:00.0`), which carries the hardware database's
 * `ID_VENDOR_FROM_DATABASE` and `ID_MODEL_FROM_DATABASE`. Not udev's record of
 * the interface: that one is named by ifindex (`n2`) and does not say which
 * interface it is, so a daemon in a network namespace of its own would read
 * the host's eth0 for its own index 2. A bus address is the card's wherever
 * it is asked from.
 *
 * Where udev has no names -- no udev, as on OpenWrt, or a card the database
 * does not know -- a USB card's own manufacturer and product strings, and
 * failing those the numbers the kernel has (`PCI_ID=15B3:1007`), which a
 * person can still look up. The driver is the kernel's word for it.
 */
#include "ncfg/observe.h"

#include "ncfg/base.h"
#include "ncfg/observed.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HARDWARE_PATH (NCFG_OBSERVE_ROOT_MAX + PATH_MAX + 64u)

/* The value of `KEY=` in a file of such lines (a uevent, or udev's `E:` lines
 * with `prefix` "E:"), into `out`. 0 where there is none. */
static int value_in(const char *path, const char *prefix, const char *key, char *out, size_t cap)
{
	char   line[512];
	FILE  *file = fopen(path, "re");
	size_t prefix_length = strlen(prefix);
	size_t key_length = strlen(key);
	int    found = 0;

	if (!file) {
		return 0;
	}
	while (!found && fgets(line, sizeof(line), file)) {
		if (strncmp(line, prefix, prefix_length) == 0 &&
		    strncmp(line + prefix_length, key, key_length) == 0 &&
		    line[prefix_length + key_length] == '=') {
			const char *value = line + prefix_length + key_length + 1u;

			(void)snprintf(out, cap, "%.*s", (int)strcspn(value, "\r\n"), value);
			found = out[0] != '\0';
		}
	}
	(void)fclose(file);
	return found;
}

/* A one-line sysfs file into `out`. 0 where there is none. */
static int line_of(const char *path, char *out, size_t cap)
{
	FILE *file = fopen(path, "re");
	int   found = 0;

	if (!file) {
		return 0;
	}
	if (fgets(out, (int)cap, file)) {
		out[strcspn(out, "\r\n")] = '\0';
		found = out[0] != '\0';
	}
	(void)fclose(file);
	return found;
}

static const char *base_of(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? slash + 1 : path;
}

static int set_text(char **field, const char *text)
{
	char *copy = strdup(text);

	if (!copy) {
		return 0;
	}
	free(*field);
	*field = copy;
	return 1;
}

static int one_link(ncfg_observed_link_t *link, const ncfg_observe_roots_t *roots)
{
	char path[HARDWARE_PATH];
	char device[PATH_MAX];
	char subsystem[PATH_MAX];
	char vendor[256] = "";
	char model[256] = "";
	char driver[128] = "";
	char text[128];

	(void)snprintf(path, sizeof(path), "%s/%s/device", roots->class_net, link->name);
	if (!realpath(path, device)) {
		return 1; /* virtual: no card */
	}
	(void)snprintf(path, sizeof(path), "%s/subsystem", device);
	if (!realpath(path, subsystem)) {
		subsystem[0] = '\0';
	}
	if (roots->udev[0] && subsystem[0]) {
		(void)snprintf(path, sizeof(path), "%s/+%.200s:%.200s", roots->udev, base_of(subsystem),
		    base_of(device));
		(void)value_in(path, "E:", "ID_VENDOR_FROM_DATABASE", vendor, sizeof(vendor));
		(void)value_in(path, "E:", "ID_MODEL_FROM_DATABASE", model, sizeof(model));
	}
	/* A USB network function's device is an interface (`1-1:1.0`); the
	 * strings are its parent's, the USB device itself. */
	if (!vendor[0]) {
		(void)snprintf(path, sizeof(path), "%s/../manufacturer", device);
		(void)line_of(path, vendor, sizeof(vendor));
	}
	if (!model[0]) {
		(void)snprintf(path, sizeof(path), "%s/../product", device);
		(void)line_of(path, model, sizeof(model));
	}
	(void)snprintf(path, sizeof(path), "%s/uevent", device);
	if (!vendor[0] && !model[0]) {
		/* The numbers, lower case as lspci and lsusb print them. */
		if (value_in(path, "", "PCI_ID", text, sizeof(text))) {
			char *at;

			for (at = text; *at; at++) {
				*at = (char)(*at >= 'A' && *at <= 'F' ? *at - 'A' + 'a' : *at);
			}
			(void)snprintf(model, sizeof(model), "pci %s", text);
		} else if (value_in(path, "", "PRODUCT", text, sizeof(text))) {
			/* USB's `PRODUCT=vid/pid/rev`, in hex without padding. */
			unsigned id_vendor = 0;
			unsigned id_product = 0;

			if (sscanf(text, "%x/%x", &id_vendor, &id_product) == 2) {
				(void)snprintf(model, sizeof(model), "usb %04x:%04x", id_vendor, id_product);
			}
		}
	}
	(void)value_in(path, "", "DRIVER", driver, sizeof(driver));
	if ((vendor[0] && !set_text(&link->vendor, vendor)) ||
	    (model[0] && !set_text(&link->model, model)) ||
	    (driver[0] && !set_text(&link->driver, driver))) {
		return 0;
	}
	return 1;
}

int ncfg_observe_hardware(ncfg_observed_t *observed, const ncfg_observe_roots_t *roots,
    char *err, size_t err_size)
{
	size_t at;

	if (!roots || !roots->class_net[0]) {
		return 1;
	}
	for (at = 0; at < observed->link_count; at++) {
		if (observed->links[at].name && !one_link(&observed->links[at], roots)) {
			ncfg_error_set(err, err_size, "out of memory recording a link's hardware");
			return 0;
		}
	}
	return 1;
}
