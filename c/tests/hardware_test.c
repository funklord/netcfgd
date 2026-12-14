/*
 * hardware_test.c -- a link's card, as the observation names it
 * (`src/observe/hardware.c`, project.md 10.1035).
 *
 * Against a fixture sysfs and udev directory: a PCI card named by udev's
 * record of it, the same card where udev is not asked (its numbers), a USB
 * card named by its own strings, and a virtual link, which has no card.
 *
 * `hardware_test real` reads this machine's own, read-only, and prints them.
 *
 * HOW IT STOPS: no loop waits on anything; the fixture is removed at the end.
 */
#include "ncfg/observe.h"
#include "ncfg/observed.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *what)
{
	printf("%-72s %s\n", what, condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

static void put(const char *dir, const char *name, const char *text)
{
	char  path[600];
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s/%s", dir, name);
	file = fopen(path, "w");
	if (file) {
		fputs(text, file);
		fclose(file);
	}
}

static void made(const char *path)
{
	char  copy[600];
	char *at;

	(void)snprintf(copy, sizeof(copy), "%s", path);
	for (at = copy + 1; *at; at++) {
		if (*at == '/') {
			*at = '\0';
			(void)mkdir(copy, 0755);
			*at = '/';
		}
	}
	(void)mkdir(copy, 0755);
}

static const char *or_none(const char *text)
{
	return text ? text : "(none)";
}

static void links_of(ncfg_observed_t *observed, const char *const *names, size_t count)
{
	size_t at;

	memset(observed, 0, sizeof(*observed));
	observed->links = calloc(count, sizeof(*observed->links));
	observed->link_count = observed->links ? count : 0;
	for (at = 0; at < observed->link_count; at++) {
		observed->links[at].name = strdup(names[at]);
	}
}

static void forget(ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; at < observed->link_count; at++) {
		free(observed->links[at].name);
		free(observed->links[at].vendor);
		free(observed->links[at].model);
		free(observed->links[at].driver);
	}
	free(observed->links);
}

static int real(void)
{
	ncfg_observe_roots_t roots;
	ncfg_observed_t      observed;
	char                 err[256];
	const char          *names[64];
	size_t               count = 0;
	size_t               at;
	DIR                 *dir;
	struct dirent       *one;

	if (!ncfg_observe_roots_default(&roots, err, sizeof(err)) ||
	    !(dir = opendir(roots.class_net))) {
		printf("no roots: %s\n", err);
		return 1;
	}
	while ((one = readdir(dir)) && count < 64u) {
		if (one->d_name[0] != '.') {
			names[count++] = strdup(one->d_name);
		}
	}
	closedir(dir);
	links_of(&observed, names, count);
	(void)ncfg_observe_hardware(&observed, &roots, err, sizeof(err));
	for (at = 0; at < observed.link_count; at++) {
		printf("%-12s %s | %s | %s\n", observed.links[at].name, or_none(observed.links[at].vendor),
		    or_none(observed.links[at].model), or_none(observed.links[at].driver));
		free((char *)(uintptr_t)names[at]);
	}
	forget(&observed);
	return 0;
}

int main(int argc, char **argv)
{
	char                 root[] = "tests/hardware-XXXXXX";
	char                 path[600];
	char                 target[600];
	char                 err[256];
	ncfg_observe_roots_t roots;
	ncfg_observed_t      observed;
	static const char   *names[] = { "eth9", "usb9", "br9" };

	if (argc > 1 && strcmp(argv[1], "real") == 0) {
		return real();
	}
	if (!mkdtemp(root)) {
		check(0, "a scratch directory");
		return 1;
	}
	/* sysfs's shape: the bus, the cards on it, the links pointing at them. */
	(void)snprintf(path, sizeof(path), "%s/sys/bus/pci", root);
	made(path);
	(void)snprintf(path, sizeof(path), "%s/sys/bus/usb", root);
	made(path);
	(void)snprintf(path, sizeof(path), "%s/sys/devices/pci0000:00/0000:05:00.0", root);
	made(path);
	put(path, "uevent", "DRIVER=mlx4_core\nPCI_CLASS=20000\nPCI_ID=15B3:1007\n");
	(void)snprintf(target, sizeof(target), "../../../bus/pci");
	(void)snprintf(path, sizeof(path), "%s/sys/devices/pci0000:00/0000:05:00.0/subsystem", root);
	(void)symlink(target, path);
	(void)snprintf(path, sizeof(path), "%s/sys/devices/usb1/1-1/1-1:1.0", root);
	made(path);
	put(path, "uevent", "DRIVER=r8152\nPRODUCT=bda/8153/3000\n");
	(void)snprintf(path, sizeof(path), "%s/sys/devices/usb1/1-1/1-1:1.0/subsystem", root);
	(void)symlink("../../../../bus/usb", path);
	(void)snprintf(path, sizeof(path), "%s/sys/devices/usb1/1-1", root);
	put(path, "manufacturer", "Realtek\n");
	put(path, "product", "USB 10/100/1000 LAN\n");
	(void)snprintf(path, sizeof(path), "%s/net/eth9", root);
	made(path);
	(void)snprintf(path, sizeof(path), "%s/net/eth9/device", root);
	(void)symlink("../../sys/devices/pci0000:00/0000:05:00.0", path);
	(void)snprintf(path, sizeof(path), "%s/net/usb9", root);
	made(path);
	(void)snprintf(path, sizeof(path), "%s/net/usb9/device", root);
	(void)symlink("../../sys/devices/usb1/1-1/1-1:1.0", path);
	(void)snprintf(path, sizeof(path), "%s/net/br9", root);
	made(path);
	(void)snprintf(path, sizeof(path), "%s/udev", root);
	made(path);
	put(path, "+pci:0000:05:00.0",
	    "E:ID_VENDOR_FROM_DATABASE=Mellanox Technologies\n"
	    "E:ID_MODEL_FROM_DATABASE=MT27520 Family [ConnectX-3 Pro]\n");

	memset(&roots, 0, sizeof(roots));
	(void)snprintf(roots.class_net, sizeof(roots.class_net), "%s/net", root);
	(void)snprintf(roots.udev, sizeof(roots.udev), "%s/udev", root);
	links_of(&observed, names, 3u);
	check(ncfg_observe_hardware(&observed, &roots, err, sizeof(err)), "the links are looked at");
	check(observed.links[0].vendor && strcmp(observed.links[0].vendor, "Mellanox Technologies") == 0 &&
	          observed.links[0].model &&
	          strcmp(observed.links[0].model, "MT27520 Family [ConnectX-3 Pro]") == 0,
	    "a PCI card: udev's names for it, by its bus address");
	check(observed.links[0].driver && strcmp(observed.links[0].driver, "mlx4_core") == 0,
	    "  and its driver");
	check(observed.links[1].vendor && strcmp(observed.links[1].vendor, "Realtek") == 0 &&
	          observed.links[1].model && strcmp(observed.links[1].model, "USB 10/100/1000 LAN") == 0,
	    "a USB card udev does not name: its own strings");
	check(!observed.links[2].vendor && !observed.links[2].model && !observed.links[2].driver,
	    "a virtual link has no card");
	forget(&observed);

	roots.udev[0] = '\0';
	(void)snprintf(path, sizeof(path), "%s/sys/devices/usb1/1-1/manufacturer", root);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/sys/devices/usb1/1-1/product", root);
	(void)unlink(path);
	links_of(&observed, names, 3u);
	(void)ncfg_observe_hardware(&observed, &roots, err, sizeof(err));
	check(!observed.links[0].vendor && observed.links[0].model &&
	          strcmp(observed.links[0].model, "pci 15b3:1007") == 0,
	    "udev not asked: the card's numbers, as lspci prints them");
	check(observed.links[1].model && strcmp(observed.links[1].model, "usb 0bda:8153") == 0,
	    "  and a USB card's, as lsusb does");
	forget(&observed);

	(void)snprintf(path, sizeof(path), "rm -rf -- '%s'", root);
	check(strncmp(root, "tests/hardware-", 15) == 0 && system(path) == 0,
	    "and the fixture is removed");
	printf("hardware_test: %s\n", failures ? "FAILED" : "all passed");
	return failures ? 1 : 0;
}
