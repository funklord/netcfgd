/*
 * wifi_import_test.c -- the wireless networks other programs saved, read from files as
 * those programs write them, and taken (project.md 10.1187).
 */
#include "ncfg/base.h"
#include "ncfg/config.h"
#include "ncfg/document.h"
#include "ncfg/hooks.h"
#include "ncfg/lower.h"
#include "ncfg/wifi_import.h"

#include "testdir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int  failures;
static char root[320], config_dir[384], factory_dir[384];

static void check(int condition, const char *what)
{
	printf("%-70s %s\n", what, condition ? "ok" : "FAILED");
	failures += !condition;
}

static void write_file(const char *directory, const char *name, const char *text)
{
	char  path[1024];
	char *slash;
	FILE *file;

	(void)snprintf(path, sizeof(path), "%s%s/%s", root, directory, name);
	for (slash = strchr(path + strlen(root) + 1u, '/'); slash; slash = strchr(slash + 1, '/')) {
		*slash = '\0';
		(void)mkdir(path, 0755);
		*slash = '/';
	}
	file = fopen(path, "w");
	if (!file || fputs(text, file) < 0 || fclose(file) != 0) {
		check(0, "a fixture is written");
	}
}

static const ncfg_wifi_found_t *named(const ncfg_wifi_import_t *import, const char *id)
{
	size_t at;

	for (at = 0; at < import->count; at++) {
		if (strcmp(import->items[at].id, id) == 0) {
			return &import->items[at];
		}
	}
	return NULL;
}

static int holds(const ncfg_wifi_found_t *found, int state, const char *credential)
{
	return found && found->state == state &&
	    (credential ? found->credential && strcmp(found->credential, credential) == 0
	                : !found->credential);
}

static int left_for(const ncfg_wifi_found_t *found, const char *words)
{
	return found && found->state == NCFG_WIFI_FOUND_LEFT && found->why && strstr(found->why, words);
}

#define NM "/etc/NetworkManager/system-connections"

static void network_manager_writes(void)
{
	write_file(NM, "Home.nmconnection",
	    "[connection]\nid=Home\nuuid=6a1c2f0e-0000-4000-8000-000000000001\ntype=wifi\n"
	    "interface-name=wlan0\ntimestamp=1767170000\n\n[wifi]\nmode=infrastructure\nssid=Home\n\n"
	    "[wifi-security]\nauth-alg=open\nkey-mgmt=wpa-psk\npsk=\\sa pass \\\\ phrase\n\n"
	    "[ipv4]\nmethod=auto\n\n[ipv6]\naddr-gen-mode=default\nmethod=auto\n\n[proxy]\n");
	write_file(NM, "Smorgas.nmconnection",
	    "[connection]\nid=x\ntype=wifi\nautoconnect=false\n\n[wifi]\nhidden=true\n"
	    "ssid=83;109;195;182;114;\n\n[wifi-security]\nkey-mgmt=sae\npsk=onlywpa3here\n");
	write_file(NM, "Cafe", "[connection]\nid=Cafe\ntype=802-11-wireless\n\n[802-11-wireless]\n"
	    "ssid=Cafe\n");
	write_file(NM, "Keyring.nmconnection", "[connection]\ntype=wifi\n[wifi]\nssid=Keyring\n"
	    "[wifi-security]\nkey-mgmt=wpa-psk\npsk-flags=1\n");
	write_file(NM, "Bob.nmconnection", "[connection]\ntype=wifi\npermissions=user:bob:;\n[wifi]\n"
	    "ssid=Bobs\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=bobs own words\n");
	write_file(NM, "Old.nmconnection", "[connection]\ntype=wifi\n[wifi]\nssid=Old\n"
	    "[wifi-security]\nkey-mgmt=none\nwep-key0=abcde\n");
	write_file(NM, "Hotspot.nmconnection", "[connection]\ntype=wifi\n[wifi]\nmode=ap\n"
	    "ssid=Hotspot\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=my own access point\n");
	write_file(NM, "Wired.nmconnection", "[connection]\nid=Wired\ntype=ethernet\n[ethernet]\n");
	write_file(NM, "Work.nmconnection", "[connection]\ntype=wifi\n[wifi]\nssid=Work\n"
	    "[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\nanonymous-identity=anonymous@example.org\n"
	    "ca-cert=/etc/ssl/work.pem\neap=peap;\nidentity=me@example.org\npassword=pa\\\\ss\n"
	    "phase2-auth=mschapv2\n");
	write_file(NM, "Campus.nmconnection", "[connection]\ntype=wifi\n[wifi]\nssid=Campus\n"
	    "[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=tls;\nidentity=me\n"
	    "client-cert=/home/me/me.pem\nprivate-key=/home/me/me.key\n");
}

static void the_others_write(void)
{
	/* iwd: the name is the file's, as hex where it is more than plain. */
	write_file("/var/lib/iwd", "Library.psk", "[Security]\nPreSharedKey="
	    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
	    "Passphrase=quiet please\n");
	write_file("/var/lib/iwd", "=4361663a2034.open", "[Settings]\nAutoConnect=false\n");
	write_file("/var/lib/iwd", "eduroam.8021x", "[Security]\nEAP-Method=PEAP\n"
	    "EAP-Identity=anonymous@example.edu\nEAP-PEAP-CACert=/etc/ssl/edu.pem\n"
	    "EAP-PEAP-Phase2-Method=MSCHAPV2\nEAP-PEAP-Phase2-Identity=me@example.edu\n"
	    "EAP-PEAP-Phase2-Password=student\n");
	/* The same name as NetworkManager's, whose word goes first where it can be taken. */
	write_file("/var/lib/iwd", "Home.psk", "[Security]\nPassphrase=another one\n");
	write_file("/var/lib/iwd", "Keyring.psk", "[Security]\nPassphrase=iwd has it\n");
	write_file("/etc/wpa_supplicant", "wpa_supplicant.conf",
	    "ctrl_interface=/run/wpa_supplicant\nupdate_config=1\n# network={\n\n"
	    "network={\n\tssid=\"Boat\"\n\t#psk=\"the words\"\n\tpsk="
	    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n}\n"
	    "network={\n\tssid=\"Barn # 2\"\n\tscan_ssid=1\n\tpsk=\"horse battery\" # a note\n"
	    "\tkey_mgmt=WPA-PSK SAE\n\tpriority=5\n}\n"
	    "network={\n\tssid=5368656400\n\tkey_mgmt=NONE\n\tdisabled=1\n}\n"
	    "network={\n\tssid=P\"Caf\\xc3\\xa9\"\n\tkey_mgmt=OWE\n}\n");
	write_file("/etc/network", "interfaces", "source /etc/network/interfaces.d/*\n\nauto lo\n"
	    "iface lo inet loopback\n\nallow-hotplug wlan0\niface wlan0 inet dhcp\n"
	    "\twpa-ssid Cottage\n\twpa-psk  by the lake\n");
}

static void what_is_found(void)
{
	ncfg_wifi_import_t import;
	char               err[NCFG_ERROR_MAX] = "";
	size_t             unreadable = 9;
	const ncfg_wifi_found_t *found;

	check(ncfg_wifi_import_read(root, NULL, &import, &unreadable, err, sizeof(err)) && import.count == 0,
	    "a machine where nothing is saved has nothing");
	check(unreadable == 0, "  and nothing it was kept from");
	network_manager_writes();
	the_others_write();
	if (!ncfg_wifi_import_read(root, NULL, &import, &unreadable, err, sizeof(err))) {
		check(0, "the files are read");
		return;
	}
	found = named(&import, "Home");
	check(holds(found, NCFG_WIFI_FOUND_NEW, " a pass \\ phrase") &&
	    strcmp(found->from, "NetworkManager") == 0 && !found->hidden && !found->by_hand && !found->proto,
	    "NetworkManager's passphrase, its escapes undone, before iwd's");
	found = named(&import, "Sm\xc3\xb6r");
	check(holds(found, NCFG_WIFI_FOUND_NEW, "onlywpa3here") && found->hidden && found->by_hand &&
	    found->proto && strcmp(found->proto, "wpa3") == 0,
	    "a name given in bytes, hidden, WPA3 alone, and not joined by itself");
	found = named(&import, "Cafe");
	check(holds(found, NCFG_WIFI_FOUND_NEW, NULL) && found->security == NCFG_WIFI_SECURITY_OPEN,
	    "an open one, in an old file without a suffix");
	check(holds(named(&import, "Keyring"), NCFG_WIFI_FOUND_NEW, "iwd has it"),
	    "one whose passphrase is in a keyring is taken from the program that has it");
	check(left_for(named(&import, "Bobs"), "bob's alone") && !named(&import, "Bobs")->credential,
	    "one person's own is left, and its passphrase let go of");
	check(left_for(named(&import, "Old"), "WEP"), "and a WEP one");
	check(!named(&import, "Hotspot"), "this machine's own access point is no network to join");
	found = named(&import, "Work");
	check(holds(found, NCFG_WIFI_FOUND_NEW, "pa\\ss") && strcmp(found->method, "peap") == 0 &&
	    strcmp(found->identity, "me@example.org") == 0 && strcmp(found->phase2, "auth=MSCHAPV2") == 0 &&
	    strcmp(found->ca_cert, "/etc/ssl/work.pem") == 0, "an employer's, with its certificate");
	check(left_for(named(&import, "Campus"), "private key"), "one by certificate is left, and says so");
	check(holds(named(&import, "Library"), NCFG_WIFI_FOUND_NEW, "quiet please"),
	    "iwd's passphrase, and not its key");
	found = named(&import, "Caf: 4") ? named(&import, "Caf: 4") : named(&import, "Caf- 4");
	check(holds(found, NCFG_WIFI_FOUND_NEW, NULL) && found->by_hand && found->ssid.length == 6,
	    "a name iwd wrote as hex");
	found = named(&import, "eduroam");
	check(holds(found, NCFG_WIFI_FOUND_NEW, "student") && strcmp(found->identity, "me@example.edu") == 0 &&
	    strcmp(found->anonymous_identity, "anonymous@example.edu") == 0, "iwd's enterprise network");
	check(left_for(named(&import, "Boat"), "asks for the passphrase"),
	    "wpa_passphrase's key without its words is left");
	found = named(&import, "Barn # 2");
	check(holds(found, NCFG_WIFI_FOUND_NEW, "horse battery") && found->hidden && !found->proto,
	    "wpa_supplicant's, with a # in its name and a note after its passphrase");
	found = named(&import, "Shed-");
	check(holds(found, NCFG_WIFI_FOUND_NEW, NULL) && found->ssid.length == 5 && found->by_hand,
	    "a name with a NUL in it is kept whole, under a label near it");
	found = named(&import, "Caf\xc3\xa9");
	check(found && found->security == NCFG_WIFI_SECURITY_OWE, "an escaped name, and OWE");
	check(holds(named(&import, "Cottage"), NCFG_WIFI_FOUND_NEW, "by the lake"),
	    "and what Debian's installer wrote");
	check(import.count == 16, "each name once");
	ncfg_wifi_import_free(&import);
}

static ncfg_document_t *compiled(void)
{
	ncfg_config_sources_t sources = { 0 };
	ncfg_document_t      *document = NULL;
	char                  err[NCFG_ERROR_MAX] = "";

	if (ncfg_config_load_with_profile(factory_dir, config_dir, &sources, err, sizeof(err))) {
		document = ncfg_config_compile(&sources, ncfg_hook_sink_unwritten(), NULL, err,
		    sizeof(err));
	}
	ncfg_config_sources_free(&sources);
	if (!document) {
		printf("  %s\n", err);
	}
	return document;
}

static void what_is_taken(void)
{
	static const char *const one[] = { "Library" };
	static const char *const none[] = { "Libary" };
	static const char *const left[] = { "Boat" };
	ncfg_wifi_import_t       import;
	ncfg_document_t         *document;
	char                     err[NCFG_ERROR_MAX] = "";
	size_t                   at;
	size_t                   taken = 0;
	size_t                   refused = 0;
	int                      by_hand = 0;

	if (!ncfg_wifi_import_read(root, NULL, &import, NULL, err, sizeof(err))) {
		check(0, "the files are read again");
		return;
	}
	check(!ncfg_wifi_import_take(&import, config_dir, factory_dir, none, 1, err, sizeof(err)) &&
	    strstr(err, "`Libary`"), "a name nobody saved is refused");
	check(!ncfg_wifi_import_take(&import, config_dir, factory_dir, left, 1, err, sizeof(err)) &&
	    strstr(err, "asks for the passphrase"), "and one that is left, with why");
	check(ncfg_wifi_import_take(&import, config_dir, factory_dir, one, 1, err, sizeof(err)) &&
	    named(&import, "Library")->state == NCFG_WIFI_FOUND_TAKEN &&
	    named(&import, "Cafe")->state == NCFG_WIFI_FOUND_NEW, "one asked for by name is taken alone");
	ncfg_wifi_import_free(&import);

	document = compiled();
	if (!document || !ncfg_wifi_import_read(root, document, &import, NULL, err, sizeof(err))) {
		check(0, "what was written compiles");
		ncfg_document_free(document);
		return;
	}
	check(named(&import, "Library") && named(&import, "Library")->state == NCFG_WIFI_FOUND_HERE,
	    "which is then here already, by the name it has");
	check(ncfg_wifi_import_take(&import, config_dir, factory_dir, NULL, 0, err, sizeof(err)),
	    "the rest are taken together");
	for (at = 0; at < import.count; at++) {
		taken += import.items[at].state == NCFG_WIFI_FOUND_TAKEN;
		if (import.items[at].state == NCFG_WIFI_FOUND_REFUSED) {
			refused++;
			printf("  %s: %s\n", import.items[at].id, import.items[at].why);
		}
	}
	check(taken == 11 && refused == 0, "  every one that could be");
	ncfg_wifi_import_free(&import);
	ncfg_document_free(document);
	document = compiled();
	for (at = 0; document && at < document->network_count; at++) {
		by_hand += !document->networks[at].autoconnect;
	}
	check(document && document->network_count == 12 && by_hand == 3,
	    "and the configuration has them, those joined by hand as such");
	ncfg_document_free(document);
}

int main(void)
{
	(void)testdir_make("wifi-import");
	(void)snprintf(root, sizeof(root), "%.300s/root", testdir_path);
	(void)snprintf(config_dir, sizeof(config_dir), "%.300s/netcfgd", testdir_path);
	(void)snprintf(factory_dir, sizeof(factory_dir), "%.300s/factory", testdir_path);
	(void)mkdir(root, 0755);
	(void)mkdir(config_dir, 0755);
	(void)mkdir(factory_dir, 0755);
	what_is_found();
	what_is_taken();
	testdir_remove(testdir_path);
	printf("wifi_import_test: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
