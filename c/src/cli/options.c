/*
 * options.c -- the command line, walked once, and the usage it is checked
 * against.
 *
 * WHY ONE WALK
 *   There used to be three: this parser, a `positional` helper with its own
 *   list of which flags take a value, and `explain`'s own scan for the first
 *   `--`. The lists had already drifted -- `--factory-dir` and
 *   `--strand-credentials` were missing from the helper's -- so
 *   `ncfg wifi --factory-dir /some/dir scan` read the directory as a
 *   subcommand and `ncfg explain --json interface eth0` found no subject at
 *   all. One walk cannot disagree with itself.
 *
 * WHY AN UNKNOWN OPTION IS AN ERROR AND AN UNKNOWN WORD IS NOT
 *   Positional arguments belong to the subcommand: `explain` takes three,
 *   `wifi add` takes one. An unknown *option* is still refused, because a typo
 *   in a flag that is silently ignored is how somebody thinks they passed
 *   `--confirm-within` and did not.
 */
#include "ncfg/cli.h"

#include "ncfg/base.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/*
 * The usage, exactly as it is printed.
 *
 * Kept as one string rather than assembled, because it is the list every
 * command in this program is checked against: the test walks it for lines
 * beginning `ncfg ` and asserts each names a command the dispatcher knows.
 * `reload` drifted the other way for a whole milestone -- the request was in
 * the protocol, in the schema and in the authorisation table, and no shipped
 * client could send it -- because nothing compared the two lists.
 */
static const char usage_text[] =
    "ncfg -- netcfgd command line\n"
    "\n"
    "usage:\n"
    "  ncfg --version           the version, and who holds the copyright\n"
    "  ncfg draft [write]       a first configuration, from how this machine runs\n"
    "                           now: print it, or keep it where there is none\n"
    "  ncfg uplink              group the cable and the wifi: the cable while one\n"
    "                           is in, the wifi when not (a laptop, not a router)\n"
    "  ncfg plan [options]      show what would change, and change nothing\n"
    "  ncfg apply [options]     make the observed state match the config\n"
    "  ncfg status [options]    show what is currently observed\n"
    "  ncfg hosts [--json]      the other nodes of your estate, by key, for\n"
    "                           `status --at`\n"
    "  ncfg hosts member HOST GROUP  say HOST is in GROUP, for what is sealed to it\n"
    "  ncfg hosts let           which hosts are held to less than the others\n"
    "  ncfg hosts let HOST none|view|laptop|admin|default  what HOST's machine may\n"
    "                           do on the estate's others, whatever `remote` opens\n"
    "                           there; `default` says nothing of it any more\n"
    "  ncfg hold HOST MINUTES [WHY]  keep HOST up, woken if it is off; `self` is\n"
    "                           this machine. Another needs a grant with `estate`\n"
    "  ncfg release HOST [WHY]  let your hold on HOST go\n"
    "  ncfg holds [HOST]        what holds HOST, or every hold in the estate\n"
    "  ncfg alarms              what is wrong on the estate's machines, a line each:\n"
    "                           HOST LEVEL SUBJECT SEEN: TEXT\n"
    "  ncfg alarms seen HOST SUBJECT  mark one seen; it stays until it is mended\n"
    "  ncfg turn-on HOST        wake HOST if it is off and keep it on, idle or not,\n"
    "                           until it is turned off\n"
    "  ncfg turn-off HOST       off now unless held, then held up until the holds\n"
    "                           end; needs the admin grant\n"
    "  ncfg pair                draw a one-use code a phone joins this host by\n"
    "  ncfg pair confirm        the same, asking you before anybody joins\n"
    "  ncfg pair open           let this host be reached by its estate's devices\n"
    "  ncfg pair list           the devices this host serves, by key\n"
    "  ncfg pair join CODE      bring this host into the estate CODE was drawn in\n"
    "  ncfg pair revoke KEY     take a device back, lost or stolen\n"
    "  ncfg firewall import     this machine's firewall, as netcfgd's\n"
    "  ncfg firewall import take  switch to them, undone unless confirmed\n"
    "  ncfg visitor             who from outside your estate may log in here\n"
    "  ncfg visitor let NAME [view|laptop|admin]  let somebody: prints the name,\n"
    "                           password and code to give them\n"
    "  ncfg visitor forbid NAME  and no longer\n"
    "  ncfg visitor code [new]  this machine's code; `new` voids the old ones\n"
    "  ncfg visitor address [\"HOST PORT\"|none]  where people outside find it\n"
    "  ncfg login add NAME [vlan=N]  NAME may log in to this estate's Wi-Fi; its\n"
    "                           stations go to VLAN N\n"
    "  ncfg login password NAME  NAME's password, read as a secret is\n"
    "  ncfg login certificate add NAME FILE [DEVICE]  a device logs in by the\n"
    "                           certificate in FILE; `list` shows them\n"
    "  ncfg login remove|check NAME  take a login away; try a password\n"
    "  ncfg login list          who may log in\n"
    "  ncfg secret seal GROUP KEY  a value for GROUP's members, read from standard\n"
    "                           input: `@secret:estate:KEY` in a configuration\n"
    "  ncfg together DIR        one change on many hosts at the same moment:\n"
    "                           DIR/HOST/NAME.conf for each, an empty NAME.absent\n"
    "                           to take one away. Each host says first whether it\n"
    "                           could; all do it, --in SECONDS from now; and each\n"
    "                           puts it back unless every one of them has it\n"
    "  ncfg show [options]      print the compiled desired-state document\n"
    "  ncfg block fetch [LIST...]  download block lists from their `url`\n"
    "  ncfg list pack TEXT BINARY  a host list's file in the binary form, which\n"
    "                           a host list's `file` reads as well as text\n"
    "  ncfg tunnel up|down IFACE  turn a VPN on or off: a `wireguard`, `openvpn`\n"
    "                           or `openconnect` device is held by a `switch`, an\n"
    "                           IPsec `xfrm` one is asked of strongSwan; one with\n"
    "                           `away_from` is then up wherever this machine is not\n"
    "                           at one of those places\n"
    "  ncfg tunnel login IFACE  sign in to an `openconnect` VPN yourself, where the\n"
    "                           workplace asks for a code from a phone or has a web\n"
    "                           page for it: openconnect asks here, or in your browser\n"
    "  ncfg tunnel add FILE [NAME]  take in a VPN as its provider hands it out, a\n"
    "                           `wg-quick` file or an OpenVPN one, which may run no\n"
    "                           program; `--identity NAME` where it asks for a login.\n"
    "                           `up` then turns it on\n"
    "  ncfg tunnel remove NAME  take it out again, its file and keys too\n"
    "  ncfg tunnel device IFACE NAME [ENDPOINT]  let a phone onto a WireGuard\n"
    "                           tunnel served here: writes its peer, and prints its\n"
    "                           own file and a code of it, once. ENDPOINT is where\n"
    "                           this machine is reached from outside\n"
    "  ncfg switch show NAME     a `managed_switch` block's switch read over SNMP,\n"
    "                           its VLANs as a block writes them (10.1117)\n"
    "  ncfg switch neighbours NAME  what its ports hear over LLDP (10.1118)\n"
    "  ncfg slot add|remove SLOT ADDRESS [LIFETIME]  a member written into a\n"
    "                           firewall slot live, without an apply (0340)\n"
    "  ncfg explain             why is there no internet? The first thing that is\n"
    "                           broken, and what to do about it, in plain words\n"
    "  ncfg explain SUBJECT      why is it like this? SUBJECT is one of:\n"
    "                             internet          the same as with no SUBJECT\n"
    "                             slow              why is the internet slow? Two\n"
    "                                                   seconds' look at the cable, the\n"
    "                                                   Wi-Fi, the router and the name\n"
    "                                                   server, in plain words\n"
    "                             interface NAME        what it has carried too:\n"
    "                                                   bytes, packets, errors and\n"
    "                                                   drops, as of now\n"
    "                             address   IFACE CIDR\n"
    "                             route     IFACE DEST\n"
    "  ncfg wifi SUBCOMMAND      wireless, via netcfgd. SUBCOMMAND is one of:\n"
    "                             radios              the radios, and whose they are\n"
    "                             activate IFACE      have netcfgd manage a radio\n"
    "                             deactivate IFACE    hand it back\n"
    "                             scan       [IFACE]  list access points in range\n"
    "                             status     [IFACE]  what the radio is doing\n"
    "                             clients    [IFACE]  who is on the access point\n"
    "                             add SSID            remember a network: writes\n"
    "                                                 conf.d/wifi-ID.conf and asks\n"
    "                                                 for the credential, or reads\n"
    "                                                 it from standard input. See\n"
    "                                                 the flags below, including\n"
    "                                                 --eap for a campus or\n"
    "                                                 corporate network\n"
    "                             import [take [ID...]]  the networks NetworkManager,\n"
    "                                                 iwd, wpa_supplicant or ifupdown\n"
    "                                                 saved here, and with `take`\n"
    "                                                 theirs made netcfgd's, all or\n"
    "                                                 those named, their passphrases\n"
    "                                                 with them\n"
    "                             password ID         ask for a network's new\n"
    "                                                 password and store it\n"
    "                             forget ID           take a network away, and its\n"
    "                                                 credential with it unless\n"
    "                                                 something else refers to it\n"
    "                             share NAME          share the internet over a wifi\n"
    "                                                 of this machine's own: it asks\n"
    "                                                 for the password and writes the\n"
    "                                                 whole of it. `--guests` lets the\n"
    "                                                 stations reach the internet and\n"
    "                                                 nothing else, `--interface` names\n"
    "                                                 the radio, and `--confirm-within`\n"
    "                                                 undoes it unless confirmed\n"
    "                             code NAME [KEY]     a network, or an access point\n"
    "                                                 this machine runs, drawn as the\n"
    "                                                 code a phone's camera joins by.\n"
    "                                                 KEY is one of the access point's\n"
    "                                                 own passwords\n"
    "                             button     [IFACE]  a printer or the like joins this\n"
    "                                                 machine's access point by the\n"
    "                                                 button on it, pressed within two\n"
    "                                                 minutes (`join_button = true`)\n"
    "                             connect ID [IFACE]  join a configured network\n"
    "                             disconnect [IFACE]  leave it, keeping the config\n"
    "                             on                  turn every Wi-Fi radio on\n"
    "                             off                 or off, as flight mode does\n"
    "                           IFACE may be omitted when the config describes one\n"
    "                           wireless device.\n"
    "  ncfg control SUBCOMMAND  who may ask netcfgd for what. SUBCOMMAND is one of:\n"
    "                             show                what the policy is now\n"
    "                             set --view P        change a tier; P is one of\n"
    "                                 --laptop P      root, any, user:NAME or\n"
    "                                 --admin P       group:NAME. Repeatable, and\n"
    "                                                 what is not named is left\n"
    "                                                 alone. Each tier includes\n"
    "                                                 the ones before it, and\n"
    "                                                 --admin is root on the\n"
    "                                                 machine. Needs root: this is\n"
    "                                                 what grants a desktop client\n"
    "                                                 access in the first place\n"
    "                             user NAME TIER [estate]\n"
    "                                                 one user's grant, which\n"
    "                                                 replaces the tiers for them:\n"
    "                                                 none, view, laptop or admin;\n"
    "                                                 `estate` reaches the estate's\n"
    "                                                 other hosts through this one.\n"
    "                                                 TIER `default` takes it away.\n"
    "                                                 With --at HOST, set there, if\n"
    "                                                 HOST gives this one `admin`\n"
    "  ncfg config SUBCOMMAND   configuration netcfgd stores for you. SUBCOMMAND is:\n"
    "                             list                the files in force\n"
    "                             get NAME            print one\n"
    "                             put NAME [FILE]     send a drop-in; FILE or `-`\n"
    "                                                 or nothing reads standard\n"
    "                                                 input. The name is what\n"
    "                                                 netcfgd files it under, never\n"
    "                                                 a path. --replace to overwrite\n"
    "                             rm NAME             take one away\n"
    "                             history             the configurations that have\n"
    "                                                 stood here, newest first\n"
    "                             history show N      what restoring that one changes\n"
    "                             restore FILE        put a backup back whole, or, for\n"
    "                                                 a number, the one kept as that.\n"
    "                                                 It is undone in 60 s\n"
    "                                                 unless `ncfg confirm` keeps it;\n"
    "                                                 --confirm-within says otherwise\n"
    "                             backup FILE         all of it but the secrets, as\n"
    "                                                 one tar; `-` is standard output\n"
    "                             compare [HOST...]   where the estate's settings --\n"
    "                                                 networks, zones, resolvers --\n"
    "                                                 differ between these hosts, or\n"
    "                                                 every host of the estate\n"
    "                             publish FILE        FILE as the estate's file: what\n"
    "                                                 every host shares, each taking\n"
    "                                                 it where it compiles with its own\n"
    "                           netcfgd compiles the result before keeping it, so a\n"
    "                           drop-in that would break the configuration is\n"
    "                           refused with the diagnostics\n"
    "  ncfg profile SUBCOMMAND  which set of drop-ins this machine runs on top of\n"
    "                           its own configuration. SUBCOMMAND is:\n"
    "                             get                 the profile in effect, or that\n"
    "                                                 none is chosen\n"
    "                             list                the profiles this machine has,\n"
    "                                                 the chosen one marked `*`\n"
    "                             set NAME            choose one. Never automatic:\n"
    "                                                 nothing netcfgd writes for\n"
    "                                                 itself may change it\n"
    "                             save NAME           write what this machine is\n"
    "                                                 running into a profile, and\n"
    "                                                 select it. The only thing\n"
    "                                                 that writes into a profile\n"
    "                                                 directory; --replace to\n"
    "                                                 overwrite one it wrote before\n"
    "                             unset               go back to no profile chosen,\n"
    "                                                 which is the default and is\n"
    "                                                 not a profile called `none`\n"
    "                             delete NAME         delete one `save` wrote. Not\n"
    "                                                 the one in use, nor one that\n"
    "                                                 came with the machine or was\n"
    "                                                 written by hand\n"
    "  ncfg modem [status]      which SIM source each modem is on, and whether it\n"
    "                           is still waiting for its link to be cycled. Reports\n"
    "                           only: the order is the config's and the choice is\n"
    "                           netcfgd's\n"
    "  ncfg unifi SUBCOMMAND    a UniFi controller a `unifi` block names. SUBCOMMAND is:\n"
    "                             fingerprint URL     the SHA-256 of the certificate\n"
    "                                                 the controller at URL presents,\n"
    "                                                 for the block's `certificate`;\n"
    "                                                 compare it with the one its own\n"
    "                                                 pages show\n"
    "                             devices NAME        the site's devices: model,\n"
    "                                                 state, firmware, radios, uplink;\n"
    "                                                 and, read only from its private\n"
    "                                                 API, each radio's load, each\n"
    "                                                 BSSID and each switch port\n"
    "  ncfg secret SUBCOMMAND   credentials the config refers to. SUBCOMMAND is:\n"
    "                             set NAME            store the value of\n"
    "                                                 `@secret:NAME`, asked for at\n"
    "                                                 the prompt with echo off, or\n"
    "                                                 read from standard input.\n"
    "                                                 Written 0600; --replace to\n"
    "                                                 overwrite an existing one.\n"
    "                                                 Removing one is `rm`\n"
    "                             get NAME            print its value: the `root`\n"
    "                                                 tier, on this machine only\n"
    "  ncfg host [OPTIONS]      this user's host, which `--at`, `ncfg hosts` and\n"
    "                           `ncfg join` reach other hosts through. Started\n"
    "                           by them and gone with them; typed, it stays up.\n"
    "                           Beside another fuzznet program it follows that one\n"
    "  ncfg join CODE           join an estate by a code `ncfg pair` drew, and wait\n"
    "                           until the host has let this user in\n"
    "  ncfg visit CODE [NAME]   log in to somebody else's machine, for as long as\n"
    "                           this runs; `--at` reaches it meanwhile\n"
    "  ncfg visit               the machines that let you in before; one of them\n"
    "                           goes in CODE's place\n"
    "  ncfg visit name MACHINE [NAME]  what `--at` may call it\n"
    "  ncfg visit forget MACHINE  no longer remembered\n"
    "  ncfg tui [options]       full-screen client: devices, wifi, plan, events\n"
    "  ncfg monitor [options]   stream events until interrupted (needs netcfgd)\n"
    "  ncfg wake DEVICE [IFACE]  switch on a device on this machine's network, or with\n"
    "                           `--at HOST` on that one's: the name, address or\n"
    "                           hardware address of one whose BIOS has Wake on LAN on\n"
    "  ncfg traffic             which device uses the internet now, and how much\n"
    "  ncfg log                 the daemon's latest log lines, for whoever is not at\n"
    "                           its journal: `--at HOST` asks another machine for its\n"
    "  ncfg confirm [options]   keep a change made under a confirm window\n"
    "  ncfg revert [options]    undo it now rather than at expiry\n"
    "  ncfg wait-online [SECONDS]\n"
    "                           block until the machine has an address and a\n"
    "                             default route, or fail after SECONDS ("
        NCFG_CLI_SPELL(NCFG_CLI_WAIT_ONLINE_DEFAULT) " by\n"
    "                             default). What netcfgd-wait-online.service runs,\n"
    "                             so that `network-online.target` means something\n"
    "  ncfg reload [options]    re-read the config directory now, and say here\n"
    "                           whether it compiled. netcfgd notices an edit by\n"
    "                           itself; this is for when the answer belongs in your\n"
    "                           terminal rather than in the log\n"
    "  ncfg reset [--yes]       discard the writable config, leaving the factory\n"
    "                           defaults. Prints what it would remove unless --yes\n"
    "\n"
    "options:\n"
    "  --config-dir PATH        default /etc/netcfgd, or $NCFG_CONFIG_DIR\n"
    "  --factory-dir PATH       default /usr/share/netcfgd, or $NCFG_FACTORY_DIR.\n"
    "                           Read before --config-dir, which overrides it\n"
    "  --yes                    for `reset`: actually remove the files\n"
    "  --replace                for `secret set` and `profile save`: overwrite one\n"
    "                           that already exists\n"
    "  --run-dir PATH           default /run/netcfgd, or $NCFG_RUN_DIR\n"
    "  --at HOST                another node of this estate, by the name it calls\n"
    "                           itself, its key in hex or the start of that,\n"
    "                           asked through your own host: for status,\n"
    "                           plan, explain, wifi, modem, reload, confirm, revert, apply,\n"
    "                           config, secret, profile, tui, monitor, log and traffic\n"
    "  --oneshot                apply once and exit; the default, there being no\n"
    "                           daemon yet\n"
    "  --json                   machine-readable output\n"
    "  --confirm-within SECS    apply, then revert automatically unless confirmed\n"
    "                           within SECS. Needs netcfgd running, since the\n"
    "                           window has to outlive this command. A machine whose\n"
    "                           config says `global { confirm = N }` arms one\n"
    "                           without this; `--confirm-within 0` is how to say no\n"
    "                           window on such a machine\n"
    "  --restart-wedged IFACE   kill and restart a backend that is running and\n"
    "                           answering nothing on this interface (0141)\n"
    "  --allow-disruption IFACE consent to disrupting one guarded interface;\n"
    "                           repeatable, and deliberately not a blanket --force\n"
    "  --no-rollback HOST       with `--at HOST`, HOST said twice on purpose: apply\n"
    "                           with no confirm window, for a change that cannot be\n"
    "                           undone. Needs --reason; that host logs it as an error\n"
    "  --reason TEXT            why, for that host's log\n"
    "  --in SECONDS             for `together`: how long from now they all do it\n"
    "  --strand-credentials DEV consent to unmanaging one device while leaving a\n"
    "                           key on it that cannot be revoked; repeatable.\n"
    "                           `on_unmanage = \"clear\"` is the durable answer\n"
    "  --leave-out              `tunnel add`: an OpenVPN file without the lines that\n"
    "                           run scripts or keep openvpn's log, saying which\n"
    "  --everything             `tunnel device`: all the device does goes through here\n"
    "  --dns ADDRESS            `tunnel device`: the name server it is to ask\n"
    "  -h, --help               this text\n"
    "\n"
    "options for `wifi add`:\n"
    "  --id LABEL               name the block this, for an SSID that is not usable\n"
    "                           as a name. The SSID itself is kept exactly, as hex\n"
    "  --open                   no security at all, and no passphrase asked for\n"
    "  --owe                    encrypted with no passphrase (OWE, \"Enhanced Open\"):\n"
    "                           not --open, which would not associate with one\n"
    "  --wpa2, --wpa3           pin one generation; the default negotiates both\n"
    "  --hidden                 the SSID is not broadcast, so probe for it\n"
    "  --metric N               lower wins; ranks this network against every link\n"
    "  --interface IFACE        the radio it is for, on a machine with several\n"
    "  --guests                 `wifi share`: guests reach the internet and no more\n"
    "\n"
    "options for `wifi add` on an enterprise network (802.1X):\n"
    "  --eap-config FILE        everything but who you are, from the file your\n"
    "                           university gives out (cat.eduroam.org): the network,\n"
    "                           how to sign in, and how to know the real server.\n"
    "                           Then no SSID, and `--identity` for your user name\n"
    "  --eap METHOD             peap, ttls, tls or pwd. What is asked for at the\n"
    "                           prompt follows from it: a password for the first\n"
    "                           three, the private key for tls\n"
    "  --identity NAME          who you are to the authentication server, often\n"
    "                           with a realm: you@example.ac.uk\n"
    "  --anonymous-identity N   who you are outside the tunnel, which is all the\n"
    "                           radio sees. eduroam suggests anonymous@realm\n"
    "  --ca-cert PATH           the certificate the server is checked against.\n"
    "                           Without it the machine will trust any server that\n"
    "                           answers, and the compiler says so\n"
    "  --client-cert PATH       the certificate presented, for --eap tls\n"
    "  --phase2 NAME            the inner method, such as mschapv2\n"
    "\n"
    "exit codes:\n"
    "  0  the desired state was reached, or already held\n"
    "  1  an action failed, or the config did not compile\n"
    "  3  a guard refused a disruptive action; nothing else failed\n"
    "  4  the config walks away from a credential nobody can revoke, and has not\n"
    "     said whether that is meant. Nothing else failed\n";

const char *ncfg_cli_usage(void)
{
	return usage_text;
}

/*
 * The value that follows an option, or a refusal naming the option.
 *
 * `index` is advanced past the value, so the caller's loop sees the argument
 * after it. Returning NULL is the whole of the failure: every caller stops.
 */
static const char *take_value(const char *name, int count, char *const *arguments, int *index,
    char *err, size_t err_size)
{
	if (*index + 1 >= count) {
		ncfg_error_set(err, err_size, "%s needs a value", name);
		return NULL;
	}
	*index += 1;
	return arguments[*index];
}

/*
 * A count of seconds or a metric, refusing anything that is not one.
 *
 * `strtoul` on its own accepts a leading `-` and wraps it, so
 * `--metric -1` would arrive as a very strong metric rather than as a
 * refusal. The Rust parses into a `u32` and refuses the sign; this refuses it
 * by hand, and also refuses trailing text so that `--confirm-within 30s` says
 * what is wrong rather than quietly meaning 30.
 */
static int whole_number(const char *text, int64_t *out)
{
	char *end = NULL;
	unsigned long value;

	if (!text || (text[0] < '0' || text[0] > '9')) {
		return 0;
	}
	errno = 0;
	value = strtoul(text, &end, 10);
	if (errno != 0 || !end || *end != '\0' || value > 0xffffffffUL) {
		return 0;
	}
	*out = (int64_t)value;
	return 1;
}

/* One value onto a repeatable option, or a refusal naming the flag. */
static int push(ncfg_cli_list_t *list, const char *name, const char *value, char *err,
    size_t err_size)
{
	if (list->count >= NCFG_CLI_LIST_MAX) {
		ncfg_error_set(err, err_size, "%s may be given at most %d times", name,
		    NCFG_CLI_LIST_MAX);
		return 0;
	}
	list->items[list->count++] = value;
	return 1;
}

/*
 * The EAP method, by name.
 *
 * Named here as well as in the compiler, because this is the one an operator
 * sees first and "unknown wifi key" an hour later -- after the network has
 * been written -- is not the same sentence.
 */
static const char *eap_method(const char *value)
{
	static const char *const methods[] = { "peap", "ttls", "tls", "pwd" };
	size_t at;

	for (at = 0; at < sizeof(methods) / sizeof(methods[0]); at++) {
		if (strcmp(value, methods[at]) == 0) {
			return methods[at];
		}
	}
	return NULL;
}

int ncfg_cli_parse(int count, char *const *arguments, ncfg_cli_options_t *options,
    const char **positional, size_t *positional_count, char *err, size_t err_size)
{
	int index;

	if (!options || !positional_count) {
		ncfg_error_set(err, err_size, "no options to fill in");
		return 0;
	}
	memset(options, 0, sizeof(*options));
	*positional_count = 0;
	if (count > 0 && (!arguments || !positional)) {
		ncfg_error_set(err, err_size, "no arguments to walk");
		return 0;
	}

	for (index = 0; index < count; index++) {
		const char *argument = arguments[index];
		const char *value;

		if (strcmp(argument, "--config-dir") == 0) {
			if (!(value = take_value("--config-dir", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->config_dir = value;
		} else if (strcmp(argument, "--factory-dir") == 0) {
			if (!(value = take_value("--factory-dir", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->factory_dir = value;
		} else if (strcmp(argument, "--at") == 0) {
			if (!(value = take_value("--at", count, arguments, &index, err, err_size))) {
				return 0;
			}
			options->at = value;
		} else if (strcmp(argument, "--run-dir") == 0) {
			if (!(value = take_value("--run-dir", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->run_dir = value;
		} else if (strcmp(argument, "--confirm-within") == 0) {
			int64_t seconds = 0;

			if (!(value = take_value("--confirm-within", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
			if (!whole_number(value, &seconds)) {
				ncfg_error_set(err, err_size,
				    "--confirm-within wants a number of seconds, not `%s`", value);
				return 0;
			}
			options->confirm.has = 1;
			options->confirm.value = seconds;
		} else if (strcmp(argument, "--in") == 0) {
			if (!(value = take_value("--in", count, arguments, &index, err, err_size))) {
				return 0;
			}
			if (!whole_number(value, &options->in.value) || options->in.value < 1 ||
			    options->in.value > 3600) {
				ncfg_error_set(err, err_size,
				    "--in wants a number of seconds from 1 to 3600, not `%s`", value);
				return 0;
			}
			options->in.has = 1;
		} else if (strcmp(argument, "--no-rollback") == 0) {
			if (!(options->no_rollback = take_value("--no-rollback", count, arguments,
			    &index, err, err_size))) {
				return 0;
			}
		} else if (strcmp(argument, "--reason") == 0) {
			if (!(options->reason = take_value("--reason", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
		} else if (strcmp(argument, "--restart-wedged") == 0) {
			if (!(value = take_value("--restart-wedged", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
			if (!push(&options->restart_wedged, "--restart-wedged", value, err,
			    err_size)) {
				return 0;
			}
		} else if (strcmp(argument, "--allow-disruption") == 0) {
			if (!(value = take_value("--allow-disruption", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
			if (!push(&options->allow_disruption, "--allow-disruption", value, err,
			    err_size)) {
				return 0;
			}
		} else if (strcmp(argument, "--strand-credentials") == 0) {
			if (!(value = take_value("--strand-credentials", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
			if (!push(&options->strand_credentials, "--strand-credentials", value, err,
			    err_size)) {
				return 0;
			}
		} else if (strcmp(argument, "--json") == 0) {
			options->json = 1;
		} else if (strcmp(argument, "--yes") == 0) {
			options->yes = 1;
		} else if (strcmp(argument, "--replace") == 0) {
			options->replace = 1;
		} else if (strcmp(argument, "--view") == 0 || strcmp(argument, "--observe") == 0) {
			/*
			 * The control tiers (0327). Named here rather than parsed inside
			 * the subcommand because this parser refuses a flag it does not
			 * know, which is what stops a mistyped one being ignored. The
			 * words 0327 replaced still name the same tiers, as they do in a
			 * `control` block.
			 */
			if (!(value = take_value(argument, count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->control.view = value;
		} else if (strcmp(argument, "--laptop") == 0 || strcmp(argument, "--wifi") == 0) {
			if (!(value = take_value(argument, count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->control.laptop = value;
		} else if (strcmp(argument, "--root") == 0 || strcmp(argument, "--admin") == 0) {
			if (!(value = take_value(argument, count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->control.root = value;
		} else if (strcmp(argument, "--id") == 0) {
			if (!(value = take_value("--id", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.id = value;
		} else if (strcmp(argument, "--metric") == 0) {
			int64_t metric = 0;

			if (!(value = take_value("--metric", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			if (!whole_number(value, &metric)) {
				ncfg_error_set(err, err_size,
				    "--metric wants a number, and lower wins, not `%s`", value);
				return 0;
			}
			options->wifi.metric.has = 1;
			options->wifi.metric.value = metric;
		} else if (strcmp(argument, "--priority") == 0) {
			/*
			 * Named rather than left to "unknown flag". Somebody's script has
			 * this in it, and the replacement runs the OTHER WAY UP -- so the
			 * one thing they must not do is pass the same number through.
			 */
			ncfg_error_set(err, err_size,
			    "--priority has been replaced by --metric, which ranks the other "
			    "way up: lower wins, and it now sets both which network to join "
			    "and how its routes rank against every other link");
			return 0;
		} else if (strcmp(argument, "--open") == 0) {
			options->wifi.open = 1;
		} else if (strcmp(argument, "--guests") == 0) {
			options->wifi.guests = 1;
		} else if (strcmp(argument, "--owe") == 0) {
			options->wifi.owe = 1;
		} else if (strcmp(argument, "--wpa2") == 0) {
			options->wifi.proto = "wpa2";
		} else if (strcmp(argument, "--wpa3") == 0) {
			options->wifi.proto = "wpa3";
		} else if (strcmp(argument, "--hidden") == 0) {
			options->wifi.hidden = 1;
		} else if (strcmp(argument, "--eap") == 0) {
			const char *method;

			if (!(value = take_value("--eap", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			if (!(method = eap_method(value))) {
				ncfg_error_set(err, err_size,
				    "`%s` is not an EAP method: one of peap, ttls, tls, pwd",
				    value);
				return 0;
			}
			options->wifi.eap = method;
		} else if (strcmp(argument, "--interface") == 0) {
			if (!(value = take_value("--interface", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.interface = value;
		} else if (strcmp(argument, "--sys-class-net") == 0) {
			if (!(value = take_value("--sys-class-net", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->sys_class_net = value;
		} else if (strcmp(argument, "--leave-out") == 0) {
			options->tunnel_leave_out = 1;
		} else if (strcmp(argument, "--everything") == 0) {
			options->tunnel_everything = 1;
		} else if (strcmp(argument, "--dns") == 0) {
			if (!(value = take_value("--dns", count, arguments, &index, err, err_size))) {
				return 0;
			}
			options->tunnel_dns = value;
		} else if (strcmp(argument, "--eap-config") == 0) {
			if (!(value = take_value("--eap-config", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.eap_config = value;
		} else if (strcmp(argument, "--identity") == 0) {
			if (!(value = take_value("--identity", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.identity = value;
		} else if (strcmp(argument, "--anonymous-identity") == 0) {
			if (!(value = take_value("--anonymous-identity", count, arguments, &index,
			    err, err_size))) {
				return 0;
			}
			options->wifi.anonymous_identity = value;
		} else if (strcmp(argument, "--ca-cert") == 0) {
			if (!(value = take_value("--ca-cert", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.ca_cert = value;
		} else if (strcmp(argument, "--client-cert") == 0) {
			if (!(value = take_value("--client-cert", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.client_cert = value;
		} else if (strcmp(argument, "--phase2") == 0) {
			if (!(value = take_value("--phase2", count, arguments, &index, err,
			    err_size))) {
				return 0;
			}
			options->wifi.phase2 = value;
		} else if (strcmp(argument, "--oneshot") == 0) {
			/*
			 * There is no daemon yet in the port, so oneshot is the only mode
			 * there is. Accepting the flag means the command line does not change
			 * when the daemon lands.
			 */
			continue;
		} else if (strcmp(argument, "-") == 0) {
			/*
			 * **A bare `-` is a positional argument, not an option.** It is the
			 * conventional spelling of "standard input", `ncfg config put`
			 * implements it, and the help documents it. The arm below caught it
			 * first and answered `unknown option -`, so the one form the help
			 * spells out by name was the one that could not be used.
			 */
			positional[(*positional_count)++] = argument;
		} else if (argument[0] == '-') {
			ncfg_error_set(err, err_size, "unknown option `%s`", argument);
			return 0;
		} else {
			positional[(*positional_count)++] = argument;
		}
	}
	/* Saying no window is what the zero is for (0094), so the rest of the way
	 * this is an apply that declines one. */
	if (options->no_rollback) {
		if (options->confirm.has) {
			ncfg_error_set(err, err_size, "--no-rollback and --confirm-within say opposite "
			    "things: a window is a way back");
			return 0;
		}
		if (!options->reason || !options->reason[0]) {
			ncfg_error_set(err, err_size, "--no-rollback needs --reason TEXT, for the log "
			    "of the host it cannot be undone on");
			return 0;
		}
		options->confirm.has = 1;
		options->confirm.value = 0;
	} else if (options->reason) {
		ncfg_error_set(err, err_size, "--reason goes with --no-rollback");
		return 0;
	}
	return 1;
}
