/*
 * device_dialog.cpp -- the hardware editor described in device_dialog.h.
 *
 * Two things live here and only one is the window. The other is
 * `ncfg_device_block`, which turns a set of answers into the configuration
 * netcfgd compiles, and it is a free function because the ways it can be
 * wrong -- a default written as though it had been chosen, an `ethtool` or
 * `wifi` block emitted empty -- are invisible in a screenshot and checkable
 * without a daemon.
 */
#include "device_dialog.h"
#include "in_window.h"
#include "word_checks.h"
#include "choice_edit.h"
#include "fixed_name.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {

struct choice {
	const char *shown;
	const char *key;
};

/* Three values, not two: "leave this one alone" is a different instruction
 * from "turn it off", and a checkbox could not say it. */
const choice toggles[] = {
	{ "leave alone", "unmanaged" },
	{ "on", "on" },
	{ "off", "off" },
};

/* The kinds this form can hold. `physical` is a real card and asks for
 * nothing; the rest are links netcfgd creates, or -- `radio` -- one it
 * names by its phy. */
const choice kinds[] = {
	{ "physical -- a real adapter", "physical" },
	{ "bridge", "bridge" },
	{ "bond", "bond" },
	{ "vlan", "vlan" },
	{ "veth pair", "veth" },
	{ "macvlan", "macvlan" },
	{ "vrf", "vrf" },
	{ "vxlan", "vxlan" },
	{ "tunnel", "tunnel" },
	{ "wireguard", "wireguard" },
	{ "pppoe", "pppoe" },
	{ "openvpn", "openvpn" },
	{ "openconnect -- a workplace's VPN", "openconnect" },
	/* Two entries for one `InterfaceKind`, because the mode is what an
	 * operator is choosing: `tun` carries IP packets and `tap` carries
	 * ethernet frames, and which you want is the question -- not a setting
	 * inside a kind called "tun/tap". The config language spells it the same
	 * way, with the block's name saying which. */
	{ "tun -- carries IP packets", "tun" },
	{ "tap -- carries ethernet frames", "tap" },
	{ "dummy", "dummy" },
	{ "xfrm -- an IPsec tunnel's device", "xfrm" },
	/* A radio by its phy, and an 802.11s mesh point on one (10.1011's
	 * window pass; project.md 10.895 listed both as without a form). */
	{ "radio -- a wireless card, by its phy", "radio" },
	{ "mesh point -- an 802.11s mesh on a radio", "mesh_point" },
};

/* What a workplace's VPN server speaks, by openconnect's names; the first writes nothing. */
const choice vpn_protocols[] = {
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "AnyConnect (Cisco, and OpenConnect's own)"), "" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "GlobalProtect (Palo Alto)"), "gp" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Fortinet"), "fortinet" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Pulse or Ivanti"), "pulse" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Juniper Network Connect"), "nc" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "F5 BIG-IP"), "f5" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Array Networks"), "array" },
};

/* The kernel's bonding modes, spelled as the config language spells them --
 * which is how `ip` spells them, hyphens and all. */
const choice bond_modes[] = {
	{ "active-backup -- one link, the rest standing by", "active-backup" },
	{ "balance-rr -- round robin", "balance-rr" },
	{ "balance-xor", "balance-xor" },
	{ "broadcast", "broadcast" },
	{ "802.3ad -- LACP", "802.3ad" },
	{ "balance-tlb", "balance-tlb" },
	{ "balance-alb", "balance-alb" },
};

const choice macvlan_modes[] = {
	{ "private", "private" },
	{ "vepa", "vepa" },
	{ "bridge", "bridge" },
	{ "passthru", "passthru" },
};

const choice tunnel_modes[] = {
	{ "gre", "gre" },
	{ "gretap", "gretap" },
	{ "ip6gre", "ip6gre" },
	{ "ipip", "ipip" },
	{ "sit", "sit" },
	{ "ip6tnl", "ip6tnl" },
	{ "ds-lite -- IPv4 from a provider with IPv6 only", "ds-lite" },
	{ "map-e -- IPv4 from a provider with IPv6 only, some ports of an address", "map-e" },
	{ "lw4o6 -- the same, as lightweight 4over6", "lw4o6" },
	{ "464xlat -- IPv4 from a mobile provider with IPv6 only", "464xlat" },
	{ "geneve", "geneve" },
};

const choice vlan_protocols[] = {
	{ "802.1Q", "dot1q" },
	{ "802.1ad -- QinQ", "dot1ad" },
};

/* The schedulers netcfgd will put on a link. A closed set, not a free string:
 * 0023 keeps netcfgd to the root qdisc and to schedulers that need no classes
 * or filters under them, and an open string would make that line invisible. */
const choice qdiscs[] = {
	{ "leave alone", "" },
	{ "cake -- the answer for nearly every link", "cake" },
	{ "fq_codel", "fq_codel" },
	{ "fq", "fq" },
	{ "pfifo_fast", "pfifo_fast" },
	{ "noqueue", "noqueue" },
	/* 10.1008: a class tree, with the classes below. */
	{ "htb -- classes with a share of the link each", "htb" },
};

const choice unmanages[] = {
	{ "leave -- change nothing on the way out", "leave" },
	{ "clear -- remove what netcfgd owns first", "clear" },
};

const choice duplexes[] = {
	{ "leave alone", "" },
	{ "full", "full" },
	{ "half", "half" },
};

/* Wake-on-LAN, as ethtool spells it. `g` -- wake on a magic packet -- is the
 * one anybody means; the rest are here because a NIC that was set to one of
 * them should not have it silently rewritten. */
const choice wols[] = {
	{ "leave alone", "" },
	{ "g -- magic packet", "g" },
	{ "d -- disabled", "d" },
	{ "p -- physical activity", "p" },
	{ "u -- unicast", "u" },
	{ "b -- broadcast", "b" },
	{ "m -- multicast", "m" },
	{ "a -- ARP", "a" },
};

const choice backends[] = {
	/* `auto` is the language's own default -- the compiled document says
	 * `auto` whether the file does or not -- so it is the one choice here that
	 * follows netcfgd rather than pinning something, and is not written. */
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "auto -- netcfgd chooses, wpa_supplicant today"), "auto" },
	{ "wpa_supplicant", "wpa_supplicant" },
	/* 0348: open, OWE, WPA2 and WPA3 networks (10.1102), and 802.1X since
	 * 10.1105. What it leaves to wpa_supplicant is said under the choice. */
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "netcfgd's own station, no supplicant"), "netcfgd" },
};

/* Whose nameservers a modem's interface takes (10.1103). The first follows the
 * default and writes nothing, so a later change of default reaches this device;
 * the other two are choices, and survive one. */
const choice modem_resolvers[] = {
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Default (the lease's)"), "" },
	/* Short: the combo's width is the form's, and the note under it says
	 * what each is. */
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "the lease's"), "lease" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "the cellular context's"), "context" },
};

/* Mobile data on another operator's network (10.1197), as above. */
const choice modem_roaming[] = {
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "Default (allowed)"), "" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "allowed"), "yes" },
	{ QT_TRANSLATE_NOOP("ncfg_device_dialog", "not allowed"), "no" },
};

const choice powersaves[] = {
	{ "the driver's default", "default" },
	{ "on: spares the battery", "on" },
	{ "off: answers without delay", "off" },
};

/* What address the radio uses once it has joined something. The wording is the
 * example file's, because an operator who has read one should recognise the
 * other. */
const choice mac_policies[] = {
	{ "permanent -- the hardware address", "permanent" },
	{ "per network -- a fresh address per network", "per_network" },
	{ "per connection -- a fresh address every time", "per_connection" },
};

void fill(QComboBox *box, const choice *from, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		/* Through `translate`, so the lists marked for translation are
		 * translated; the rest come back as they are. */
		box->addItem(QCoreApplication::translate("ncfg_device_dialog", from[i].shown),
		    QString::fromLatin1(from[i].key));
	}
}

/* What is written stays what is written: a value no longer offered, as `iwd`
 * is not, is shown as it stands rather than replaced by saving something else. */
void select(QComboBox *box, const QString &key)
{
	int at = box->findData(key);
	if (at < 0 && !key.isEmpty()) {
		box->addItem(key, key);
		at = box->count() - 1;
	}
	if (at >= 0) {
		box->setCurrentIndex(at);
	}
}

/* A value going into a quoted string in the config language. Refused rather
 * than escaped, as every other editor here refuses it: a quote or a backslash
 * in a country code or a MAC is a mistake, not a name. */
bool safe_value(const QString &text)
{
	return !text.contains(QLatin1Char('"')) && !text.contains(QLatin1Char('\\')) &&
	       !text.contains(QLatin1Char('\n'));
}

/* A credential field holding the credential itself rather than a reference to
 * one (10.805). It goes to the secret store, never into the block. */
bool typed_credential(const QLineEdit *field)
{
	const QString text = field->text().trimmed();
	return !text.isEmpty() && !text.startsWith(QLatin1String("@secret:"));
}

/* A WireGuard key as `wg genkey` prints it: 32 octets of base64. Checked here
 * because the daemon would only find out at apply, and the person pasting it
 * is looking at this field now. */
bool wireguard_key(const QString &text)
{
	const QByteArray ascii = text.trimmed().toLatin1();
	const QByteArray::FromBase64Result decoded =
	    QByteArray::fromBase64Encoding(ascii, QByteArray::AbortOnBase64DecodingErrors);
	return ascii.size() == 44 && decoded && decoded.decoded.size() == 32;
}

/* The secret a typed credential is stored under: `prefix-` and the device's
 * name, with what a secret's name cannot carry made a dash -- the access
 * point dialog's rule (10.782). */
QString stored_name(const QString &prefix, const QString &device)
{
	QString stored = prefix + QLatin1Char('-') + device;
	for (QChar &one : stored) {
		if (one == QLatin1Char('"') || one == QLatin1Char('\\') || one == QLatin1Char('/') ||
		    one == QLatin1Char(':') || one == QLatin1Char('.')) {
			one = QLatin1Char('-');
		}
	}
	return stored;
}

/* A rate as the language writes one: kbit where it is whole, so the block
 * reads as somebody would type it, and bits where it is not, so nothing is
 * rounded on the way back (10.613). */
QString rate_text(qint64 bits)
{
	return bits % 1000 == 0 ? QStringLiteral("%1kbit").arg(bits / 1000)
	                        : QStringLiteral("%1bit").arg(bits);
}

/* A rate as the language takes one -- `5mbit`, `500kbit`, `2gbit` or bare
 * bits -- in bits, or 0 for text that is none (10.1008). Decimal, as `tc`. */
qint64 rate_bits_of(const QString &text)
{
	static const struct {
		const char *suffix;
		qint64      factor;
	} units[] = { { "gbit", 1'000'000'000 }, { "mbit", 1'000'000 }, { "kbit", 1'000 },
		{ "bit", 1 } };
	const QString lowered = text.trimmed().toLower();

	for (const auto &unit : units) {
		if (lowered.endsWith(QLatin1String(unit.suffix))) {
			bool         ok = false;
			const qint64 number =
			    lowered.left(lowered.size() - int(strlen(unit.suffix))).toLongLong(&ok);
			return ok && number > 0 ? number * unit.factor : 0;
		}
	}
	bool         ok = false;
	const qint64 number = lowered.toLongLong(&ok);
	return ok && number > 0 ? number : 0;
}

/* What the form's kbit field shows for a rate in bits: the nearest whole
 * kbit, and at least 1, so a shaped link never reads as "unshaped". */
int rate_shown(qint64 bits)
{
	if (bits <= 0) {
		return 0;
	}
	const qint64 kbit = (bits + 500) / 1000;
	return kbit < 1 ? 1 : kbit > 100'000'000 ? 100'000'000 : int(kbit);
}

/* The rate to write: the exact one that was loaded while the field still
 * shows it, and the field's own otherwise. Without this a `1234567bit`
 * rate opened and saved for an unrelated change became `1235kbit`. */
qint64 rate_written(int shown, qint64 loaded)
{
	return loaded > 0 && shown == rate_shown(loaded) ? loaded : qint64(shown) * 1000;
}

/* Whether a `vlans` cell is an id or a range of them -- `10` or `20-30` --
 * and so cannot carry anything that would end the quoted string it is
 * written into. The ids' range is the compiler's to check. */
bool is_vlan_run(const QString &text)
{
	static const QRegularExpression run(QStringLiteral("^[0-9]{1,4}(-[0-9]{1,4})?$"));
	return run.match(text).hasMatch();
}

const char *toggle_word(int value)
{
	switch (value) {
	case 1:
		return "on";
	case 2:
		return "off";
	default:
		return "unmanaged";
	}
}

int toggle_value(const QComboBox *box)
{
	const QString key = box->currentData().toString();
	if (key == QLatin1String("on")) {
		return 1;
	}
	if (key == QLatin1String("off")) {
		return 2;
	}
	return 0;
}

} // namespace

QString ncfg_device_name_refusal(const QString &name)
{
	const QString trimmed = name.trimmed();

	if (trimmed.isEmpty()) {
		return QStringLiteral("a device needs a name; it is the link's name too");
	}
	/* The kernel's limit, which netcfgd's model states as IFNAMSIZ_MAX: 16 in
	 * `linux/if.h` including the terminator, so fifteen characters. A longer
	 * name is refused by netlink at apply time, by which point the name has
	 * been joined into half a dozen paths. */
	if (trimmed.size() > 15) {
		return QStringLiteral("a device name is at most 15 characters, which is what "
		              "the kernel takes");
	}
	if (trimmed == QLatin1String(".") || trimmed == QLatin1String("..")) {
		return QStringLiteral("\"%1\" is a directory, not a name").arg(trimmed);
	}
	for (const QChar &character : trimmed) {
		if (character.isSpace() || character == QLatin1Char('/')) {
			return QStringLiteral("a device name cannot contain a space or a slash: "
			              "netcfgd uses it for the files it keeps about the link");
		}
		if (character == QLatin1Char('"') || character == QLatin1Char('\\')) {
			return QStringLiteral("a device name cannot contain %1").arg(character);
		}
	}
	return QString();
}

namespace {

/* The `kind` sub-block, where the kind needs one.
 *
 * **`physical` writes nothing at all**, and that is not a shortcut: a real
 * adapter is a link the kernel already has, and `kind = "physical"` is the
 * absence of a creation rather than a creation of its own. Every other kind
 * here is a link netcfgd makes, so its fields are what the making needs. */
QStringList ncfg_device_kind_body(const ncfg_device_config &settings)
{
	QStringList body;
	const QString kind = settings.kind;
	const QStringList members =
	    settings.members.split(QLatin1Char(' '), Qt::SkipEmptyParts);
	QStringList quoted;
	for (const QString &one : members) {
		quoted << QStringLiteral("\"%1\"").arg(one);
	}

	if (kind == QLatin1String("bridge")) {
		body << QStringLiteral("\tbridge {");
		if (!quoted.isEmpty()) {
			body << QStringLiteral("\t\tmembers = [%1]").arg(quoted.join(QStringLiteral(", ")));
		}
		if (settings.stp) {
			body << QStringLiteral("\t\tstp = true");
		}
		if (settings.vlan_filtering) {
			body << QStringLiteral("\t\tvlan_filtering = true");
		}
		const struct {
			const char *key;
			int         value;
		} timing[] = {
			{ "forward_delay", settings.forward_delay }, { "hello_time", settings.hello_time },
			{ "max_age", settings.max_age }, { "ageing_time", settings.ageing_time },
			{ "priority", settings.bridge_priority },
		};
		for (const auto &one : timing) {
			if (one.value >= 0) {
				body << QStringLiteral("\t\t%1 = %2").arg(QLatin1String(one.key)).arg(one.value);
			}
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("bond")) {
		body << QStringLiteral("\tbond {");
		if (!quoted.isEmpty()) {
			body << QStringLiteral("\t\tmembers = [%1]").arg(quoted.join(QStringLiteral(", ")));
		}
		body << QStringLiteral("\t\tmode = \"%1\"")
		        .arg(settings.bond_mode.isEmpty() ? QStringLiteral("active-backup")
		                                          : settings.bond_mode);
		if (settings.miimon > 0) {
			body << QStringLiteral("\t\tmiimon = %1").arg(settings.miimon);
		}
		if (!settings.bond_primary.isEmpty()) {
			body << QStringLiteral("\t\tprimary = \"%1\"").arg(settings.bond_primary);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("vlan")) {
		body << QStringLiteral("\tvlan {");
		body << QStringLiteral("\t\tparent = \"%1\"").arg(settings.parent);
		body << QStringLiteral("\t\tid = %1").arg(settings.vlan_id < 0 ? 0 : settings.vlan_id);
		if (!settings.vlan_protocol.isEmpty()
		    && settings.vlan_protocol != QLatin1String("dot1q")) {
			body << QStringLiteral("\t\tprotocol = \"%1\"").arg(settings.vlan_protocol);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("veth")) {
		body << QStringLiteral("\tveth { peer = \"%1\" }").arg(settings.peer);
	} else if (kind == QLatin1String("macvlan")) {
		body << QStringLiteral("\tmacvlan {");
		body << QStringLiteral("\t\tparent = \"%1\"").arg(settings.parent);
		if (!settings.macvlan_mode.isEmpty()
		    && settings.macvlan_mode != QLatin1String("private")) {
			body << QStringLiteral("\t\tmode = \"%1\"").arg(settings.macvlan_mode);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("vrf")) {
		body << QStringLiteral("\tvrf { table = %1 }").arg(settings.vrf_table);
	} else if (kind == QLatin1String("vxlan")) {
		body << QStringLiteral("\tvxlan {");
		body << QStringLiteral("\t\tid = %1").arg(settings.vxlan_id < 0 ? 0 : settings.vxlan_id);
		if (!settings.parent.isEmpty()) {
			body << QStringLiteral("\t\tparent = \"%1\"").arg(settings.parent);
		}
		if (!settings.local.isEmpty()) {
			body << QStringLiteral("\t\tlocal = \"%1\"").arg(settings.local);
		}
		if (!settings.remote.isEmpty()) {
			body << QStringLiteral("\t\tremote = \"%1\"").arg(settings.remote);
		}
		if (settings.port > 0) {
			body << QStringLiteral("\t\tport = %1").arg(settings.port);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("tunnel")) {
		body << QStringLiteral("\ttunnel {");
		body << QStringLiteral("\t\tmode = \"%1\"")
		        .arg(settings.tunnel_mode.isEmpty() ? QStringLiteral("gre")
		                                            : settings.tunnel_mode);
		/* Geneve has neither of these: its rows are not shown, and what another
		 * encapsulation left in them is not written. */
		const bool geneve = settings.tunnel_mode == QLatin1String("geneve");
		const bool ds_lite = settings.tunnel_mode == QLatin1String("ds-lite");
		/* And this has its uplink alone. */
		const bool clat = settings.tunnel_mode == QLatin1String("464xlat");
		const bool shared = settings.tunnel_mode == QLatin1String("map-e") ||
		    settings.tunnel_mode == QLatin1String("lw4o6");
		if (!geneve && !ds_lite && !clat && !shared && !settings.local.isEmpty()) {
			body << QStringLiteral("\t\tlocal = \"%1\"").arg(settings.local);
		}
		if (shared && !settings.tunnel_rule.isEmpty()) {
			body << QStringLiteral("\t\trule = \"%1\"").arg(settings.tunnel_rule);
		}
		if (!clat && !shared && !settings.remote.isEmpty()) {
			body << QStringLiteral("\t\tremote = \"%1\"").arg(settings.remote);
		}
		if (!geneve && !settings.parent.isEmpty()) {
			body << QStringLiteral("\t\tparent = \"%1\"").arg(settings.parent);
		}
		if (!clat && settings.ttl > 0) {
			body << QStringLiteral("\t\tttl = %1").arg(settings.ttl);
		}
		if (!ds_lite && !clat && !shared && settings.tunnel_key >= 0) {
			body << QStringLiteral("\t\tkey = %1").arg(settings.tunnel_key);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("wireguard")) {
		body << QStringLiteral("\twireguard {");
		body << QStringLiteral("\t\tprivate_key = \"%1\"").arg(settings.private_key);
		if (settings.listen_port > 0) {
			body << QStringLiteral("\t\tlisten_port = %1").arg(settings.listen_port);
		}
		if (settings.fwmark > 0) {
			body << QStringLiteral("\t\tfwmark = %1").arg(settings.fwmark);
		}
		for (const ncfg_wg_peer_row &peer : settings.peers) {
			body << QStringLiteral("\t\tpeer \"%1\" {").arg(peer.name);
			body << QStringLiteral("\t\t\tpublic_key = \"%1\"").arg(peer.public_key);
			if (!peer.endpoint.isEmpty()) {
				body << QStringLiteral("\t\t\tendpoint = \"%1\"").arg(peer.endpoint);
			}
			const QStringList allowed =
			    peer.allowed_ips.split(QLatin1Char(' '), Qt::SkipEmptyParts);
			if (!allowed.isEmpty()) {
				QStringList quoted_ips;
				for (const QString &one : allowed) {
					quoted_ips << QStringLiteral("\"%1\"").arg(one);
				}
				body << QStringLiteral("\t\t\tallowed_ips = [%1]")
				        .arg(quoted_ips.join(QStringLiteral(", ")));
			}
			if (peer.keepalive > 0) {
				body << QStringLiteral("\t\t\tkeepalive = %1").arg(peer.keepalive);
			}
			if (!peer.preshared_key.isEmpty()) {
				body << QStringLiteral("\t\t\tpreshared_key = \"%1\"")
				        .arg(peer.preshared_key);
			}
			body << QStringLiteral("\t\t}");
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("pppoe")) {
		body << QStringLiteral("\tpppoe {");
		body << QStringLiteral("\t\tparent = \"%1\"").arg(settings.parent);
		body << QStringLiteral("\t\tusername = \"%1\"").arg(settings.username);
		body << QStringLiteral("\t\tpassword = \"%1\"").arg(settings.password);
		if (!settings.service.isEmpty()) {
			body << QStringLiteral("\t\tservice = \"%1\"").arg(settings.service);
		}
		if (!settings.ac.isEmpty()) {
			body << QStringLiteral("\t\tac = \"%1\"").arg(settings.ac);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("openvpn")) {
		body << QStringLiteral("\topenvpn {");
		body << QStringLiteral("\t\tconfig = \"%1\"").arg(settings.config);
		/* Both optional: a `.ovpn` that carries its own credentials, or one
		 * whose server wants none, is the ordinary case. Written only when the
		 * operator gave them, so the block says what is unusual. */
		if (!settings.username.isEmpty()) {
			body << QStringLiteral("\t\tusername = \"%1\"").arg(settings.username);
		}
		if (!settings.password.isEmpty()) {
			body << QStringLiteral("\t\tpassword = \"%1\"").arg(settings.password);
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("openconnect")) {
		const struct {
			const char    *key;
			const QString &value;
		} lines[] = {
			{ "server", settings.server }, { "protocol", settings.vpn_protocol },
			{ "username", settings.username }, { "password", settings.password },
			{ "group", settings.group }, { "server_pin", settings.server_pin },
			{ "ca_cert", settings.ca_cert }, { "client_cert", settings.client_cert },
			{ "private_key", settings.key_file },
		};
		body << QStringLiteral("\topenconnect {");
		for (const auto &line : lines) {
			if (!line.value.isEmpty()) {
				body << QStringLiteral("\t\t%1 = \"%2\"").arg(QLatin1String(line.key), line.value);
			}
		}
		body << QStringLiteral("\t}");
	} else if (kind == QLatin1String("tun") || kind == QLatin1String("tap")) {
		/* The block's name is the mode -- `tun { }` or `tap { }` -- which is
		 * how the language spells it, and why these are two entries in the
		 * kind list rather than one with a mode inside. */
		QStringList inner;
		if (!settings.owner.isEmpty()) {
			inner << QStringLiteral("owner = \"%1\"").arg(settings.owner);
		}
		if (!settings.group.isEmpty()) {
			inner << QStringLiteral("group = \"%1\"").arg(settings.group);
		}
		body << QStringLiteral("\t%1 { %2 }")
		        .arg(kind, inner.join(QStringLiteral("; ")))
		        .trimmed()
		        .replace(QStringLiteral("{  }"), QStringLiteral("{ }"));
	} else if (kind == QLatin1String("dummy")) {
		body << QStringLiteral("\tkind = \"dummy\"");
	} else if (kind == QLatin1String("xfrm")) {
		/* Each name only where one is given: an absent one is strongSwan's
		 * or root's default, not a value to pin (0323, 10.864). */
		QStringList inner;
		inner << QStringLiteral("if_id = %1").arg(settings.xfrm_if_id);
		if (!settings.report_writer.isEmpty()) {
			inner << QStringLiteral("report_writer = \"%1\"").arg(settings.report_writer);
		}
		if (!settings.xfrm_connection.isEmpty()) {
			inner << QStringLiteral("connection = \"%1\"").arg(settings.xfrm_connection);
		}
		if (!settings.xfrm_child.isEmpty()) {
			inner << QStringLiteral("child = \"%1\"").arg(settings.xfrm_child);
		}
		body << QStringLiteral("\txfrm { %1 }").arg(inner.join(QStringLiteral("; ")));
	} else if (kind == QLatin1String("radio")) {
		body << QStringLiteral("\tradio { phy = \"%1\" }").arg(settings.phy);
	} else if (kind == QLatin1String("mesh_point")) {
		body << QStringLiteral("\tmesh_point { parent = \"%1\" }").arg(settings.parent);
	}
	return body;
}

} // namespace

QString ncfg_device_block(const QString &name, const ncfg_device_config &settings)
{
	QStringList body;

	body << ncfg_device_kind_body(settings);

	/* **Only what is not the default.** A block that restated every default
	 * would be a block nobody can read for what is unusual -- and `managed`
	 * is true unless somebody says otherwise, so writing `managed = true`
	 * everywhere would bury the one device where it matters. */
	if (!settings.managed) {
		body << QStringLiteral("\tmanaged = false");
		if (!settings.on_unmanage.isEmpty() && settings.on_unmanage != QLatin1String("leave")) {
			body << QStringLiteral("\ton_unmanage = \"%1\"").arg(settings.on_unmanage);
		}
	}
	if (settings.mtu > 0) {
		body << QStringLiteral("\tmtu = %1").arg(settings.mtu);
	}
	/* Not where the master's own `members` already says it: membership
	 * written from both ends is the same fact twice, and the copy here would
	 * outlive the bridge's list being edited. */
	if (!settings.master.isEmpty() && !settings.master_by_members) {
		body << QStringLiteral("\tmaster = \"%1\"").arg(settings.master);
	}
	if (settings.isolated) {
		body << QStringLiteral("\tisolated = true");
	}
	if (!settings.vlans.isEmpty()) {
		QStringList runs;
		for (const ncfg_bridge_vlan_row &vlan : settings.vlans) {
			QString run = vlan.vids;
			if (vlan.pvid) {
				run += QStringLiteral(" pvid");
			}
			if (vlan.untagged) {
				run += QStringLiteral(" untagged");
			}
			runs << QStringLiteral("\"%1\"").arg(run);
		}
		body << QStringLiteral("\tvlans = [%1]").arg(runs.join(QStringLiteral(", ")));
	}
	if (!settings.qdisc_kind.isEmpty()) {
		body << QStringLiteral("\tqdisc {");
		body << QStringLiteral("\t\tkind = \"%1\"").arg(settings.qdisc_kind);
		/* kbit rather than mbit, so a rate that is not a whole megabit is
		 * written as what it is; bits where it is not a whole kbit. The
		 * language takes any of them. */
		if (settings.bandwidth_bits > 0) {
			body << QStringLiteral("\t\tbandwidth = \"%1\"").arg(rate_text(settings.bandwidth_bits));
		}
		if (settings.ingress_bandwidth_bits > 0) {
			body << QStringLiteral("\t\tingress_bandwidth = \"%1\"")
			        .arg(rate_text(settings.ingress_bandwidth_bits));
		}
		/* An htb tree's default and classes (10.1008), each key only
		 * where written. */
		if (!settings.qdisc_default.isEmpty()) {
			body << QStringLiteral("\t\tdefault = \"%1\"").arg(settings.qdisc_default);
		}
		for (const auto &one : settings.qdisc_classes) {
			QString line = QStringLiteral("\t\tclass \"%1\" { rate = \"%2\"")
			                   .arg(one.name, rate_text(one.rate_bits));
			if (one.ceil_bits > 0) {
				line += QStringLiteral("; ceil = \"%1\"").arg(rate_text(one.ceil_bits));
			}
			if (one.priority >= 0) {
				line += QStringLiteral("; priority = %1").arg(one.priority);
			}
			if (!one.parent.isEmpty()) {
				line += QStringLiteral("; parent = \"%1\"").arg(one.parent);
			}
			if (!one.queue.isEmpty() && one.queue != QLatin1String("fq_codel")) {
				line += QStringLiteral("; queue = \"%1\"").arg(one.queue);
			}
			body << line + QStringLiteral(" }");
		}
		body << QStringLiteral("\t}");
	}
	if (!settings.mac.isEmpty()) {
		body << QStringLiteral("\tmac = \"%1\"").arg(settings.mac);
	}

	QStringList ethtool;
	const struct {
		const char *key;
		int         value;
	} switches[] = {
		{ "autoneg", settings.autoneg }, { "gro", settings.gro },
		{ "gso", settings.gso },         { "tso", settings.tso },
		{ "rx_checksum", settings.rx_checksum },
		{ "tx_checksum", settings.tx_checksum },
	};
	for (const auto &one : switches) {
		if (one.value != 0) {
			ethtool << QStringLiteral("\t\t%1 = \"%2\"")
			           .arg(QString::fromLatin1(one.key),
			               QString::fromLatin1(toggle_word(one.value)));
		}
	}
	if (settings.speed > 0) {
		ethtool << QStringLiteral("\t\tspeed = %1").arg(settings.speed);
	}
	if (!settings.duplex.isEmpty()) {
		ethtool << QStringLiteral("\t\tduplex = \"%1\"").arg(settings.duplex);
	}
	if (!settings.wol.isEmpty()) {
		ethtool << QStringLiteral("\t\twol = \"%1\"").arg(settings.wol);
	}
	if (settings.rx_ring > 0) {
		ethtool << QStringLiteral("\t\trx_ring = %1").arg(settings.rx_ring);
	}
	if (settings.tx_ring > 0) {
		ethtool << QStringLiteral("\t\ttx_ring = %1").arg(settings.tx_ring);
	}
	/* An empty `ethtool { }` is not the same as no block: it compiles to a
	 * settings object, and netcfgd then has an opinion about a NIC nobody
	 * asked it to touch. */
	if (!ethtool.isEmpty()) {
		body << QStringLiteral("\tethtool {");
		body << ethtool;
		body << QStringLiteral("\t}");
	}

	if (settings.has_wifi) {
		body << QStringLiteral("\twifi {");
		/* Not `auto`, which is what an absent key compiles to: writing it
		 * restated the default as though somebody had chosen it. */
		if (!settings.wifi_backend.isEmpty() && settings.wifi_backend != QLatin1String("auto")) {
			body << QStringLiteral("\t\tbackend = \"%1\"").arg(settings.wifi_backend);
		}
		body << QStringLiteral("\t\tautoconnect = %1")
		        .arg(settings.wifi_autoconnect ? QStringLiteral("true")
		                                       : QStringLiteral("false"));
		if (!settings.powersave.isEmpty() && settings.powersave != QLatin1String("default")) {
			body << QStringLiteral("\t\tpowersave = \"%1\"").arg(settings.powersave);
		}
		if (!settings.mac_policy.isEmpty()
		    && settings.mac_policy != QLatin1String("permanent")) {
			body << QStringLiteral("\t\tmac_policy = \"%1\"").arg(settings.mac_policy);
		}
		if (settings.scan_randomization) {
			body << QStringLiteral("\t\tscan_randomization = true");
		}
		if (settings.wds) {
			body << QStringLiteral("\t\twds = true");
		}
		if (!settings.regdom.isEmpty()) {
			body << QStringLiteral("\t\tregdom = \"%1\"").arg(settings.regdom);
		}
		if (!settings.portal_check.isEmpty()) {
			body << QStringLiteral("\t\tportal_check = \"%1\"").arg(settings.portal_check);
		}
		body << QStringLiteral("\t}");
	}

	if (settings.has_modem) {
		body << QStringLiteral("\tmodem {");
		const QStringList wanted =
		    settings.sim.split(QLatin1Char(' '), Qt::SkipEmptyParts);
		if (!wanted.isEmpty()) {
			QStringList quoted;
			for (const QString &one : wanted) {
				quoted << QStringLiteral("\"%1\"").arg(one);
			}
			body << QStringLiteral("\t\tsim = [%1]").arg(quoted.join(QStringLiteral(", ")));
		}
		if (!settings.apn.isEmpty()) {
			body << QStringLiteral("\t\tapn = \"%1\"").arg(settings.apn);
		}
		/* The secret's name, never a PIN (10.1045). */
		if (!settings.sim_pin.isEmpty()) {
			body << QStringLiteral("\t\tpin = \"@secret:%1\"").arg(settings.sim_pin);
		}
		/* Only where chosen: empty follows the default, which allows it. */
		if (!settings.roaming.isEmpty()) {
			body << (settings.roaming == QLatin1String("yes")
			             ? QStringLiteral("\t\troaming = true")
			             : QStringLiteral("\t\troaming = false"));
		}
		/* Only where chosen: empty follows the default, the lease's. */
		if (!settings.resolvers.isEmpty()) {
			body << QStringLiteral("\t\tresolvers = \"%1\"").arg(settings.resolvers);
		}
		body << QStringLiteral("\t}");
	}

	QStringList block;
	block << QStringLiteral("# Written by netcfgd's gui. Ordinary netcfgd configuration:");
	block << QStringLiteral("# edit it, diff it, commit it, or delete it.");
	block << QString();
	block << QStringLiteral("device %1 {").arg(name);
	block << body;
	block << QStringLiteral("}");
	return block.join(QStringLiteral("\n")) + QStringLiteral("\n");
}

ncfg_device_dialog::ncfg_device_dialog(ncfg_connection *connection, const QString &name,
    QWidget *parent)
    : QDialog(parent), connection(connection), device(name)
{
	setWindowTitle(name.isEmpty() ? QStringLiteral("new device")
	                              : QStringLiteral("device: %1").arg(name));
	setObjectName(QStringLiteral("device_dialog"));

	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();
	form_layout = form;
	/* In a scroll area since 10.613, as the other three editors are since
	 * 10.612: a bridge port's VLANs made the form taller than a laptop's
	 * screen, and a row below the edge is a row nobody can reach. */
	auto *holder = new QWidget(this);
	auto *content = new QVBoxLayout(holder);
	content->setContentsMargins(0, 0, 0, 0);

	this->name = new QLineEdit(name, this);
	this->name->setObjectName(QStringLiteral("device_name"));
	/* Fixed once there is something to edit: the name is the block's and the
	 * drop-in's filename, so changing it would write a second device and leave
	 * the first. */
	ncfg_fix_name(this->name, !name.isEmpty(), QStringLiteral("device"));
	this->name->setPlaceholderText(QStringLiteral("br0, bond0, eth0.42"));
	form->addRow(QStringLiteral("name"), this->name);

	/* **The kind, which is what makes a link exist.** A bridge, a bond, a
	 * VLAN, a veth pair: each is a link netcfgd creates rather than finds, and
	 * this is where a machine's virtual topology is asked for. */
	kind = new qtkit_combo_box(this);
	kind->setObjectName(QStringLiteral("device_kind"));
	fill(kind, kinds, sizeof(kinds) / sizeof(kinds[0]));
	form->addRow(QStringLiteral("kind"), kind);

	/* **One form, with the rows the kind needs shown.** A stack of pages was
	 * written first and thrown away: `members` belongs to a bridge and a bond
	 * and `parent` to four kinds, so a field would have had to live on two
	 * pages or be explained away with a label pointing at another one. Rows
	 * that appear and disappear keep one field in one place. */
	QStringList link_choices;
	QStringList joinable;
	{
		QList<ncfg_link_row> links;
		QString              ignored;

		if (connection && connection->links(&links, &ignored)) {
			for (const ncfg_link_row &link : links) {
				link_choices << link.name;
				if (link.kind == QLatin1String("bridge") || link.kind == QLatin1String("bond")) {
					joinable << link.name;
				}
			}
		}
	}
	/* The links there are, ticked rather than typed (word_checks.h); one the
	 * document names that this host does not have is kept as read. */
	members = new ncfg_word_checks(link_choices, QStringLiteral("device_members"), this);
	members->setToolTip(QStringLiteral("the links that join it"));
	form->addRow(QStringLiteral("members"), members);

	/* The machine's links offered for the one this sits on; the bridges and
	 * bonds for the one it joins (choice_edit.h). */
	parent_link = new qtkit_choice_edit(link_choices, this);
	parent_link->setObjectName(QStringLiteral("device_parent"));
	parent_link->setPlaceholderText(QStringLiteral("eth0 -- the link it sits on"));
	form->addRow(QStringLiteral("parent"), parent_link);

	stp = new qtkit_wrapping_check(QStringLiteral("spanning tree"), this);
	stp->setObjectName(QStringLiteral("device_stp"));
	form->addRow(QString(), stp);
	vlan_filtering = new qtkit_wrapping_check(QStringLiteral("vlan filtering"), this);
	vlan_filtering->setObjectName(QStringLiteral("device_vlan_filtering"));
	form->addRow(QString(), vlan_filtering);
	/* The spanning-tree timing, each "unset" at -1 so a value nobody chose
	 * is not written as one (working-practice: a config records choices). */
	{
		const struct {
			QSpinBox  **field;
			const char *object;
			const char *label;
			int         most;
		} timing[] = {
			{ &forward_delay, "device_forward_delay", "forward delay, s", 30 },
			{ &hello_time, "device_hello_time", "hello time, s", 10 },
			{ &max_age, "device_max_age", "max age, s", 40 },
			{ &ageing_time, "device_ageing_time", "ageing time, s", 1000000 },
			{ &bridge_priority, "device_bridge_priority", "bridge priority", 65535 },
		};
		for (const auto &one : timing) {
			*one.field = new QSpinBox(this);
			(*one.field)->setObjectName(QLatin1String(one.object));
			(*one.field)->setRange(-1, one.most);
			(*one.field)->setValue(-1);
			(*one.field)->setSpecialValueText(QStringLiteral("unset"));
			form->addRow(QLatin1String(one.label), *one.field);
		}
	}

	bond_mode = new qtkit_combo_box(this);
	bond_mode->setObjectName(QStringLiteral("device_bond_mode"));
	fill(bond_mode, bond_modes, sizeof(bond_modes) / sizeof(bond_modes[0]));
	form->addRow(QStringLiteral("bonding mode"), bond_mode);
	miimon = new QSpinBox(this);
	miimon->setObjectName(QStringLiteral("device_miimon"));
	miimon->setRange(0, 60000);
	miimon->setSpecialValueText(QStringLiteral("unset"));
	form->addRow(QStringLiteral("link check, ms"), miimon);
	/* A chooser over the links, as the members are: the compiler refuses one
	 * that is not a member, in the words the apply shows. */
	bond_primary = new qtkit_combo_box(this);
	bond_primary->setObjectName(QStringLiteral("device_bond_primary"));
	bond_primary->addItem(QStringLiteral("none"), QString());
	for (const QString &choice : link_choices) {
		bond_primary->addItem(choice, choice);
	}
	bond_primary->setToolTip(QStringLiteral("The member used whenever it has link -- a "
	    "laptop's cable, with its wifi as the other member."));
	form->addRow(QStringLiteral("preferred member"), bond_primary);

	vlan_id = new QSpinBox(this);
	vlan_id->setObjectName(QStringLiteral("device_vlan_id"));
	vlan_id->setRange(0, 4094);
	form->addRow(QStringLiteral("vlan id"), vlan_id);
	vlan_protocol = new qtkit_combo_box(this);
	vlan_protocol->setObjectName(QStringLiteral("device_vlan_protocol"));
	fill(vlan_protocol, vlan_protocols, sizeof(vlan_protocols) / sizeof(vlan_protocols[0]));
	form->addRow(QStringLiteral("vlan protocol"), vlan_protocol);

	peer = new QLineEdit(this);
	peer->setObjectName(QStringLiteral("device_peer"));
	peer->setPlaceholderText(QStringLiteral("the other end's name"));
	form->addRow(QStringLiteral("peer"), peer);

	macvlan_mode = new qtkit_combo_box(this);
	macvlan_mode->setObjectName(QStringLiteral("device_macvlan_mode"));
	fill(macvlan_mode, macvlan_modes, sizeof(macvlan_modes) / sizeof(macvlan_modes[0]));
	form->addRow(QStringLiteral("macvlan mode"), macvlan_mode);

	vrf_table = new QSpinBox(this);
	vrf_table->setObjectName(QStringLiteral("device_vrf_table"));
	vrf_table->setRange(0, 4294967);
	form->addRow(QStringLiteral("routing table"), vrf_table);

	tunnel_mode = new qtkit_combo_box(this);
	tunnel_mode->setObjectName(QStringLiteral("device_tunnel_mode"));
	fill(tunnel_mode, tunnel_modes, sizeof(tunnel_modes) / sizeof(tunnel_modes[0]));
	form->addRow(QStringLiteral("encapsulation"), tunnel_mode);
	/* After the form is whole, since its rows are what this shows. */
	connect(tunnel_mode, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
	    &ncfg_device_dialog::kind_changed, Qt::QueuedConnection);

	vxlan_id = new QSpinBox(this);
	vxlan_id->setObjectName(QStringLiteral("device_vxlan_id"));
	vxlan_id->setRange(0, 16777215);
	form->addRow(QStringLiteral("vxlan id"), vxlan_id);

	local = new QLineEdit(this);
	local->setObjectName(QStringLiteral("device_local"));
	local->setPlaceholderText(QStringLiteral("this end's address"));
	form->addRow(QStringLiteral("local"), local);
	remote = new QLineEdit(this);
	remote->setObjectName(QStringLiteral("device_remote"));
	remote->setPlaceholderText(QStringLiteral("the other end's address"));
	form->addRow(QStringLiteral("remote"), remote);
	tunnel_rule = new QLineEdit(this);
	tunnel_rule->setObjectName(QStringLiteral("device_tunnel_rule"));
	tunnel_rule->setPlaceholderText(tr("as the provider's DHCPv6 says"));
	tunnel_rule->setToolTip(tr("Only where the provider gives its rule on paper, as OpenWrt writes it: "
	    "ealen=16,prefix4len=24,prefix6len=40,ipv4prefix=192.0.2.0,ipv6prefix=2001:db8::,offset=6,"
	    "br=2001:db8:ffff::1"));
	form->addRow(tr("rule"), tunnel_rule);

	port = new QSpinBox(this);
	port->setObjectName(QStringLiteral("device_port"));
	port->setRange(0, 65535);
	port->setSpecialValueText(QStringLiteral("default"));
	form->addRow(QStringLiteral("port"), port);

	ttl = new QSpinBox(this);
	ttl->setObjectName(QStringLiteral("device_ttl"));
	ttl->setRange(0, 255);
	ttl->setSpecialValueText(QStringLiteral("inherit"));
	form->addRow(QStringLiteral("ttl"), ttl);

	tunnel_key = new QSpinBox(this);
	tunnel_key->setObjectName(QStringLiteral("device_tunnel_key"));
	tunnel_key->setRange(-1, 2147483647);
	tunnel_key->setSpecialValueText(QStringLiteral("none"));
	tunnel_key->setValue(-1);
	form->addRow(QStringLiteral("tunnel key"), tunnel_key);

	/* **The key goes to the secret store, never into the block.** netcfgd's
	 * document type cannot hold key material at all (0042's rule, and the
	 * reason a document is safe to write to /run). So a key pasted here is
	 * stored through `secret_put` and the block names it -- the access point
	 * dialog's arrangement (10.782, 10.805) -- and `@secret:NAME` names one
	 * stored already. The field once took only the reference and told a
	 * person to open a terminal. */
	private_key = new QLineEdit(this);
	private_key->setObjectName(QStringLiteral("device_private_key"));
	private_key->setEchoMode(QLineEdit::PasswordEchoOnEdit);
	private_key->setPlaceholderText(QStringLiteral("the key `wg genkey` printed, or "
	            "@secret:NAME"));
	form->addRow(QStringLiteral("private key"), private_key);

	listen_port = new QSpinBox(this);
	listen_port->setObjectName(QStringLiteral("device_listen_port"));
	listen_port->setRange(0, 65535);
	listen_port->setSpecialValueText(QStringLiteral("any"));
	form->addRow(QStringLiteral("listen port"), listen_port);

	fwmark = new QSpinBox(this);
	fwmark->setObjectName(QStringLiteral("device_fwmark"));
	fwmark->setRange(0, 2147483647);
	fwmark->setSpecialValueText(QStringLiteral("none"));
	form->addRow(QStringLiteral("firewall mark"), fwmark);

	peers = new QTableWidget(0, 5, this);
	peers->setObjectName(QStringLiteral("device_peers"));
	QStringList peer_columns;
	peer_columns << QStringLiteral("name") << QStringLiteral("public key")
	             << QStringLiteral("endpoint") << QStringLiteral("allowed ips")
	             << QStringLiteral("keepalive");
	peers->setHorizontalHeaderLabels(peer_columns);
	peers->verticalHeader()->setVisible(false);
	peers->horizontalHeader()->setStretchLastSection(true);
	peers->setSelectionBehavior(QAbstractItemView::SelectRows);
	peers->setSelectionMode(QAbstractItemView::SingleSelection);
	peers->setMaximumHeight(140);
	form->addRow(QStringLiteral("peers"), peers);

	/* The two buttons in a widget rather than a bare layout, so the row can be
	 * hidden with the rest of the `WireGuard` fields: a form row made of a
	 * layout is not a row `setRowVisible` can be given a widget for, and the
	 * buttons would have sat under a bridge's fields. */
	peer_buttons = new QWidget(this);
	auto *peer_row = new QHBoxLayout(peer_buttons);
	peer_row->setContentsMargins(0, 0, 0, 0);
	peer_add = new QPushButton(QStringLiteral("add peer"), this);
	peer_add->setObjectName(QStringLiteral("device_peer_add"));
	peer_drop = new QPushButton(QStringLiteral("remove peer"), this);
	peer_drop->setObjectName(QStringLiteral("device_peer_drop"));
	peer_row->addWidget(peer_add);
	peer_row->addWidget(peer_drop);
	peer_row->addStretch(1);
	form->addRow(QString(), peer_buttons);

	/* **The file OpenVPN already understands, by path.** netcfgd never reads
	 * it: 0046 measured `openvpn --help` at 253 top-level options against
	 * hostapd's couple of dozen, so expressing that surface would be a second
	 * OpenVPN configuration language permanently behind the first. What
	 * netcfgd owns is the lifecycle. */
	config = new QLineEdit(this);
	config->setObjectName(QStringLiteral("device_config"));
	config->setPlaceholderText(QStringLiteral("/etc/openvpn/client.conf"));
	form->addRow(QStringLiteral("openvpn config"), config);

	/* A workplace's VPN: what it is told the person in a few lines on paper. */
	server = new QLineEdit(this);
	server->setObjectName(QStringLiteral("device_server"));
	server->setPlaceholderText(tr("vpn.example.com, as the workplace gave it"));
	form->addRow(tr("server"), server);
	vpn_protocol = new qtkit_combo_box(this);
	vpn_protocol->setObjectName(QStringLiteral("device_vpn_protocol"));
	fill(vpn_protocol, vpn_protocols, sizeof(vpn_protocols) / sizeof(vpn_protocols[0]));
	form->addRow(tr("made by"), vpn_protocol);

	username = new QLineEdit(this);
	username->setObjectName(QStringLiteral("device_username"));
	username->setPlaceholderText(QStringLiteral("user@isp.example"));
	form->addRow(QStringLiteral("username"), username);

	/* The password, or a reference to one stored already; typed, it is stored
	 * and the block names it, as the private key above (10.805). */
	password = new QLineEdit(this);
	password->setObjectName(QStringLiteral("device_password"));
	password->setEchoMode(QLineEdit::PasswordEchoOnEdit);
	password->setPlaceholderText(QStringLiteral("the password, or @secret:NAME"));
	form->addRow(QStringLiteral("password"), password);

	service = new QLineEdit(this);
	service->setObjectName(QStringLiteral("device_service"));
	service->setPlaceholderText(QStringLiteral("only where the provider requires one"));
	form->addRow(QStringLiteral("service name"), service);

	ac = new QLineEdit(this);
	ac->setObjectName(QStringLiteral("device_ac"));
	ac->setPlaceholderText(QStringLiteral("only where the provider requires one"));
	form->addRow(QStringLiteral("access concentrator"), ac);

	/* **Who may attach to it**, which is the whole point of a persistent tun:
	 * something else -- a VPN daemon, a hypervisor -- opens it later. Without
	 * either only root can, which is the kernel's default rather than a choice
	 * netcfgd makes. */
	owner = new QLineEdit(this);
	owner->setObjectName(QStringLiteral("device_owner"));
	owner->setPlaceholderText(QStringLiteral("a user -- blank leaves it to root"));
	form->addRow(QStringLiteral("owner"), owner);

	server_pin = new QLineEdit(this);
	server_pin->setObjectName(QStringLiteral("device_server_pin"));
	server_pin->setPlaceholderText(tr("pin-sha256:..., only for a certificate nobody signed"));
	form->addRow(tr("server's digest"), server_pin);

	ca_cert = new QLineEdit(this);
	ca_cert->setObjectName(QStringLiteral("device_ca_cert"));
	ca_cert->setPlaceholderText(tr("/etc/ssl/work-ca.pem, only for a workplace's own"));
	form->addRow(tr("its authority"), ca_cert);

	client_cert = new QLineEdit(this);
	client_cert->setObjectName(QStringLiteral("device_client_cert"));
	client_cert->setPlaceholderText(tr("/etc/ssl/work.pem, where the login is one"));
	form->addRow(tr("your certificate"), client_cert);

	key_file = new QLineEdit(this);
	key_file->setObjectName(QStringLiteral("device_key_file"));
	key_file->setPlaceholderText(tr("/etc/ssl/work.key, where it is a file of its own"));
	form->addRow(tr("its key"), key_file);

	group = new QLineEdit(this);
	group->setObjectName(QStringLiteral("device_group"));
	form->addRow(QStringLiteral("group"), group);

	/* **An IPsec tunnel's device** (0323): strongSwan negotiates, netcfgd
	 * makes the device, and the id is what joins the two -- the connection's
	 * `if_id_in` and `if_id_out` name it. */
	xfrm_if_id = new QSpinBox(this);
	xfrm_if_id->setObjectName(QStringLiteral("device_xfrm_if_id"));
	xfrm_if_id->setRange(0, 2147483647);
	xfrm_if_id->setToolTip(QStringLiteral(
	    "The id the IPsec connection's if_id_in and if_id_out carry: its traffic is sent "
	    "through this device."));
	form->addRow(QStringLiteral("interface id"), xfrm_if_id);
	report_writer = new QLineEdit(this);
	report_writer->setObjectName(QStringLiteral("device_report_writer"));
	report_writer->setPlaceholderText(QStringLiteral("the IKE daemon's user -- blank is root"));
	form->addRow(QStringLiteral("updown runs as"), report_writer);
	xfrm_connection = new QLineEdit(this);
	xfrm_connection->setObjectName(QStringLiteral("device_xfrm_connection"));
	xfrm_connection->setPlaceholderText(QStringLiteral("swanctl connection, for tunnel up and down"));
	form->addRow(QStringLiteral("connection"), xfrm_connection);
	xfrm_child = new QLineEdit(this);
	xfrm_child->setObjectName(QStringLiteral("device_xfrm_child"));
	xfrm_child->setPlaceholderText(QStringLiteral("its child -- up needs both"));
	form->addRow(QStringLiteral("child"), xfrm_child);

	/* A radio's phy, as `iw list` names it. */
	phy = new QLineEdit(this);
	phy->setObjectName(QStringLiteral("device_phy"));
	phy->setPlaceholderText(QStringLiteral("phy0 -- the card, as iw names it"));
	form->addRow(QStringLiteral("phy"), phy);

	/* **Queueing, which is where bufferbloat is fixed** -- and the only way an
	 * `ifb` device comes into being. Shown for every kind, because any link
	 * can be shaped: a cable, a radio, a bridge, a tunnel. */
	qdisc_kind = new qtkit_combo_box(this);
	qdisc_kind->setObjectName(QStringLiteral("device_qdisc_kind"));
	fill(qdisc_kind, qdiscs, sizeof(qdiscs) / sizeof(qdiscs[0]));
	form->addRow(QStringLiteral("queueing"), qdisc_kind);

	bandwidth = new QSpinBox(this);
	bandwidth->setObjectName(QStringLiteral("device_bandwidth"));
	bandwidth->setRange(0, 100'000'000);
	bandwidth->setSpecialValueText(QStringLiteral("unshaped"));
	bandwidth->setSuffix(QStringLiteral(" kbit/s"));
	bandwidth->setToolTip(QStringLiteral(
	    "The real rate of the link going out, which is what lets the scheduler keep "
	    "the queue in netcfgd rather than in somebody else's modem."));
	form->addRow(QStringLiteral("bandwidth out"), bandwidth);

	/* **An htb tree** (10.1008): the classes the rate above is shared out
	 * to, and the one traffic nothing chose goes to. Rates as the language
	 * writes them, `5mbit`. */
	qdisc_classes = new QTableWidget(0, 6, this);
	qdisc_classes->setObjectName(QStringLiteral("device_qdisc_classes"));
	qdisc_classes->setHorizontalHeaderLabels({ QStringLiteral("class"), QStringLiteral("rate"),
	    QStringLiteral("ceil"), QStringLiteral("priority"), QStringLiteral("parent"),
	    QStringLiteral("queue") });
	qdisc_classes->verticalHeader()->setVisible(false);
	qdisc_classes->horizontalHeader()->setStretchLastSection(true);
	qdisc_classes->setSelectionBehavior(QAbstractItemView::SelectRows);
	qdisc_classes->setSelectionMode(QAbstractItemView::SingleSelection);
	qdisc_classes->setMaximumHeight(140);
	qdisc_classes->setToolTip(QStringLiteral(
	    "htb only. rate is what the class is promised, as 5mbit; ceil what it may borrow up "
	    "to, blank for its parent's or the link's; priority 0 to 7, 0 offered spare capacity "
	    "first; parent another class, blank for the top; queue fq_codel, fq or pfifo_fast, "
	    "blank for fq_codel. A firewall rule chooses a class with set_class = DEVICE:CLASS."));
	form->addRow(QStringLiteral("classes"), qdisc_classes);
	auto *class_buttons = new QHBoxLayout();
	auto *class_add = new QPushButton(QStringLiteral("add"), this);
	class_add->setObjectName(QStringLiteral("device_qdisc_class_add"));
	auto *class_drop = new QPushButton(QStringLiteral("remove"), this);
	class_drop->setObjectName(QStringLiteral("device_qdisc_class_drop"));
	class_buttons->addWidget(class_add);
	class_buttons->addWidget(class_drop);
	class_buttons->addStretch(1);
	form->addRow(QString(), class_buttons);
	connect(class_add, &QPushButton::clicked, this, [this]() {
		qdisc_classes->insertRow(qdisc_classes->rowCount());
		qdisc_classes->setCurrentCell(qdisc_classes->rowCount() - 1, 0);
	});
	connect(class_drop, &QPushButton::clicked, this, [this]() {
		if (qdisc_classes->currentRow() >= 0) {
			qdisc_classes->removeRow(qdisc_classes->currentRow());
		}
	});
	/* One of the classes in the table above, offered as the table changes;
	 * what is typed stays, for a class not added yet. */
	qdisc_default = new qtkit_choice_edit(QStringList(), this);
	qdisc_default->setObjectName(QStringLiteral("device_qdisc_default"));
	qdisc_default->setPlaceholderText(QStringLiteral("bulk -- htb's class for the rest"));
	form->addRow(QStringLiteral("default class"), qdisc_default);
	{
		const auto offer = [this]() {
			const QString kept = qdisc_default->text();

			qdisc_default->clear();
			qdisc_default->addItem(QString());
			for (int row = 0; row < qdisc_classes->rowCount(); row++) {
				const QTableWidgetItem *cell = qdisc_classes->item(row, 0);

				if (cell && !cell->text().trimmed().isEmpty()) {
					qdisc_default->addItem(cell->text().trimmed());
				}
			}
			qdisc_default->setText(kept);
		};
		connect(qdisc_classes->model(), &QAbstractItemModel::rowsInserted, this, offer);
		connect(qdisc_classes->model(), &QAbstractItemModel::rowsRemoved, this, offer);
		connect(qdisc_classes->model(), &QAbstractItemModel::dataChanged, this, offer);
	}

	/* **A second number, not another field on the same queue.** The kernel
	 * cannot queue on the way in -- the packets are already here -- so asking
	 * for this makes netcfgd build an `ifb` device, redirect everything
	 * arriving onto it, and shape it there, where it has become egress. The
	 * `ifb` is netcfgd's to make and appears in the device list as one. */
	ingress_bandwidth = new QSpinBox(this);
	ingress_bandwidth->setObjectName(QStringLiteral("device_ingress_bandwidth"));
	ingress_bandwidth->setRange(0, 100'000'000);
	ingress_bandwidth->setSpecialValueText(QStringLiteral("unshaped"));
	ingress_bandwidth->setSuffix(QStringLiteral(" kbit/s"));
	ingress_bandwidth->setToolTip(QStringLiteral(
	    "Shaping traffic arriving here needs an `ifb` device, which netcfgd creates "
	    "and redirects onto. `cake` is the only scheduler that can do it."));
	form->addRow(QStringLiteral("bandwidth in"), ingress_bandwidth);

	managed = new qtkit_wrapping_check(QStringLiteral("netcfgd configures this device"), this);
	managed->setObjectName(QStringLiteral("device_managed"));
	managed->setChecked(true);
	managed->setToolTip(QStringLiteral(
	    "Unchecked hands the device to whatever else is on this machine. netcfgd "
	    "plans nothing for it and reports it as somebody else's."));
	form->addRow(QString(), managed);

	on_unmanage = new qtkit_combo_box(this);
	on_unmanage->setObjectName(QStringLiteral("device_on_unmanage"));
	fill(on_unmanage, unmanages, sizeof(unmanages) / sizeof(unmanages[0]));
	form->addRow(QStringLiteral("on handing it over"), on_unmanage);

	mtu = new QSpinBox(this);
	mtu->setObjectName(QStringLiteral("device_mtu"));
	mtu->setRange(0, 65535);
	mtu->setSpecialValueText(QStringLiteral("unset"));
	form->addRow(QStringLiteral("mtu"), mtu);

	mac = new QLineEdit(this);
	mac->setObjectName(QStringLiteral("device_mac"));
	mac->setPlaceholderText(QStringLiteral("02:00:00:00:00:01 -- blank keeps the "
	            "hardware's"));
	form->addRow(QStringLiteral("mac address"), mac);
	content->addLayout(form);

	/* **A port of a bridge or a bond**, which any device can be: a cable, a
	 * radio in four-address mode, a VLAN, another bond. Membership can be
	 * written from the bridge's `members` instead, and where it was, this
	 * shows it and leaves it to the bridge's own block. */
	port_box = new QGroupBox(QStringLiteral("port of a bridge or bond"), this);
	port_box->setObjectName(QStringLiteral("device_port_box"));
	auto *port_form = new QFormLayout(port_box);
	master = new qtkit_choice_edit(joinable, this);
	master->setObjectName(QStringLiteral("device_master"));
	master->setPlaceholderText(QStringLiteral("br0 -- blank for none"));
	port_form->addRow(QStringLiteral("joins"), master);
	isolated = new qtkit_wrapping_check(QStringLiteral("isolated: reaches the bridge's other ports, "
	                                                   "and not its other isolated ones"), this);
	isolated->setObjectName(QStringLiteral("device_isolated"));
	port_form->addRow(QString(), isolated);
	vlans = new QTableWidget(0, 3, this);
	vlans->setObjectName(QStringLiteral("device_vlans"));
	vlans->setHorizontalHeaderLabels(
	    { QStringLiteral("vlans"), QStringLiteral("pvid"), QStringLiteral("untagged") });
	vlans->verticalHeader()->setVisible(false);
	vlans->horizontalHeader()->setStretchLastSection(true);
	vlans->setSelectionBehavior(QAbstractItemView::SelectRows);
	vlans->setSelectionMode(QAbstractItemView::SingleSelection);
	vlans->setMaximumHeight(140);
	vlans->setToolTip(QStringLiteral(
	    "The VLANs this port carries, one id or a range such as 20-30 per row. "
	    "pvid is where untagged traffic arriving here lands; untagged sends that "
	    "VLAN out without its tag. Needs vlan filtering on the bridge."));
	port_form->addRow(QStringLiteral("vlans"), vlans);
	auto *vlan_buttons = new QHBoxLayout();
	vlan_add = new QPushButton(QStringLiteral("add"), this);
	vlan_add->setObjectName(QStringLiteral("device_vlan_add"));
	vlan_drop = new QPushButton(QStringLiteral("remove"), this);
	vlan_drop->setObjectName(QStringLiteral("device_vlan_drop"));
	vlan_buttons->addWidget(vlan_add);
	vlan_buttons->addWidget(vlan_drop);
	vlan_buttons->addStretch(1);
	port_form->addRow(QString(), vlan_buttons);
	content->addWidget(port_box);

	auto *ethtool_box = new QGroupBox(QStringLiteral("link settings and offloads"), this);
	ethtool_box->setObjectName(QStringLiteral("device_ethtool"));
	auto *ethtool = new QFormLayout(ethtool_box);
	autoneg = new qtkit_combo_box(this);
	autoneg->setObjectName(QStringLiteral("device_autoneg"));
	fill(autoneg, toggles, sizeof(toggles) / sizeof(toggles[0]));
	ethtool->addRow(QStringLiteral("autonegotiation"), autoneg);
	speed = new QSpinBox(this);
	speed->setObjectName(QStringLiteral("device_speed"));
	speed->setRange(0, 400000);
	speed->setSpecialValueText(QStringLiteral("unset"));
	ethtool->addRow(QStringLiteral("speed, Mbit/s"), speed);
	duplex = new qtkit_combo_box(this);
	duplex->setObjectName(QStringLiteral("device_duplex"));
	fill(duplex, duplexes, sizeof(duplexes) / sizeof(duplexes[0]));
	ethtool->addRow(QStringLiteral("duplex"), duplex);
	wol = new qtkit_combo_box(this);
	wol->setObjectName(QStringLiteral("device_wol"));
	fill(wol, wols, sizeof(wols) / sizeof(wols[0]));
	ethtool->addRow(QStringLiteral("wake on lan"), wol);
	rx_ring = new QSpinBox(this);
	rx_ring->setObjectName(QStringLiteral("device_rx_ring"));
	rx_ring->setRange(0, 65535);
	rx_ring->setSpecialValueText(QStringLiteral("unset"));
	ethtool->addRow(QStringLiteral("rx ring"), rx_ring);
	tx_ring = new QSpinBox(this);
	tx_ring->setObjectName(QStringLiteral("device_tx_ring"));
	tx_ring->setRange(0, 65535);
	tx_ring->setSpecialValueText(QStringLiteral("unset"));
	ethtool->addRow(QStringLiteral("tx ring"), tx_ring);
	const struct {
		QComboBox **box;
		const char *name;
		const char *shown;
	} offloads[] = {
		{ &gro, "device_gro", "generic receive offload" },
		{ &gso, "device_gso", "generic segmentation offload" },
		{ &tso, "device_tso", "tcp segmentation offload" },
		{ &rx_checksum, "device_rx_checksum", "receive checksums" },
		{ &tx_checksum, "device_tx_checksum", "transmit checksums" },
	};
	for (const auto &one : offloads) {
		*one.box = new qtkit_combo_box(this);
		(*one.box)->setObjectName(QString::fromLatin1(one.name));
		fill(*one.box, toggles, sizeof(toggles) / sizeof(toggles[0]));
		ethtool->addRow(QString::fromLatin1(one.shown), *one.box);
	}
	content->addWidget(ethtool_box);

	wifi_box = new QGroupBox(QStringLiteral("radio"), this);
	wifi_box->setObjectName(QStringLiteral("device_wifi"));
	/* **Hidden until the daemon says this device has one**, and hidden here
	 * rather than only in `load()`: a device being made has no block to read,
	 * so `load()` returns before it can hide anything -- and the new-device
	 * dialog showed a radio policy and a modem policy for a bridge. Found by
	 * looking at the window after the install rather than by any test, which
	 * is the half a screenshot is for. */
	wifi_box->setVisible(false);
	auto *radio = new QFormLayout(wifi_box);
	wifi_backend = new qtkit_combo_box(this);
	wifi_backend->setObjectName(QStringLiteral("device_wifi_backend"));
	fill(wifi_backend, backends, sizeof(backends) / sizeof(backends[0]));
	radio->addRow(QStringLiteral("driven by"), wifi_backend);
	/* What the choice means, where it is made: the station's limits are what
	 * an operator finds out by a network not joining, and the planner says
	 * so only after a save (10.1105). */
	backend_note = new QLabel(this);
	backend_note->setObjectName(QStringLiteral("device_wifi_backend_note"));
	backend_note->setWordWrap(true);
	radio->addRow(QString(), backend_note);
	const auto backend_said = [this]() {
		const QString chosen = wifi_backend->currentData().toString();
		QString text;
		if (chosen == QLatin1String("netcfgd")) {
			text = tr("netcfgd joins open, OWE, WPA2 and WPA3 networks itself, and 802.1X "
			          "ones by PEAP, TTLS or EAP-TLS, checking the server against a CA. "
			          "It does not join EAP-PWD, another inner method, an 802.1X network "
			          "with no CA, or one whose secret is the estate's: wpa_supplicant "
			          "does those, so on this radio they are not joined.");
		} else if (chosen == QLatin1String("auto") || chosen.isEmpty()) {
			text = tr("Written as nothing, so this radio follows netcfgd's choice when "
			          "that changes.");
		}
		backend_note->setText(text);
		backend_note->setVisible(!text.isEmpty());
	};
	connect(wifi_backend, &QComboBox::currentIndexChanged, this, backend_said);
	backend_said();
	wifi_autoconnect = new qtkit_wrapping_check(QStringLiteral("join known networks by itself"), this);
	wifi_autoconnect->setObjectName(QStringLiteral("device_wifi_autoconnect"));
	wifi_autoconnect->setChecked(true);
	radio->addRow(QString(), wifi_autoconnect);
	powersave = new qtkit_combo_box(this);
	powersave->setObjectName(QStringLiteral("device_powersave"));
	fill(powersave, powersaves, sizeof(powersaves) / sizeof(powersaves[0]));
	radio->addRow(QStringLiteral("power saving"), powersave);
	mac_policy = new qtkit_combo_box(this);
	mac_policy->setObjectName(QStringLiteral("device_mac_policy"));
	fill(mac_policy, mac_policies, sizeof(mac_policies) / sizeof(mac_policies[0]));
	radio->addRow(QStringLiteral("address once joined"), mac_policy);
	scan_randomization =
	    new qtkit_wrapping_check(QStringLiteral("randomise the address in probe requests"), this);
	scan_randomization->setObjectName(QStringLiteral("device_scan_randomization"));
	scan_randomization->setToolTip(QStringLiteral(
	    "Probe requests are broadcast to everyone in range whether or not anything "
	    "is joined. Without this a laptop announces one address to every receiver "
	    "it passes."));
	radio->addRow(QString(), scan_randomization);
	wds = new qtkit_wrapping_check(QStringLiteral("four-address mode, to be a bridge port"), this);
	wds->setObjectName(QStringLiteral("device_wds"));
	wds->setToolTip(QStringLiteral(
	    "A client radio can join a bridge only if it carries other machines' "
	    "addresses, which takes four-address frames -- and an access point that "
	    "accepts them."));
	radio->addRow(QString(), wds);
	regdom = ncfg_country_choice(this);
	regdom->setObjectName(QStringLiteral("device_regdom"));
	regdom->setPlaceholderText(QStringLiteral("SE -- the country the radio is in"));
	radio->addRow(QStringLiteral("regulatory domain"), regdom);
	portal_check = new QLineEdit(this);
	portal_check->setObjectName(QStringLiteral("device_portal_check"));
	portal_check->setPlaceholderText(QStringLiteral("http://example.com/generate_204"));
	radio->addRow(QStringLiteral("captive portal check"), portal_check);
	content->addWidget(wifi_box);

	modem_box = new QGroupBox(QStringLiteral("modem"), this);
	modem_box->setObjectName(QStringLiteral("device_modem"));
	modem_box->setVisible(false);
	auto *cellular = new QFormLayout(modem_box);
	sim = new QLineEdit(this);
	sim->setObjectName(QStringLiteral("device_sim"));
	sim->setPlaceholderText(QStringLiteral("esim socket -- the sources, in order"));
	cellular->addRow(QStringLiteral("sim sources"), sim);
	apn = new QLineEdit(this);
	apn->setObjectName(QStringLiteral("device_apn"));
	cellular->addRow(QStringLiteral("apn"), apn);
	/* The PIN's secret by name: the value is set apart, with `ncfg secret set`
	 * or the secrets tab, and never travels in a configuration (10.1045). */
	sim_pin = new QLineEdit(this);
	sim_pin->setObjectName(QStringLiteral("device_sim_pin"));
	sim_pin->setPlaceholderText(QStringLiteral("simpin -- a secret's name, for a locked SIM"));
	sim_pin->setToolTip(QStringLiteral("The name of the secret holding this SIM's PIN. The "
	    "helper enters it only while more than one try remains, and never again once refused "
	    "until the secret is set anew."));
	cellular->addRow(QStringLiteral("SIM PIN secret"), sim_pin);
	roaming = new qtkit_combo_box(this);
	roaming->setObjectName(QStringLiteral("device_modem_roaming"));
	fill(roaming, modem_roaming, sizeof(modem_roaming) / sizeof(modem_roaming[0]));
	cellular->addRow(tr("data abroad"), roaming);
	auto *roaming_note = new QLabel(tr("Whether mobile data is used on another operator's "
	    "network, where it may cost a lot. A SIM made for machines is often on another's "
	    "everywhere, and then needs it."), this);
	roaming_note->setObjectName(QStringLiteral("device_modem_roaming_note"));
	roaming_note->setWordWrap(true);
	cellular->addRow(QString(), roaming_note);
	/* 10.1103: an ECM module's DHCP often names nameservers on its own subnet
	 * that answer nothing, while the working ones come with the context. */
	resolvers = new qtkit_combo_box(this);
	resolvers->setObjectName(QStringLiteral("device_modem_resolvers"));
	fill(resolvers, modem_resolvers, sizeof(modem_resolvers) / sizeof(modem_resolvers[0]));
	cellular->addRow(tr("nameservers"), resolvers);
	auto *resolvers_note = new QLabel(tr("The lease's are what the module's DHCP hands out. "
	    "The context's are those the mobile network gave with the connection, and replace "
	    "the lease's -- for a module whose DHCP names nameservers that answer nothing."), this);
	resolvers_note->setObjectName(QStringLiteral("device_modem_resolvers_note"));
	resolvers_note->setWordWrap(true);
	cellular->addRow(QString(), resolvers_note);
	content->addWidget(modem_box);
	content->addStretch(1);

	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("device_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	save_button = buttons->addButton(QStringLiteral("Save"), QDialogButtonBox::AcceptRole);
	save_button->setObjectName(QStringLiteral("device_save"));
	/* **A device made here can be taken away here** (10.794): it could only
	 * be removed from the files tab, by a drop-in name a person was not shown
	 * -- the walk's br0 had no other way out. The mesh dialog's shape. */
	if (!name.isEmpty() &&
	    !connection->written_by_hand(QStringLiteral("device-%1").arg(name))) {
		QPushButton *drop = buttons->addButton(QStringLiteral("delete"),
		    QDialogButtonBox::DestructiveRole);
		drop->setObjectName(QStringLiteral("device_remove"));
		connect(drop, &QPushButton::clicked, this, &ncfg_device_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save_button, &QPushButton::clicked, this, &ncfg_device_dialog::submit);
	connect(kind, &QComboBox::currentIndexChanged, this, &ncfg_device_dialog::kind_changed);
	connect(peer_add, &QPushButton::clicked, this, &ncfg_device_dialog::add_peer);
	connect(peer_drop, &QPushButton::clicked, this, &ncfg_device_dialog::drop_peer);
	connect(vlan_add, &QPushButton::clicked, this, [this]() { add_vlan(QString(), false, false); });
	connect(vlan_drop, &QPushButton::clicked, this, [this]() {
		if (vlans->currentRow() >= 0) {
			vlans->removeRow(vlans->currentRow());
		}
	});
	layout->addWidget(buttons);

	load();
	kind_changed();
	/* At the size of all of its form, once what it shows has been chosen
	 * (qtkit_form_area), where it opened at 560 by 680 whatever the form held:
	 * the whole dialog up to nine tenths of the screen, its buttons counted
	 * (10.1125). */
	resize(sizeHint());
}

/* One peer row, with the value in the cells: a table an operator types into,
 * because a peer is five short strings and a dialog per peer would be a dialog
 * inside a dialog. */
void ncfg_device_dialog::add_peer()
{
	const int row = peers->rowCount();
	peers->insertRow(row);
	for (int column = 0; column < peers->columnCount(); column++) {
		peers->setItem(row, column, new QTableWidgetItem(QString()));
	}
	peers->setCurrentCell(row, 0);
}

void ncfg_device_dialog::drop_peer()
{
	const int row = peers->currentRow();
	if (row >= 0) {
		peers->removeRow(row);
	}
}

/* One VLAN row: the ids as text and the two flags as checkboxes, which is
 * what they are -- a word typed into a cell would be one more thing to check. */
void ncfg_device_dialog::add_vlan(const QString &vids, bool pvid, bool untagged)
{
	const int row = vlans->rowCount();
	vlans->insertRow(row);
	vlans->setItem(row, 0, new QTableWidgetItem(vids));
	for (int column = 1; column <= 2; column++) {
		auto *flag = new QTableWidgetItem();
		flag->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable);
		flag->setCheckState((column == 1 ? pvid : untagged) ? Qt::Checked : Qt::Unchecked);
		vlans->setItem(row, column, flag);
	}
	vlans->setCurrentCell(row, 0);
}

void ncfg_device_dialog::kind_changed()
{
	const QString chosen = kind->currentData().toString();
	QFormLayout *form = form_layout;

	/* Which kinds want which field, written as the table it is. A bridge and a
	 * bond share `members`; four kinds share `parent`; a tunnel and a VXLAN
	 * share the two addresses. */
	const struct {
		QWidget    *field;
		const char *kinds;
	} rows[] = {
		{ members, "bridge bond" },
		{ parent_link, "vlan macvlan vxlan tunnel pppoe mesh_point" },
		{ phy, "radio" },
		{ stp, "bridge" },
		{ vlan_filtering, "bridge" },
		{ forward_delay, "bridge" },
		{ hello_time, "bridge" },
		{ max_age, "bridge" },
		{ ageing_time, "bridge" },
		{ bridge_priority, "bridge" },
		{ bond_mode, "bond" },
		{ miimon, "bond" },
		{ bond_primary, "bond" },
		{ vlan_id, "vlan" },
		{ vlan_protocol, "vlan" },
		{ peer, "veth" },
		{ macvlan_mode, "macvlan" },
		{ vrf_table, "vrf" },
		{ tunnel_mode, "tunnel" },
		{ vxlan_id, "vxlan" },
		{ local, "vxlan tunnel" },
		{ remote, "vxlan tunnel" },
		{ port, "vxlan" },
		{ ttl, "tunnel" },
		{ tunnel_key, "tunnel" },
		{ private_key, "wireguard" },
		{ listen_port, "wireguard" },
		{ fwmark, "wireguard" },
		{ peers, "wireguard" },
		{ peer_buttons, "wireguard" },
		{ config, "openvpn" },
		{ username, "pppoe openvpn openconnect" },
		{ password, "pppoe openvpn openconnect" },
		{ server, "openconnect" },
		{ vpn_protocol, "openconnect" },
		{ server_pin, "openconnect" },
		{ ca_cert, "openconnect" },
		{ client_cert, "openconnect" },
		{ key_file, "openconnect" },
		{ service, "pppoe" },
		{ ac, "pppoe" },
		{ owner, "tun tap" },
		{ group, "tun tap openconnect" },
		{ xfrm_if_id, "xfrm" },
		{ report_writer, "xfrm" },
		{ xfrm_connection, "xfrm" },
		{ xfrm_child, "xfrm" },
	};
	for (const auto &row : rows) {
		const QString wanted = QString::fromLatin1(row.kinds);
		form->setRowVisible(row.field,
		    wanted.split(QLatin1Char(' ')).contains(chosen));
	}
	if (chosen == QLatin1String("tunnel") &&
	    tunnel_mode->currentData().toString() == QLatin1String("geneve")) {
		form->setRowVisible(local, false);
		form->setRowVisible(parent_link, false);
	}
	/* Its own end is found by netcfgd, and its far end is the provider's to name. */
	const bool ds_lite = tunnel_mode->currentData().toString() == QLatin1String("ds-lite");
	const bool clat = tunnel_mode->currentData().toString() == QLatin1String("464xlat");
	const bool shared = tunnel_mode->currentData().toString() == QLatin1String("map-e") ||
	    tunnel_mode->currentData().toString() == QLatin1String("lw4o6");
	form->setRowVisible(tunnel_rule, chosen == QLatin1String("tunnel") && shared);
	if (chosen == QLatin1String("tunnel") && shared) {
		form->setRowVisible(remote, false);
	}
	if (chosen == QLatin1String("tunnel") && (ds_lite || clat || shared)) {
		form->setRowVisible(local, false);
		form->setRowVisible(tunnel_key, false);
	}
	if (chosen == QLatin1String("tunnel") && clat) {
		form->setRowVisible(remote, false);
		form->setRowVisible(ttl, false);
	}
	group->setPlaceholderText(chosen == QLatin1String("openconnect")
	        ? tr("only where the sign-in asks for one")
	        : QStringLiteral("a group -- blank leaves it to root"));
	remote->setPlaceholderText(chosen != QLatin1String("tunnel")
	        ? QStringLiteral("the other end's address")
	        : ds_lite ? QStringLiteral("as the provider's DHCPv6 says") : QStringLiteral("the other end's address or name"));
}

void ncfg_device_dialog::choose_kind(const QString &wanted)
{
	select(kind, wanted);
}

void ncfg_device_dialog::load()
{
	if (device.isEmpty()) {
		/* A device being made: there is nothing to read, and asking would
		 * answer about a name the operator has not typed yet. */
		note->setText(QStringLiteral("a new device. netcfgd creates the link this "
		              "describes; give it addresses in `links`."));
		return;
	}

	QString error;
	if (!connection->device_config(device, &existing, &error)) {
		/* No daemon, or it would not answer. The form stays at its defaults
		 * and `submit` refuses, because what is on the machine is unknown and
		 * overwriting it is not something to do quietly -- the interface
		 * editor's rule, and it is here for the same reason. */
		unknown = true;
		note->setText(error);
		return;
	}

	/* A device with no block opens on `physical`, which asks for nothing: an
	 * adapter the kernel has is not a link netcfgd creates. */
	/* **A tap device says `tun` in the document**, because the kernel has one
	 * kind name for both and the model carries the mode beside it. The form
	 * offers the two as two entries, so this is where the pair is put back
	 * together -- without it, opening a tap and saving would write a tun. */
	QString opened = existing.kind.isEmpty() ? QStringLiteral("physical") : existing.kind;
	if (opened == QLatin1String("tun") && existing.tun_mode == QLatin1String("tap")) {
		opened = QStringLiteral("tap");
	}
	select(kind, opened);
	members->set_chosen(existing.members.split(QLatin1Char(' '), Qt::SkipEmptyParts));
	stp->setChecked(existing.stp);
	vlan_filtering->setChecked(existing.vlan_filtering);
	forward_delay->setValue(existing.forward_delay);
	hello_time->setValue(existing.hello_time);
	max_age->setValue(existing.max_age);
	ageing_time->setValue(existing.ageing_time);
	bridge_priority->setValue(existing.bridge_priority);
	select(bond_mode, existing.bond_mode);
	miimon->setValue(existing.miimon);
	select(bond_primary, existing.bond_primary);
	parent_link->setText(existing.parent);
	vlan_id->setValue(existing.vlan_id < 0 ? 0 : existing.vlan_id);
	select(vlan_protocol, existing.vlan_protocol);
	peer->setText(existing.peer);
	select(macvlan_mode, existing.macvlan_mode);
	vrf_table->setValue(existing.vrf_table);
	select(tunnel_mode, existing.tunnel_mode);
	local->setText(existing.local);
	remote->setText(existing.remote);
	tunnel_rule->setText(existing.tunnel_rule);
	vxlan_id->setValue(existing.vxlan_id < 0 ? 0 : existing.vxlan_id);
	port->setValue(existing.port);
	ttl->setValue(existing.ttl);
	tunnel_key->setValue(existing.tunnel_key);
	private_key->setText(existing.private_key);
	username->setText(existing.username);
	password->setText(existing.password);
	service->setText(existing.service);
	ac->setText(existing.ac);
	config->setText(existing.config);
	owner->setText(existing.owner);
	group->setText(existing.group);
	xfrm_if_id->setValue(static_cast<int>(
	    qBound(qint64(0), existing.xfrm_if_id, qint64(xfrm_if_id->maximum()))));
	report_writer->setText(existing.report_writer);
	xfrm_connection->setText(existing.xfrm_connection);
	xfrm_child->setText(existing.xfrm_child);
	server->setText(existing.server);
	select(vpn_protocol, existing.vpn_protocol == QLatin1String("anyconnect") ? QString() : existing.vpn_protocol);
	server_pin->setText(existing.server_pin);
	ca_cert->setText(existing.ca_cert);
	client_cert->setText(existing.client_cert);
	key_file->setText(existing.key_file);
	phy->setText(existing.phy);
	select(qdisc_kind, existing.qdisc_kind);
	bandwidth->setValue(rate_shown(existing.bandwidth_bits));
	ingress_bandwidth->setValue(rate_shown(existing.ingress_bandwidth_bits));
	qdisc_default->setText(existing.qdisc_default);
	for (const auto &one : existing.qdisc_classes) {
		const int row = qdisc_classes->rowCount();
		const QStringList cells = { one.name, rate_text(one.rate_bits),
			one.ceil_bits > 0 ? rate_text(one.ceil_bits) : QString(),
			one.priority >= 0 ? QString::number(one.priority) : QString(), one.parent,
			one.queue == QLatin1String("fq_codel") ? QString() : one.queue };

		qdisc_classes->insertRow(row);
		for (int at = 0; at < cells.size(); at++) {
			qdisc_classes->setItem(row, at, new QTableWidgetItem(cells[at]));
		}
	}
	master->setText(existing.master);
	isolated->setChecked(existing.isolated);
	if (existing.master_by_members) {
		/* Fixed: nothing to choose, and the text read-only. */
		master->clear();
		master->addItem(existing.master);
		master->lineEdit()->setReadOnly(true);
		master->setToolTip(QStringLiteral("%1 lists this device among its members; "
		    "change it in %1's own block.").arg(existing.master));
	}
	for (const ncfg_bridge_vlan_row &vlan : existing.vlans) {
		add_vlan(vlan.vids, vlan.pvid, vlan.untagged);
	}
	listen_port->setValue(existing.listen_port);
	fwmark->setValue(existing.fwmark);
	for (const ncfg_wg_peer_row &known : existing.peers) {
		const int row = peers->rowCount();
		peers->insertRow(row);
		peers->setItem(row, 0, new QTableWidgetItem(known.name));
		peers->setItem(row, 1, new QTableWidgetItem(known.public_key));
		peers->setItem(row, 2, new QTableWidgetItem(known.endpoint));
		peers->setItem(row, 3, new QTableWidgetItem(known.allowed_ips));
		peers->setItem(row, 4, new QTableWidgetItem(
		    known.keepalive > 0 ? QString::number(known.keepalive) : QString()));
		/* The preshared key is kept on the row rather than shown: it is a
		 * reference and not material, but a sixth column of `@secret:` names
		 * on a table an operator scans for endpoints is noise. Carried so a
		 * save does not drop it, which is the whole rule this editor follows. */
		peers->item(row, 0)->setData(Qt::UserRole, known.preshared_key);
	}

	managed->setChecked(existing.managed);
	select(on_unmanage, existing.on_unmanage.isEmpty() ? QStringLiteral("leave")
	                                                   : existing.on_unmanage);
	mtu->setValue(existing.mtu);
	mac->setText(existing.mac);

	const struct {
		QComboBox *box;
		int        value;
	} switches[] = {
		{ autoneg, existing.autoneg },
		{ gro, existing.gro },
		{ gso, existing.gso },
		{ tso, existing.tso },
		{ rx_checksum, existing.rx_checksum },
		{ tx_checksum, existing.tx_checksum },
	};
	for (const auto &one : switches) {
		select(one.box, QString::fromLatin1(toggle_word(one.value)));
	}
	speed->setValue(existing.speed);
	select(duplex, existing.duplex);
	select(wol, existing.wol);
	rx_ring->setValue(existing.rx_ring);
	tx_ring->setValue(existing.tx_ring);

	/* **Shown only where the device has one.** A `wifi` block on a wired card
	 * compiles and means nothing, and a form that offered it would invite
	 * writing one. The daemon's answer decides, not a guess from the name. */
	wifi_box->setVisible(existing.has_wifi);
	if (existing.has_wifi) {
		select(wifi_backend, existing.wifi_backend);
		wifi_autoconnect->setChecked(existing.wifi_autoconnect);
		select(powersave, existing.powersave);
		select(mac_policy, existing.mac_policy);
		scan_randomization->setChecked(existing.scan_randomization);
		wds->setChecked(existing.wds);
		regdom->setText(existing.regdom);
		portal_check->setText(existing.portal_check);
	}
	modem_box->setVisible(existing.has_modem);
	if (existing.has_modem) {
		sim->setText(existing.sim);
		apn->setText(existing.apn);
		sim_pin->setText(existing.sim_pin);
		select(resolvers, existing.resolvers);
		select(roaming, existing.roaming);
	}

	if (!existing.unmodelled.isEmpty()) {
		note->setText(QStringLiteral(
		    "this device's configuration carries %1, which this dialog has no field "
		    "for -- saving would delete it. Edit the file instead: "
		    "`ncfg config edit device-%2`.")
		        .arg(existing.unmodelled, device));
		save_button->setEnabled(false);
	} else if (!existing.present) {
		note->setText(QStringLiteral("netcfgd has no `device` block for %1 yet. Saving "
		              "writes one; what is not set here stays unset.")
		          .arg(device));
	}
}

/* One cell of the peers table, trimmed, empty where there is none. */
QString ncfg_device_dialog::peer_cell(int row, int column) const
{
	const QTableWidgetItem *item = peers->item(row, column);
	return item ? item->text().trimmed() : QString();
}

QString ncfg_device_dialog::block_text() const
{
	ncfg_device_config settings;
	settings.kind = kind->currentData().toString();
	settings.members = members->chosen().join(QLatin1Char(' '));
	settings.stp = stp->isChecked();
	settings.vlan_filtering = vlan_filtering->isChecked();
	settings.forward_delay = forward_delay->value();
	settings.hello_time = hello_time->value();
	settings.max_age = max_age->value();
	settings.ageing_time = ageing_time->value();
	settings.bridge_priority = bridge_priority->value();
	settings.bond_mode = bond_mode->currentData().toString();
	settings.miimon = miimon->value();
	settings.bond_primary = bond_primary->currentData().toString();
	settings.parent = parent_link->text().trimmed();
	settings.vlan_id = vlan_id->value();
	settings.vlan_protocol = vlan_protocol->currentData().toString();
	settings.peer = peer->text().trimmed();
	settings.macvlan_mode = macvlan_mode->currentData().toString();
	settings.vrf_table = vrf_table->value();
	settings.tunnel_mode = tunnel_mode->currentData().toString();
	settings.local = local->text().trimmed();
	settings.remote = remote->text().trimmed();
	settings.tunnel_rule = tunnel_rule->text().trimmed();
	settings.vxlan_id = vxlan_id->value();
	settings.port = port->value();
	settings.ttl = ttl->value();
	settings.tunnel_key = tunnel_key->value();
	settings.private_key = private_key->text().trimmed();
	settings.username = username->text().trimmed();
	settings.password = password->text().trimmed();
	settings.service = service->text().trimmed();
	settings.ac = ac->text().trimmed();
	settings.config = config->text().trimmed();
	settings.owner = owner->text().trimmed();
	settings.group = group->text().trimmed();
	/* An id past the box's range -- the language takes 32 bits, a spin box
	 * 31 -- is shown at the top and written back as it was unless changed. */
	settings.xfrm_if_id = existing.xfrm_if_id > xfrm_if_id->maximum() &&
	        xfrm_if_id->value() == xfrm_if_id->maximum()
	    ? existing.xfrm_if_id
	    : xfrm_if_id->value();
	settings.report_writer = report_writer->text().trimmed();
	settings.xfrm_connection = xfrm_connection->text().trimmed();
	settings.xfrm_child = xfrm_child->text().trimmed();
	settings.server = server->text().trimmed();
	settings.vpn_protocol = vpn_protocol->currentData().toString();
	settings.server_pin = server_pin->text().trimmed();
	settings.ca_cert = ca_cert->text().trimmed();
	settings.client_cert = client_cert->text().trimmed();
	settings.key_file = key_file->text().trimmed();
	settings.phy = phy->text().trimmed();
	settings.qdisc_kind = qdisc_kind->currentData().toString();
	settings.bandwidth_bits = rate_written(bandwidth->value(), existing.bandwidth_bits);
	settings.qdisc_default = qdisc_default->text().trimmed();
	settings.qdisc_classes.clear();
	for (int row = 0; row < qdisc_classes->rowCount(); row++) {
		ncfg_device_config::qdisc_class one;
		const auto cell = [this, row](int column) {
			const QTableWidgetItem *item = qdisc_classes->item(row, column);
			return item ? item->text().trimmed() : QString();
		};

		one.name = cell(0);
		one.rate_bits = rate_bits_of(cell(1));
		one.ceil_bits = cell(2).isEmpty() ? 0 : rate_bits_of(cell(2));
		one.priority = cell(3).isEmpty() ? -1 : cell(3).toInt();
		one.parent = cell(4);
		one.queue = cell(5);
		settings.qdisc_classes << one;
	}
	settings.ingress_bandwidth_bits =
	    rate_written(ingress_bandwidth->value(), existing.ingress_bandwidth_bits);
	settings.master = master->text().trimmed();
	settings.master_by_members = existing.master_by_members;
	settings.isolated = isolated->isChecked();
	for (int row = 0; row < vlans->rowCount(); row++) {
		ncfg_bridge_vlan_row vlan;
		vlan.vids = vlans->item(row, 0) ? vlans->item(row, 0)->text().trimmed() : QString();
		vlan.pvid = vlans->item(row, 1) && vlans->item(row, 1)->checkState() == Qt::Checked;
		vlan.untagged =
		    vlans->item(row, 2) && vlans->item(row, 2)->checkState() == Qt::Checked;
		settings.vlans << vlan;
	}
	settings.listen_port = listen_port->value();
	settings.fwmark = fwmark->value();
	for (int row = 0; row < peers->rowCount(); row++) {
		ncfg_wg_peer_row peer;
		peer.name = peer_cell(row, 0);
		peer.public_key = peer_cell(row, 1);
		peer.endpoint = peer_cell(row, 2);
		peer.allowed_ips = peer_cell(row, 3);
		peer.keepalive = peer_cell(row, 4).toInt();
		peer.preshared_key = peers->item(row, 0)
		    ? peers->item(row, 0)->data(Qt::UserRole).toString()
		    : QString();
		settings.peers << peer;
	}
	settings.managed = managed->isChecked();
	settings.on_unmanage = on_unmanage->currentData().toString();
	settings.mtu = mtu->value();
	settings.mac = mac->text().trimmed();
	settings.autoneg = toggle_value(autoneg);
	settings.speed = speed->value();
	settings.duplex = duplex->currentData().toString();
	settings.wol = wol->currentData().toString();
	settings.rx_ring = rx_ring->value();
	settings.tx_ring = tx_ring->value();
	settings.gro = toggle_value(gro);
	settings.gso = toggle_value(gso);
	settings.tso = toggle_value(tso);
	settings.rx_checksum = toggle_value(rx_checksum);
	settings.tx_checksum = toggle_value(tx_checksum);
	/* The radio and modem halves are written only where the device had them:
	 * this dialog edits a policy, it does not decide that a wired card has a
	 * radio. */
	settings.has_wifi = existing.has_wifi;
	settings.wifi_backend = wifi_backend->currentData().toString();
	settings.wifi_autoconnect = wifi_autoconnect->isChecked();
	settings.powersave = powersave->currentData().toString();
	settings.mac_policy = mac_policy->currentData().toString();
	settings.scan_randomization = scan_randomization->isChecked();
	settings.wds = wds->isChecked();
	settings.regdom = regdom->text().trimmed();
	settings.portal_check = portal_check->text().trimmed();
	settings.has_modem = existing.has_modem;
	settings.sim = sim->text().trimmed();
	settings.apn = apn->text().trimmed();
	settings.sim_pin = sim_pin->text().trimmed();
	settings.resolvers = resolvers->currentData().toString();
	settings.roaming = roaming->currentData().toString();
	return ncfg_device_block(name->text().trimmed(), settings);
}

void ncfg_device_dialog::remove()
{
	const QString device = name->text().trimmed();
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"),
	    QStringLiteral("Delete the device \"%1\"?\n\nIts configuration goes; what netcfgd "
	                   "made for it, it takes away on the next apply.")
	        .arg(device),
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	QString error;
	if (!connection->config_delete(QStringLiteral("device-%1").arg(device), &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("removed device-%1: netcfgd re-read its configuration. Run "
	                         "apply to make the machine match it.")
	              .arg(device);
	accept();
}

void ncfg_device_dialog::submit()
{
	const QString refusal = ncfg_device_name_refusal(name->text());
	if (!refusal.isEmpty()) {
		note->setText(refusal);
		return;
	}
	const QString chosen = kind->currentData().toString();
	/* **The fields a kind cannot do without.** netcfgd would refuse these too,
	 * and saying it here puts the sentence beside the field it is about --
	 * which is the difference between "this dialog is wrong" and "this line is
	 * wrong". */
	const struct {
		const char *kind;
		QString     value;
		const char *said;
	} required[] = {
		{ "vlan", parent_link->text().trimmed(), "a vlan needs a parent link" },
		{ "macvlan", parent_link->text().trimmed(), "a macvlan needs a parent link" },
		{ "veth", peer->text().trimmed(), "a veth pair needs the other end's name" },
		{ "radio", phy->text().trimmed(), "a radio needs its phy" },
		{ "mesh_point", parent_link->text().trimmed(), "a mesh point needs the radio it is on" },
	};
	for (const auto &one : required) {
		if (chosen == QLatin1String(one.kind) && one.value.isEmpty()) {
			note->setText(QString::fromLatin1(one.said));
			return;
		}
	}
	if (chosen == QLatin1String("vrf") && vrf_table->value() == 0) {
		note->setText(QStringLiteral("a vrf needs the routing table it owns"));
		return;
	}
	if (chosen == QLatin1String("xfrm") && xfrm_if_id->value() == 0) {
		note->setText(QStringLiteral("an xfrm device needs the non-zero id its IPsec "
		              "connection's if_id_in and if_id_out carry"));
		return;
	}
	if (qdisc_kind->currentData().toString().isEmpty()
	    && (bandwidth->value() > 0 || ingress_bandwidth->value() > 0)) {
		note->setText(QStringLiteral("a shaped rate needs a scheduler to shape with: "
		              "pick one under `queueing`"));
		return;
	}
	/* An htb tree's rows, each cell the word or rate it must be (10.1008):
	 * a cell is text written into the block, and one that could close it is
	 * refused here; the tree's own rules are the compiler's. */
	{
		static const QRegularExpression word(QStringLiteral("^[A-Za-z0-9_-]{1,32}$"));
		const bool htb = qdisc_kind->currentData().toString() == QLatin1String("htb");
		const auto cell = [this](int row, int column) {
			const QTableWidgetItem *item = qdisc_classes->item(row, column);
			return item ? item->text().trimmed() : QString();
		};

		if (!htb && (qdisc_classes->rowCount() > 0 || !qdisc_default->text().trimmed().isEmpty())) {
			note->setText(QStringLiteral("classes and a default class are an htb tree's: pick "
			              "htb under `queueing`, or remove them"));
			return;
		}
		if (htb && (bandwidth->value() == 0 || qdisc_classes->rowCount() == 0 ||
		        !word.match(qdisc_default->text().trimmed()).hasMatch())) {
			note->setText(QStringLiteral("an htb tree needs the link's bandwidth out, at least "
			              "one class, and the default class traffic nothing chose goes to"));
			return;
		}
		for (int row = 0; htb && row < qdisc_classes->rowCount(); row++) {
			const QString priority = cell(row, 3);
			const QString queue = cell(row, 5);
			bool          number = priority.isEmpty();
			const int     value = priority.toInt(&number);

			if (!word.match(cell(row, 0)).hasMatch() || rate_bits_of(cell(row, 1)) <= 0 ||
			    (!cell(row, 2).isEmpty() && rate_bits_of(cell(row, 2)) <= 0) ||
			    (!priority.isEmpty() && (!number || value < 0 || value > 7)) ||
			    (!cell(row, 4).isEmpty() && !word.match(cell(row, 4)).hasMatch()) ||
			    (!queue.isEmpty() && queue != QLatin1String("fq_codel") &&
			        queue != QLatin1String("fq") && queue != QLatin1String("pfifo_fast"))) {
				note->setText(QStringLiteral("class %1 needs a name, a rate such as 5mbit, and "
				              "where written a ceiling, a priority 0 to 7, a parent class and "
				              "a queue of fq_codel, fq or pfifo_fast").arg(row + 1));
				return;
			}
		}
	}
	/* The compiler's own rule, said beside the field: ingress shaping puts
	 * `cake` on an `ifb` device, so the scheduler has to be `cake`. */
	if (ingress_bandwidth->value() > 0
	    && qdisc_kind->currentData().toString() != QLatin1String("cake")) {
		note->setText(QStringLiteral("only `cake` can shape arriving traffic: netcfgd puts "
		              "it on the `ifb` device it makes for this link"));
		return;
	}
	if (chosen == QLatin1String("pppoe")) {
		if (parent_link->text().trimmed().isEmpty()) {
			note->setText(QStringLiteral("a pppoe session needs the ethernet link it "
			              "runs over"));
			return;
		}
		if (username->text().trimmed().isEmpty()) {
			note->setText(QStringLiteral("a pppoe session needs the username the "
			              "provider gave you"));
			return;
		}
		if (password->text().trimmed().isEmpty()) {
			note->setText(QStringLiteral("a pppoe session needs the password the "
			              "provider gave you"));
			return;
		}
	}
	if (chosen == QLatin1String("openvpn")) {
		/* The model requires an absolute path: netcfgd hands it to OpenVPN as
		 * given, and a relative one would be resolved against whatever
		 * directory the daemon happens to be in. */
		if (!config->text().trimmed().startsWith(QLatin1Char('/'))) {
			note->setText(QStringLiteral("an openvpn tunnel needs the absolute path to "
			              "the .ovpn file OpenVPN reads"));
			return;
		}
	}
	if (chosen == QLatin1String("openconnect")) {
		if (server->text().trimmed().isEmpty()) {
			note->setText(tr("a workplace's VPN needs the server the workplace gave you"));
			return;
		}
		if (username->text().trimmed().isEmpty() != password->text().trimmed().isEmpty() ||
		    (username->text().trimmed().isEmpty() && client_cert->text().trimmed().isEmpty())) {
			note->setText(tr("a workplace's VPN needs a login: a username and its password, or your "
			                 "certificate"));
			return;
		}
	}
	if (chosen == QLatin1String("wireguard")) {
		if (private_key->text().trimmed().isEmpty()) {
			note->setText(QStringLiteral("a wireguard tunnel needs its private key: the "
			              "one `wg genkey` printed, or @secret:NAME for one stored already"));
			return;
		}
		if (typed_credential(private_key) && !wireguard_key(private_key->text())) {
			note->setText(QStringLiteral("that is not a wireguard private key: one is 44 "
			              "characters of base64, as `wg genkey` prints it"));
			return;
		}
		for (int row = 0; row < peers->rowCount(); row++) {
			if (peer_cell(row, 0).isEmpty() || peer_cell(row, 1).isEmpty()) {
				note->setText(QStringLiteral("every peer needs a name and a public key"));
				return;
			}
		}
	}

	const QLineEdit *values[] = { mac, portal_check, sim, apn, sim_pin, phy,
		peer, local, remote, tunnel_rule, private_key, username, password, service, ac, config, owner,
		group, report_writer, xfrm_connection, xfrm_child, server, server_pin, ca_cert, client_cert,
		key_file };
	for (const QString &text : { parent_link->text(), master->text(), regdom->text(),
	         members->chosen().join(QLatin1Char(' ')) }) {
		if (!safe_value(text)) {
			note->setText(QStringLiteral("a value cannot carry a quote, a backslash "
			              "or a newline"));
			return;
		}
	}
	for (const QLineEdit *value : values) {
		/* A typed credential never reaches the block, so what it may carry is
		 * the store's business rather than the language's. */
		if ((value == password || value == private_key) && typed_credential(value)) {
			continue;
		}
		if (!safe_value(value->text())) {
			note->setText(QStringLiteral("a value cannot carry a quote, a backslash "
			              "or a newline"));
			return;
		}
	}
	/* A cell is written inside a quoted string, so it is checked here rather
	 * than left to the compiler: one carrying a quote would end the string. */
	for (int row = 0; row < vlans->rowCount(); row++) {
		const QString vids =
		    vlans->item(row, 0) ? vlans->item(row, 0)->text().trimmed() : QString();
		if (!is_vlan_run(vids)) {
			note->setText(QStringLiteral("\"%1\" is not a vlan: an id such as 10, or a "
			              "range such as 20-30").arg(vids));
			return;
		}
		if (vids.contains(QLatin1Char('-')) && vlans->item(row, 1)
		    && vlans->item(row, 1)->checkState() == Qt::Checked) {
			note->setText(QStringLiteral("a range cannot be the pvid: untagged traffic "
			              "joins one vlan"));
			return;
		}
	}
	if (!master->text().trimmed().isEmpty() && !existing.master_by_members) {
		const QString refused = ncfg_device_name_refusal(master->text().trimmed());
		if (!refused.isEmpty()) {
			note->setText(refused);
			return;
		}
	}
	if (unknown) {
		note->setText(QStringLiteral(
		    "netcfgd could not say how this device is configured, so saving would "
		    "overwrite something unknown. Check the daemon is running."));
		return;
	}
	if (!existing.unmodelled.isEmpty()) {
		note->setText(QStringLiteral(
		    "this device's configuration carries %1, which this dialog has no field "
		    "for -- saving would delete it.")
		        .arg(existing.unmodelled));
		return;
	}
	if (!regdom->text().trimmed().isEmpty() && regdom->text().trimmed().size() != 2) {
		/* The compiler says the same thing; saying it here costs one round
		 * trip less and puts the sentence beside the field it is about. */
		note->setText(QStringLiteral("a regulatory domain is a two-letter country code, "
		              "such as SE or US"));
		return;
	}

	QString error;
	const QString written = name->text().trimmed();
	/* The credential first, so the block never names a secret that is not
	 * there -- the access point dialog's order (10.782). Only the field the
	 * chosen kind writes: a password typed under one kind and left behind when
	 * the kind changed is not stored for nothing. */
	struct {
		QLineEdit  *field;
		const char *kind;
		const char *prefix;
	} const credentials[] = {
		{ private_key, "wireguard", "wg" },
		{ password, "pppoe", "ppp" },
		{ password, "openvpn", "vpn" },
		{ password, "openconnect", "vpn" },
	};
	for (const auto &one : credentials) {
		if (chosen != QLatin1String(one.kind) || !typed_credential(one.field)) {
			continue;
		}
		const QString stored = stored_name(QString::fromLatin1(one.prefix), written);
		const QString value = one.field->text().trimmed();
		/* Without `replace` first, and asked when something is there: 0042's
		 * rule, since a WireGuard key nobody else has a copy of cannot be got
		 * back, and the add-network dialog's way of putting the question. */
		if (!connection->secret_put(stored, value, false, &error)) {
			/* Only the refusal that is a question: anything else -- a tier, a
			 * store that cannot be written -- is the answer. */
			if (!error.contains(QStringLiteral("already exists"))) {
				note->setText(error);
				return;
			}
			const QMessageBox::StandardButton answer = ncfg_box(QMessageBox::Question, this,
			    QStringLiteral("Replace \"%1\"?").arg(stored),
			    QStringLiteral("%1\n\nReplace what is stored under \"%2\"? What is there "
			                   "now cannot be got back.").arg(error, stored),
			    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
			if (answer != QMessageBox::Yes ||
			    !connection->secret_put(stored, value, true, &error)) {
				note->setText(error);
				return;
			}
		}
		one.field->setText(QStringLiteral("@secret:") + stored);
	}
	if (!connection->config_put(QStringLiteral("device-%1").arg(written), block_text(), true,
	        &error)) {
		note->setText(error);
		return;
	}
	/* Its server gives it its address, and only an `interface` block takes one: without it
	 * the VPN is up and carries nothing. One somebody wrote is theirs. */
	ncfg_interface_config interface;
	QString               unread;
	if (chosen == QLatin1String("openconnect") &&
	    connection->interface_config(written, &interface, &unread) && !interface.present &&
	    !connection->config_put(QStringLiteral("interface-%1").arg(written),
	        QStringLiteral("interface %1 {\n\tconfig = \"reported\"\n}\n").arg(written), false, &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("wrote device-%1: netcfgd re-read its configuration. "
	              "netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	          .arg(written);
	accept();
}
