/*
 * firewall_dialog.cpp -- the editor and block writer described in
 * firewall_dialog.h.
 */
#include "firewall_dialog.h"
#include "choice_edit.h"
#include "in_window.h"
#include "word_checks.h"

#include <qtkit/qtkit_fit.h>
#include <qtkit/qtkit_wrapping_check.h>

#include <QCheckBox>
#include <QComboBox>
#include <QSpinBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QFile>
#include <QLabel>
#include <QTimeEdit>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

const char *const ncfg_firewall_drop_in = "firewall";

namespace {

const char *const chain_names[] = { "input", "forward", "output", "prerouting",
	"postrouting" };

/* 0294's vocabulary, the whole of it. */
const char *const action_words[] = { "accept", "drop", "reject", "continue", "jump", "goto",
	"return" };
const char *const protocol_words[] = { "any", "tcp", "udp", "sctp", "dccp", "udplite",
	"icmp", "icmpv6", "igmp", "gre", "esp", "ah", "ipip", "sit", "ospf", "pim", "vrrp", "l2tp" };

QString quoted(const QString &text)
{
	return QStringLiteral("\"%1\"").arg(text);
}

QString quoted_list(const QStringList &items)
{
	QStringList each;
	for (const QString &item : items) {
		each << quoted(item);
	}
	return QStringLiteral("[%1]").arg(each.join(QStringLiteral(", ")));
}

/* Commas or spaces between members, whichever was typed. */
QStringList split_list(const QString &text)
{
	return text.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
}

bool safe_value(const QString &text)
{
	return !text.contains(QLatin1Char('"')) && !text.contains(QLatin1Char('\\')) &&
	       !text.contains(QLatin1Char('\n'));
}

void write_rule(QStringList &body, const ncfg_firewall_rule_row &rule)
{
	body << QStringLiteral("\t\t%1 %2 {").arg(rule.action, quoted(rule.name));
	/* Where a jump or goto goes (10.1011). */
	if (!rule.jump.isEmpty()) {
		body << QStringLiteral("\t\t\tchain = %1").arg(quoted(rule.jump));
	}
	/* `any` is the default and the renderer leaves it out too. */
	if (!rule.protocol.isEmpty() && rule.protocol != QLatin1String("any")) {
		bool number = false;
		(void)rule.protocol.toInt(&number);
		/* A number is written as one (10.1004). */
		body << QStringLiteral("\t\t\tprotocol = %1")
		            .arg(number ? rule.protocol : quoted(rule.protocol));
	}
	if (!rule.ports.isEmpty() || !rule.port_ranges.isEmpty()) {
		QStringList numbers;
		for (int port : rule.ports) {
			numbers << QString::number(port);
		}
		/* A range is a string in the language (0331). */
		for (const QString &range : rule.port_ranges) {
			numbers << quoted(range);
		}
		body << QStringLiteral("\t\t\tport = [%1]").arg(numbers.join(QStringLiteral(", ")));
	}
	if (!rule.from.isEmpty()) {
		body << QStringLiteral("\t\t\tfrom = %1").arg(quoted_list(rule.from));
	}
	if (!rule.to.isEmpty()) {
		body << QStringLiteral("\t\t\tto = %1").arg(quoted_list(rule.to));
	}
	if (!rule.interface.isEmpty()) {
		body << QStringLiteral("\t\t\tinterface = %1").arg(quoted(rule.interface));
	}
	if (!rule.out_interface.isEmpty()) {
		body << QStringLiteral("\t\t\tout_interface = %1").arg(quoted(rule.out_interface));
	}
	if (!rule.states.isEmpty()) {
		body << QStringLiteral("\t\t\tstate = %1").arg(quoted_list(rule.states));
	}
	if (!rule.stations.isEmpty()) {
		body << QStringLiteral("\t\t\tmac = %1").arg(quoted_list(rule.stations));
	}
	if (!rule.hours.isEmpty()) {
		body << QStringLiteral("\t\t\thours = %1").arg(quoted(rule.hours));
	}
	if (!rule.days.isEmpty()) {
		body << QStringLiteral("\t\t\tdays = %1").arg(quoted_list(rule.days));
	}
	if (rule.translated) {
		body << QStringLiteral("\t\t\ttranslated = true");
	}
	if (!rule.over.isEmpty()) {
		body << QStringLiteral("\t\t\tover = %1").arg(quoted(rule.over));
		if (rule.over_by_destination) {
			body << QStringLiteral("\t\t\tover_by = \"destination\"");
		}
	}
	if (!rule.limit.isEmpty()) {
		body << QStringLiteral("\t\t\tlimit = %1").arg(quoted(rule.limit));
	}
	/* Marks and DSCP (0346). */
	const struct {
		const char    *key;
		const QString *value;
	} marks[] = {
		{ "mark", &rule.mark }, { "ct_mark", &rule.ct_mark }, { "set_mark", &rule.set_mark },
		{ "set_ct_mark", &rule.set_ct_mark }, { "set_class", &rule.set_class },
	};
	for (const auto &one : marks) {
		if (!one.value->isEmpty()) {
			body << QStringLiteral("\t\t\t%1 = %2").arg(QString::fromLatin1(one.key),
			    quoted(*one.value));
		}
	}
	if (rule.dscp >= 0) {
		body << QStringLiteral("\t\t\tdscp = %1").arg(rule.dscp);
	}
	if (rule.set_dscp >= 0) {
		body << QStringLiteral("\t\t\tset_dscp = %1").arg(rule.set_dscp);
	}
	if (rule.restore_mark) {
		body << QStringLiteral("\t\t\trestore_mark = true");
	}
	if (rule.save_mark) {
		body << QStringLiteral("\t\t\tsave_mark = true");
	}
	if (rule.spoofed) {
		body << QStringLiteral("\t\t\tspoofed = true");
	}
	if (!rule.to_type.isEmpty()) {
		body << QStringLiteral("\t\t\tto_type = %1").arg(quoted(rule.to_type));
	}
	if (rule.notrack) {
		body << QStringLiteral("\t\t\tnotrack = true");
	}
	if (!rule.user.isEmpty()) {
		body << QStringLiteral("\t\t\tuser = %1").arg(quoted(rule.user));
	}
	if (!rule.group.isEmpty()) {
		body << QStringLiteral("\t\t\tgroup = %1").arg(quoted(rule.group));
	}
	if (!rule.not_users.isEmpty()) {
		body << QStringLiteral("\t\t\tnot_user = %1").arg(quoted_list(rule.not_users));
	}
	if (!rule.not_groups.isEmpty()) {
		body << QStringLiteral("\t\t\tnot_group = %1").arg(quoted_list(rule.not_groups));
	}
	if (rule.connections_over > 0) {
		body << QStringLiteral("\t\t\tconnections_over = %1").arg(rule.connections_over);
	}
	if (!rule.limit_over.isEmpty()) {
		body << QStringLiteral("\t\t\tlimit_over = %1").arg(quoted(rule.limit_over));
	}
	if (rule.log) {
		body << QStringLiteral("\t\t\tlog = true");
	}
	if (rule.reset) {
		body << QStringLiteral("\t\t\treset = true");
	}
	if (!rule.reject_with.isEmpty()) {
		body << QStringLiteral("\t\t\treject_with = %1").arg(quoted(rule.reject_with));
	}
	if (!rule.icmp_types.isEmpty()) {
		QStringList numbers;
		for (int type : rule.icmp_types) {
			numbers << QString::number(type);
		}
		body << QStringLiteral("\t\t\ticmp_type = [%1]").arg(numbers.join(QStringLiteral(", ")));
	}
	/* What the packet must not be (0345). */
	const struct {
		const char        *key;
		const QStringList *list;
	} nots[] = {
		{ "not_from", &rule.not_from },
		{ "not_to", &rule.not_to },
		{ "not_interface", &rule.not_interfaces },
		{ "not_out_interface", &rule.not_out_interfaces },
		{ "not_mac", &rule.not_mac },
		{ "not_protocol", &rule.not_protocols },
		{ "tcp_flags", &rule.tcp_flags },
		{ "not_tcp_flags", &rule.not_tcp_flags },
	};
	for (const auto &one : nots) {
		if (!one.list->isEmpty()) {
			body << QStringLiteral("\t\t\t%1 = %2")
			            .arg(QString::fromLatin1(one.key), quoted_list(*one.list));
		}
	}
	const struct {
		const char        *key;
		const QStringList *list;
	} port_lists[] = {
		{ "not_port", &rule.not_ports },
		{ "source_port", &rule.source_ports },
		{ "not_source_port", &rule.not_source_ports },
	};
	for (const auto &one : port_lists) {
		if (one.list->isEmpty()) {
			continue;
		}
		QStringList each;
		for (const QString &port : *one.list) {
			each << (port.contains(QLatin1Char('-')) ? quoted(port) : port);
		}
		body << QStringLiteral("\t\t\t%1 = [%2]")
		            .arg(QString::fromLatin1(one.key), each.join(QStringLiteral(", ")));
	}
	if (!rule.not_icmp_types.isEmpty()) {
		QStringList numbers;
		for (int type : rule.not_icmp_types) {
			numbers << QString::number(type);
		}
		body << QStringLiteral("\t\t\tnot_icmp_type = [%1]")
		            .arg(numbers.join(QStringLiteral(", ")));
	}
	body << QStringLiteral("\t\t}");
}

} // namespace

ncfg_firewall_chain_row *ncfg_firewall_chain(ncfg_firewall_settings *settings,
    const QString &name)
{
	if (name == QLatin1String("input")) {
		return &settings->input;
	}
	if (name == QLatin1String("forward")) {
		return &settings->forward;
	}
	if (name == QLatin1String("output")) {
		return &settings->output;
	}
	/* 0346: asking for one is about to put something in it. */
	if (name == QLatin1String("prerouting")) {
		settings->has_prerouting = true;
		return &settings->prerouting;
	}
	if (name == QLatin1String("postrouting")) {
		settings->has_postrouting = true;
		return &settings->postrouting;
	}
	/* A chain of the firewall's own (10.1011). Not made here: a pointer
	 * into the list would not survive the next one being added. */
	for (auto &own : settings->own_chains) {
		if (own.name == name) {
			return &own.chain;
		}
	}
	return nullptr;
}

QString ncfg_firewall_block(const ncfg_firewall_settings &settings)
{
	QStringList body;
	const ncfg_firewall_chain_row *chains[] = { &settings.input, &settings.forward,
		&settings.output, &settings.prerouting, &settings.postrouting };
	/* The mangle chains where the document has them or something is in them
	 * (0346): an absent one is not one accepting everything. */
	const bool written[] = { true, true, true,
		settings.has_prerouting || !settings.prerouting.rules.isEmpty() ||
		    settings.prerouting.policy == QLatin1String("drop"),
		settings.has_postrouting || !settings.postrouting.rules.isEmpty() ||
		    settings.postrouting.policy == QLatin1String("drop") };

	body << QStringLiteral("firewall {");
	if (!settings.presets.isEmpty()) {
		body << QStringLiteral("\tpresets = %1").arg(quoted_list(settings.presets));
	}
	/* Not what a `translation` replaces (10.1066), which is written there: said
	 * here as well, it would stay out of force after that one is deleted. */
	QStringList replaces;
	for (const QString &entry : settings.replaces) {
		if (!entry.startsWith(QLatin1String("iptables:nat/")) &&
		    !entry.startsWith(QLatin1String("iptables:mangle/"))) {
			replaces << entry;
		}
	}
	if (!replaces.isEmpty()) {
		body << QStringLiteral("\treplaces = %1").arg(quoted_list(replaces));
	}
	for (int c = 0; c < 5; c++) {
		if (!written[c]) {
			continue;
		}
		/* **The policy is always written**: the compiler refuses a chain
		 * without one, and a block with no policy for a chain nobody set
		 * up would be refused rather than mean "accept". */
		const QString policy =
		    chains[c]->policy.isEmpty() ? QStringLiteral("accept") : chains[c]->policy;
		body << QStringLiteral("\t%1 {").arg(QString::fromLatin1(chain_names[c]));
		body << QStringLiteral("\t\tpolicy = %1").arg(quoted(policy));
		/* The slots first, as the compiler writes them (0340). The timeout
		 * in seconds, which the language reads as written. */
		for (const ncfg_firewall_slot_row &slot : chains[c]->slot_list) {
			QString line = QStringLiteral("\t\tslot %1 { action = %2; match = %3")
			                   .arg(quoted(slot.name), quoted(slot.action), quoted(slot.match));

			if (slot.timeout > 0) {
				line += QStringLiteral("; timeout = %1")
				            .arg(quoted(QStringLiteral("%1s").arg(slot.timeout)));
			}
			body << line + QStringLiteral(" }");
		}
		for (const ncfg_firewall_rule_row &rule : chains[c]->rules) {
			/* A preset's rule is the preset's to write (0341). */
			if (rule.name.contains(QLatin1Char('/'))) {
				continue;
			}
			write_rule(body, rule);
		}
		body << QStringLiteral("\t}");
	}
	/* The firewall's own chains (10.1011): a name and rules, no policy. */
	for (const auto &own : settings.own_chains) {
		body << QStringLiteral("\tchain %1 {").arg(quoted(own.name));
		for (const ncfg_firewall_rule_row &rule : own.chain.rules) {
			write_rule(body, rule);
		}
		body << QStringLiteral("\t}");
	}
	body << QStringLiteral("}");
	return body.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

bool ncfg_firewall_write(ncfg_connection *connection, const ncfg_firewall_settings &settings,
    QString *error)
{
	return connection->config_put(QString::fromLatin1(ncfg_firewall_drop_in),
	    ncfg_firewall_block(settings), true, error);
}

ncfg_firewall_rule_dialog::ncfg_firewall_rule_dialog(ncfg_connection *connection,
    const ncfg_firewall_settings &settings, const QString &chain_name, int index,
    QWidget *parent)
    : QDialog(parent), connection(connection), settings(settings),
      original_chain(chain_name), index(index)
{
	setWindowTitle(index < 0 ? QStringLiteral("New firewall rule")
	                         : QStringLiteral("Firewall rule"));
	auto *layout = new QVBoxLayout(this);
	auto *form = new QFormLayout();

	chain = new qtkit_combo_box(this);
	chain->setObjectName(QStringLiteral("firewall_chain"));
	chain->addItem(QStringLiteral("input -- traffic to this machine"),
	    QStringLiteral("input"));
	chain->addItem(QStringLiteral("forward -- traffic through it"), QStringLiteral("forward"));
	chain->addItem(QStringLiteral("output -- traffic from it"), QStringLiteral("output"));
	/* 0346 */
	chain->addItem(QStringLiteral("prerouting -- before routing, to mark"),
	    QStringLiteral("prerouting"));
	chain->addItem(QStringLiteral("postrouting -- after routing, on the way out"),
	    QStringLiteral("postrouting"));
	/* The firewall's own chains (10.1011), and a new one by name. */
	for (const auto &own : settings.own_chains) {
		chain->addItem(QStringLiteral("chain %1 -- the firewall's own").arg(own.name), own.name);
	}
	form->addRow(QStringLiteral("chain"), chain);
	new_chain = new QLineEdit(this);
	new_chain->setObjectName(QStringLiteral("firewall_new_chain"));
	new_chain->setPlaceholderText(QStringLiteral("guard -- or a new chain of the firewall's own"));
	form->addRow(QString(), new_chain);

	name = new QLineEdit(this);
	name->setObjectName(QStringLiteral("firewall_name"));
	name->setPlaceholderText(QStringLiteral("ssh -- what a refusal names it by"));
	form->addRow(QStringLiteral("name"), name);

	action = new qtkit_combo_box(this);
	action->setObjectName(QStringLiteral("firewall_action"));
	for (const char *word : action_words) {
		action->addItem(QString::fromLatin1(word), QString::fromLatin1(word));
	}
	action->setToolTip(QStringLiteral(
	    "reject answers the sender that the packet was refused; drop says nothing; continue "
	    "sets what the rule sets and lets the packet go on; jump sends it through a chain "
	    "of the firewall's own and back, goto through one and not back; return goes back "
	    "from one, past its remaining rules."));
	form->addRow(QStringLiteral("action"), action);
	/* One of the firewall's own chains, chosen: the compiler refuses a jump to
	 * a chain it does not have, so typing one only invited a misspelling. */
	jump = new qtkit_combo_box(this);
	jump->setObjectName(QStringLiteral("firewall_jump"));
	jump->addItem(QString());
	for (const auto &own : settings.own_chains) {
		jump->addItem(own.name);
	}
	jump->setToolTip(QStringLiteral(
	    "The firewall's own chain a jump or goto goes to. A chain is made by putting a "
	    "rule in it, under chain."));
	form->addRow(QStringLiteral("to chain"), jump);

	/* Typed, so any IP protocol may be by number (10.1004), and typed is
	 * typed: qtkit_choice_edit, a blank first. Each word is its own data,
	 * which a rule read is found again by; a new rule's is "any". */
	QStringList words;
	for (const char *word : protocol_words) {
		words << QString::fromLatin1(word);
	}
	protocol = new qtkit_choice_edit(words, this);
	protocol->setObjectName(QStringLiteral("firewall_protocol"));
	for (int at = 0; at < protocol->count(); at++) {
		protocol->setItemData(at, protocol->itemText(at));
	}
	protocol->setCurrentIndex(protocol->findData(QStringLiteral("any")));
	form->addRow(QStringLiteral("protocol"), protocol);

	ports = new QLineEdit(this);
	ports->setObjectName(QStringLiteral("firewall_ports"));
	ports->setPlaceholderText(QStringLiteral("22, 80, 6000-6010 -- blank for every port"));
	form->addRow(QStringLiteral("destination ports"), ports);

	from = new QLineEdit(this);
	from->setObjectName(QStringLiteral("firewall_from"));
	from->setPlaceholderText(QStringLiteral("10.0.0.0/8, fd00::/8 -- blank for anywhere"));
	form->addRow(QStringLiteral("from"), from);

	to = new QLineEdit(this);
	to->setObjectName(QStringLiteral("firewall_to"));
	to->setPlaceholderText(QStringLiteral("blank for any destination"));
	form->addRow(QStringLiteral("to"), to);

	/* The machine's links to choose from, and a pattern may still be typed
	 * (choice_edit.h). An error reading them leaves the list empty. */
	const QStringList link_names = connection ? connection->link_names() : QStringList();
	interface = new qtkit_choice_edit(link_names, this);
	interface->setObjectName(QStringLiteral("firewall_interface"));
	interface->setPlaceholderText(QStringLiteral("blank for any"));
	interface->setToolTip(QStringLiteral(
	    "The interface a packet arrives on; in the output chain, the one it leaves by."));
	form->addRow(QStringLiteral("interface"), interface);

	/* 0302: forward chain only, where `interface` is where a packet arrived. */
	out_interface = new qtkit_choice_edit(link_names, this);
	out_interface->setObjectName(QStringLiteral("firewall_out_interface"));
	out_interface->setPlaceholderText(QStringLiteral("blank for any"));
	out_interface->setToolTip(QStringLiteral(
	    "The interface a forwarded packet leaves by: a guest network kept off the LAN "
	    "is this set to the LAN."));
	form->addRow(QStringLiteral("leaving by"), out_interface);

	auto *states = new QWidget(this);
	auto *states_row = new QHBoxLayout(states);
	states_row->setContentsMargins(0, 0, 0, 0);
	state_new = new qtkit_wrapping_check(QStringLiteral("new"), states);
	state_established = new qtkit_wrapping_check(QStringLiteral("established"), states);
	state_related = new qtkit_wrapping_check(QStringLiteral("related"), states);
	state_invalid = new qtkit_wrapping_check(QStringLiteral("invalid"), states);
	state_new->setObjectName(QStringLiteral("firewall_state_new"));
	state_established->setObjectName(QStringLiteral("firewall_state_established"));
	state_related->setObjectName(QStringLiteral("firewall_state_related"));
	state_invalid->setObjectName(QStringLiteral("firewall_state_invalid"));
	for (QCheckBox *box : { state_new, state_established, state_related, state_invalid }) {
		states_row->addWidget(box);
	}
	states_row->addStretch();
	states->setToolTip(QStringLiteral(
	    "None ticked matches every state. established and related together are the "
	    "replies to what this machine sent, which a chain that drops needs."));
	form->addRow(QStringLiteral("connection state"), states);

	stations = new QLineEdit(this);
	stations->setObjectName(QStringLiteral("firewall_stations"));
	stations->setPlaceholderText(
	    QStringLiteral("aa:bb:cc:dd:ee:ff, aa:bb:cc:*, @host_list:kids -- blank for any"));
	stations->setToolTip(QStringLiteral("The sending station's hardware address."));
	form->addRow(QStringLiteral("from stations"), stations);

	/* 10.663: in the machine's local time; netcfgd turns it into the UTC the
	 * kernel's clock reads, and follows a summer-time change. */
	/* Two times rather than text: the box says whether the rule has hours at
	 * all, and each end is a clock that cannot hold anything but a time. */
	hours = new qtkit_wrapping_check(QStringLiteral("only from"), this);
	hours->setObjectName(QStringLiteral("firewall_hours"));
	hours_from = new QTimeEdit(QTime(22, 0), this);
	hours_from->setObjectName(QStringLiteral("firewall_hours_from"));
	hours_from->setDisplayFormat(QStringLiteral("HH:mm"));
	hours_to = new QTimeEdit(QTime(7, 0), this);
	hours_to->setObjectName(QStringLiteral("firewall_hours_to"));
	hours_to->setDisplayFormat(QStringLiteral("HH:mm"));
	hours_from->setEnabled(false);
	hours_to->setEnabled(false);
	connect(hours, &QCheckBox::toggled, hours_from, &QWidget::setEnabled);
	connect(hours, &QCheckBox::toggled, hours_to, &QWidget::setEnabled);
	for (QWidget *one : std::initializer_list<QWidget *>{ hours, hours_from, hours_to }) {
		one->setToolTip(QStringLiteral(
		    "When the rule applies, in this machine's local time; unticked, all day. One "
		    "that ends before it starts runs past midnight."));
	}
	auto *hours_row = new QHBoxLayout();
	hours_row->addWidget(hours);
	hours_row->addWidget(hours_from);
	hours_row->addWidget(new QLabel(QStringLiteral("to"), this));
	hours_row->addWidget(hours_to);
	hours_row->addStretch(1);
	form->addRow(QStringLiteral("hours"), hours_row);
	/* A closed set, ticked rather than typed (word_checks.h). */
	days = new ncfg_word_checks({ QStringLiteral("mon"), QStringLiteral("tue"),
	                                QStringLiteral("wed"), QStringLiteral("thu"),
	                                QStringLiteral("fri"), QStringLiteral("sat"),
	                                QStringLiteral("sun") },
	    QStringLiteral("firewall_days"), this);
	days->setToolTip(QStringLiteral(
	    "The days the hours apply on, none ticked for every day. A window past midnight "
	    "runs into the next day."));
	form->addRow(QStringLiteral("days"), days);
	/* 10.670: a connection whose destination a port forward or UPnP mapping
	 * rewrote, which is how a forward chain lets mapped traffic through. */
	translated = new qtkit_wrapping_check(QStringLiteral("only connections a port forward translated"), this);
	translated->setObjectName(QStringLiteral("firewall_translated"));
	translated->setToolTip(QStringLiteral(
	    "Matches a connection whose destination was rewritten by a port forward or a UPnP "
	    "mapping -- what lets mapped traffic through a forward chain that drops."));
	form->addRow(QString(), translated);
	/* 10.885: counted per source address, on a drop or a reject; the compiler
	 * refuses it elsewhere and says why. */
	/* 0333: by number here, which is what the document keeps; the language
	 * takes names too, and the compiler names the protocol a type needs. */
	icmp_types = new QLineEdit(this);
	icmp_types->setObjectName(QStringLiteral("firewall_icmp_types"));
	icmp_types->setPlaceholderText(QStringLiteral("8 -- echo-request; blank for every type"));
	icmp_types->setToolTip(QStringLiteral(
	    "ICMP message types by number, for an icmp or icmpv6 rule: 8 is a ping over "
	    "IPv4, 128 over IPv6, and 133 to 136 are IPv6 neighbour discovery."));
	form->addRow(QStringLiteral("ICMP types"), icmp_types);
	over = new QLineEdit(this);
	over->setObjectName(QStringLiteral("firewall_over"));
	over->setPlaceholderText(QStringLiteral("8/15m -- blank to match every packet"));
	over->setToolTip(QStringLiteral(
	    "Match a source address's packets only past this rate, counted per address: "
	    "a drop with 8/15m lets each address make eight connections a quarter of an hour. "
	    "A rate such as 5mbit counts bytes a second instead: a drop holds each address "
	    "to it."));
	form->addRow(QStringLiteral("only over"), over);
	/* 10.1009: a rate in bytes, `5mbit`, may be counted per destination --
	 * what each client receives. */
	over_by_destination = new qtkit_wrapping_check(QStringLiteral("count per destination, as 5mbit: "
	                                                              "what each address receives"), this);
	over_by_destination->setObjectName(QStringLiteral("firewall_over_by_destination"));
	form->addRow(QString(), over_by_destination);
	/* 10.1000: a rate for the whole rule, every source together. */
	limit = new QLineEdit(this);
	limit->setObjectName(QStringLiteral("firewall_limit"));
	limit->setPlaceholderText(QStringLiteral("10/1s -- blank to match every packet"));
	limit->setToolTip(QStringLiteral(
	    "Match only while the rule, every source together, is within this rate: an accept "
	    "of 10/1s lets ten a second through and the chain decides the rest."));
	form->addRow(QStringLiteral("only within"), limit);
	limit_over = new QLineEdit(this);
	limit_over->setObjectName(QStringLiteral("firewall_limit_over"));
	limit_over->setPlaceholderText(QStringLiteral("100/1s -- blank to match every packet"));
	limit_over->setToolTip(QStringLiteral(
	    "Match only past this rate, every source together: a drop of 100/1s keeps a flood "
	    "to a hundred a second."));
	form->addRow(QStringLiteral("only past, in all"), limit_over);
	/* 10.1001: open connections per source, on a drop or a reject. */
	/* A count, 1 to 65535, and 0 shown as "any number" for none. */
	connections_over = new QSpinBox(this);
	connections_over->setObjectName(QStringLiteral("firewall_connections_over"));
	connections_over->setRange(0, 65535);
	connections_over->setSpecialValueText(QStringLiteral("any number"));
	connections_over->setToolTip(QStringLiteral(
	    "Match a source address only while it has more than this many connections open: a "
	    "reject of 4 on ssh lets each address hold four."));
	form->addRow(QStringLiteral("only past connections"), connections_over);
	/* 10.1002: who sent it, in the output chain. */
	/* The accounts and groups this machine has, offered by name; a number,
	 * or a name not here yet, is still typed. */
	const auto names_in = [](const QString &path) {
		QStringList names;
		QFile file(path);
		if (file.open(QIODevice::ReadOnly)) {
			while (!file.atEnd()) {
				const QString line = QString::fromLocal8Bit(file.readLine());
				const qsizetype colon = line.indexOf(QLatin1Char(':'));
				if (colon > 0 && !line.startsWith(QLatin1Char('#'))) {
					names << line.left(colon);
				}
			}
		}
		names.sort();
		return names;
	};
	user = new qtkit_choice_edit(names_in(QStringLiteral("/etc/passwd")), this);
	user->setObjectName(QStringLiteral("firewall_user"));
	user->setPlaceholderText(QStringLiteral("www-data or 33 -- blank for anyone"));
	user->setToolTip(QStringLiteral(
	    "Only in output: the user whose program sent the packet, by name or number."));
	form->addRow(QStringLiteral("sent by user"), user);
	group = new qtkit_choice_edit(names_in(QStringLiteral("/etc/group")), this);
	group->setObjectName(QStringLiteral("firewall_group"));
	group->setPlaceholderText(QStringLiteral("blank for any group"));
	group->setToolTip(QStringLiteral("Only in output: the sending program's group."));
	form->addRow(QStringLiteral("sent by group"), group);
	/* 0346: marks and DSCP, matched and set. */
	const struct {
		QLineEdit **edit;
		const char *object;
		const char *label;
		const char *hint;
	} marking[] = {
		{ &mark, "firewall_mark", "packet mark", "0x3/0xf" },
		{ &ct_mark, "firewall_ct_mark", "connection mark", "0x5" },
		{ &set_mark, "firewall_set_mark", "set packet mark", "0x20/0xf0" },
		{ &set_ct_mark, "firewall_set_ct_mark", "set connection mark", "0x100" },
	};
	for (const auto &one : marking) {
		*one.edit = new QLineEdit(this);
		(*one.edit)->setObjectName(QString::fromLatin1(one.object));
		(*one.edit)->setPlaceholderText(
		    QStringLiteral("%1 -- blank for none").arg(QString::fromLatin1(one.hint)));
		form->addRow(QString::fromLatin1(one.label), *one.edit);
	}
	/* 10.1008: a class of a device's htb tree, offered from the trees the
	 * devices declare, DEVICE:CLASS; still typed where one is not yet written. */
	{
		QStringList classes;
		QList<ncfg_device_row> devices;
		QString                ignored;
		if (connection && connection->devices(&devices, &ignored)) {
			for (const ncfg_device_row &device : devices) {
				ncfg_device_config config;
				if (!connection->device_config(device.name, &config, &ignored)) {
					continue;
				}
				for (const auto &one : config.qdisc_classes) {
					classes << device.name + QLatin1Char(':') + one.name;
				}
			}
		}
		set_class = new qtkit_choice_edit(classes, this);
		set_class->setObjectName(QStringLiteral("firewall_set_class"));
		set_class->setPlaceholderText(QStringLiteral("wan0:voice -- blank for none"));
		form->addRow(QStringLiteral("queue in class"), set_class);
	}
	/* A DSCP is 0 to 63, chosen from a list that names the standard classes
	 * beside their numbers, with "none" first for a rule that leaves it. */
	for (QComboBox **box : { &dscp, &set_dscp }) {
		static const struct {
			int         value;
			const char *name;
		} named[] = { { 0, "cs0, best effort" }, { 1, "le, lower effort" }, { 8, "cs1" },
			{ 10, "af11" }, { 12, "af12" }, { 14, "af13" }, { 16, "cs2" }, { 18, "af21" },
			{ 20, "af22" }, { 22, "af23" }, { 24, "cs3" }, { 26, "af31" }, { 28, "af32" },
			{ 30, "af33" }, { 32, "cs4" }, { 34, "af41" }, { 36, "af42" }, { 38, "af43" },
			{ 40, "cs5" }, { 44, "va, voice admit" }, { 46, "ef, expedited" },
			{ 48, "cs6" }, { 56, "cs7" } };
		*box = new qtkit_combo_box(this);
		(*box)->addItem(QStringLiteral("none"), -1);
		for (int value = 0; value <= 63; value++) {
			QString label = QString::number(value);
			for (const auto &one : named) {
				if (one.value == value) {
					label += QStringLiteral(" -- ") + QString::fromLatin1(one.name);
				}
			}
			(*box)->addItem(label, value);
		}
	}
	dscp->setObjectName(QStringLiteral("firewall_dscp"));
	set_dscp->setObjectName(QStringLiteral("firewall_set_dscp"));
	form->addRow(QStringLiteral("DSCP"), dscp);
	form->addRow(QStringLiteral("set DSCP"), set_dscp);
	restore_mark = new qtkit_wrapping_check(QStringLiteral("copy the connection's mark onto the packet"),
	    this);
	restore_mark->setObjectName(QStringLiteral("firewall_restore_mark"));
	form->addRow(QString(), restore_mark);
	save_mark = new qtkit_wrapping_check(QStringLiteral("copy the packet's mark onto the connection"), this);
	save_mark->setObjectName(QStringLiteral("firewall_save_mark"));
	form->addRow(QString(), save_mark);
	notrack = new qtkit_wrapping_check(QStringLiteral("skip connection tracking"), this);
	notrack->setObjectName(QStringLiteral("firewall_notrack"));
	notrack->setToolTip(QStringLiteral(
	    "Only in prerouting and output; the rule runs before that chain's other rules, "
	    "ahead of connection tracking."));
	form->addRow(QString(), notrack);
	/* 10.1013 */
	spoofed = new qtkit_wrapping_check(QStringLiteral("spoofed: a source not routed back out the "
	                                                  "interface it came in by"), this);
	spoofed->setObjectName(QStringLiteral("firewall_spoofed"));
	form->addRow(QString(), spoofed);
	to_type = new qtkit_combo_box(this);
	to_type->setObjectName(QStringLiteral("firewall_to_type"));
	to_type->addItem(tr("any kind of address"), QString());
	to_type->addItem(tr("this machine's own"), QStringLiteral("local"));
	to_type->addItem(tr("a broadcast"), QStringLiteral("broadcast"));
	to_type->addItem(tr("a multicast group"), QStringLiteral("multicast"));
	form->addRow(tr("sent to"), to_type);
	/* 0330: rated to ten a minute in the kernel; beside `over` too, the
	 * meter counted once (0338). */
	log = new qtkit_wrapping_check(QStringLiteral("write matches to the kernel log"), this);
	log->setObjectName(QStringLiteral("firewall_log"));
	log->setToolTip(QStringLiteral(
	    "Each matching packet is logged with \"netcfgd CHAIN/NAME: \" before it, at most ten "
	    "a minute for the rule, so a flood cannot fill the disk. With \"only over\", what is logged is what is over."));
	form->addRow(QString(), log);
	/* 0332: a tcp reject answers with a reset; the compiler refuses it on
	 * anything else and says why, so the box is not greyed by guesswork. */
	reset = new qtkit_wrapping_check(QStringLiteral("refuse a tcp connection with a reset"), this);
	reset->setObjectName(QStringLiteral("firewall_reset"));
	reset->setToolTip(QStringLiteral(
	    "A reject of tcp answers with a reset, as a closed port does, rather than an ICMP "
	    "port-unreachable. Only for reject with protocol tcp."));
	form->addRow(QString(), reset);
	/* 10.998: what a reject answers with, nftables' icmpx codes. */
	reject_with = new qtkit_combo_box(this);
	reject_with->setObjectName(QStringLiteral("firewall_reject_with"));
	reject_with->addItem(QStringLiteral("port unreachable"), QString());
	reject_with->addItem(QStringLiteral("host unreachable"), QStringLiteral("host-unreachable"));
	reject_with->addItem(QStringLiteral("no route"), QStringLiteral("no-route"));
	reject_with->addItem(QStringLiteral("administratively prohibited"),
	    QStringLiteral("admin-prohibited"));
	reject_with->setToolTip(QStringLiteral(
	    "The ICMP answer a reject sends. Only for reject, and not beside a tcp reset."));
	form->addRow(QStringLiteral("reject answers"), reject_with);
	/* 0345: what the packet must not be. Each a list, and a packet matching
	 * any entry of any of them is not the rule's. */
	const struct {
		QLineEdit **edit;
		const char *object;
		const char *label;
		const char *hint;
	} excluding[] = {
		{ &not_from, "firewall_not_from", "except from", "10.0.0.5, fd00::/8" },
		{ &not_to, "firewall_not_to", "except to", "127.0.0.0/8" },
		{ &not_ports, "firewall_not_ports", "except ports", "2049, 4045-4049" },
		{ &source_ports, "firewall_source_ports", "source ports", "53, 1024-65535" },
		{ &not_source_ports, "firewall_not_source_ports", "except source ports", "123" },
		{ &not_interfaces, "firewall_not_interfaces", "except on", "lo, docker*" },
		{ &not_out_interfaces, "firewall_not_out_interfaces", "except leaving by", "wg*" },
		{ &not_mac, "firewall_not_mac", "except stations", "aa:bb:cc:*" },
		{ &not_icmp_types, "firewall_not_icmp_types", "except ICMP types", "5, 13" },
		{ &not_users, "firewall_not_users", "except sent by users", "nobody" },
		{ &not_groups, "firewall_not_groups", "except sent by groups", "65534" },
	};
	for (const auto &one : excluding) {
		*one.edit = new QLineEdit(this);
		(*one.edit)->setObjectName(QString::fromLatin1(one.object));
		(*one.edit)->setPlaceholderText(
		    QStringLiteral("%1 -- blank for none").arg(QString::fromLatin1(one.hint)));
		(*one.edit)->setToolTip(QStringLiteral(
		    "A packet matching any of these is not this rule's. An interface may end in * "
		    "for every link whose name begins so."));
		form->addRow(QString::fromLatin1(one.label), *one.edit);
	}
	/* The protocols a packet must not be, ticked from the words the language
	 * knows; one written by number (10.1004) is kept as read. */
	{
		QStringList words;
		for (const char *word : protocol_words) {
			if (qstrcmp(word, "any") != 0) {
				words << QString::fromLatin1(word);
			}
		}
		not_protocols = new ncfg_word_checks(words, QStringLiteral("firewall_not_protocols"), this);
		not_protocols->setToolTip(QStringLiteral("A packet of any of these is not this rule's."));
		form->addRow(QStringLiteral("except protocols"), not_protocols);
	}
	/* The TCP flags a packet has set, and those it has clear (10.999): a
	 * closed set of eight, ticked rather than typed. */
	{
		const QStringList flags = { QStringLiteral("fin"), QStringLiteral("syn"),
			QStringLiteral("rst"), QStringLiteral("psh"), QStringLiteral("ack"),
			QStringLiteral("urg"), QStringLiteral("ecn"), QStringLiteral("cwr") };

		tcp_flags = new ncfg_word_checks(flags, QStringLiteral("firewall_tcp_flags"), this);
		form->addRow(QStringLiteral("tcp flags set"), tcp_flags);
		not_tcp_flags =
		    new ncfg_word_checks(flags, QStringLiteral("firewall_not_tcp_flags"), this);
		form->addRow(QStringLiteral("tcp flags clear"), not_tcp_flags);
	}
	/* In qtkit's form area, as the interface dialog's is (10.1121): the
	 * rule's rows took 1689 pixels at this width, so on a 900-pixel screen
	 * the last of them and Save were below the bottom edge. */
	auto *holder = new QWidget(this);
	holder->setLayout(form);
	layout->addWidget(new qtkit_form_area(holder, this), 1);

	note = new QLabel(this);
	note->setObjectName(QStringLiteral("firewall_note"));
	note->setWordWrap(true);
	note->setTextInteractionFlags(Qt::TextSelectableByMouse);
	layout->addWidget(note);

	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
	save_button = buttons->addButton(QStringLiteral("Save"), QDialogButtonBox::AcceptRole);
	save_button->setObjectName(QStringLiteral("firewall_save"));
	if (index >= 0) {
		QPushButton *remove_button = buttons->addButton(QStringLiteral("delete"),
		    QDialogButtonBox::DestructiveRole);
		remove_button->setObjectName(QStringLiteral("firewall_remove"));
		connect(remove_button, &QPushButton::clicked, this,
		    &ncfg_firewall_rule_dialog::remove);
	}
	connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(save_button, &QPushButton::clicked, this, &ncfg_firewall_rule_dialog::submit);
	layout->addWidget(buttons);
	resize(sizeHint());

	chain->setCurrentIndex(chain->findData(chain_name));
	const ncfg_firewall_chain_row *existing = ncfg_firewall_chain(&this->settings, chain_name);
	if (existing && index >= 0 && index < existing->rules.size()) {
		const ncfg_firewall_rule_row &rule = existing->rules.at(index);
		QStringList numbers;
		for (int port : rule.ports) {
			numbers << QString::number(port);
		}
		numbers << rule.port_ranges;
		name->setText(rule.name);
		action->setCurrentIndex(action->findData(rule.action));
		/* A protocol by number is typed into the box (10.1004). */
		if (protocol->findData(rule.protocol) >= 0) {
			protocol->setCurrentIndex(protocol->findData(rule.protocol));
		} else {
			protocol->setEditText(rule.protocol);
		}
		ports->setText(numbers.join(QStringLiteral(", ")));
		from->setText(rule.from.join(QStringLiteral(", ")));
		to->setText(rule.to.join(QStringLiteral(", ")));
		interface->setText(rule.interface);
		out_interface->setText(rule.out_interface);
		state_new->setChecked(rule.states.contains(QStringLiteral("new")));
		state_established->setChecked(rule.states.contains(QStringLiteral("established")));
		state_related->setChecked(rule.states.contains(QStringLiteral("related")));
		state_invalid->setChecked(rule.states.contains(QStringLiteral("invalid")));
		stations->setText(rule.stations.join(QStringLiteral(", ")));
		{
			const QStringList ends = rule.hours.split(QLatin1Char('-'));
			const QTime start = ends.size() == 2
			                        ? QTime::fromString(ends[0].trimmed(), QStringLiteral("H:mm"))
			                        : QTime();
			const QTime end = ends.size() == 2
			                      ? QTime::fromString(ends[1].trimmed(), QStringLiteral("H:mm"))
			                      : QTime();
			hours->setChecked(start.isValid() && end.isValid());
			if (start.isValid() && end.isValid()) {
				hours_from->setTime(start);
				hours_to->setTime(end);
			}
		}
		days->set_chosen(rule.days);
		translated->setChecked(rule.translated);
		over->setText(rule.over);
		over_by_destination->setChecked(rule.over_by_destination);
		limit->setText(rule.limit);
		user->setText(rule.user);
		mark->setText(rule.mark);
		ct_mark->setText(rule.ct_mark);
		dscp->setCurrentIndex(qMax(0, dscp->findData(rule.dscp >= 0 ? rule.dscp : -1)));
		set_mark->setText(rule.set_mark);
		set_ct_mark->setText(rule.set_ct_mark);
		set_class->setText(rule.set_class);
		/* A target the list lacks is kept, so a load and a save change nothing. */
		if (jump->findText(rule.jump) < 0) {
			jump->addItem(rule.jump);
		}
		jump->setCurrentText(rule.jump);
		set_dscp->setCurrentIndex(
		    qMax(0, set_dscp->findData(rule.set_dscp >= 0 ? rule.set_dscp : -1)));
		restore_mark->setChecked(rule.restore_mark);
		save_mark->setChecked(rule.save_mark);
		notrack->setChecked(rule.notrack);
		spoofed->setChecked(rule.spoofed);
		to_type->setCurrentIndex(qMax(0, to_type->findData(rule.to_type)));
		group->setText(rule.group);
		not_users->setText(rule.not_users.join(QStringLiteral(", ")));
		not_groups->setText(rule.not_groups.join(QStringLiteral(", ")));
		connections_over->setValue(rule.connections_over > 0 ? rule.connections_over : 0);
		limit_over->setText(rule.limit_over);
		log->setChecked(rule.log);
		reset->setChecked(rule.reset);
		QStringList types;
		for (int type : rule.icmp_types) {
			types << QString::number(type);
		}
		icmp_types->setText(types.join(QStringLiteral(", ")));
		not_from->setText(rule.not_from.join(QStringLiteral(", ")));
		not_to->setText(rule.not_to.join(QStringLiteral(", ")));
		not_ports->setText(rule.not_ports.join(QStringLiteral(", ")));
		not_interfaces->setText(rule.not_interfaces.join(QStringLiteral(", ")));
		not_out_interfaces->setText(rule.not_out_interfaces.join(QStringLiteral(", ")));
		not_mac->setText(rule.not_mac.join(QStringLiteral(", ")));
		QStringList not_types;
		for (int type : rule.not_icmp_types) {
			not_types << QString::number(type);
		}
		not_icmp_types->setText(not_types.join(QStringLiteral(", ")));
		not_protocols->set_chosen(rule.not_protocols);
		source_ports->setText(rule.source_ports.join(QStringLiteral(", ")));
		tcp_flags->set_chosen(rule.tcp_flags);
		not_tcp_flags->set_chosen(rule.not_tcp_flags);
		reject_with->setCurrentIndex(qMax(0, reject_with->findData(rule.reject_with)));
		not_source_ports->setText(rule.not_source_ports.join(QStringLiteral(", ")));
	}
	connect(chain, &QComboBox::currentIndexChanged, this,
	    &ncfg_firewall_rule_dialog::shape_changed);
	connect(protocol, &QComboBox::currentIndexChanged, this,
	    &ncfg_firewall_rule_dialog::shape_changed);
	shape_changed();
}

void ncfg_firewall_rule_dialog::shape_changed()
{
	/* Ports belong to a protocol that has them, and only a forwarded packet
	 * both arrives and leaves -- the compiler refuses either elsewhere, so
	 * the form does not offer them there. A value already typed is kept and
	 * refused on Save, rather than silently dropped by hiding it. */
	const QString chosen = protocol->currentData().toString();
	ports->setEnabled(chosen == QLatin1String("tcp") || chosen == QLatin1String("udp") ||
	                  chosen == QLatin1String("sctp") || !ports->text().trimmed().isEmpty());
	out_interface->setEnabled(chain->currentData().toString() == QLatin1String("forward") ||
	                          !out_interface->text().trimmed().isEmpty());
}

bool ncfg_firewall_rule_dialog::read_rule(ncfg_firewall_rule_row *rule)
{
	const QLineEdit *values[] = { name,          ports,    from,          to,
	                              stations,
	                              not_from, not_to,        not_ports,
	                              not_interfaces, not_out_interfaces, not_mac,
	                              not_icmp_types, source_ports,
	                              not_source_ports, limit,
	                              limit_over, not_users, not_groups,
	                              mark, ct_mark, set_mark, set_ct_mark,
	                              new_chain };
	QStringList texts = { interface->text(), out_interface->text(), set_class->text(),
		user->text(), group->text() };
	for (const QLineEdit *value : values) {
		texts << value->text();
	}
	for (const QString &text : texts) {
		if (!safe_value(text)) {
			note->setText(QStringLiteral("a value cannot carry a quote, a backslash or a "
			              "newline"));
			return false;
		}
	}
	rule->name = name->text().trimmed();
	if (rule->name.isEmpty()) {
		note->setText(QStringLiteral("a rule needs a name: it is its identity in the chain, "
		              "and what a refusal names"));
		return false;
	}
	rule->action = action->currentData().toString();
	/* A number typed into the box is any IP protocol (10.1004). */
	{
		const QString typed = protocol->currentText().trimmed();
		bool          number = false;
		const int     value = typed.toInt(&number);

		if (number) {
			if (value < 1 || value > 255) {
				note->setText(QStringLiteral("\"%1\" is not an IP protocol: 1 to 255").arg(typed));
				return false;
			}
			rule->protocol = typed;
		} else {
			rule->protocol = protocol->currentData().toString();
		}
	}
	for (const QString &text : split_list(ports->text())) {
		bool      number = false;
		const int port = text.toInt(&number);
		/* A range, "1000-2000" (0331): checked here as the compiler would,
		 * so the sentence names the field rather than a line of a file. */
		if (!number && text.count(QLatin1Char('-')) == 1) {
			bool      low_ok = false;
			bool      high_ok = false;
			const int low = text.section(QLatin1Char('-'), 0, 0).trimmed().toInt(&low_ok);
			const int high = text.section(QLatin1Char('-'), 1, 1).trimmed().toInt(&high_ok);
			if (low_ok && high_ok && low >= 1 && high <= 65535 && low < high) {
				rule->port_ranges << QStringLiteral("%1-%2").arg(low).arg(high);
				continue;
			}
		}
		if (!number || port < 1 || port > 65535) {
			note->setText(QStringLiteral("\"%1\" is not a port or a range: 1 to 65535, or "
			              "the lower and the higher with a dash, as 1000-2000").arg(text));
			return false;
		}
		rule->ports << port;
	}
	if ((!rule->ports.isEmpty() || !rule->port_ranges.isEmpty()) && rule->protocol != QLatin1String("tcp") &&
	    rule->protocol != QLatin1String("udp") && rule->protocol != QLatin1String("sctp")) {
		note->setText(QStringLiteral("only tcp, udp and sctp have ports: choose one, or clear "
		              "the ports"));
		return false;
	}
	rule->from = split_list(from->text());
	rule->to = split_list(to->text());
	rule->interface = interface->text().trimmed();
	rule->out_interface = out_interface->text().trimmed();
	if (!rule->out_interface.isEmpty() &&
	    chain->currentData().toString() != QLatin1String("forward")) {
		note->setText(QStringLiteral("only a forwarded packet leaves by another interface: "
		              "in input nothing leaves, and in output `interface` already is the "
		              "one it leaves by"));
		return false;
	}
	const struct {
		QCheckBox  *box;
		const char *word;
	} state_boxes[] = {
		{ state_new, "new" },
		{ state_established, "established" },
		{ state_related, "related" },
		{ state_invalid, "invalid" },
	};
	for (const auto &one : state_boxes) {
		if (one.box->isChecked()) {
			rule->states << QString::fromLatin1(one.word);
		}
	}
	rule->stations = split_list(stations->text());
	/* Checked by the compiler when the rule is saved, whose sentence names the
	 * shape to use; a second copy of the rule here would be one to drift. */
	rule->hours = hours->isChecked()
	                  ? hours_from->time().toString(QStringLiteral("HH:mm")) +
	                        QLatin1Char('-') + hours_to->time().toString(QStringLiteral("HH:mm"))
	                  : QString();
	rule->days = days->chosen();
	rule->translated = translated->isChecked();
	rule->over = over->text().trimmed();
	rule->over_by_destination = over_by_destination->isChecked();
	rule->limit = limit->text().trimmed();
	rule->mark = mark->text().trimmed();
	rule->ct_mark = ct_mark->text().trimmed();
	rule->set_mark = set_mark->text().trimmed();
	rule->set_ct_mark = set_ct_mark->text().trimmed();
	rule->set_class = set_class->text().trimmed();
	/* Where a jump or goto goes, and only those (10.1011). */
	rule->jump = jump->currentText().trimmed();
	{
		static const QRegularExpression word(QStringLiteral("^[A-Za-z][A-Za-z0-9_-]{0,31}$"));
		const bool jumps = rule->action == QLatin1String("jump") ||
		                   rule->action == QLatin1String("goto");

		if (jumps != !rule->jump.isEmpty() ||
		    (!rule->jump.isEmpty() && !word.match(rule->jump).hasMatch())) {
			note->setText(QStringLiteral("a jump or goto names the chain it goes to, and "
			              "nothing else names one"));
			return false;
		}
	}
	rule->restore_mark = restore_mark->isChecked();
	rule->save_mark = save_mark->isChecked();
	rule->notrack = notrack->isChecked();
	rule->spoofed = spoofed->isChecked();
	rule->to_type = to_type->currentData().toString();
	/* A DSCP by number, which is what the document keeps; -1 is none. */
	rule->dscp = dscp->currentData().toInt();
	rule->set_dscp = set_dscp->currentData().toInt();
	rule->user = user->text().trimmed();
	rule->group = group->text().trimmed();
	rule->not_users = split_list(not_users->text());
	rule->not_groups = split_list(not_groups->text());
	/* The box holds only 0 to 65535, so there is nothing to refuse. */
	rule->connections_over = connections_over->value();
	rule->limit_over = limit_over->text().trimmed();
	rule->log = log->isChecked();
	rule->reset = reset->isChecked();
	for (const QString &text : split_list(icmp_types->text())) {
		bool      number = false;
		const int type = text.toInt(&number);
		if (!number || type < 0 || type > 255) {
			note->setText(QStringLiteral("\"%1\" is not an ICMP type: a number, 0 to 255")
			                  .arg(text));
			return false;
		}
		rule->icmp_types << type;
	}
	/* The exclusions as typed: the compiler checks each and names the line
	 * (0345), so the window keeps no second copy of the rules. */
	rule->not_from = split_list(not_from->text());
	rule->not_to = split_list(not_to->text());
	rule->not_ports = split_list(not_ports->text());
	rule->not_interfaces = split_list(not_interfaces->text());
	rule->not_out_interfaces = split_list(not_out_interfaces->text());
	rule->not_mac = split_list(not_mac->text());
	rule->not_protocols = not_protocols->chosen();
	rule->source_ports = split_list(source_ports->text());
	rule->tcp_flags = tcp_flags->chosen();
	rule->not_tcp_flags = not_tcp_flags->chosen();
	rule->reject_with = reject_with->currentData().toString();
	rule->not_source_ports = split_list(not_source_ports->text());
	for (const QString &text : split_list(not_icmp_types->text())) {
		bool      number = false;
		const int type = text.toInt(&number);
		if (!number || type < 0 || type > 255) {
			note->setText(QStringLiteral("\"%1\" is not an ICMP type: a number, 0 to 255")
			                  .arg(text));
			return false;
		}
		rule->not_icmp_types << type;
	}
	return true;
}

void ncfg_firewall_rule_dialog::submit()
{
	ncfg_firewall_rule_row rule;
	if (!read_rule(&rule)) {
		return;
	}

	ncfg_firewall_settings changed = settings;
	/* A new chain of the firewall's own, made before any pointer into the
	 * list is taken (10.1011). */
	const QString          target_name = new_chain->text().trimmed().isEmpty()
	                                         ? chain->currentData().toString()
	                                         : new_chain->text().trimmed();
	if (!ncfg_firewall_chain(&changed, target_name)) {
		static const QRegularExpression word(QStringLiteral("^[A-Za-z][A-Za-z0-9_-]{0,31}$"));

		if (!word.match(target_name).hasMatch()) {
			note->setText(QStringLiteral("a chain's name is a letter, then letters, digits, "
			              "`-` and `_`, at most 32"));
			return;
		}
		ncfg_firewall_settings::own_chain added;
		added.name = target_name;
		changed.own_chains << added;
	}
	ncfg_firewall_chain_row *source = ncfg_firewall_chain(&changed, original_chain);
	ncfg_firewall_chain_row *target = ncfg_firewall_chain(&changed, target_name);
	if (!source || !target) {
		return;
	}
	int at = -1;
	if (index >= 0 && index < source->rules.size()) {
		source->rules.removeAt(index);
		/* Kept in its place when it stays in its chain: the order is what
		 * the chain does, and an edit to a match should not move it. */
		if (source == target) {
			at = index;
		}
	}
	for (const ncfg_firewall_rule_row &other : target->rules) {
		if (other.name == rule.name) {
			note->setText(QStringLiteral("%1 already has a rule named \"%2\": a name is a "
			              "rule's identity in its chain").arg(target_name, rule.name));
			return;
		}
	}
	if (at < 0) {
		target->rules << rule;
	} else {
		target->rules.insert(at, rule);
	}

	QString error;
	if (!ncfg_firewall_write(connection, changed, &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("wrote %1: rule %2/%3. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	              .arg(QString::fromLatin1(ncfg_firewall_drop_in), target_name, rule.name);
	accept();
}

void ncfg_firewall_rule_dialog::remove()
{
	ncfg_firewall_settings   changed = settings;
	ncfg_firewall_chain_row *source = ncfg_firewall_chain(&changed, original_chain);
	if (!source || index < 0 || index >= source->rules.size()) {
		return;
	}
	const QString rule_name = source->rules.at(index).name;
	const QString question =
	    QStringLiteral("Delete the firewall rule \"%1/%2\"?\n\nWhat it matched falls through to "
	                   "the rules below it, and then to the chain's policy.")
	        .arg(original_chain, rule_name);
	QMessageBox box(QMessageBox::Question, QStringLiteral("netcfgd"), question,
	    QMessageBox::Cancel | QMessageBox::Yes, this);
	box.setDefaultButton(QMessageBox::Cancel);
	if (ncfg_exec(&box) != QMessageBox::Yes) {
		return;
	}
	source->rules.removeAt(index);

	QString error;
	if (!ncfg_firewall_write(connection, changed, &error)) {
		note->setText(error);
		return;
	}
	summary = QStringLiteral("wrote %1: removed rule %2/%3. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	              .arg(QString::fromLatin1(ncfg_firewall_drop_in), original_chain, rule_name);
	accept();
}
