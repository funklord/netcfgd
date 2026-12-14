/*
 * firewall_view.cpp -- the table described in firewall_view.h.
 */
#include "firewall_view.h"

#include "counted.h"
#include "firewall_dialog.h"
#include "layout.h"
#include "table_view.h"
#include "word_checks.h"

#include <qtkit/flow_layout.h>

#include <QComboBox>
#include <QSpinBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

namespace {

QComboBox *policy_box(QWidget *parent, const QString &object)
{
	auto *box = new QComboBox(parent);
	box->setObjectName(object);
	box->addItem(QStringLiteral("accept"), QStringLiteral("accept"));
	box->addItem(QStringLiteral("drop"), QStringLiteral("drop"));
	return box;
}

/* What a rule matches, in the configuration's own words, for one column. */
QString matches(const ncfg_firewall_rule_row &rule)
{
	QStringList parts;
	if (rule.protocol != QLatin1String("any") && !rule.protocol.isEmpty()) {
		parts << rule.protocol;
	}
	if (!rule.ports.isEmpty()) {
		QStringList numbers;
		for (int port : rule.ports) {
			numbers << QString::number(port);
		}
		parts << QStringLiteral("port %1").arg(numbers.join(QLatin1Char(',')));
	}
	if (!rule.from.isEmpty()) {
		parts << QStringLiteral("from %1").arg(rule.from.join(QLatin1Char(',')));
	}
	if (!rule.to.isEmpty()) {
		parts << QStringLiteral("to %1").arg(rule.to.join(QLatin1Char(',')));
	}
	if (!rule.interface.isEmpty()) {
		parts << QStringLiteral("on %1").arg(rule.interface);
	}
	if (!rule.out_interface.isEmpty()) {
		parts << QStringLiteral("out %1").arg(rule.out_interface);
	}
	if (!rule.states.isEmpty()) {
		parts << QStringLiteral("state %1").arg(rule.states.join(QLatin1Char(',')));
	}
	if (!rule.stations.isEmpty()) {
		parts << QStringLiteral("mac %1").arg(rule.stations.join(QLatin1Char(',')));
	}
	if (!rule.tcp_flags.isEmpty() || !rule.not_tcp_flags.isEmpty()) {
		QStringList flags = rule.tcp_flags;
		for (const QString &flag : rule.not_tcp_flags) {
			flags << QStringLiteral("!") + flag;
		}
		parts << QStringLiteral("flags %1").arg(flags.join(QLatin1Char(',')));
	}
	if (!rule.user.isEmpty()) {
		parts << QStringLiteral("user %1").arg(rule.user);
	}
	/* 0346 */
	if (!rule.mark.isEmpty()) {
		parts << QStringLiteral("mark %1").arg(rule.mark);
	}
	if (!rule.ct_mark.isEmpty()) {
		parts << QStringLiteral("ct mark %1").arg(rule.ct_mark);
	}
	if (rule.dscp >= 0) {
		parts << QStringLiteral("dscp %1").arg(rule.dscp);
	}
	if (rule.notrack) {
		parts << QStringLiteral("untracked");
	}
	if (rule.restore_mark) {
		parts << QStringLiteral("restore mark");
	}
	if (!rule.set_mark.isEmpty()) {
		parts << QStringLiteral("set mark %1").arg(rule.set_mark);
	}
	if (!rule.set_class.isEmpty()) {
		parts << QStringLiteral("class %1").arg(rule.set_class);
	}
	if (!rule.jump.isEmpty()) {
		parts << QStringLiteral("to chain %1").arg(rule.jump);
	}
	if (rule.spoofed) {
		parts << QStringLiteral("spoofed");
	}
	if (rule.save_mark) {
		parts << QStringLiteral("save mark");
	}
	if (!rule.set_ct_mark.isEmpty()) {
		parts << QStringLiteral("set ct mark %1").arg(rule.set_ct_mark);
	}
	if (rule.set_dscp >= 0) {
		parts << QStringLiteral("set dscp %1").arg(rule.set_dscp);
	}
	if (!rule.group.isEmpty()) {
		parts << QStringLiteral("group %1").arg(rule.group);
	}
	if (!rule.source_ports.isEmpty()) {
		parts << QStringLiteral("source port %1").arg(rule.source_ports.join(QLatin1Char(',')));
	}
	/* What the packet must not be (0345), as `not KEY A,B`. */
	QStringList not_types;
	for (int type : rule.not_icmp_types) {
		not_types << QString::number(type);
	}
	const struct {
		const char        *key;
		const QStringList  list;
	} nots[] = {
		{ "protocol", rule.not_protocols }, { "port", rule.not_ports },
		{ "type", not_types }, { "from", rule.not_from }, { "to", rule.not_to },
		{ "on", rule.not_interfaces }, { "out", rule.not_out_interfaces },
		{ "mac", rule.not_mac }, { "source port", rule.not_source_ports },
		{ "user", rule.not_users }, { "group", rule.not_groups },
	};
	for (const auto &one : nots) {
		if (!one.list.isEmpty()) {
			parts << QStringLiteral("not %1 %2")
			             .arg(QString::fromLatin1(one.key), one.list.join(QLatin1Char(',')));
		}
	}
	/* Said rather than left blank: an empty cell reads as "nothing", and
	 * a rule matching nothing in particular matches everything. */
	return parts.isEmpty() ? QStringLiteral("everything") : parts.join(QLatin1Char(' '));
}

} // namespace

ncfg_firewall_view::ncfg_firewall_view(ncfg_connection *connection, QWidget *parent)
    : QWidget(parent), connection(connection)
{
	auto *layout = new QVBoxLayout(this);
	layout->setContentsMargins(0, 0, 0, 0);

	auto *policies = new qtkit_flow_layout(nullptr, 0);
	input_policy = policy_box(this, QStringLiteral("firewall_input_policy"));
	forward_policy = policy_box(this, QStringLiteral("firewall_forward_policy"));
	output_policy = policy_box(this, QStringLiteral("firewall_output_policy"));
	prerouting_policy = policy_box(this, QStringLiteral("firewall_prerouting_policy"));
	postrouting_policy = policy_box(this, QStringLiteral("firewall_postrouting_policy"));
	policies->addWidget(ncfg_labelled(QStringLiteral("input"), input_policy, this));
	policies->addWidget(ncfg_labelled(QStringLiteral("forward"), forward_policy, this));
	policies->addWidget(ncfg_labelled(QStringLiteral("output"), output_policy, this));
	/* 0346: written only where the document has the chain, or a drop. */
	policies->addWidget(ncfg_labelled(QStringLiteral("prerouting"), prerouting_policy, this));
	policies->addWidget(ncfg_labelled(QStringLiteral("postrouting"), postrouting_policy, this));
	/* A button rather than writing on every change of a box: a policy of
	 * `drop` chosen on the way to another choice is not a thing to write. */
	auto *policies_button = new QPushButton(QStringLiteral("set policies"), this);
	policies_button->setObjectName(QStringLiteral("firewall_set_policies"));
	policies->addWidget(policies_button);
	layout->addLayout(policies);
	/* The presets the firewall uses (0341), ticked from those the
	 * configuration defines -- their blocks are written in the files tab, as
	 * a library is -- in the order the firewall names them, a box ticked
	 * since after them (the holder, 2026-12-13: choosers, not lines to type). */
	presets_row = new QHBoxLayout();
	presets_checks = new ncfg_word_checks(QStringList(), QStringLiteral("firewall_presets"), this);
	presets_checks->setToolTip(QStringLiteral(
	    "Presets used, after this firewall's rules. A preset is a `preset \"NAME\"` block, "
	    "written in the files tab."));
	auto *presets_button = new QPushButton(QStringLiteral("set presets"), this);
	presets_button->setObjectName(QStringLiteral("firewall_set_presets"));
	presets_row->addWidget(new QLabel(QStringLiteral("presets"), this));
	presets_row->addWidget(presets_checks, 1);
	presets_row->addWidget(presets_button);
	layout->addLayout(presets_row);
	connect(presets_button, &QPushButton::clicked, this,
	        [this]() { (void)set_presets(presets_checks->chosen()); });

	QStringList columns;
	columns << QStringLiteral("chain") << QStringLiteral("name") << QStringLiteral("action")
	        << QStringLiteral("matches") << QStringLiteral("matched");
	table = new ncfg_table_view(columns, QStringLiteral("firewall_view_note"), this);
	layout->addWidget(table);

	edit_button = new QPushButton(QStringLiteral("view / change"), this);
	edit_button->setObjectName(QStringLiteral("firewall_edit"));
	table->add_control(edit_button);
	auto *new_button = new QPushButton(QStringLiteral("new rule..."), this);
	new_button->setObjectName(QStringLiteral("firewall_new"));
	table->add_control(new_button);
	up_button = new QPushButton(QStringLiteral("move up"), this);
	up_button->setObjectName(QStringLiteral("firewall_up"));
	table->add_control(up_button);
	down_button = new QPushButton(QStringLiteral("move down"), this);
	down_button->setObjectName(QStringLiteral("firewall_down"));
	table->add_control(down_button);
	/* A slot's members, written live (0340): enabled on a slot's row. */
	member_add_button = new QPushButton(QStringLiteral("add to slot..."), this);
	member_add_button->setObjectName(QStringLiteral("firewall_slot_add"));
	table->add_control(member_add_button);
	member_remove_button = new QPushButton(QStringLiteral("remove from slot..."), this);
	member_remove_button->setObjectName(QStringLiteral("firewall_slot_remove"));
	table->add_control(member_remove_button);
	member_add_button->setEnabled(false);
	member_remove_button->setEnabled(false);
	auto *slot_new_button = new QPushButton(QStringLiteral("new slot..."), this);
	slot_new_button->setObjectName(QStringLiteral("firewall_slot_new"));
	table->add_control(slot_new_button);
	slot_delete_button = new QPushButton(QStringLiteral("delete slot"), this);
	slot_delete_button->setObjectName(QStringLiteral("firewall_slot_delete"));
	table->add_control(slot_delete_button);
	slot_delete_button->setEnabled(false);
	connect(slot_new_button, &QPushButton::clicked, this,
	    [this]() { slot_dialog(QString(), ncfg_firewall_slot_row()); });
	connect(slot_delete_button, &QPushButton::clicked, this, [this]() {
		const QString slot = slot_at(table->selected_row());
		if (!slot.isEmpty()) {
			(void)remove_slot(slot);
		}
	});
	for (QPushButton *button : { edit_button, up_button, down_button }) {
		button->setEnabled(false);
	}

	connect(policies_button, &QPushButton::clicked, this, &ncfg_firewall_view::set_policies);
	connect(edit_button, &QPushButton::clicked, this, &ncfg_firewall_view::edit_selected);
	connect(new_button, &QPushButton::clicked, this, &ncfg_firewall_view::new_rule);
	connect(up_button, &QPushButton::clicked, this, &ncfg_firewall_view::move_up);
	connect(down_button, &QPushButton::clicked, this, &ncfg_firewall_view::move_down);
	connect(table, &ncfg_table_view::activated, this, &ncfg_firewall_view::edit_selected);
	connect(member_add_button, &QPushButton::clicked, this, [this]() { ask_member(true); });
	connect(member_remove_button, &QPushButton::clicked, this, [this]() { ask_member(false); });
	connect(table, &ncfg_table_view::selection_changed, this, [this]() {
		const int  row = table->selected_row();
		const bool chosen = row >= 0;
		const bool slot = chosen && row < places.size() && places.at(row).second < 0;
		for (QPushButton *button : { edit_button, up_button, down_button }) {
			button->setEnabled(chosen);
		}
		member_add_button->setEnabled(slot);
		member_remove_button->setEnabled(slot);
		slot_delete_button->setEnabled(slot);
	});
}

void ncfg_firewall_view::refresh()
{
	ncfg_firewall_settings found;
	QString                error;

	places.clear();
	if (!connection->firewall(&found, &error)) {
		settings = ncfg_firewall_settings();
		table->show_error(error);
		emit reported(error);
		return;
	}
	settings = found;
	{
		QList<ncfg_config_row> files;
		QStringList            words;

		if (connection->configs(&files, nullptr)) {
			words = defined_presets(files);
		}
		for (const QString &used : settings.presets) {
			if (!words.contains(used)) {
				words << used; /* used and not defined: the compiler says so */
			}
		}
		if (words != presets_words) {
			auto *fresh = new ncfg_word_checks(words, QStringLiteral("firewall_presets"), this);

			fresh->setToolTip(presets_checks->toolTip());
			delete presets_row->replaceWidget(presets_checks, fresh);
			presets_checks->deleteLater();
			presets_checks = fresh;
			presets_words = words;
		}
		presets_checks->set_chosen(settings.presets);
	}

	const struct {
		const char                    *name;
		const ncfg_firewall_chain_row *chain;
		QComboBox                     *box;
	} chains[] = {
		{ "input", &settings.input, input_policy },
		{ "forward", &settings.forward, forward_policy },
		{ "output", &settings.output, output_policy },
		{ "prerouting", &settings.prerouting, prerouting_policy },
		{ "postrouting", &settings.postrouting, postrouting_policy },
	};
	/* What each rule has matched (10.901). A read that fails costs this
	 * column and nothing else, as UPnP's mappings cost their rows. */
	QHash<QString, ncfg_firewall_count_row> counts;
	const bool counted = connection->firewall_counts(&counts, nullptr);
	QList<QStringList> rows;
	for (const auto &one : chains) {
		const int at = one.box->findData(one.chain->policy);
		one.box->setCurrentIndex(at >= 0 ? at : 0);
		/* The slots first, as the kernel meets them (0340). A negative place
		 * says the row is a slot, which this tab shows and does not edit. */
		for (int i = 0; i < one.chain->slot_list.size(); i++) {
			const ncfg_firewall_slot_row &slot = one.chain->slot_list.at(i);
			QString what = QStringLiteral("members written live (ncfg slot), by %1")
			                   .arg(slot.match == QLatin1String("to") ? QStringLiteral("destination")
			                                                          : QStringLiteral("source"));
			if (slot.timeout > 0) {
				what += QStringLiteral(", each for %1 s unless given its own").arg(slot.timeout);
			}
			/* What it holds now, and what its two rules have matched. */
			const QString key = QStringLiteral("%1/slot:%2").arg(QString::fromLatin1(one.name),
			    slot.name);
			QString held;
			if (counts.contains(key)) {
				const ncfg_firewall_count_row &seen = counts.value(key);
				held = QStringLiteral("%1; %2")
				           .arg(seen.members.isEmpty()
				                    ? QStringLiteral("empty")
				                    : seen.members.join(QStringLiteral(", ")),
				               ncfg_counted(static_cast<qsizetype>(seen.packets), "packet",
				                   "packets"));
			} else if (counted) {
				held = QStringLiteral("not in the kernel yet");
			}
			rows << QStringList { QString::fromLatin1(one.name),
				QStringLiteral("slot %1").arg(slot.name), slot.action, what, held };
			places << qMakePair(QString::fromLatin1(one.name), -1 - i);
		}
		for (int i = 0; i < one.chain->rules.size(); i++) {
			const ncfg_firewall_rule_row &rule = one.chain->rules.at(i);
			const QString key = QStringLiteral("%1/%2").arg(QString::fromLatin1(one.name),
			    rule.name);
			QString matched;
			if (counts.contains(key)) {
				matched = ncfg_counted(static_cast<qsizetype>(counts.value(key).packets),
				    "packet", "packets");
			} else if (counted) {
				/* Written and not yet applied, or applied by a netcfgd
				 * that kept no count: said, since a blank reads as none. */
				matched = QStringLiteral("not counted yet");
			}
			rows << QStringList { QString::fromLatin1(one.name), rule.name, rule.action,
				matches(rule), matched };
			places << qMakePair(QString::fromLatin1(one.name), i);
		}
	}
	/* The firewall's own chains (10.1011), after the base chains, as the
	 * kernel holds them. */
	for (const auto &own : settings.own_chains) {
		for (int i = 0; i < own.chain.rules.size(); i++) {
			const ncfg_firewall_rule_row &rule = own.chain.rules.at(i);
			const QString key = QStringLiteral("%1/%2").arg(own.name, rule.name);
			QString matched;
			if (counts.contains(key)) {
				matched = ncfg_counted(static_cast<qsizetype>(counts.value(key).packets),
				    "packet", "packets");
			} else if (counted) {
				matched = QStringLiteral("not counted yet");
			}
			rows << QStringList { QStringLiteral("chain %1").arg(own.name), rule.name,
				rule.action, matches(rule), matched };
			places << qMakePair(own.name, i);
		}
	}
	table->show_rows(rows);

	if (!settings.present) {
		table->set_note(QStringLiteral(
		    "No `firewall` block: netcfgd writes no filter chains, and whatever else "
		    "filters this machine is left as it is. Setting the policies or writing a "
		    "rule creates one -- and a chain is then netcfgd's whole say over that hook."));
		emit reported(QStringLiteral("no firewall configured"));
		return;
	}
	table->set_note(QStringLiteral(
	    "Each chain is evaluated top to bottom, and a packet no rule matched meets the "
	    "chain's policy. This is the configuration rather than what nftables has now -- the "
	    "plan tab is where the difference shows, and where a policy that would cut off "
	    "this machine's own replies is warned about. `matched` is what nftables has "
	    "counted for the rule since netcfgd last replaced its table."));
	emit reported(ncfg_counted(rows.size(), "firewall rule", "firewall rules"));
}

bool ncfg_firewall_view::write(const ncfg_firewall_settings &next, const QString &said)
{
	QString error;
	if (!ncfg_firewall_write(connection, next, &error)) {
		emit reported(error);
		return false;
	}
	emit reported(QStringLiteral("wrote %1: %2. netcfgd puts it in effect itself; Apply... shows anything it holds back.")
	                  .arg(QString::fromLatin1(ncfg_firewall_drop_in), said));
	refresh();
	emit changed();
	return true;
}

QStringList ncfg_firewall_view::defined_presets(const QList<ncfg_config_row> &files)
{
	static const QRegularExpression head(
	    QStringLiteral("^\\s*(?:override\\s+)?preset\\s+\"([^\"]+)\"\\s*\\{"));
	QStringList found;

	for (const ncfg_config_row &file : files) {
		for (const QString &line : file.text.split(QLatin1Char('\n'))) {
			const QRegularExpressionMatch match = head.match(line);

			if (match.hasMatch() && !found.contains(match.captured(1))) {
				found << match.captured(1);
			}
		}
	}
	return found;
}

bool ncfg_firewall_view::set_presets(const QStringList &presets)
{
	ncfg_firewall_settings next = settings;
	next.present = true;
	next.presets = presets;
	return write(next, presets.isEmpty() ? QStringLiteral("no presets")
	                                     : QStringLiteral("presets %1").arg(presets.join(", ")));
}

bool ncfg_firewall_view::put_slot(const QString &chain, const ncfg_firewall_slot_row &slot)
{
	ncfg_firewall_settings next = settings;
	next.present = true;
	/* A slot's name is the firewall's: one of that name anywhere goes. */
	for (ncfg_firewall_chain_row *each : { &next.input, &next.forward, &next.output }) {
		for (int at = each->slot_list.size() - 1; at >= 0; at--) {
			if (each->slot_list.at(at).name == slot.name) {
				each->slot_list.removeAt(at);
			}
		}
	}
	ncfg_firewall_chain_row *into = ncfg_firewall_chain(&next, chain);
	if (!into) {
		emit reported(QStringLiteral("%1 is not a chain").arg(chain));
		return false;
	}
	into->slot_list << slot;
	return write(next, QStringLiteral("slot %1 in %2").arg(slot.name, chain));
}

bool ncfg_firewall_view::remove_slot(const QString &name)
{
	ncfg_firewall_settings next = settings;
	bool                   found = false;
	for (ncfg_firewall_chain_row *each : { &next.input, &next.forward, &next.output }) {
		for (int at = each->slot_list.size() - 1; at >= 0; at--) {
			if (each->slot_list.at(at).name == name) {
				each->slot_list.removeAt(at);
				found = true;
			}
		}
	}
	if (!found) {
		emit reported(QStringLiteral("there is no slot %1").arg(name));
		return false;
	}
	return write(next, QStringLiteral("slot %1 removed, and its members with it").arg(name));
}

/* A slot's four keys, new or prefilled from the one being changed. */
void ncfg_firewall_view::slot_dialog(const QString &chain, const ncfg_firewall_slot_row &existing)
{
	QDialog dialog(this);
	dialog.setWindowTitle(existing.name.isEmpty() ? QStringLiteral("New slot")
	                                              : QStringLiteral("Slot %1").arg(existing.name));
	auto *form = new QFormLayout(&dialog);
	auto *where = new QComboBox(&dialog);
	for (const char *one : { "input", "forward", "output" }) {
		where->addItem(QString::fromLatin1(one), QString::fromLatin1(one));
	}
	where->setCurrentIndex(where->findData(chain.isEmpty() ? QStringLiteral("forward") : chain));
	auto *name = new QLineEdit(existing.name, &dialog);
	name->setPlaceholderText(QStringLiteral("quarantine"));
	auto *action = new QComboBox(&dialog);
	for (const char *one : { "drop", "reject", "accept", "none" }) {
		action->addItem(QString::fromLatin1(one), QString::fromLatin1(one));
	}
	if (!existing.action.isEmpty()) {
		action->setCurrentIndex(action->findData(existing.action));
	}
	auto *match = new QComboBox(&dialog);
	match->addItem(QStringLiteral("source (from)"), QStringLiteral("from"));
	match->addItem(QStringLiteral("destination (to)"), QStringLiteral("to"));
	match->setCurrentIndex(match->findData(existing.match == QLatin1String("to")
	                                           ? QStringLiteral("to") : QStringLiteral("from")));
	/* A count and a unit, the largest unit the stored seconds divide by; 0 is
	 * "until removed", which writes nothing. */
	static const long scale[] = { 1, 60, 3600, 86400 };
	auto *timeout = new QSpinBox(&dialog);
	timeout->setObjectName(QStringLiteral("slot_lifetime"));
	timeout->setRange(0, 999999);
	timeout->setSpecialValueText(QStringLiteral("until removed"));
	auto *timeout_unit = new QComboBox(&dialog);
	timeout_unit->setObjectName(QStringLiteral("slot_lifetime_unit"));
	for (const char *unit : { "seconds", "minutes", "hours", "days" }) {
		timeout_unit->addItem(QString::fromLatin1(unit));
	}
	timeout_unit->setCurrentIndex(0);
	for (int at = 3; existing.timeout > 0 && at >= 0; at--) {
		if (existing.timeout % scale[at] == 0 && existing.timeout / scale[at] <= 999999) {
			timeout->setValue((int)(existing.timeout / scale[at]));
			timeout_unit->setCurrentIndex(at);
			break;
		}
	}
	auto *lifetime = new QHBoxLayout();
	lifetime->addWidget(timeout, 1);
	lifetime->addWidget(timeout_unit);
	form->addRow(QStringLiteral("chain"), where);
	form->addRow(QStringLiteral("name"), name);
	form->addRow(QStringLiteral("members get"), action);
	form->addRow(QStringLiteral("matched by"), match);
	form->addRow(QStringLiteral("lifetime"), lifetime);
	auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
	form->addRow(buttons);
	connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
	connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
	if (dialog.exec() != QDialog::Accepted) {
		return;
	}
	ncfg_firewall_slot_row slot;
	slot.name = name->text().trimmed();
	slot.action = action->currentData().toString();
	slot.match = match->currentData().toString();
	/* The lifetime in seconds, as the document holds it. */
	slot.timeout = (long)timeout->value() * scale[timeout_unit->currentIndex()];
	if (!existing.name.isEmpty() && existing.name != slot.name) {
		(void)remove_slot(existing.name);
	}
	(void)put_slot(where->currentData().toString(), slot);
}

void ncfg_firewall_view::set_policies()
{
	ncfg_firewall_settings next = settings;
	next.present = true;
	next.input.policy = input_policy->currentData().toString();
	next.forward.policy = forward_policy->currentData().toString();
	next.output.policy = output_policy->currentData().toString();
	next.prerouting.policy = prerouting_policy->currentData().toString();
	next.postrouting.policy = postrouting_policy->currentData().toString();
	write(next, QStringLiteral("policies input %1, forward %2, output %3")
	                   .arg(next.input.policy, next.forward.policy,
	                       next.output.policy));
}

/* The preset a rule comes from (0341), or an empty string for the
 * firewall's own: `PRESET/RULE` is a preset's, written in its own block. */
static QString preset_of(const QString &rule)
{
	const int slash = rule.indexOf(QLatin1Char('/'));
	return slash < 0 ? QString() : rule.left(slash);
}

/* Whether the rule at `row` is a preset's, said where the tab can be seen
 * saying it rather than opening a dialog whose Save the compiler refuses. */
bool ncfg_firewall_view::refuse_preset_rule(int row)
{
	if (places.at(row).second < 0) {
		emit reported(QStringLiteral("a slot always comes first in its chain, so it does not "
		                             "move; view / change edits it, and its members are written "
		                             "live with add and remove, or `ncfg slot` (0340)"));
		return true;
	}
	const ncfg_firewall_chain_row *chain =
	    ncfg_firewall_chain(&settings, places.at(row).first);
	const QString name = chain && places.at(row).second < chain->rules.size()
	    ? chain->rules.at(places.at(row).second).name : QString();
	const QString preset = preset_of(name);

	if (preset.isEmpty()) {
		return false;
	}
	emit reported(QStringLiteral("%1 comes from preset `%2`, after this firewall's own rules; "
	                             "it is changed in that `preset` block, in the files tab")
	                  .arg(name, preset));
	return true;
}

/* The slot a row is, or empty for a rule's row. */
QString ncfg_firewall_view::slot_at(int row) const
{
	if (row < 0 || row >= places.size() || places.at(row).second >= 0) {
		return QString();
	}
	/* Slots are the three filter chains' alone (0346). */
	const ncfg_firewall_chain_row *chain =
	    places.at(row).first == QLatin1String("input")     ? &settings.input
	    : places.at(row).first == QLatin1String("forward") ? &settings.forward
	                                                       : &settings.output;
	const int at = -1 - places.at(row).second;
	return at < chain->slot_list.size() ? chain->slot_list.at(at).name : QString();
}

/* Asks for an address -- and for an addition, optionally a lifetime after it,
 * "192.0.2.7 30m" -- then writes it. */
void ncfg_firewall_view::ask_member(bool add)
{
	const QString slot = slot_at(table->selected_row());
	if (slot.isEmpty()) {
		return;
	}
	bool          given = false;
	const QString text = QInputDialog::getText(this,
	    add ? QStringLiteral("Add to slot %1").arg(slot)
	        : QStringLiteral("Remove from slot %1").arg(slot),
	    add ? QStringLiteral("Address, and a lifetime after it if it should lapse "
	                         "(\"192.0.2.7 30m\"):")
	        : QStringLiteral("Address:"),
	    QLineEdit::Normal, QString(), &given);
	if (!given) {
		return;
	}
	const QStringList words = text.split(QLatin1Char(' '), Qt::SkipEmptyParts);
	if (words.isEmpty() || words.size() > (add ? 2 : 1)) {
		emit reported(add ? QStringLiteral("an address, and optionally a lifetime after it")
		                  : QStringLiteral("one address"));
		return;
	}
	(void)write_slot_member(slot, words.at(0), add, words.size() > 1 ? words.at(1) : QString());
}

bool ncfg_firewall_view::write_slot_member(const QString &slot, const QString &address, bool add,
    const QString &lifetime)
{
	QString error;
	if (!connection->set_slot_member(slot, address, add, lifetime, &error)) {
		emit reported(error);
		return false;
	}
	emit reported(QStringLiteral("%1 %2 %3 slot %4; no apply, and it is never drift")
	                  .arg(add ? QStringLiteral("added") : QStringLiteral("removed"), address,
	                      add ? QStringLiteral("to") : QStringLiteral("from"), slot));
	refresh();
	return true;
}

void ncfg_firewall_view::move(int by)
{
	const int row = table->selected_row();
	if (row < 0 || row >= places.size()) {
		return;
	}
	if (refuse_preset_rule(row)) {
		return;
	}
	const QString            chain_name = places.at(row).first;
	const int                at = places.at(row).second;
	ncfg_firewall_settings   next = settings;
	ncfg_firewall_chain_row *chain = ncfg_firewall_chain(&next, chain_name);
	/* Within its chain only: a rule's chain is what it filters, and moving it
	 * to another is an edit the dialog makes on purpose. */
	if (!chain || at + by < 0 || at + by >= chain->rules.size() ||
	    !preset_of(chain->rules.at(at + by).name).isEmpty()) {
		return;
	}
	chain->rules.swapItemsAt(at, at + by);
	write(next, QStringLiteral("moved %1/%2 %3").arg(chain_name, chain->rules.at(at + by).name,
	                   by < 0 ? QStringLiteral("up") : QStringLiteral("down")));
}

void ncfg_firewall_view::move_up()
{
	move(-1);
}

void ncfg_firewall_view::move_down()
{
	move(1);
}

void ncfg_firewall_view::edit_selected()
{
	const int row = table->selected_row();
	if (row < 0 || row >= places.size()) {
		return;
	}
	/* A slot's row opens the slot's own dialog (0340). */
	if (places.at(row).second < 0) {
		const ncfg_firewall_chain_row *chain = ncfg_firewall_chain(&settings, places.at(row).first);
		const int at = -1 - places.at(row).second;
		if (chain && at < chain->slot_list.size()) {
			slot_dialog(places.at(row).first, chain->slot_list.at(at));
		}
		return;
	}
	if (refuse_preset_rule(row)) {
		return;
	}
	ncfg_firewall_rule_dialog dialog(connection, settings, places.at(row).first,
	    places.at(row).second, this);
	if (dialog.exec() != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}

void ncfg_firewall_view::new_rule()
{
	ncfg_firewall_settings base = settings;
	base.present = true;
	ncfg_firewall_rule_dialog dialog(connection, base, QStringLiteral("input"), -1, this);
	if (dialog.exec() != QDialog::Accepted) {
		return;
	}
	emit reported(dialog.outcome());
	refresh();
	emit changed();
}
