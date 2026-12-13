/*
 * firewall_load.cpp -- the firewall tab saves what it loaded, whole.
 *
 * The firewall is one block, so every edit in the tab rewrites all of it: a
 * key the reader did not take, or the writer did not put back, is a match a
 * save deletes from a rule nobody touched -- and a rule that loses a match
 * filters traffic it was never meant to. So this writes a firewall using
 * every key 0294 and 0302 allow, loads it, saves it back through the dialog
 * without a change, and reads it again through the daemon, which compiles
 * it: anything dropped, reordered or refused fails here.
 *
 * HOW IT STOPS: two daemons, each killed at the end of its case; the wait
 * for a socket is bounded at ten seconds.
 */

#include "../src/firewall_dialog.h"
#include "../src/ncfg_connection.h"

#include <iterator>

#include <QApplication>
#include <QList>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTimeEdit>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>

#include <cstdio>

static int failures;

static void check(const QString &got, const QString &want, const char *what)
{
	const bool ok = got == want;
	fprintf(stderr, "firewall_load: %-54s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		fprintf(stderr, "               expected: %s\n", qPrintable(want));
		fprintf(stderr, "               actual:   %s\n", qPrintable(got));
		failures++;
	}
}

/* A daemon over `body`, with `drop_in` as `conf.d/firewall.conf` where it is
 * not empty -- the file the tab's save replaces. */
static QString start(QProcess *daemon, const QString &work, const QString &body,
    const QString &drop_in)
{
	const QString etc = work + QStringLiteral("/etc");
	const QString run = work + QStringLiteral("/run");
	const QString wpa = work + QStringLiteral("/wpa");
	QDir().mkpath(etc + QStringLiteral("/conf.d"));
	QDir().mkpath(run);
	QDir().mkpath(wpa);

	QFile conf(etc + QStringLiteral("/netcfgd.conf"));
	if (!conf.open(QIODevice::WriteOnly)) {
		return QString();
	}
	conf.write(body.toUtf8());
	conf.close();
	if (!drop_in.isEmpty()) {
		QFile file(etc + QStringLiteral("/conf.d/firewall.conf"));
		if (!file.open(QIODevice::WriteOnly)) {
			return QString();
		}
		file.write(drop_in.toUtf8());
	}

	QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
	environment.insert(QStringLiteral("NCFG_CONFIG_DIR"), etc);
	environment.insert(QStringLiteral("NCFG_RUN_DIR"), run);
	// The control directory too, or the daemon sweeps the host's (0224).
	environment.insert(QStringLiteral("NCFG_WPA_CTRL_DIR"), wpa);
	daemon->setProcessEnvironment(environment);
	daemon->start(QStringLiteral(NETCFGD_BINARY), { QStringLiteral("--no-apply-on-start") });

	const QString socket = run + QStringLiteral("/netcfgd.sock");
	const QString listening = run + QStringLiteral("/fuzznet.sock");
	QElapsedTimer waited;
	waited.start();
	while (!QFile::exists(listening) && waited.elapsed() < 10000) {
		QThread::msleep(50);
	}
	return QFile::exists(listening) ? socket : QString();
}

static void stop(QProcess *daemon)
{
	daemon->kill();
	daemon->waitForFinished(2000);
}

/* The note after pressing Save, or `saved` where it went through. */
static QString press(ncfg_firewall_rule_dialog *dialog, const char *slot)
{
	QMetaObject::invokeMethod(dialog, slot);
	if (!dialog->outcome().isEmpty()) {
		return QStringLiteral("saved");
	}
	auto *note = dialog->findChild<QLabel *>(QStringLiteral("firewall_note"));
	return note ? note->text() : QStringLiteral("<no note>");
}

/* Every field of every rule, written out here rather than by the tab's own
 * block writer: comparing the writer's output before and after a save would
 * pass for a key the writer drops, since it would be missing from both. */
static QString dump(const ncfg_firewall_settings &settings)
{
	QStringList lines;
	const ncfg_firewall_chain_row *chains[] = { &settings.input, &settings.forward,
		&settings.output, &settings.prerouting, &settings.postrouting };
	lines << QStringLiteral("present=%1").arg(settings.present);
	lines << QStringLiteral("mangle=%1/%2").arg(settings.has_prerouting)
	             .arg(settings.has_postrouting);
	lines << QStringLiteral("presets=%1").arg(settings.presets.join(QLatin1Char(',')));
	QList<const ncfg_firewall_chain_row *> every(std::begin(chains), std::end(chains));
	/* The firewall's own chains, by name (10.1011). */
	for (const auto &own : settings.own_chains) {
		lines << QStringLiteral("own=%1").arg(own.name);
		every << &own.chain;
	}
	for (const ncfg_firewall_chain_row *chain : every) {
		lines << QStringLiteral("policy=%1").arg(chain->policy);
		for (const ncfg_firewall_slot_row &slot : chain->slot_list) {
			lines << QStringLiteral("slot|%1|%2|%3|%4")
			             .arg(slot.name, slot.action, slot.match)
			             .arg(slot.timeout);
		}
		for (const ncfg_firewall_rule_row &rule : chain->rules) {
			QStringList ports;
			for (int port : rule.ports) {
				ports << QString::number(port);
			}
			ports << rule.port_ranges;
			lines << QStringList { rule.name, rule.action, rule.protocol,
				ports.join(QLatin1Char(',')), rule.from.join(QLatin1Char(',')),
				rule.to.join(QLatin1Char(',')), rule.interface, rule.out_interface,
				rule.states.join(QLatin1Char(',')), rule.stations.join(QLatin1Char(',')),
				rule.hours, rule.days.join(QLatin1Char(',')),
				rule.translated ? QStringLiteral("translated") : QString(), rule.over,
				rule.log ? QStringLiteral("log") : QString() }
			             .join(QLatin1Char('|'));
			/* The keys added since, on a line of their own so the line
			 * above reads as it always has (0332, 0333, 0345, 10.997,
			 * 10.998). */
			QStringList types;
			for (int type : rule.icmp_types) {
				types << QString::number(type);
			}
			QStringList not_types;
			for (int type : rule.not_icmp_types) {
				not_types << QString::number(type);
			}
			lines << QStringList { QStringLiteral("  "),
				rule.reset ? QStringLiteral("reset") : QString(), rule.reject_with,
				types.join(QLatin1Char(',')), rule.source_ports.join(QLatin1Char(',')),
				rule.not_source_ports.join(QLatin1Char(',')), rule.not_from.join(QLatin1Char(',')),
				rule.not_to.join(QLatin1Char(',')), rule.not_ports.join(QLatin1Char(',')),
				rule.not_interfaces.join(QLatin1Char(',')),
				rule.not_out_interfaces.join(QLatin1Char(',')), rule.not_mac.join(QLatin1Char(',')),
				not_types.join(QLatin1Char(',')), rule.not_protocols.join(QLatin1Char(',')),
				rule.tcp_flags.join(QLatin1Char(',')), rule.not_tcp_flags.join(QLatin1Char(',')),
				rule.limit, rule.limit_over, QString::number(rule.connections_over), rule.user,
				rule.group, rule.not_users.join(QLatin1Char(',')),
				rule.not_groups.join(QLatin1Char(',')), rule.mark, rule.ct_mark,
				QString::number(rule.dscp), rule.set_mark, rule.set_ct_mark,
				QString::number(rule.set_dscp), rule.restore_mark ? QStringLiteral("restore") : QString(),
				rule.save_mark ? QStringLiteral("save") : QString(),
				rule.notrack ? QStringLiteral("notrack") : QString(),
				rule.spoofed ? QStringLiteral("spoofed") : QString(), rule.set_class,
				rule.jump, rule.over_by_destination ? QStringLiteral("per-dst") : QString() }
			             .join(QLatin1Char('|'));
		}
	}
	return lines.join(QLatin1Char('\n'));
}

static const char base[] =
    "global { control { root = \"any\" } }\n"
    "host_list \"kids\" { mac = [\"00:11:22:33:44:01\"]; address = [\"192.0.2.50\"] }\n"
    /* A preset from the library, outside the tab's drop-in (0341). */
    "preset \"mail\" { output { drop \"smtp\" { protocol = \"tcp\"; port = 25 } } }\n"
    /* The tree a rule's class is chosen in (10.1008). */
    "device dum0 { kind = \"dummy\"; qdisc { kind = \"htb\"; bandwidth = \"10mbit\"; "
    "default = \"rest\"; class \"tv\" { rate = \"5mbit\" }; class \"rest\" { rate = \"1mbit\" } } }\n";

static const char every_key[] =
    "firewall {\n"
    "\tpresets = [\"mail\"]\n"
    "\tinput {\n"
    "\t\tpolicy = \"drop\"\n"
    "\t\taccept \"established\" { state = [\"established\", \"related\"]; limit = \"1000/1s\" }\n"
    "\t\taccept \"ssh\" { protocol = \"tcp\"; port = [22, 2222]; "
    "from = [\"10.0.0.0/8\", \"fd00::/8\"]; interface = \"eth*\"; "
    "not_from = [\"10.0.0.5\"]; not_port = [2223]; source_port = \"1024-65535\"; "
    "not_source_port = 1900; not_interface = [\"eth9\"] }\n"
    "\t\treject \"kids\" { mac = [\"@host_list:kids\", \"aa:bb:cc:*\"]; log = true; "
    "connections_over = 6; "
    "reject_with = \"admin-prohibited\"; not_mac = [\"aa:bb:cc:dd:ee:ff\"] }\n"
    "\t\tdrop \"ssh-guard\" { protocol = \"tcp\"; port = 22; state = [\"new\"]; over = \"8/15m\"; "
    "tcp_flags = [\"syn\"]; not_tcp_flags = [\"ack\", \"rst\"] }\n"
    "\t}\n"
    "\tforward {\n"
    "\t\tpolicy = \"drop\"\n"
    "\t\tslot \"quarantine\" { action = \"drop\"; match = \"from\" }\n"
    "\t\tslot \"guests\" { action = \"accept\"; match = \"to\"; timeout = \"1h\" }\n"
    "\t\tdrop \"guest-lan\" { interface = \"guest0\"; out_interface = \"lan0\"; "
    "hours = \"22:00-07:00\"; days = [\"mon\", \"tue\"]; translated = true; "
    "not_out_interface = [\"wg*\"]; not_to = [\"192.0.2.1\"]; "
    /* 10.1009 */
    "over = \"5mbit\"; over_by = \"destination\" }\n"
    "\t\taccept \"out\" { out_interface = \"wan0\"; to = [\"@host_list:kids\", \"192.0.2.0/24\"]; "
    "protocol = \"tcp\"; port = \"8000-8010\" }\n"
    /* 10.1011 */
    "\t\tjump \"to-guard\" { protocol = \"tcp\"; port = 22; chain = \"guard\" }\n"
    "\t}\n"
    "\tchain \"guard\" {\n"
    "\t\tdrop \"flood\" { state = [\"new\"]; over = \"8/15m\" }\n"
    "\t\tgoto \"rest\" { chain = \"spare\" }\n"
    "\t}\n"
    "\tchain \"spare\" { }\n"
    "\toutput {\n"
    "\t\tpolicy = \"accept\"\n"
    "\t\taccept \"ping\" { protocol = \"icmp\"; icmp_type = 8; not_icmp_type = 0 }\n"
    "\t\treject \"ident\" { protocol = \"tcp\"; port = 113; reset = true; user = \"nobody\"; "
    "group = 0; not_user = [0]; not_group = [\"65534\"] }\n"
    "\t\tdrop \"odd\" { not_protocol = [\"tcp\", \"udp\", 89]; limit_over = \"5/1m\" }\n"
    /* 10.1010: a whole rule's rate in bytes. */
    "\t\tdrop \"police\" { limit_over = \"20mbit\" }\n"
    "\t}\n"
    /* 0346 */
    "\tprerouting {\n"
    "\t\tpolicy = \"accept\"\n"
    "\t\tcontinue \"voice\" { protocol = \"udp\"; port = 5060; set_mark = \"0x20/0xf0\"; "
    "save_mark = true; restore_mark = true; set_dscp = 46 }\n"
    "\t\tdrop \"marked\" { mark = \"0x3\"; ct_mark = \"0x5/0xf\"; dscp = 48 }\n"
    "\t\tcontinue \"ntp\" { protocol = \"udp\"; port = 123; notrack = true }\n"
    /* 10.1013 */
    "\t\tdrop \"spoofed\" { spoofed = true }\n"
    "\t}\n"
    "\tpostrouting {\n"
    "\t\tpolicy = \"drop\"\n"
    "\t\tcontinue \"conn\" { set_ct_mark = \"0x100\" }\n"
    "\t\taccept \"exp\" { protocol = 253 }\n"
    "\t\tcontinue \"tv\" { protocol = \"udp\"; port = 5004; set_class = \"dum0:tv\" }\n"
    "\t}\n"
    "}\n";

int main(int argc, char **argv)
{
	qputenv("QT_QPA_PLATFORM", "offscreen");
	QApplication app(argc, argv);

	if (!QFile::exists(QStringLiteral(NETCFGD_BINARY))) {
		fprintf(stderr, "firewall_load: skipping: %s is not built\n", NETCFGD_BINARY);
		return 0;
	}

	QTemporaryDir work;
	QProcess      daemon;
	const QString socket = start(&daemon, work.path(), QString::fromLatin1(base),
	    QString::fromLatin1(every_key));
	if (socket.isEmpty()) {
		fprintf(stderr, "firewall_load: the daemon never started\n");
		stop(&daemon);
		return 1;
	}
	ncfg_connection connection;
	QString         error;
	if (!connection.open(socket, &error)) {
		fprintf(stderr, "firewall_load: cannot reach the daemon: %s\n", qPrintable(error));
		stop(&daemon);
		return 1;
	}

	ncfg_firewall_settings loaded;
	check(connection.firewall(&loaded, &error) ? QStringLiteral("read") : error,
	    QStringLiteral("read"), "the firewall reads");
	check(QStringLiteral("%1 %2 %3 %4 %5/%6/%7")
	          .arg(QString::number(loaded.present), loaded.input.policy,
	              loaded.forward.policy, loaded.output.policy,
	              QString::number(loaded.input.rules.size()),
	              QString::number(loaded.forward.rules.size()),
	              QString::number(loaded.output.rules.size())),
	    QStringLiteral("1 drop drop accept 4/3/5"), "  every chain, its policy and its rules");
	/* 0341: the preset's rule is in its chain, under its preset's name, and
	 * a Save writes the list and leaves the rule to the preset. */
	check(QStringLiteral("%1 %2")
	          .arg(loaded.presets.join(QLatin1Char(',')),
	              loaded.output.rules.isEmpty() ? QString() : loaded.output.rules.last().name),
	    QStringLiteral("mail mail/smtp"), "  and the preset it uses, with its rule");
	/* The counts the check above asserts. This read `== 3` from before the
	 * SSH guard was the fourth input rule (10.885), so every check below was
	 * skipped in silence until 2026-11-21 -- the guard's own among them. */
	if (loaded.input.rules.size() == 4 && loaded.forward.rules.size() == 3) {
		const ncfg_firewall_rule_row &ssh = loaded.input.rules.at(1);
		check(QStringLiteral("%1 %2 %3:%4 %5 %6")
		          .arg(ssh.name, ssh.action, ssh.protocol)
		          .arg(ssh.ports.size() == 2 ? ssh.ports[1] : -1)
		          .arg(ssh.from.join(QLatin1Char(',')), ssh.interface),
		    QStringLiteral("ssh accept tcp:2222 10.0.0.0/8,fd00::/8 eth*"),
		    "  a rule's ports, sources and interface pattern");
		/* 0345 and 10.997: a Save that did not read them would widen it. */
		check(QStringLiteral("%1 %2 %3 %4 %5")
		          .arg(ssh.not_from.join(QLatin1Char(',')), ssh.not_ports.join(QLatin1Char(',')),
		              ssh.source_ports.join(QLatin1Char(',')),
		              ssh.not_source_ports.join(QLatin1Char(',')),
		              ssh.not_interfaces.join(QLatin1Char(','))),
		    QStringLiteral("10.0.0.5 2223 1024-65535 1900 eth9"),
		    "  and what it excludes, and its source ports");
		check(loaded.input.rules.at(2).reject_with, QStringLiteral("admin-prohibited"),
		    "  and a reject's answer (10.998)");
		check(QString::number(loaded.input.rules.at(2).connections_over), QStringLiteral("6"),
		    "  and a connection count per source (10.1001)");
		/* 0346: the mangle chains and what their rules set. */
		check(QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
		          .arg(loaded.has_prerouting ? QStringLiteral("pre") : QString(),
		              loaded.has_postrouting ? loaded.postrouting.policy : QString())
		          .arg(loaded.prerouting.rules.size())
		          .arg(loaded.prerouting.rules.isEmpty() ? QString()
		                                                 : loaded.prerouting.rules.at(0).action,
		              loaded.prerouting.rules.isEmpty() ? QString()
		                                                : loaded.prerouting.rules.at(0).set_mark)
		          .arg(loaded.prerouting.rules.isEmpty() ? -2 : loaded.prerouting.rules.at(0).set_dscp)
		          .arg(loaded.prerouting.rules.size() > 2 && loaded.prerouting.rules.at(2).notrack
		                   ? QStringLiteral("notrack") : QString()),
		    QStringLiteral("pre drop 4 continue 0x20/0xf0 46 notrack"),
		    "  and prerouting and postrouting, with what their rules set (0346)");
		check(loaded.postrouting.rules.size() > 1 && loaded.output.rules.size() > 2
		          ? loaded.postrouting.rules.at(1).protocol + QLatin1Char(' ') +
		                loaded.output.rules.at(2).not_protocols.join(QLatin1Char(','))
		          : QString(),
		    QStringLiteral("253 tcp,udp,ospf"),
		    "  and a protocol with no word by number, one with a word by it (10.1004)");
		check(loaded.output.rules.size() > 1
		          ? QStringLiteral("%1 %2 %3 %4")
		                .arg(loaded.output.rules.at(1).user, loaded.output.rules.at(1).group,
		                    loaded.output.rules.at(1).not_users.join(QLatin1Char(',')),
		                    loaded.output.rules.at(1).not_groups.join(QLatin1Char(',')))
		          : QString(),
		    QStringLiteral("nobody 0 0 65534"), "  and who sent it (10.1002)");
		check(loaded.postrouting.rules.size() > 2 ? loaded.postrouting.rules.at(2).set_class
		                                          : QStringLiteral("<missing>"),
		    QStringLiteral("dum0:tv"), "  and the class a rule queues in (10.1008)");
		check(!loaded.forward.rules.isEmpty()
		          ? loaded.forward.rules.at(0).over +
		                (loaded.forward.rules.at(0).over_by_destination
		                        ? QStringLiteral(" per destination") : QString())
		          : QStringLiteral("<missing>"),
		    QStringLiteral("5mbit per destination"),
		    "  and a rate in bytes, counted per destination (10.1009)");
		check(loaded.output.rules.size() > 3 ? loaded.output.rules.at(3).limit_over
		                                     : QStringLiteral("<missing>"),
		    QStringLiteral("20mbit"), "  and a whole rule's rate in bytes (10.1010)");
		/* 10.1011: the firewall's own chains, by name, and where jumps go. */
		QStringList owned;
		for (const auto &own : loaded.own_chains) {
			owned << QStringLiteral("%1:%2").arg(own.name).arg(own.chain.rules.size());
		}
		check(owned.join(QLatin1Char(' ')) + QLatin1Char(' ') +
		          loaded.forward.rules.at(2).action + QLatin1Char('>') +
		          loaded.forward.rules.at(2).jump +
		          (loaded.own_chains.isEmpty() || loaded.own_chains.at(0).chain.rules.size() < 2
		                  ? QString()
		                  : QLatin1Char(' ') + loaded.own_chains.at(0).chain.rules.at(1).action +
		                        QLatin1Char('>') + loaded.own_chains.at(0).chain.rules.at(1).jump),
		    QStringLiteral("guard:2 spare:0 jump>guard goto>spare"),
		    "  and the firewall's own chains, with where each jump goes (10.1011)");
		check(loaded.prerouting.rules.size() > 3 && loaded.prerouting.rules.at(3).spoofed
		          ? QStringLiteral("spoofed") : QStringLiteral("<not>"),
		    QStringLiteral("spoofed"), "  and the reverse-path check (10.1013)");
		check(loaded.input.rules.at(3).tcp_flags.join(QLatin1Char(',')) + QLatin1Char('/') +
		          loaded.input.rules.at(3).not_tcp_flags.join(QLatin1Char(',')),
		    QStringLiteral("syn/rst,ack"), "  and the TCP flags set and clear (10.999)");
		check(loaded.input.rules.at(0).states.join(QLatin1Char(',')),
		    QStringLiteral("established,related"), "  its states");
		check(loaded.input.rules.at(0).limit + QLatin1Char(' ') +
		          (loaded.output.rules.size() > 2 ? loaded.output.rules.at(2).limit_over : QString()),
		    QStringLiteral("1000/1s 5/60s"), "  and whole-rule rates, within and past (10.1000)");
		/* The list by name, not the addresses it stood for: a save would
		 * otherwise pin the rule to today's list. */
		check(loaded.input.rules.at(2).stations.join(QLatin1Char(',')),
		    QStringLiteral("@host_list:kids,aa:bb:cc:*"), "  its stations, the list named");
		check(loaded.forward.rules.at(0).out_interface, QStringLiteral("lan0"),
		    "  and where a forwarded packet leaves");
		check(loaded.forward.rules.at(0).hours + QLatin1Char(' ') +
		          loaded.forward.rules.at(0).days.join(QLatin1Char(',')),
		    QStringLiteral("22:00-07:00 mon,tue"), "  and its schedule (10.663)");
		/* A member the dialog did not read was one its Save deleted, which
		 * `form_coverage_gate` found for this one (10.684). */
		check(loaded.forward.rules.at(0).translated ? QStringLiteral("yes") : QStringLiteral("no"),
		    QStringLiteral("yes"), "  and that it matches translated connections (10.670)");
		/* The SSH guard of the holder's servers (10.885): a Save that did
		 * not read it would have dropped the guard and kept the drop. */
		check(loaded.input.rules.size() > 3 ? loaded.input.rules.at(3).over : QString(),
		    QStringLiteral("8/900s"), "  and a guard's per-source rate");
		/* 0331: a range, which a Save that read only numbers would delete. */
		check(loaded.forward.rules.at(1).port_ranges.join(QLatin1Char(',')),
		    QStringLiteral("8000-8010"), "  and a port range");
		/* 10.1005: the list's name, not the address it stands for, so a
		 * Save does not pin the rule to today's list. */
		check(loaded.forward.rules.at(1).to.join(QLatin1Char(',')),
		    QStringLiteral("@host_list:kids,192.0.2.0/24"), "  and a host list named in `to`");
		/* 0330: a Save that did not read it would stop the rule logging. */
		check(loaded.input.rules.size() > 2 && loaded.input.rules.at(2).log
		          ? QStringLiteral("yes") : QStringLiteral("no"),
		    QStringLiteral("yes"), "  and that a rule logs");
	}
	/* 0340: the tab has no editor for a slot, so it carries each whole. */
	check(loaded.forward.slot_list.size() == 2
	          ? QStringLiteral("%1 %2 %3 %4")
	                .arg(loaded.forward.slot_list.at(1).name, loaded.forward.slot_list.at(1).action,
	                    loaded.forward.slot_list.at(1).match)
	                .arg(loaded.forward.slot_list.at(1).timeout)
	          : QString::number(loaded.forward.slot_list.size()),
	    QStringLiteral("guests accept to 3600"), "  and a chain's slots, each whole");

	/* **Save with no change, and nothing moves.** The block the tab would
	 * write is compared before and after, so a key the round trip lost shows
	 * as a difference here rather than as a wider rule on a router. */
	const QString before = dump(loaded);
	{
		ncfg_firewall_rule_dialog dialog(&connection, loaded, QStringLiteral("forward"), 0);
		auto *from = dialog.findChild<QTimeEdit *>(QStringLiteral("firewall_hours_from"));
		auto *until = dialog.findChild<QTimeEdit *>(QStringLiteral("firewall_hours_to"));
		auto *timed = dialog.findChild<QCheckBox *>(QStringLiteral("firewall_hours"));
		check(from && until && timed && timed->isChecked()
		          ? from->time().toString(QStringLiteral("HH:mm")) + QLatin1Char('-') +
		                until->time().toString(QStringLiteral("HH:mm"))
		          : QStringLiteral("<no times>"),
		    QStringLiteral("22:00-07:00"), "a rule's hours are two times, not text");
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "a forward rule saves unchanged through the dialog");
	}
	/* The protocols a rule excludes are ticked, and one written by number
	 * has no box and is kept as read. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, loaded, QStringLiteral("output"), 2);
		auto *tcp = dialog.findChild<QCheckBox *>(QStringLiteral("firewall_not_protocols_tcp"));
		auto *udp = dialog.findChild<QCheckBox *>(QStringLiteral("firewall_not_protocols_udp"));
		auto *gre = dialog.findChild<QCheckBox *>(QStringLiteral("firewall_not_protocols_gre"));
		check(tcp && udp && gre && tcp->isChecked() && udp->isChecked() && !gre->isChecked()
		          ? QStringLiteral("ticked") : QStringLiteral("<not ticked>"),
		    QStringLiteral("ticked"), "a rule's excluded protocols are ticked, not typed");
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "  and the rule saves unchanged, 89 kept");
	}
	/* Who sent it: this machine's accounts offered, a number still typed. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, loaded, QStringLiteral("output"), 1);
		auto *who = dialog.findChild<QComboBox *>(QStringLiteral("firewall_user"));
		auto *which = dialog.findChild<QComboBox *>(QStringLiteral("firewall_group"));
		check(who && which && who->findText(QStringLiteral("root")) >= 0
		          ? who->currentText() + QLatin1Char('/') + which->currentText()
		          : QStringLiteral("<not offered>"),
		    QStringLiteral("nobody/0"), "a rule's sender is chosen from the accounts, or typed");
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "  and the rule saves unchanged");
	}
	/* The class a rule queues in is offered from the htb trees declared. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, loaded, QStringLiteral("postrouting"), 2);
		auto *queue = dialog.findChild<QComboBox *>(QStringLiteral("firewall_set_class"));
		check(queue && queue->findText(QStringLiteral("dum0:tv")) >= 0
		          ? queue->currentText() : QStringLiteral("<not offered>"),
		    QStringLiteral("dum0:tv"), "a rule's class is offered from the trees declared");
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "  and the rule saves unchanged");
	}
	/* A DSCP is chosen from 0 to 63 with the classes named. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, loaded, QStringLiteral("prerouting"), 0);
		auto *setting = dialog.findChild<QComboBox *>(QStringLiteral("firewall_set_dscp"));
		auto *matching = dialog.findChild<QComboBox *>(QStringLiteral("firewall_dscp"));
		check(setting && matching ? setting->currentText() + QLatin1Char('/') +
		                                matching->currentText()
		                          : QStringLiteral("<no choosers>"),
		    QStringLiteral("46 -- ef, expedited/none"), "a DSCP is chosen, its class named");
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "  and the rule saves unchanged");
	}
	ncfg_firewall_settings again;
	check(connection.firewall(&again, &error) ? dump(again) : error, before,
	    "  and netcfgd compiles back the firewall it had, whole");
	const QString written =
	    QFile(work.path() + QStringLiteral("/etc/conf.d/firewall.conf")).exists()
	        ? QStringLiteral("written") : QStringLiteral("missing");
	check(written, QStringLiteral("written"), "  into the firewall drop-in");

	/* A new rule lands at the end of its chain, which is where nftables
	 * meets it last. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, again, QStringLiteral("input"), -1);
		dialog.findChild<QLineEdit *>(QStringLiteral("firewall_name"))
		    ->setText(QStringLiteral("dns"));
		auto *protocol = dialog.findChild<QComboBox *>(QStringLiteral("firewall_protocol"));
		protocol->setCurrentIndex(protocol->findData(QStringLiteral("udp")));
		dialog.findChild<QLineEdit *>(QStringLiteral("firewall_ports"))
		    ->setText(QStringLiteral("53"));
		auto *on = dialog.findChild<QComboBox *>(QStringLiteral("firewall_interface"));
		/* The machine's links are offered, `lo` among them (the holder,
		 * 2026-12-13: choosers rather than text). */
		check(on && on->findText(QStringLiteral("lo")) > 0 ? QStringLiteral("offered")
		                                                   : QStringLiteral("not offered"),
		    QStringLiteral("offered"), "  the interface box offers the machine's links");
		on->setEditText(QStringLiteral("lan0"));
		dialog.findChild<QCheckBox *>(QStringLiteral("firewall_state_new"))->setChecked(true);
		check(press(&dialog, "submit"), QStringLiteral("saved"), "a new input rule saves");
	}
	check(connection.firewall(&again, &error) && again.input.rules.size() == 5
	        ? QStringLiteral("%1 %2 %3")
	              .arg(again.input.rules.last().name, again.input.rules.last().protocol,
	                  again.input.rules.last().states.join(QLatin1Char(',')))
	        : error,
	    QStringLiteral("dns udp new"), "  and lands last in its chain");

	/* Leaving by an interface means nothing where nothing leaves. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, again, QStringLiteral("input"), 0);
		dialog.findChild<QComboBox *>(QStringLiteral("firewall_out_interface"))
		    ->setEditText(QStringLiteral("wan0"));
		const QString said = press(&dialog, "submit");
		check(said.startsWith(QStringLiteral("only a forwarded packet")) ? QStringLiteral("refused")
		                                                                  : said,
		    QStringLiteral("refused"), "an input rule leaving by an interface is refused");
	}
	/* Ports belong to a protocol that has them. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, again, QStringLiteral("input"), 0);
		dialog.findChild<QLineEdit *>(QStringLiteral("firewall_ports"))
		    ->setText(QStringLiteral("80"));
		const QString said = press(&dialog, "submit");
		check(said.startsWith(QStringLiteral("only tcp, udp and sctp")) ? QStringLiteral("refused") : said,
		    QStringLiteral("refused"), "a port with no protocol is refused");
	}
	/* Moving a rule to another chain takes it out of the first. */
	{
		ncfg_firewall_rule_dialog dialog(&connection, again, QStringLiteral("input"), 4);
		auto *chain = dialog.findChild<QComboBox *>(QStringLiteral("firewall_chain"));
		chain->setCurrentIndex(chain->findData(QStringLiteral("forward")));
		check(press(&dialog, "submit"), QStringLiteral("saved"),
		    "a rule moved to another chain saves");
	}
	check(connection.firewall(&again, &error)
	        ? QStringLiteral("%1/%2 %3")
	              .arg(again.input.rules.size())
	              .arg(again.forward.rules.size())
	              .arg(again.forward.rules.isEmpty() ? QString() : again.forward.rules.last().name)
	        : error,
	    QStringLiteral("4/4 dns"), "  and is in the one it was moved to only");
	/* Delete, confirmed: the dialog asks first, so the write is made here as
	 * the dialog would make it, with the rule taken out. */
	{
		ncfg_firewall_settings next = again;
		next.forward.rules.removeLast();
		check(ncfg_firewall_write(&connection, next, &error) ? QStringLiteral("written") : error,
		    QStringLiteral("written"), "a rule removed writes");
		check(connection.firewall(&again, &error) ? dump(again) : error, before,
		    "  and the firewall is the one it started as");
	}
	stop(&daemon);

	/* **A firewall written by hand in netcfgd.conf is not taken over.** The
	 * drop-in is then a second `firewall` block, which the daemon refuses
	 * and says where the first is -- rather than an `override` leaving the
	 * hand-written block in place and silently dead. */
	QTemporaryDir by_hand;
	const QString second = start(&daemon, by_hand.path(),
	    QString::fromLatin1(base) + QString::fromLatin1(every_key), QString());
	ncfg_connection hand;
	if (second.isEmpty() || !hand.open(second, &error)) {
		fprintf(stderr, "firewall_load: the second daemon never started\n");
		stop(&daemon);
		return 1;
	}
	ncfg_firewall_settings in_conf;
	check(hand.firewall(&in_conf, &error) && in_conf.present ? QStringLiteral("read") : error,
	    QStringLiteral("read"), "a firewall in netcfgd.conf reads");
	const bool refused = !ncfg_firewall_write(&hand, in_conf, &error);
	check(refused && error.contains(QStringLiteral("netcfgd.conf")) ? QStringLiteral("refused")
	                                                                 : error,
	    QStringLiteral("refused"), "  and is not overwritten by a drop-in; the refusal names it");
	stop(&daemon);

	fprintf(stderr, "firewall_load: %s\n", failures ? "FAILED" : "all checks passed");
	return failures ? 1 : 0;
}
