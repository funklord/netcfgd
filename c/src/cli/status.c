/*
 * status.c -- `ncfg status`, which is the output this program is read for.
 *
 * WHY THE SHAPE IS WHAT IT IS
 *   A status listing is read to find out **why something is wrong**, so a line
 *   per feature per interface buries the one that matters. Every per-link
 *   setting below prints only when there is something to say: a radio that
 *   works needs no line about its kill switch, and an interface with no qdisc
 *   of netcfgd's needs no qdisc line. `ncfg explain interface` is the command
 *   that reports a field either way.
 *
 * THE ONE DISTINCTION THE FORMAT EXISTS TO CARRY
 *   `[reported, not applied]`. What something outside netcfgd published about
 *   an interface is shown **as reported**, because it is not applied: netcfgd
 *   reads that file and does nothing with it until an `addressing` source asks
 *   (0044, 0045, `doc/interface-report.md`). An operator who cannot see the
 *   difference between "the bearer is up" and "netcfgd configured the
 *   interface" has no way to tell which half is broken.
 */
#include "cli_internal.h"
#include "ncfg/schedule.h"
#include "ncfg/cli.h"

#include "ncfg/log.h"
#include "ncfg/nft.h"
#include "ncfg/station.h"

#include "ncfg_fuzznet.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/*
 * The word the Rust prints for an ownership, which is the enum's own name.
 *
 * **Not `ncfg_ownership_name`, and the difference is deliberate.** That one
 * gives the JSON spelling -- `ours`, `foreign` -- because that is what goes on
 * the wire. `ncfg status` prints the value with Rust's `Debug`, so what an
 * operator has been reading since M1 is `[Foreign]` with a capital letter, and
 * a port that printed the wire spelling here would have changed the output
 * while every test that reads JSON stayed green.
 */
static const char *ownership_word(int ownership)
{
	switch (ownership) {
	case NCFG_OWNERSHIP_OURS:
		return "Ours";
	case NCFG_OWNERSHIP_FOREIGN:
		return "Foreign";
	case NCFG_OWNERSHIP_UNKNOWN:
		return "Unknown";
	default:
		/* value.h's rule: a plausible word for a value that is not one is
		 * worse than no word. */
		return "?";
	}
}

/* Whether a name is in one of the observation's "netcfgd did this" lists. */
static int listed(char *const *names, size_t count, const char *name)
{
	size_t at;

	for (at = 0; at < count; at++) {
		if (names[at] && strcmp(names[at], name) == 0) {
			return 1;
		}
	}
	return 0;
}

/*
 * The per-link lines that are neither an address nor a VLAN.
 *
 * Split out when the radio line arrived and the function passed what the style
 * allows.
 */
static void print_link_settings(const ncfg_observed_link_t *link,
    const ncfg_observed_t *observed)
{
	size_t at;

	if (link->offload_count > 0) {
		ncfg_out_write("    offloads");
		for (at = 0; at < link->offload_count; at++) {
			ncfg_out_writef(" %s", link->offloads[at]);
		}
		ncfg_out_line("");
	}
	/*
	 * **What the driver says, where it says it** (project.md 10.921): the
	 * link mode, the ring sizes against their maxima, and the wake-on-LAN
	 * modes on against those it supports. The plan's warnings and the apply's
	 * refusals send an operator here for exactly these -- "past the maximum
	 * `ncfg status` shows", "the ones it does" -- and until now none of them
	 * was shown. Nothing for a device that reports none, which is every
	 * virtual one.
	 */
	if (link->speed.has || link->autoneg.has) {
		ncfg_out_write("    link");
		if (link->speed.has) {
			ncfg_out_writef(" %lld Mb/s", (long long)link->speed.value);
		}
		if (link->duplex) {
			ncfg_out_writef(" %s duplex", link->duplex);
		}
		if (link->autoneg.has) {
			ncfg_out_write(link->autoneg.value ? ", negotiated" : ", forced");
		}
		ncfg_out_line("");
	}
	/* Which bridge or bond holds it, and whether it is an isolated port
	 * (10.924): `isolated = true` on a guest port is a promise about who
	 * reaches whom, and the one place to see that it took is here. */
	if (link->master) {
		ncfg_out_writef("    port of %s%s\n", link->master,
		    link->port_isolated ? ", isolated" : "");
	}
	if (link->rx_ring.has && link->tx_ring.has) {
		ncfg_out_writef("    rings rx %lld", (long long)link->rx_ring.value);
		if (link->rx_ring_max.has) {
			ncfg_out_writef(" of %lld", (long long)link->rx_ring_max.value);
		}
		ncfg_out_writef(", tx %lld", (long long)link->tx_ring.value);
		if (link->tx_ring_max.has) {
			ncfg_out_writef(" of %lld", (long long)link->tx_ring_max.value);
		}
		ncfg_out_line("");
	}
	if (link->wol.has && link->wol_supported.has) {
		char on[16];
		char can[16];

		ncfg_wol_text((uint32_t)link->wol.value & NCFG_WOL_MANAGED, on, sizeof(on));
		ncfg_wol_text((uint32_t)link->wol_supported.value & NCFG_WOL_MANAGED, can,
		    sizeof(can));
		ncfg_out_writef("    wake-on-LAN %s, can %s\n", on, can);
	}
	if (link->qdisc) {
		char shaped[96];
		const char *ours = listed(observed->qdisc_applied, observed->qdisc_applied_count,
		    link->name) ? "" : " [kernel default or set elsewhere]";

		shaped[0] = '\0';
		if (link->qdisc_bandwidth_bits.has) {
			const char *inbound = link->qdisc_ingress ? " inbound" : "";

			(void)snprintf(shaped, sizeof(shaped), " at %lld bit/s%s",
			    (long long)link->qdisc_bandwidth_bits.value, inbound);
		}
		ncfg_out_writef("    qdisc %s%s%s%s\n", link->qdisc, shaped,
		    link->qdisc_nat ? ", per host behind NAT" : "", ours);
		/* netcfgd's htb tree, as the planner compares it (10.1008). */
		if (link->qdisc_tree) {
			ncfg_out_writef("    classes %s\n", link->qdisc_tree);
		}
	}
	if (link->ingress_redirect) {
		ncfg_out_writef("    ingress redirected to %s\n", link->ingress_redirect);
	}
	if (listed(observed->nat, observed->nat_count, link->name)) {
		ncfg_out_line("    masquerade");
	}
	/* Each port the table forwards from this link (0298), as installed --
	 * read back from the kernel, not from the document. */
	{
		size_t one;

		for (one = 0; one < observed->port_forward_count; one++) {
			const ncfg_observed_forward_t *forward = &observed->port_forwards[one];

			if (forward->interface && strcmp(forward->interface, link->name) == 0 &&
			    (!forward->kind || strcmp(forward->kind, "forward") == 0)) {
				ncfg_out_writef("    forwards %s %lld to %s:%lld%s%s (%s)\n",
				    forward->protocol ? forward->protocol : "?", (long long)forward->port,
				    forward->to ? forward->to : "?", (long long)forward->to_port,
				    forward->from ? " from " : "", forward->from ? forward->from : "",
				    forward->name ? forward->name : "?");
			} else if (forward->interface && strcmp(forward->interface, link->name) == 0) {
				/* Its reflection and return path (0299), under the forward. */
				ncfg_out_writef("      %s %s\n", forward->kind,
				    strcmp(forward->kind, "reflect") == 0
				        ? (forward->address ? forward->address : "?")
				        : (forward->via ? forward->via : "?"));
			}
		}
	}
	if (link->forwarding.has && link->forwarding.value) {
		ncfg_out_line("    forwarding");
	}
	/*
	 * Only when it is off. A radio that works needs no line, and an operator
	 * scanning this list is looking for the reason something does not work.
	 */
	if (link->rfkill && ncfg_rfkill_blocked(link->rfkill)) {
		const char *which = link->rfkill->hard ? "hardware" : "software";

		ncfg_out_writef("    radio off [%s block at %s]\n", which,
		    link->rfkill->switch_ ? link->rfkill->switch_ : "");
	}
}

/*
 * The Bluetooth adapters, which are not links and so are not in the walk above.
 *
 * **The observation has carried these all along and nothing showed them.**
 * `observed.json` holds them -- `tests/live/bluetooth.sh` asserts that and
 * always passed -- while `ncfg status` listed links only, so the check beside
 * it, "netcfgd reports the adapter it can see", had never passed for either
 * implementation. A reader with no adapter in the output cannot tell an absent
 * adapter from an unreported one.
 *
 * Its own section because an adapter is its own thing: `observed.h` says why it
 * is not a link -- no address, no mtu, no place in netlink -- and a PAN
 * connection through it produces a `bnep0` that IS a link and appears above
 * with no special case.
 *
 * Nothing at all where there are none, which is section 4.6's rule for the run
 * directory applied to the output: what is shown reflects use rather than
 * capability, and a machine with no Bluetooth should not gain a heading saying
 * so.
 *
 * The switch is spelled the way a link's is, deliberately -- the same words in
 * the same shape, because it is the same question about a different radio.
 */
static void print_bluetooth(const ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; at < observed->bluetooth_count; at++) {
		const ncfg_observed_bluetooth_t *adapter = &observed->bluetooth[at];

		if (!adapter->name) {
			continue;
		}
		ncfg_out_writef("%s bluetooth\n", adapter->name);
		if (adapter->rfkill && ncfg_rfkill_blocked(adapter->rfkill)) {
			const char *which = adapter->rfkill->hard ? "hardware" : "software";

			ncfg_out_writef("    radio off [%s block at %s]\n", which,
			    adapter->rfkill->switch_ ? adapter->rfkill->switch_ : "");
		}
	}
}

/*
 * What each linkset settled on, and why each loser lost.
 *
 * **The losers are the point.** "This machine is on the modem" is visible from
 * the routing table; "because the cable has no carrier and the office wifi is
 * out of range" is not visible anywhere else, and it is the whole of what
 * somebody asking "why am I on the modem" wants.
 */
/*
 * The firewall netcfgd's table holds, as rules (0295, 10.592): what the holder
 * asked `ncfg status` to show. One line per kernel rule, in the order they
 * run, so a written rule with several values reads as the several rules it
 * became; a rule netcfgd could not read is named with the reason, because it
 * is somebody's edit inside netcfgd's table and the next apply replaces it.
 * Each line ends with what its counter has matched, counted from the last
 * time netcfgd replaced the table (10.901).
 */
static void print_firewall(const ncfg_observed_t *observed)
{
	/* The seven kernel chains (0346): the raw ones are their hook's, ahead
	 * of connection tracking, and said so. */
	static const char *const labels[NCFG_NFT_FILTER_CHAIN_COUNT] = { "input", "forward",
		"output", "prerouting", "postrouting", "prerouting, before connection tracking",
		"output, before connection tracking" };
	const ncfg_observed_firewall_t *firewall = observed->firewall;
	const char                     *policies[NCFG_NFT_FILTER_CHAIN_COUNT];
	size_t                          c;
	size_t                          at;
	size_t                          member;

	if (!firewall) {
		return;
	}
	policies[0] = firewall->input;
	policies[1] = firewall->forward;
	policies[2] = firewall->output;
	policies[3] = firewall->prerouting;
	policies[4] = firewall->postrouting;
	policies[5] = NULL;
	policies[6] = NULL;
	ncfg_out_line("");
	ncfg_out_line("firewall (netcfgd's nftables table)");
	/* The kernel's chains of the firewall's, then its own (10.1011). */
	for (c = 0; c < NCFG_NFT_FILTER_CHAIN_COUNT + firewall->chain_count; c++) {
		char        own[NCFG_NFT_NAME_MAX];
		const char *kernel = c < NCFG_NFT_FILTER_CHAIN_COUNT ? ncfg_nft_filter_chain(c) : own;
		int         held = 0;

		if (c >= NCFG_NFT_FILTER_CHAIN_COUNT) {
			(void)snprintf(own, sizeof(own), "%s%s", NCFG_NFT_CHAIN_USER_PREFIX,
			    firewall->chains[c - NCFG_NFT_FILTER_CHAIN_COUNT]);
		}
		for (at = 0; at < firewall->rule_count; at++) {
			held = held || (firewall->rules[at].chain &&
			    strcmp(firewall->rules[at].chain, kernel) == 0);
		}
		/* The three filter chains always; the rest where the kernel has them. */
		if (c >= NCFG_NFT_FILTER_CHAIN_COUNT) {
			ncfg_out_writef("  chain %s:\n", firewall->chains[c - NCFG_NFT_FILTER_CHAIN_COUNT]);
		} else if (c >= 3u && !policies[c] && !held) {
			continue;
		} else if (c >= 5u) {
			ncfg_out_writef("  %s:\n", labels[c]);
		} else {
			ncfg_out_writef("  %s: policy %s\n", labels[c],
			    policies[c] ? policies[c] : "absent");
		}
		/* The slots first, as the kernel meets them (0340): one line a
		 * family, with what its rule has matched. */
		for (at = 0; at < firewall->slot_count; at++) {
			const ncfg_observed_firewall_slot_t *slot = &firewall->slots[at];

			if (!slot->chain || strcmp(slot->chain, kernel) != 0) {
				continue;
			}
			/* `none` only counts, a set other rules name (10.933). */
			ncfg_out_writef("    slot %s: %s what it holds, matched %s, %s", slot->name,
			    slot->action && strcmp(slot->action, "none") == 0 ? "counts" : slot->action,
			    slot->match && strcmp(slot->match, "to") == 0
			        ? "by destination" : "by source", slot->ipv6 ? "IPv6" : "IPv4");
			if (slot->packets.has) {
				ncfg_out_writef(": %lld %s, %lld bytes", (long long)slot->packets.value,
				    slot->packets.value == 1 ? "packet" : "packets",
				    (long long)(slot->bytes.has ? slot->bytes.value : 0));
			}
			ncfg_out_line("");
			for (member = 0; member < slot->member_count; member++) {
				ncfg_out_writef("      %s\n", slot->members[member]);
			}
		}
		for (at = 0; at < firewall->rule_count; at++) {
			const ncfg_observed_firewall_rule_t *rule = &firewall->rules[at];
			size_t                               state;

			if (strcmp(rule->chain, kernel) != 0) {
				continue;
			}
			ncfg_out_writef("    %s %s", rule->action, rule->name);
			if (rule->protocol && strcmp(rule->protocol, "any") != 0) {
				ncfg_out_writef(" protocol %s", rule->protocol);
			}
			if (rule->port.has) {
				ncfg_out_writef(" port %lld", (long long)rule->port.value);
			}
			if (rule->port_range) {
				ncfg_out_writef(" port %s", rule->port_range);
			}
			if (rule->source_port) {
				ncfg_out_writef(" source_port %s", rule->source_port);
			}
			if (rule->reset) {
				ncfg_out_writef(" with a reset");
			}
			if (rule->reject_with) {
				ncfg_out_writef(" with %s", rule->reject_with);
			}
			if (rule->limit) {
				ncfg_out_writef(" limit %s", rule->limit);
			}
			if (rule->user) {
				ncfg_out_writef(" user %s", rule->user);
			}
			/* Marks and DSCP, matched and set (0346). */
			if (rule->mark) {
				ncfg_out_writef(" mark %s", rule->mark);
			}
			if (rule->ct_mark) {
				ncfg_out_writef(" ct_mark %s", rule->ct_mark);
			}
			if (rule->dscp.has) {
				ncfg_out_writef(" dscp %lld", (long long)rule->dscp.value);
			}
			if (rule->notrack) {
				ncfg_out_writef(" notrack");
			}
			if (rule->restore_mark) {
				ncfg_out_writef(" restore_mark");
			}
			if (rule->set_mark) {
				ncfg_out_writef(" set_mark %s", rule->set_mark);
			}
			if (rule->jump) {
				ncfg_out_writef(" to chain %s", rule->jump);
			}
			if (rule->spoofed) {
				ncfg_out_writef(" spoofed");
			}
			if (rule->to_type) {
				ncfg_out_writef(" to %s", rule->to_type);
			}
			if (rule->class_id) {
				ncfg_out_writef(" class %x:%x", (unsigned)((uint64_t)rule->class_id >> 16),
				    (unsigned)(rule->class_id & 0xffff));
			}
			if (rule->save_mark) {
				ncfg_out_writef(" save_mark");
			}
			if (rule->set_ct_mark) {
				ncfg_out_writef(" set_ct_mark %s", rule->set_ct_mark);
			}
			if (rule->set_dscp.has) {
				ncfg_out_writef(" set_dscp %lld", (long long)rule->set_dscp.value);
			}
			if (rule->group) {
				ncfg_out_writef(" group %s", rule->group);
			}
			if (rule->connections_over) {
				ncfg_out_writef(" connections_over %lld", (long long)rule->connections_over);
			}
			if (rule->limit_over) {
				ncfg_out_writef(" limit_over %s", rule->limit_over);
			}
			if (rule->tcp_flags) {
				ncfg_out_writef(" tcp_flags %s", rule->tcp_flags);
			}
			if (rule->not_tcp_flags) {
				ncfg_out_writef(" not_tcp_flags %s", rule->not_tcp_flags);
			}
			if (rule->icmp_type.has) {
				ncfg_out_writef(" type %lld", (long long)rule->icmp_type.value);
			}
			if (rule->from) {
				ncfg_out_writef(" from %s", rule->from);
			}
			if (rule->to) {
				ncfg_out_writef(" to %s", rule->to);
			}
			if (rule->interface) {
				ncfg_out_writef(" interface %s", rule->interface);
			}
			if (rule->out_interface) {
				ncfg_out_writef(" out_interface %s", rule->out_interface);
			}
			/* What the packet must not be (0345), each list as `not_KEY A,B`. */
			{
				struct {
					const char  *key;
					char *const *list;
					size_t       count;
				} nots[] = {
					{ "not_protocol", rule->not_protocols, rule->not_protocol_count },
					{ "not_port", rule->not_ports, rule->not_port_count },
					{ "not_type", rule->not_icmp_types, rule->not_icmp_type_count },
					{ "not_from", rule->not_from, rule->not_from_count },
					{ "not_to", rule->not_to, rule->not_to_count },
					{ "not_interface", rule->not_interfaces, rule->not_interface_count },
					{ "not_out_interface", rule->not_out_interfaces,
					    rule->not_out_interface_count },
					{ "not_mac", rule->not_mac, rule->not_mac_count },
					{ "not_source_port", rule->not_source_ports,
					    rule->not_source_port_count },
					{ "not_user", rule->not_users, rule->not_user_count },
					{ "not_group", rule->not_groups, rule->not_group_count },
				};
				size_t n;
				size_t one;

				for (n = 0; n < sizeof(nots) / sizeof(nots[0]); n++) {
					for (one = 0; one < nots[n].count; one++) {
						if (one == 0u) {
							ncfg_out_writef(" %s ", nots[n].key);
						} else {
							ncfg_out_writef(",");
						}
						ncfg_out_writef("%s", nots[n].list[one]);
					}
				}
			}
			if (rule->time) {
				ncfg_schedule_piece_t piece;
				char                  shown[64];

				/* The kernel's clock, said as such: a person reading `07:00`
				 * would otherwise take it for their own. */
				if (ncfg_schedule_piece_read(rule->time, &piece)) {
					ncfg_schedule_piece_describe(&piece, shown, sizeof(shown));
					ncfg_out_writef(" time %s", shown);
				} else {
					ncfg_out_writef(" time %s", rule->time);
				}
			}
			for (state = 0; state < rule->state_count; state++) {
				ncfg_out_writef("%s%s", state ? "," : " state ", rule->states[state]);
			}
			if (rule->mac) {
				ncfg_out_writef(" mac %s", rule->mac);
			}
			/* A meter, and where a log counts it for its verdict (0338), the
			 * verdict's rule saying where its answer comes from. */
			if (rule->over) {
				ncfg_out_writef(" over %s", rule->over);
			}
			if (rule->marked && !rule->over) {
				ncfg_out_writef(" over, as its log counted");
			}
			/* What it has matched since the table was last replaced
			 * (10.901): the answer to "is my rule doing anything". */
			if (rule->packets.has) {
				ncfg_out_writef(": %lld %s, %lld bytes", (long long)rule->packets.value,
				    rule->packets.value == 1 ? "packet" : "packets",
				    (long long)(rule->bytes.has ? rule->bytes.value : 0));
			}
			ncfg_out_line("");
		}
	}
	for (at = 0; at < firewall->unread_count; at++) {
		ncfg_out_writef("  not netcfgd's as written: %s\n", firewall->unread[at]);
	}
}

/*
 * **What netcfgd delivered for name resolution, per scope** (project.md
 * 10.925): the mode, the servers and the routing domains it handed over.
 * "Which resolver am I using" is the first thing asked of a network tool, and
 * the observation has carried these records since the DNS backends came in,
 * read only by the planner. Nothing where netcfgd manages no DNS.
 */
static void print_dns(const ncfg_observed_t *observed)
{
	size_t at;
	size_t one;

	if (observed->dns_count == 0u) {
		return;
	}
	ncfg_out_line("");
	ncfg_out_line("DNS delivered");
	for (at = 0; at < observed->dns_count; at++) {
		const ncfg_applied_dns_t *applied = &observed->dns[at];
		const ncfg_dns_policy_t  *policy = &applied->policy;

		ncfg_out_writef("  %s: %s", applied->scope ? applied->scope : "?",
		    ncfg_dns_mode_name(policy->mode.mode));
		for (one = 0; one < policy->server_count; one++) {
			ncfg_out_writef("%s%s", one ? " " : ", servers ",
			    policy->servers[one].addr ? policy->servers[one].addr : "?");
		}
		for (one = 0; one < policy->domain_count; one++) {
			ncfg_out_writef("%s%s%s", one ? " " : ", domains ",
			    policy->domains[one].exclusive ? "~" : "", policy->domains[one].suffix);
		}
		for (one = 0; one < policy->search_count; one++) {
			ncfg_out_writef("%s%s", one ? " " : ", search ", policy->search[one]);
		}
		ncfg_out_line("");
	}
}

/*
 * **The policy routing rules** (10.925), with whose they are, as a route is
 * shown. The kernel's own three -- local, main and default, with no selector
 * -- are left out: every machine has them, and a section that always opens
 * with them hides the rule somebody is looking for.
 */
static int kernel_default_rule(const ncfg_observed_rule_t *rule)
{
	return (rule->priority == 0 || rule->priority == 32766 || rule->priority == 32767) &&
	    !rule->from && !rule->to && !rule->iif && !rule->oif && !rule->fwmark.has;
}

static void print_rules(const ncfg_observed_t *observed)
{
	size_t at;
	int    headed = 0;

	for (at = 0; at < observed->rule_count; at++) {
		const ncfg_observed_rule_t *rule = &observed->rules[at];

		if (kernel_default_rule(rule)) {
			continue;
		}
		if (!headed) {
			ncfg_out_line("");
			ncfg_out_line("routing rules");
			headed = 1;
		}
		ncfg_out_writef("  %lld%s", (long long)rule->priority, rule->invert ? " not" : "");
		if (rule->from) {
			ncfg_out_writef(" from %s", rule->from);
		}
		if (rule->to) {
			ncfg_out_writef(" to %s", rule->to);
		}
		if (rule->iif) {
			ncfg_out_writef(" iif %s", rule->iif);
		}
		if (rule->oif) {
			ncfg_out_writef(" oif %s", rule->oif);
		}
		if (rule->fwmark.has) {
			ncfg_out_writef(" fwmark %lld", (long long)rule->fwmark.value);
		}
		if (rule->table.has) {
			ncfg_out_writef(" table %lld", (long long)rule->table.value);
		} else {
			ncfg_out_writef(" %s", ncfg_rule_action_name(rule->action));
		}
		ncfg_out_writef(" [%s]\n", ownership_word(rule->ownership));
	}
}

/*
 * Who holds which address from netcfgd's DHCP servers (0303), per interface:
 * UniFi's client list, from the lease file 0297 put under /run. The name is
 * the one the client sent, where it is a plain host name.
 */
static void print_leases(const ncfg_observed_t *observed)
{
	size_t at;
	size_t one;
	int    headed = 0;

	for (at = 0; at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];

		if (backend->kind != NCFG_BACKEND_DHCP_SERVER || !backend->lease_count) {
			continue;
		}
		if (!headed) {
			ncfg_out_line("");
			ncfg_out_line("DHCP leases");
			headed = 1;
		}
		ncfg_out_writef("  %s: %zu\n", backend->interface ? backend->interface : "?",
		    backend->lease_count);
		for (one = 0; one < backend->lease_count; one++) {
			const ncfg_observed_lease_t *lease = &backend->leases[one];

			ncfg_out_writef("    %s", lease->address);
			if (lease->mac && lease->mac[0]) {
				ncfg_out_writef(" %s", lease->mac);
			}
			if (lease->hostname && lease->hostname[0]) {
				char named[NCFG_CLI_TEXT_MAX];

				/* What the device calls itself. */
				(void)snprintf(named, sizeof(named), "%s", lease->hostname);
				ncfg_out_writef(" %s", ncfg_cli_plain(named));
			}
			if (lease->expires == 0) {
				ncfg_out_write(" (never expires)");
			}
			ncfg_out_line("");
		}
	}
}

/*
 * What an upstream delegated, by the interface its DHCPv6 client ran on.
 *
 * **Observed since the delegation work and printed by nothing**, so "which
 * prefix did the ISP give this router" had no answer from any client of
 * netcfgd, though `advertise` and an interface's `prefix` reference are built
 * on it. Told rather than read (observed.h): the client's hook writes it.
 */
static void print_delegations(const ncfg_observed_t *observed)
{
	size_t at;
	size_t one;

	if (!observed->delegation_count) {
		return;
	}
	ncfg_out_line("");
	ncfg_out_line("Delegated prefixes");
	for (at = 0; at < observed->delegation_count; at++) {
		const ncfg_delegation_t *delegation = &observed->delegations[at];

		ncfg_out_writef("  %s:", delegation->interface ? delegation->interface : "?");
		if (!delegation->prefix_count) {
			ncfg_out_write(" none in the lease");
		}
		for (one = 0; one < delegation->prefix_count; one++) {
			ncfg_out_writef(" %s", delegation->prefixes[one]);
		}
		ncfg_out_line("");
	}
}

static void print_linksets(const ncfg_observed_t *observed)
{
	size_t set;

	for (set = 0; set < observed->linkset_count; set++) {
		const ncfg_chosen_t *chosen = &observed->linksets[set];
		size_t member;

		ncfg_out_line("");
		if (chosen->active) {
			const char *on = "";
			char where[128];

			where[0] = '\0';
			if (chosen->interface && strcmp(chosen->interface, chosen->active) != 0) {
				(void)snprintf(where, sizeof(where), " on %s", chosen->interface);
				on = where;
			}
			ncfg_out_writef("linkset %s using %s%s\n", chosen->name, chosen->active, on);
		} else {
			ncfg_out_writef("linkset %s using nothing\n", chosen->name);
		}
		for (member = 0; member < chosen->member_count; member++) {
			const ncfg_standing_t *standing = &chosen->members[member];
			const char *why = "ready";

			/* The winner is named above; what each line adds is the standing
			 * of the ones that are not carrying anything. */
			if (chosen->active && standing->name &&
			    strcmp(chosen->active, standing->name) == 0) {
				continue;
			}
			if (standing->ineligible.has) {
				const char *named = ncfg_ineligible_name((int)standing->ineligible.value);

				why = named ? named : "?";
			}
			ncfg_out_writef("    %s [%s]\n", standing->name, why);
		}
	}
}

/* What something outside netcfgd published about this interface. */
static void print_report(const ncfg_observed_t *observed, const char *name)
{
	size_t at;

	for (at = 0; at < observed->report_count; at++) {
		const ncfg_observed_report_t *report = &observed->reports[at];
		size_t one;

		if (!report->interface || strcmp(report->interface, name) != 0) {
			continue;
		}
		for (one = 0; one < report->address_count; one++) {
			ncfg_out_writef("    %s [reported, not applied]\n", report->addresses[one]);
		}
		for (one = 0; one < report->gateway_count; one++) {
			ncfg_out_writef("    via %s [reported, not applied]\n",
			    report->gateways[one]);
		}
		if (report->nameserver_count > 0) {
			ncfg_out_write("    nameservers");
			for (one = 0; one < report->nameserver_count; one++) {
				ncfg_out_writef(" %s", report->nameservers[one]);
			}
			ncfg_out_line(" [reported, not applied]");
		}
		/* The Rust takes the first report for an interface and stops; a
		 * second one for the same name would be the writer's fault, and
		 * printing both would make one bearer look like two. */
		return;
	}
}

/*
 * A card's physical ports, and what each is running as.
 *
 * Said because one in InfiniBand mode has no Ethernet interface, and a
 * configuration naming one meets an interface that is not there with nothing
 * else on this screen saying why (doc/journal.md 10.586). A port running as
 * Ethernet names the interface it became; one running as InfiniBand says so,
 * names its RDMA device, and gives the command that switches it -- devlink's,
 * the vendor-neutral one, which lasts until the driver reloads.
 *
 * Nothing where devlink describes no physical port, which is most laptops.
 */
static void print_ports(const ncfg_observed_t *observed)
{
	size_t at;

	if (observed->port_count == 0) {
		return;
	}
	ncfg_out_line("");
	ncfg_out_line("card ports:");
	for (at = 0; at < observed->port_count; at++) {
		const ncfg_observed_port_t *port = &observed->ports[at];
		const char                 *device = port->device ? port->device : "?";
		const char                 *type = port->type ? port->type : "?";

		if (strcmp(type, "eth") == 0) {
			ncfg_out_writef("  %s port %lld: Ethernet, %s\n", device, (long long)port->index,
			    port->interface ? port->interface : "no interface yet");
		} else if (strcmp(type, "ib") == 0) {
			ncfg_out_writef("  %s port %lld: InfiniBand%s%s, so no Ethernet interface\n",
			    device, (long long)port->index, port->rdma ? ", " : "",
			    port->rdma ? port->rdma : "");
			ncfg_out_writef("    `devlink port set %s/%lld type eth` switches it until the "
			    "driver reloads\n", device, (long long)port->index);
		} else {
			ncfg_out_writef("  %s port %lld: %s\n", device, (long long)port->index,
			    strcmp(type, "auto") == 0 ? "chooses its type from what it is plugged into" :
			    "no type set yet");
		}
	}
}

/*
 * Who set it, in words, where a daemon heard. NULL for a word this build does
 * not know, which prints nothing rather than the raw word.
 *
 * `user` gets its three usual sources named, because the kernel cannot tell
 * them apart and "user" alone reads as "you", when the commonest one on a
 * machine netcfgd manages is netcfgd's own `global { regdom }`.
 */
static const char *regdom_setter_text(const char *set_by)
{
	if (strcmp(set_by, "access_point") == 0) {
		return "the access point this machine is associated to";
	}
	if (strcmp(set_by, "user") == 0) {
		return "user space -- global { regdom }, iw reg set, or an access point run here";
	}
	if (strcmp(set_by, "driver") == 0) {
		return "the wireless card's driver";
	}
	if (strcmp(set_by, "kernel") == 0) {
		return "the kernel's own default";
	}
	return NULL;
}

/*
 * The wireless regulatory domain the observation read.
 *
 * Decision 0296 is why it is said: doc/journal.md 10.585 measured that a country
 * set by hand strands a machine in that country's gaps and that the world
 * domain has no 6 GHz, and either way the network is simply not there. This
 * line is what makes that something to act on. The world domain gets the
 * consequence spelled out, since `00` alone says nothing to most people.
 *
 * Nothing where the observation has none -- no radio, or a kernel that would
 * not say -- by `print_bluetooth`'s rule; the observer has already left a note
 * where it could not ask.
 *
 * Who set it follows where a daemon heard the change (`regdom_set_by`), which
 * is what tells a country adopted from an access point from one set by hand
 * -- the two look identical otherwise, and only one of them moves with the
 * machine.
 */
static void print_regdom(const ncfg_observed_t *observed)
{
	const char *setter = observed->regdom_set_by ?
	    regdom_setter_text(observed->regdom_set_by) : NULL;

	if (!observed->regdom) {
		return;
	}
	ncfg_out_line("");
	if (strcmp(observed->regdom, "00") == 0) {
		ncfg_out_line("wireless regulatory domain: 00, the world domain. No country is set,");
		ncfg_out_line("so 6 GHz is off and some channels only listen until a network says");
		ncfg_out_line("where this machine is.");
		if (setter) {
			ncfg_out_writef("set by %s.\n", setter);
		}
		return;
	}
	if (setter) {
		ncfg_out_writef("wireless regulatory domain: %s, set by %s\n", observed->regdom,
		    setter);
		return;
	}
	ncfg_out_writef("wireless regulatory domain: %s\n", observed->regdom);
}

/* The value after `name=` on its own line of `text`, into `out`, or 0. */
static int node_value(const char *text, const char *name, char *out, size_t out_size)
{
	size_t      length = strlen(name);
	const char *line = text;

	while (line && *line) {
		const char *end = strchr(line, '\n');
		size_t      span = end ? (size_t)(end - line) : strlen(line);

		if (span > length && strncmp(line, name, length) == 0 && line[length] == '=') {
			span -= length + 1u;
			if (span >= out_size) {
				return 0;
			}
			memcpy(out, line + length + 1u, span);
			out[span] = '\0';
			return 1;
		}
		line = end ? end + 1 : NULL;
	}
	return 0;
}

/* `<run>/node-problem`, there only while fuzznet is in trouble (0316). */
static void print_node_problem(const char *run_dir)
{
	char   path[1100];
	char   text[1400];
	char   why[1300];
	FILE  *file;
	size_t got;

	(void)snprintf(path, sizeof(path), "%s/node-problem", run_dir);
	file = fopen(path, "r");
	if (!file) {
		return;
	}
	got = fread(text, 1u, sizeof(text) - 1u, file);
	(void)fclose(file);
	text[got] = '\0';
	if (node_value(text, "why", why, sizeof(why))) {
		ncfg_out_line("");
		ncfg_out_writef("FUZZNET IS IN TROUBLE: %s\n", why);
	}
}

void ncfg_cli_print_node(const char *run_dir)
{
	char  path[1100];
	char  text[2400];
	char  key[80];
	char  store[1100];
	FILE *file;
	size_t got;

	if (!run_dir) {
		return;
	}
	print_node_problem(run_dir);
	(void)snprintf(path, sizeof(path), "%s/node", run_dir);
	file = fopen(path, "r");
	if (!file) {
		return;
	}
	got = fread(text, 1u, sizeof(text) - 1u, file);
	(void)fclose(file);
	text[got] = '\0';
	if (!node_value(text, "key", key, sizeof(key)) ||
	    !node_value(text, "store", store, sizeof(store))) {
		return;
	}
	ncfg_out_line("");
	ncfg_out_writef("fuzznet node: %s\n", key);
	ncfg_out_writef("  its store: %s\n", store);
}

void ncfg_cli_print_own_stations(const ncfg_observed_t *observed)
{
	size_t at;

	for (at = 0; observed && at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];
		char                           words[400];

		if (!backend->running || !backend->interface) {
			continue;
		}
		/* And a workplace's VPN, which is up, or says what it waits for (10.1215). */
		if (backend->kind == NCFG_BACKEND_OPENCONNECT && backend->said && strcmp(backend->said, "up") != 0) {
			ncfg_out_line("");
			ncfg_out_writef("the VPN on %s is not up: %s\n", backend->interface,
			    backend->said);
		}
		if (backend->kind != NCFG_BACKEND_STATION) {
			continue;
		}
		ncfg_out_line("");
		ncfg_out_writef("netcfgd's own station on %s: %s\n", backend->interface,
		    backend->said ? ncfg_station_words(backend->said, words, sizeof(words)) : "running, and has said nothing yet");
	}
}

void ncfg_cli_print_upnp(const ncfg_observed_t *observed)
{
	size_t at;
	size_t one;
	int    said = 0;

	for (at = 0; observed && at < observed->backend_count; at++) {
		const ncfg_observed_backend_t *backend = &observed->backends[at];

		if (backend->kind != NCFG_BACKEND_UPNP) {
			continue;
		}
		for (one = 0; one < backend->mapping_count; one++) {
			const ncfg_observed_mapping_t *mapping = &backend->mappings[one];
			const char *description = mapping->description ? mapping->description : "";

			if (!said) {
				ncfg_out_line("");
				ncfg_out_line("ports mapped by UPnP and NAT-PMP clients:");
				said = 1;
			}
			ncfg_out_writef("  %s %lld -> %s:%lld%s%s\n", mapping->protocol,
			    (long long)mapping->external_port, mapping->address,
			    (long long)mapping->internal_port, description[0] ? ", for " : "",
			    description);
		}
	}
}

void ncfg_cli_take_regdom_setter(ncfg_observed_t *mine, const ncfg_observed_t *theirs)
{
	if (!mine || !theirs || !mine->regdom || mine->regdom_set_by || !theirs->regdom ||
	    !theirs->regdom_set_by || strcmp(mine->regdom, theirs->regdom) != 0) {
		return;
	}
	mine->regdom_set_by = strdup(theirs->regdom_set_by);
}

void ncfg_cli_take_seen(ncfg_observed_t *mine, const ncfg_observed_t *theirs)
{
	char **copy;
	size_t at;

	if (!mine || !theirs || mine->seen_station_count || !theirs->seen_station_count) {
		return;
	}
	copy = calloc(theirs->seen_station_count, sizeof(*copy));
	if (!copy) {
		return;
	}
	for (at = 0; at < theirs->seen_station_count; at++) {
		copy[at] = strdup(theirs->seen_stations[at]);
		if (!copy[at]) {
			while (at) {
				free(copy[--at]);
			}
			free(copy);
			return;
		}
	}
	mine->seen_stations = copy;
	mine->seen_station_count = theirs->seen_station_count;
}

void ncfg_cli_take_diagnosis(ncfg_observed_t *mine, ncfg_observed_t *theirs)
{
	ncfg_diagnosis_t   *diagnosis;
	ncfg_portal_seen_t *portal;

	if (!mine || !theirs || !mine->connectivity || !theirs->connectivity ||
	    !theirs->connectivity->diagnosis) {
		return;
	}
	/* Swapped, so that each observation's free still frees what it holds. */
	diagnosis = mine->connectivity->diagnosis;
	mine->connectivity->diagnosis = theirs->connectivity->diagnosis;
	theirs->connectivity->diagnosis = diagnosis;
	if (!mine->connectivity->portal) {
		portal = theirs->connectivity->portal;
		theirs->connectivity->portal = NULL;
		mine->connectivity->portal = portal;
	}
}

void ncfg_cli_print_diagnosis(const ncfg_observed_t *observed, int always)
{
	const ncfg_diagnosis_t *found;
	char                    drawn[2048];

	if (!observed || !observed->connectivity || !observed->connectivity->diagnosis) {
		return;
	}
	found = observed->connectivity->diagnosis;
	if (found->step == NCFG_STEP_NONE && !always) {
		return;
	}
	(void)ncfg_fuzznet_shown(found->what, strlen(found->what), drawn, sizeof(drawn));
	ncfg_out_writef("internet: %s\n", drawn);
	(void)ncfg_fuzznet_shown(found->advice, strlen(found->advice), drawn, sizeof(drawn));
	ncfg_out_writef("    %s\n", drawn);
}

void ncfg_cli_print_status(const ncfg_observed_t *observed)
{
	size_t at;

	if (!observed) {
		return;
	}
	for (at = 0; at < observed->link_count; at++) {
		const ncfg_observed_link_t *link = &observed->links[at];
		const char *state = link->up ? "up" : "down";
		const char *carrier = link->carrier ? "" : ", no carrier";
		size_t one;

		ncfg_out_writef("%s %s%s mtu %lld\n", link->name, state, carrier,
		    (long long)link->mtu);
		if (ncfg_observed_held_off(observed, link->name)) {
			char said[256];
			char drawn[512];

			ncfg_held_off_says(ncfg_observed_held_off(observed, link->name), said, sizeof(said));
			(void)ncfg_fuzznet_shown(said, strlen(said), drawn, sizeof(drawn));
			ncfg_out_writef("    on, and %s\n", drawn);
		}
		for (one = 0; one < observed->address_count; one++) {
			const ncfg_observed_address_t *address = &observed->addresses[one];

			if (!address->interface || strcmp(address->interface, link->name) != 0) {
				continue;
			}
			ncfg_out_writef("    %s [%s]\n", address->address,
			    ownership_word(address->ownership));
		}
		for (one = 0; one < observed->bridge_vlan_count; one++) {
			const ncfg_observed_bridge_vlan_t *vlan = &observed->bridge_vlans[one];
			const char *flags;

			if (vlan->index != link->index) {
				continue;
			}
			if (vlan->pvid && vlan->untagged) {
				flags = " pvid untagged";
			} else if (vlan->pvid) {
				flags = " pvid";
			} else if (vlan->untagged) {
				flags = " untagged";
			} else {
				flags = "";
			}
			ncfg_out_writef("    vlan %lld%s\n", (long long)vlan->vid, flags);
		}
		/* A mesh point's peers with an established link (10.686), which
		 * nothing else here says and `iw` would. */
		for (one = 0; one < link->mesh_peer_count; one++) {
			ncfg_out_writef("    mesh peer %s\n", link->mesh_peers[one]);
		}
		/* What uses it now (10.1041), which netcfgd will not cut unless an
		 * apply names it with --allow-disruption. */
		for (one = 0; one < link->in_use_count; one++) {
			ncfg_out_writef("    in use: %s\n", link->in_use[one]);
		}
		print_link_settings(link, observed);
		print_report(observed, link->name);
		for (one = 0; one < observed->route_count; one++) {
			const ncfg_observed_route_t *route = &observed->routes[one];
			char via[128];

			if (!route->interface || strcmp(route->interface, link->name) != 0) {
				continue;
			}
			via[0] = '\0';
			if (route->via) {
				(void)snprintf(via, sizeof(via), " via %s", route->via);
			}
			ncfg_out_writef("    route %s%s [%s]\n", route->destination, via,
			    ownership_word(route->ownership));
		}
	}
	print_bluetooth(observed);
	print_ports(observed);
	print_regdom(observed);
	print_linksets(observed);
	print_firewall(observed);
	print_dns(observed);
	print_rules(observed);
	print_leases(observed);
	print_delegations(observed);
	/*
	 * Printed once rather than per interface: the conflict is with a table,
	 * not with a device, and repeating it under every link would make one
	 * problem look like several.
	 */
	if (observed->nat_conflict_count > 0) {
		ncfg_out_line("");
		ncfg_out_write("note: nftables table(s) `");
		for (at = 0; at < observed->nat_conflict_count; at++) {
			if (at > 0) {
				ncfg_out_write("`, `");
			}
			ncfg_out_write(observed->nat_conflicts[at]);
		}
		ncfg_out_line("` also translate source addresses. netcfgd does not touch "
		    "tables it did not create, so this is a report, not something it will "
		    "resolve.");
	}
	if (!observed->address_proto_supported) {
		ncfg_out_line("");
		ncfg_out_line("note: no address carries a protocol tag yet, so address ownership "
		    "comes from recorded state and is weaker. It strengthens once netcfgd "
		    "installs its first address.");
	}
}

/*
 * Whether the machine is online, in the sense `network-online.target` means.
 *
 * The cheap half first: a machine with no default route cannot be online
 * however many addresses it has, and the address walk is the longer of the
 * two.
 */
int ncfg_cli_is_online(const ncfg_observed_t *observed)
{
	int routed = 0;
	size_t at;

	if (!observed) {
		return 0;
	}
	for (at = 0; at < observed->route_count; at++) {
		if (observed->routes[at].destination &&
		    strcmp(observed->routes[at].destination, "default") == 0) {
			routed = 1;
			break;
		}
	}
	if (!routed) {
		return 0;
	}
	for (at = 0; at < observed->address_count; at++) {
		const ncfg_observed_address_t *address = &observed->addresses[at];

		if (!address->interface || !address->address) {
			continue;
		}
		if (strcmp(address->interface, "lo") == 0) {
			continue;
		}
		/* **A link-local address is what a machine has when DHCP did not
		 * answer**, which is the state this is most needed to distinguish. */
		if (strncmp(address->address, "169.254.", 8) == 0) {
			continue;
		}
		if (strncasecmp(address->address, "fe80:", 5) == 0) {
			continue;
		}
		return 1;
	}
	return 0;
}
