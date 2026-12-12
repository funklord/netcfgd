# 0345: a rule may say what a packet must not be

Status: accepted
Date: 2026-12-12
Milestone: the firewall's layer one ([0294](0294-layer-one-is-named-rules-in-netcfgds-own-table.md))
Rests on: [0283](0283-firewall-and-queuing-are-in-scope.md), project.md 10.895

## Context

The holder, 2026-12-12, after the NAS's iptables rules were compared with the
language: "Add these features, netcfgd needs to be complete. Not cherrypicked."
The NAS has `-d 127.0.0.0/8 ! -i lo -j DROP`, which the language could not say
-- 10.895 lists "negation of any match" as absent. Nor could it match a family
of links, `iifname "veth*"`, which nftables and iptables (`veth+`) both have.

## Decision

**One `not_` key per match that can be excluded**: `not_from`, `not_to`,
`not_port`, `not_interface`, `not_out_interface`, `not_mac`, `not_icmp_type`
and `not_protocol`. Each is a list; a packet matching any entry of any of them
is not the rule's. Each entry is one nftables `!=` test, in every kernel rule
the rule becomes. **And an interface may end in `*`**, nftables' own wildcard,
in `interface`, `out_interface` and both exclusions.

- **An excluded address belongs to its family.** `ip saddr != X` in an `inet`
  table matches IPv4 packets only, so a rule that names no address and
  excludes some is split into a kernel rule per family, each testing its own
  family's exclusions -- `not_from = "10.0.0.5"` leaves IPv6 traffic matched,
  which is what the operator meant. Where the rule names addresses, an
  exclusion of a family none of them is would never apply, and is refused.
  The document keeps excluded addresses IPv4 first, then IPv6, then slots, so
  the undo copy rebuilt from the per-family rows is the list as written.
- A slot may be excluded, `not_from = "@slot:guests"`: an inverted lookup.
- Refused, naming the rule: an excluded port without tcp, udp or sctp; an
  excluded ICMP type without icmp or icmpv6; `not_protocol` beside a
  `protocol`, which already excludes the rest; `not_out_interface` outside
  `forward` and `not_mac` in `output`, as their positive keys are; a `*`
  anywhere but last, or alone; more than 16 entries in one list.
- Only where set in the document, the digest and the rendered text, so
  nothing written before changes. The reader takes every `!=` the builder
  writes, and an interface nft padded to IFNAMSIZ when it loaded a saved
  ruleset; the planner compares each list.
- `ncfg status`, the client and the window carry every list; the rule dialog
  has a field for each.

## Rejected

- **A `!` prefix inside the existing keys**, `interface = "!lo"`. Shorter, and
  what iptables users type, but it puts two meanings into one list: `from =
  ["10.0.0.0/8", "!10.0.0.5"]` is an OR of the first and an AND of the
  second, and `port` holds numbers, which have no `!`.
- **A nested `not { ... }` block.** One more grammar for one idea, and the
  rule is keys only.
- **One kernel rule testing every exclusion whatever its family**: a test on
  an IPv4 header offset in an IPv6 packet reads other bytes. nftables adds the
  family dependency for this reason.
