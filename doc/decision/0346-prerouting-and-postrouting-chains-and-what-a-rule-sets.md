# 0346: prerouting and postrouting chains, and what a rule may set

Status: accepted
Date: 2026-12-12
Milestone: the firewall's layer one ([0294](0294-layer-one-is-named-rules-in-netcfgds-own-table.md))
Rests on: [0283](0283-firewall-and-queuing-are-in-scope.md), [0321](0321-real-time-traffic-is-honoured-by-the-mark-it-carries.md), [0338](0338-the-top-mark-bit-is-netcfgds.md), project.md 10.895

## Context

The holder, 2026-12-12: "netcfgd needs to be complete. Not cherrypicked." 10.895 lists
as absent: chains other than the three filter hooks, setting or matching a packet or
conntrack mark ("policy routing can match one nothing in the firewall sets"), DSCP,
and raw/notrack. They are one piece: a mark is set before routing, so it needs a
chain at prerouting; a queue classifies by mark or DSCP (0321), so the queuing half
needs them set; and notrack has to run before conntrack, at the raw priority.

## Decision

**Two more chains in `firewall`, each present only where written**: `prerouting`
and `postrouting`, at the mangle priority (-150), policy `accept` or `drop`. A
firewall without them is the document it was. In the kernel they are
`mangle-prerouting` and `mangle-postrouting`, since netcfgd's table already has a
`prerouting` (port forwards, 0298) and NAT's `postrouting`.

**A rule may set things, and an action that only sets.** Keys, any chain:

- `set_mark = "0x20"` or `"0x20/0xf0"` -- the packet mark, the whole of it or
  the bits of the mask; `set_ct_mark` the connection's, the same way.
- `restore_mark = true` copies the connection's mark to the packet's;
  `save_mark = true` the packet's to the connection's.
- `set_dscp = "ef"` or a number 0 to 63, in either family.
- `notrack = true`, in `prerouting` and `output` only.

and matches: `mark` and `ct_mark` (`"VALUE"` or `"VALUE/MASK"`), `dscp`. The new
action keyword **`continue`** sets and lets the packet go on -- nftables' rule
with no verdict. Statements run in one fixed order: restore, set mark, save,
set connection mark, set DSCP.

- **The packet mark's top bit is netcfgd's** (0338): a mark, a mask or a match
  using it is refused.
- **A DSCP is a family's header**: a rule naming no address and touching DSCP is
  a kernel rule per family, as an exclusion of addresses is (0345), each with its
  family's encoding -- IPv4's TOS byte, IPv6's traffic class across two -- exactly
  as nft writes them, measured with `nft --debug=netlink`.
- **A mark set in `output` reroutes**: the kernel routes a locally sent packet
  again only from a `route` chain, so `output` is one wherever a rule there sets a
  mark or a DSCP, and a filter chain otherwise.
- **`notrack` runs at the raw priority** (-300), before conntrack, or it does
  nothing: a rule carrying it is written to `raw-prerouting` or `raw-output`
  rather than its own chain, so it runs ahead of that chain's other rules. Said
  in the example where it is offered.
- `reject` is refused in `prerouting` and `postrouting`, where the kernel has no
  way to answer.

## Rejected

- **A `mangle { }` block of its own.** The operator's question is when, not which
  iptables table: prerouting and postrouting are the hooks, and the priority is
  netcfgd's to pick for what the rules do.
- **Statements as a block inside a rule** (`set { mark = ... }`). The rule is
  keys only, and `set_` reads the same.
- **Writing every chain always.** An empty mangle chain is a hook on every packet
  for nothing, and every firewall before this would stop being the document it was.
