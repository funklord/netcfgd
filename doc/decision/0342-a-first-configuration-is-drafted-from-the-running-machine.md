# 0342: a first configuration is drafted from the running machine

Status: accepted
Date: 2026-12-10
Milestone: M8, taking netcfgd into use
Follows: [0168](0168-installing-netcfgd-selects-netcfgd.md), which it completes,
and [0019](0019-no-importers-for-config-stores-that-rewrite-themselves.md), which
it does not reopen

## What happened

The package was installed on a simulated copy of the holder's NAS, as anybody
would (project.md 10.966). It stopped ifupdown, started netcfgd with no
configuration, and left the machine without an address -- over ssh, without a
way back in. 0168 asked for an install that works *100%*, and its takeover had
no configuration to take over with.

## The decision

**`ncfg draft` prints a configuration for the machine as it runs now**, and the
package uses it where `/etc/netcfgd` has none and the machine has a default
route. It is made from the observation every plan is made from, plus two facts
that are not in one: which DHCP clients run, and what `/etc/resolv.conf` says.

**It is kept as the drop-ins the clients write**, one for each link under the
name the window and `ncfg config` give it, `conf.d/interface-eth0.conf`, and not
as one `netcfgd.conf`. A block in `netcfgd.conf` is somebody's handwriting, which
the clients show and leave alone -- so a machine taken over with one file could
be changed by nobody but an editor, its window open on settings it would not
touch. `netcfgd.conf` says where they are and holds what was left out. `ncfg
draft write` is refused where there is any configuration: a draft is a first one.

**It is not an importer.** 0019 refused those because the source rewrites
itself and because an import that mostly works is a configuration nobody can
account for. This reads no other program's files, so neither a moving source
nor a dialect is involved; every line in it is a thing `ncfg status` shows; and
it can be proved: planned against the machine it came from, it must leave
nothing to do but start the DHCP client. An importer has no such test.

**What cannot be known is named and not guessed.** A wifi passphrase, a
WireGuard key and a PPPoE password are not observable. Links that Docker,
libvirt or LXC make are theirs. Where the default route leaves by a link the
draft cannot carry, `ncfg draft` exits 1, and **the package then does not take
over**: it leaves everything running and says what is missing. That narrows
0168's "installing selects" by one case, the one where it would have taken the
network away.

**A takeover that loses the network is undone.** Selecting netcfgd on a machine
that had a default route, and has none when the wait is over, goes back to
what ran before. `netcfgd_select.sh` writes down each service it disables, so
`back` is the machine as it was -- the desktop here ran ifupdown *and* ConnMan
-- rather than one manager somebody names. `--stay` refuses the fallback. This
answers for every rc system what 10.874 answered for OpenWrt alone, where a
timed confirmation stays, a router having no second way in.

**The interfaces stay up where the configuration says what is there**
(`--keep-up`), and where a network filesystem is mounted they must: Debian's
`networking` refuses to stop then, so ifupdown went on claiming the interfaces
and netcfgd stood aside for a manager that was no longer running.

## Rejected

- **Selecting nothing until somebody has written a configuration.** It is safe,
  and it is what 0168 reversed: an installed program that does nothing.
- **Drafting a firewall from iptables' rules.** A partial translation of a
  firewall is worse than none, and nothing is lost by waiting: the old rules
  stay in force beside netcfgd's tables.
- **Drafting on every start without a configuration.** A configuration is
  somebody's, and one that changed with the weather would be nobody's. It is
  written once, as a file to read and change.

## Amended 2026-12-11: out by wifi, all but the passphrase is written

Where the way out is a wifi network, the package wrote nothing and left a laptop's
owner to write the rest: `ncfg wifi add` gave the network, and nothing said who
writes `/etc/resolv.conf`, so the switch succeeded and no name resolved (project.md
10.970). **`ncfg draft write` writes everything but the network now**, still
answers 1, and the package names the two commands that are left. The nameservers of
the moment are not written: they are this network's and the laptop leaves it. **An
Ethernet port with nothing on it gets DHCP**, with the preference, as what ran
before gave it; on a machine out by cable a port with no address stays unwritten.
