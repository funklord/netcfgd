# netcfgd

A Linux machine's network is configured by half a dozen programs at once: the
kernel holds the addresses and routes, a DHCP client fetches a lease, a
supplicant handles the wifi passphrase, something writes `/etc/resolv.conf`,
and a VPN or a modem brings its own helper. Each has a configuration of its
own, and the managers that tie them together keep a database of their own as
well, so the answer to "what is this machine meant to be doing on the network"
is spread across several files and some runtime state nobody wrote. Changing
it on a machine you reach over that same network is the classic way to lock
yourself out of it.

netcfgd keeps the whole network in plain-text files under `/etc/netcfgd/`,
in one small language, and treats them as the only authority. A daemon
compares what the files ask for with what the kernel and the helpers actually
hold, works out the difference as a list of actions, and carries out only
that list -- `ncfg plan` prints it, with the reason for each action, before
anything changes, and `ncfg apply` performs it. A machine that already matches
its configuration is left exactly as it is. Everything it observes and does
is written as plain files under `/run/netcfgd/`, so what it believes about the
machine can be read with `cat` and `grep`.

![ncfg plan on a small router: eleven numbered actions -- create the bridge
br0, enslave eth1 and eth2 to it, bring the links up, add br0's IPv4 and IPv6
addresses and eth0's address and default route -- each with the value it sets
and what was there before](doc/screenshot/plan.svg)

![The netcfgd window after that plan was applied: the links table lists br0
as a bridge holding 198.51.100.1/24 and 2001:db8:1::1/64, eth0 with
192.0.2.10/24, eth1 and eth2 as ports of br0, loopback and the kernel's
fallback tunnels, with which of them the configuration covers](doc/screenshot/gui.png)

Both are made by `make screenshots` from the current build, against a demo
router of dummy links in a namespace of its own.

It is meant to be the network configuration for three kinds of user at
once, each on their own terms: the person editing the file by hand, perhaps
over a serial console on a machine with no network, who gets a readable
language, errors that say what to write, and an example file that is compiled
rather than trusted; the person who does not know networking, who uses the
tray or a window and for whom joining a network is the whole interaction; and
the person running many machines, for whom the machines are one fuzznet
estate -- every node doing what an operator authenticated to that estate asks
-- and a network-wide scope -- one wireless network across forty access
points -- is part of the language rather than a script around it. It is also
meant to fit the device class it was designed for, an OpenWrt-sized router,
with `ncfg plan` surviving into the smallest build. **Not there yet**, said
once: of the network-wide half, applying a change on many machines at the same
moment is there (`ncfg together`), and so is what they share, carried by fuzznet,
which every netcfgd is a node of and serves (`ncfg config publish`, `ncfg config
compare`); a host takes it where it compiles with its own, and one that cannot raises an
alarm that says why and keeps the last it took; RESTCONF, for sites
that want a standard northbound interface, comes last; the interfaces are not
frozen; and nothing here has been released or proven on
real hardware for long. [project.md](project.md) section 10 tracks exactly
what has, and is worth reading before deploying this anywhere you care
about.

The programs that do this job today are **NetworkManager**, the desktop
default; **systemd-networkd**, often fed by **netplan**; **ifupdown** and
**netifrc** on Debian and Gentoo; **netifd** on OpenWrt; and **ConnMan** and
**iwd** on embedded and wifi-only systems. What netcfgd does that they do not:

- **It describes a network, not one machine.** Every one of those programs
  configures the host it runs on. NetworkManager's connections are that
  host's alone, and a site of many machines is configured by copying files
  between them or by wrapping a tool such as Ansible around it. netcfgd's
  language is written for the network: every setting has a scope --
  host-private (which radio this box uses), host, group (a zone's routing
  policy) or estate (one wireless network across forty access points, the
  host lists those access points share, the key they derive fast-roaming keys
  from) -- so one configuration describes a site and each machine takes its
  part, and a value netcfgd must not set is locked rather than fought over.
  The configuration is designed to be kept consistent across the network
  through fuzznet, and a change that has to land everywhere at once -- a
  renumbering, where half a network moved is a network split in two -- is applied
  on every node at the same moment rather than host by host: `ncfg together`
  asks each first whether it could, and each puts the change back unless all of
  them have it.
- **It configures the router as fully as the laptop.** NetworkManager's
  scope is the client: its access point is a hotspot that shares one
  connection. netcfgd configures the box at the other end with the same
  language and the same plan -- access points with station allow and
  deny lists that name shared host lists and manufacturer prefixes, fast
  roaming between access points (802.11r, by FT-PSK, FT-SAE or FT-EAP) with
  neighbour reports telling a station where the others are (802.11k) and
  steering that moves weak stations on and strong ones to 5 GHz
  (802.11v), 802.11s mesh, four-address repeaters, NAT and port
  forwards, a firewall of named rules in netcfgd's own nftables table
  that can match a sending station by address, prefix or host list, a
  DHCP server handing out the LAN's addresses, router advertisements,
  printers and televisions found from one network on another (mDNS), a
  provider's television (IPTV), which device uses the internet now, a
  delegated prefix subnetted onto the interfaces behind it or a single /64
  shared with them, IPv4 from a provider that has IPv6 only (DS-Lite, MAP-E,
  lightweight 4over6, 464XLAT), VLAN-aware bridges, bonds, policy routing and
  traffic shaping -- on the OpenWrt-sized box it was designed for.
- **It shows the change before making it.** `ncfg plan` lists every action in
  order -- add this address, start that client, deny this station -- each
  with the configured value and the observed one that differ. `ncfg explain`
  answers where a given address, route or policy came from. The others apply
  a configuration and report the result; the nearest is netplan 1.0's `netplan
  status --diff`, which shows where the system differs from its files but not
  what applying them would do about it.
- **A change can undo itself.** `ncfg apply --confirm-within 60` reverts on
  its own unless `ncfg confirm` arrives, and `global { confirm = 60 }` puts the
  same safety net under the changes the daemon applies by itself when it sees
  an edited file -- so a mistake made over ssh comes back. netplan's `netplan
  try` offers a timed revert for one command; here it is a property of the
  machine.
- **It removes only what it created.** netcfgd records what it installed and
  leaves everything else alone, so an address added by hand or a route another
  program owns is not its to delete. systemd-networkd removes routes it did not
  configure unless told not to.
- **It needs nothing but libc and the kernel.** No D-Bus, no glib, no polkit,
  no systemd: the daemon and its command line are one binary of about 1.2 MB,
  speaking netlink directly, and it ships service files for systemd, OpenRC,
  sysvinit and OpenWrt's procd. NetworkManager and ConnMan need D-Bus;
  systemd-networkd needs systemd.
- **One language for all of it.** Wired links and 802.1X, wifi as a station
  across several saved networks, WireGuard, OpenVPN, a workplace's VPN, PPPoE, IP tunnels, LTE
  modems with SIM fallback, Bluetooth networking and scoped DNS, in the same
  language and the same plan as the router half above. systemd-networkd
  configures no wireless authentication at all and leaves it to a separate
  supplicant with a configuration of its own.
- **It chooses an uplink by asking, not by carrier.** A cable plugged into a
  switch that has lost its own uplink has carrier and goes nowhere; a probe
  script per interface decides whether a link is usable, and a failing one
  withholds that link's routes as an unplugged cable would, so the working
  wifi takes over.
- **Secrets never sit in the configuration.** A passphrase is a reference,
  resolved from a file, the kernel keyring, `pass`, a program you name or a
  value sealed to this host by the estate, and it stays out of `/run` and off
  any wire in the clear.
- **The desktop keeps working.** A NetworkManager shim lets `nmcli`,
  `nm-applet` and `plasma-nm` talk to netcfgd, beside its own command line,
  full-screen text interface, and Qt window with a tray icon that joins saved
  networks and reports whether the machine is actually routed rather than
  merely associated.

---

# Features

## Addressing

Every source composes rather than competing: an interface may hold a static
address, a DHCP lease and a SLAAC address at once, and each contributes what it
knows.

| | |
|---|---|
| static | `config = "192.0.2.10/24"`, IPv4 and IPv6, with optional peer address and preferred/valid lifetimes |
| DHCPv4 | `config = "dhcp"` — via `dhcpcd` or busybox `udhcpc` |
| DHCPv6 | `config = "dhcp6"`, stateful or information-only |
| SLAAC | `config = "slaac"`, with privacy extensions and a stable interface token |
| prefix delegation | a prefix delegated to one interface, subnetted onto others |
| IPv4 link-local | `config = "link_local"`, coexisting with routable addresses rather than as a timeout fallback |
| DHCP server | `dhcp_server { range, lease, dns }` on an interface with a static IPv4 address, and `host "printer" { mac, address }` inside it for a fixed address — the hosts behind a router given their addresses, served by `dnsmasq` with its DNS side off, the leases readable under `/run` |
| hostname | left alone, taken from the DHCP lease, or pinned in the config |
| MTU, MAC | set per interface, including a MAC policy of permanent, per-network or per-connection |

netcfgd speaks netlink directly — there is no `ip` invocation anywhere.

## Wireless

| | |
|---|---|
| WPA2 / WPA3 | a passphrase negotiates both by default; `proto` narrows it |
| open, OWE | `open = true`, or opportunistic wireless encryption |
| enterprise (802.1X) | PEAP, TTLS, TLS and PWD, with identity, anonymous identity, CA and client certificates, and a phase-2 method |
| hidden networks | `hidden = true` |
| several saved networks | each its own `network` block; the supplicant picks which to join, and `metric` ranks them -- lower wins |
| access point | share the internet over wifi in one step, for the household or for guests who reach nothing else (`ncfg wifi share`), or run one with `hostapd` as you say it: SSID, channel, band, regulatory domain, hidden, and a station allow or deny list -- exact addresses, shared `host_list`s, and on a deny list manufacturer (OUI) prefixes, which netcfgd expands into the stations it sees because hostapd cannot hold one. Fast roaming between access points (802.11r, by FT-PSK, FT-SAE or FT-EAP), neighbour reports naming the others (802.11k) -- this machine's found, another machine's declared by BSSID and channel -- steering (802.11v) that asks weak stations to move and moves strong 2.4 GHz ones to this machine's 5 GHz access point, and four-address stations for a repeater. 802.11n wherever the radio has it, which netcfgd reads from the kernel, and on 5 GHz 802.11ac at 80 MHz, or 40, as the radio and the channel allow, and 160 MHz when asked for; and 802.11ax wherever the radio and this machine's hostapd both have it |
| mesh and repeater | an 802.11s `mesh` a radio joins, and a station radio in four-address mode behind a bridge |
| scanning | `ncfg wifi scan` lists what is in range, with signal and security |
| joining and leaving | `ncfg wifi connect ID` and `ncfg wifi disconnect`, keeping the configuration either way; `ncfg wifi off` and `on` for every radio, as flight mode does |
| which radio netcfgd manages | `ncfg wifi activate`/`deactivate`, over the control socket the GUI and the tray use. A kill switch is a different thing: its state is observed and streamed as events, and netcfgd never sets it — a blocked radio is reported, with the remedy, and left blocked |
| privacy | `mac_policy` gives each network a fresh hardware address, or keeps the permanent one; `scan_randomization` randomises the address in probe requests, which go out whether or not anything is ever joined |
| power and regulatory domain | `powersave = "off"` keeps a radio awake, for one that answers late or drops out when idle; the country is `global { regdom }`, one per machine, and an access point's `regdom` is written as hostapd's `country_code`. A radio's own `regdom` does nothing, and `ncfg plan` says so |
| joining without an editor | `ncfg wifi add SSID` writes the block and stores the credential |
| how much of a data plan is used | `data_limit = "50GB"` on the uplink: `ncfg explain interface wwan0` says how much, and the tray and the phone are told at 80, 90 and 100 per cent |
| switching a device on from afar | `ncfg wake nas`, `--at` your router where you are elsewhere, or *wake* beside the device in the window's leases: Wake-on-LAN, by the name or address its DHCP server knows |
| eduroam, or another campus network | `ncfg wifi add --eap-config FILE --identity you`, or *university's file...* in the window: the file from cat.eduroam.org says everything but who you are, how to know the real server included. `ncfg wifi password eduroam`, or *view / change*, when it has you change your password |
| networks saved before netcfgd came | `ncfg wifi import take`, or *from other programs...* in the window: those NetworkManager, iwd, wpa_supplicant or `/etc/network/interfaces` have, with their passphrases, and why any is left |
| letting a phone in | `ncfg wifi code NAME` draws a saved network, or an access point this machine runs, as the code a phone's camera joins by; the window does the same, and on a phone joins from such a code. Only for who may read the passphrase, which is `root` on that machine itself |
| letting a printer in | `ncfg wifi button`, or *join by a button...* in the window: a device with a button and no keyboard joins this machine's access point within two minutes, where its block says `join_button = true` |

A network is a *place you sometimes are*, so it is a top-level block rather
than a property of a radio — which is what lets one machine carry many, and
lets a network be ranked against a cable (below).

## Wired, and 802.1X

Wired links are the default case and need no configuration beyond `config`.
Wired 802.1X runs on the same supplicant as wifi, and authentication is
ordered before addressing — a port that has not authenticated drops
everything, so a DHCP client started first would spend its whole backoff
talking to a switch that is not listening.

## Choosing an uplink

The point of the feature: a laptop should use the cable when it is plugged in
and the wifi when it is not, with no script and no command.

- **`preference` on an interface** ranks it. The lower number wins while the
  link is usable: it is the metric its routes carry.
- **`metric` on a wireless network** ranks *that network* against other links
  while the machine is on it — so "the office wifi beats this ethernet, the
  cafe wifi does not" is expressible, which a per-radio preference cannot say.
- **Link detection** decides *usable* by asking, not by trusting carrier. A
  cable plugged into a switch that has lost its own uplink has carrier and no
  path. A probe script per interface answers with its exit status, on an
  interval, with a timeout; a failing probe withholds that interface's routes
  exactly as an unplugged cable would.

Carrier is still used where it is the honest signal, and a probe is only
consulted where one is configured.

## Virtual interfaces and topology

Declared the same way as a physical interface, with a `kind`:

**bridge** (STP, forward delay, hello time, ageing, priority, VLAN filtering,
per-port PVID and tagged/untagged VLANs) · **bond** (mode, `miimon`) ·
**VLAN** (802.1Q and 802.1ad) · **VXLAN** · **veth** pairs · **macvlan**
(private, VEPA, bridge, passthru) · **VRF** · **dummy** · **IFB** ·
**tun/tap** (with owner and group)

## VPN, tunnels and DSL

| | |
|---|---|
| WireGuard | private key, listen port, fwmark, and peers with public key, preshared key, endpoint, allowed IPs and keepalive; or the provider's `wg-quick` file, taken in whole by `ncfg tunnel add FILE`; and as the server, a phone let in by `ncfg tunnel device IFACE NAME`, which makes its keys and shows its file and a code of it once; on by itself wherever this machine is not at home, with `away_from` |
| OpenVPN | driven from an `.ovpn` file, with the credential kept out of it; the file at a path of its own, or taken in by `ncfg tunnel add FILE.ovpn`, from another host or a phone too, and then kept as a secret and held to what runs no program |
| A workplace's VPN | AnyConnect, GlobalProtect, Fortinet, Pulse or Ivanti, Juniper, F5 and Array, by `openconnect`: a server and a login, from the window or an `openconnect` device. A password turned down is not offered again until somebody changes it or asks, so an account is not locked by a machine trying. Where a one-time code is asked for, `ncfg tunnel login` or the window asks you for it; a sign-in on a web page opens in your browser and is untested. Of the seven only AnyConnect's has been run against a real server |
| IP tunnels | GRE, GRETAP, IP6GRE, IPIP, SIT, IP6TNL and GENEVE, with local, remote, TTL and key |
| PPPoE | for DSL: username, password, service name and access concentrator |

## Cellular modems

For LTE and 5G modules, with three helpers because one interface does not fit
every module:

- **MBIM** via `mbimcli`, where glib is already paid for.
- **MBIM via `umbim`**, for OpenWrt-class boxes where it is not — `mbimcli`
  pulls 6.77 MB of libraries beyond libc, which is several times the daemon.
- **AT commands**, for the large class of modules that offer neither MBIM nor
  QMI and appear only as a serial port.

A `modem` block carries the **APN** and an ordered list of **SIM sources**, so
a two-SIM device says which to try first. If a SIM's link fails its probe,
netcfgd falls back to the next and cycles the link so the change actually
takes effect, and the choice is sticky — a marginal primary does not flap.
The APN in effect is read back from the modem and reported, because a network
that substitutes its own default produces a link where ICMP works everywhere
and nothing else does. It is read from the register that carries what the
network **granted**, not the one the helper wrote the request into — those
disagree exactly when it matters, and reading the second is how a substituted
APN reads as a working one.

A cellular interface takes its address from the module's DHCP and its
nameservers from nothing: the resolvers that DHCP offers are on the module's
own pre-attach subnet and answer nothing, while the ones that work arrive in
the PDP context and change with the APN. netcfgd already says that with the
absence of a `dns { }` block, so the fix is a documented default rather than a
new setting.

A quirks table explains known modules rather than deciding for them, so a
module with no entry behaves identically and merely says less.

The helpers, the quirks table, a udev rule that gives the AT port a stable
name, a systemd template unit and two SIM-select hook examples are the
**`netcfgd-modem`** package — `Architecture: all`, since every file is a shell
script or text. Separate because a machine with no modem has no use for any of
it, and a package rather than a source-tree target because the AT path needs
nothing but a serial port and a board whose image is built from debs was
getting none of it.

**`ncfg modem` says which card each SIM source turned out to hold.** On a board
that muxes two SIMs the module cannot be asked which one is selected — the mux
is outside it — so the card's own identifier is the only fact that answers, and
the helper reports it paired with the source it was read on. The list fills in
as sources are used: a source netcfgd has not been on has no card, because
learning what is in the other socket costs a switch and a modem reset.

## Bluetooth

A `bluetooth` block per device, with a closed set of profiles: **PAN/NAP**
networking, and **A2DP** and **HFP** audio through `bluealsa` — ALSA only, no
PulseAudio. Adapters and devices are configured the same way networks are.

## Name resolution

DNS is a *scope*, not a global file to fight over. A network you joined
answers for its own domains rather than for everything, if you say so.

Modes: `write_resolv_conf` (needs nothing, the one to start with) ·
`resolvconf` · `openresolv` (the one that carries real scopes) · `resolved` ·
`dnsmasq` · `unbound` · `exec` (your own script) · `none`.

Per-interface or host-wide: servers, search domains, routing domains
(including exclusive `~domain` routing), and DNSSEC and transport settings
where the mode supports them.

## Routing policy and traffic control

Routes with next hop, metric, table, preferred source and `onlink`; **routing
rules** by source, destination, input and output interface, fwmark and mask,
suppressed prefix length and L3 master, resolving to a table or to blackhole,
unreachable or prohibit; **qdisc** and ingress bandwidth per interface; **NAT**
and **IP forwarding** per interface; router advertisement via `radvd`.

## Firewall

Named rules in three chains -- `input`, `forward`, `output` -- each with a
policy, in netcfgd's own nftables table, so nothing another program writes is
touched:

```
host_list "banned" { mac = ["de:ad:be:*", "02:00:00:00:00:09"] }
firewall {
	input {
		policy = "drop"
		accept "established" { state = ["established", "related"] }
		accept "ssh" { protocol = "tcp"; port = 22; from = ["192.168.0.0/16"] }
		drop "strangers" { mac = ["@host_list:banned"] }
	}
	forward { policy = "drop" }
	output { policy = "accept" }
}
```

A rule matches protocol, ports, source and destination addresses of either
family, the interface, the connection state and the sending station; several
values in one match are one kernel rule per combination. `ncfg plan` shows the
change, and `ncfg apply` replaces the whole table in one transaction, so all
the rules land or none do. Each rule carries its name and a digest in its
nftables comment, `ncfg status` lists what is installed, and a rule somebody
added inside netcfgd's table by hand is named there and replaced. Another
table filtering at the same hooks is named in the plan and left alone.

A firewall the machine already has in iptables or nftables can become this one: `ncfg firewall
import` shows it converted, with any rule that has no equal here, and `ncfg firewall
import take` switches to it, undone unless you confirm. `replaces = [...]` in the
block names the chains or tables it took the place of; delete the file and they are
back. Docker's, libvirt's and fail2ban's chains stay theirs.

### Port forwards

A port forward is address translation, so it sits on the interface the
traffic arrives on, beside `nat`:

```
interface wan0 {
	nat = true
	forwarding = true
	port_forward "web" { protocol = "tcp"; port = 443; to = "192.168.1.10"; to_port = 8443 }
}
```

It lands in the same table and the same transaction as the firewall, and the
plan says what a forward still needs from you: `forwarding = true` on the
interface it arrives on, and, where `forward` drops by default, the `accept`
rule that lets the translated traffic through. IPv4 only, since IPv6 has no
translation to undo.

A forward works from inside too: a host on the LAN dialling the router's
public address reaches the same server, because netcfgd reflects the forward
at every address the uplink has -- a DHCP lease included, followed when it
changes -- and masquerades the return path on the host's own network. The
server then sees the router as that client; `hairpin = false` turns it off.

## Profiles

A profile is a directory of drop-ins layered over your configuration, so one
laptop can behave differently by location or preference.

```sh
ncfg profile list          # what this machine has
ncfg profile set office    # run one
ncfg profile save office   # write what is running back into a profile
ncfg profile unset         # back to no profile chosen
```

Switching is **manual only** — automatic switching invites a loop where a
profile changes the network and the changed network selects another profile.
The default is *no profile chosen*, which means the machine runs its own
configuration; that is not the same as the shipped `offline` profile, which
takes every link down deliberately.

Editing a setting by hand takes the machine off its profile and folds that
profile into your configuration in the same step, so nothing about the running
network moves — only the label. Nothing netcfgd writes for itself ever changes
the selection.

## Hooks

Shell run at `pre_up`, `up`, `post_up`, `pre_down`, `down`, `post_down`, and
on the `carrier`, `lease`, `roam`, `portal` and `drift` events. `pre_up` runs
*before* the link comes up, deliberately, and an already-correct interface runs
no hooks at all.

**A hook body ends at the first line containing only `}`.** netcfgd does not
parse the shell inside one, so it cannot tell your braces from its own -- which
means a shell function or brace group must not put its closing brace alone on a
line. Write

```
post_up {
greet() { echo hello; }
greet
}
```

rather than spreading `greet() {` and its `}` over three lines: the lone `}`
would end the hook there, and everything after it would be read as
configuration.

## Nothing changes until you say so

- **`ncfg plan`** prints every action, in order, with the desired and observed
  field that motivates each one. It changes nothing.
- **`ncfg apply --confirm-within 60`** arms a commit-confirm window: the change
  reverts on its own unless you `ncfg confirm`. This is what makes it safe to
  reconfigure a machine over the link you are connected on. `ncfg revert`
  undoes it immediately.
- **`global { confirm = 60 }`** says the same thing once, in the file, and
  covers the changes netcfgd applies by itself when it notices the
  configuration changed -- so editing the config over ssh gets the safety net
  without remembering the flag. Not at startup and not for a drift correction,
  for the reasons in [0157](doc/decision/0157-a-window-the-machine-arms-for-itself.md).
- **Drift policy** per interface or host-wide: `report` says the machine
  stopped matching the config and changes nothing, `reconcile` puts it back,
  `ignore` stops watching.
- **Ownership.** netcfgd removes only what netcfgd created, so an address you
  added by hand is not something it can delete.
- **Guards** refuse a disruptive action rather than performing it quietly —
  including one that would strand a credential nobody can revoke.
- **`device eth0 { managed = false }`** hands a device back entirely.

A change that turned out wrong the day after is undone too: `ncfg config history`
lists the last twenty configurations that stood, `ncfg config history show N` what
going back to one would change, and `ncfg config restore N` does it, under a window
like any other. `ncfg config backup FILE` puts all of it but the secrets in one tar,
which `ncfg config restore FILE` takes on the next disk, or `tar` with no netcfgd.

## Seeing what happened

`ncfg status` — what is observed now · `ncfg show` — the compiled desired
state · `ncfg explain` — why there is no internet, and `ncfg explain slow` why it
is slow, in plain words; with a
subject why a given address, route or policy is as it is ·
`ncfg monitor` — a live event stream · a journal of applied actions, each with
its reason and its inverse.

Runtime state is greppable files under `/run/netcfgd/`, including a
per-interface report that DHCP clients, pppd scripts and VPN helpers write
into. One thing sits beside it rather than in it: an open commit-confirm
window, and the configuration it would revert to, are kept in
`/run/netcfgd-confirm/`, because the runtime directory is the one an init
deletes when the service stops and a promise nobody has answered has to
outlive that.

## Clients

| | |
|---|---|
| `ncfg` | the CLI: `plan`, `apply`, `explain`, `monitor`, `status`, `show`, `wifi`, `profile`, `secret`, `config`, `control`, `confirm`, `revert`, `reload`, `reset` |
| `ncfg tui` | a full-screen client over the public socket, which also adds a wifi network, asking for its passphrase unseen; 80x24, no colour required |
| Qt GUI | devices, wifi, DNS, profiles, secrets, modems, plan and events, with a tray icon that shows whether the machine is actually routed |
| NetworkManager shim | `nmcli`, `nm-applet` and `plasma-nm` talk to netcfgd through it |

Anything can be a client: the control socket's contract is written down in
[doc/socket-protocol.md](doc/socket-protocol.md), and a C frontend layer in
`client/` is there to build on.

## Permissions and secrets

Three tiers on the control socket, each including the one before it —
**view** to read, **laptop** for what a person at their own machine does
(join, add and forget networks, the radio and the VPN on and off), and
**root** for everything else, named for what it is: whoever may choose a
machine's routes and resolvers chooses where its traffic goes. Each is
grantable to a user, a group, anyone or root, and set separately for the
local socket and for remote connections.

**Secrets never enter the desired-state document.** It holds only a reference,
resolved from a file, the kernel keyring, `pass`, a program you name or a value
the estate seals to the hosts of a group. That holds for `/run` state and for anything sent over a wire, and the shim refuses
to hand a credential back out.

---

# Getting started

**[doc/first-run.md](doc/first-run.md)** takes a server, a desktop or a laptop
from what it runs now. Start there. On Debian and Devuan it is the package: it
writes the first configuration from how the machine runs, takes over without
dropping what is up, and goes back by itself if the network does not follow.

## Install

```sh
make build          # release build
sudo make install   # the daemon and the CLI; honours DESTDIR

make gui            # the Qt client, if you want it
fmake               # the same client, from no build file
sudo make install-gui
```

[fmake](../fmake) is one Python file with nothing beyond the standard
library, so it builds the client on a machine that has not got this
project's toolchain set up. The daemon is built with `make build`; what fmake
makes of it is in [project.md](doc/journal.md) 10.421 and 10.424.

Then pick your init: `make install-systemd`, `install-openrc` or
`install-procd`. Installing does **not** enable or start anything, and does
not decide that your other network daemons stop — that is a separate,
deliberate act, and `packaging/systemd/netcfgd-exclusive.conf` ships as
documentation rather than being installed.

## The first configuration

```sh
ncfg draft     # this machine's network as it runs now, as a netcfgd.conf
```

It prints and changes nothing. What it cannot know -- a wifi passphrase, a
tunnel's key -- it names instead of guessing.

## A minimal configuration

`/etc/netcfgd/netcfgd.conf`, plus `conf.d/` for drop-ins. Nothing else appears
on disk until a feature is used.

```ini
global {
	dns { mode = "write_resolv_conf" }
}

interface enp0s31f6 {
	preference = 100
	config     = "dhcp"
	dns        { }
}

network "YourNetworkName" {
	wifi { psk = "@secret:home" }
}
```

`preference` is how the cable wins while it is plugged in and wifi takes over
when it is not, with no command run. `dns { }` is not decoration: it is how
you say "use the nameservers this network hands out", because a network you
joined does not get to decide where your queries go unless you say so.

**[doc/netcfgd.conf.example](doc/netcfgd.conf.example)** documents every
feature with the syntax to use it, and is installed beside your config. Every
example in it is compiled by the test suite, so it describes a language
netcfgd currently speaks rather than one it used to.

## The first commands

```sh
ncfg plan                  # what would change, and why
ncfg apply --confirm-within 60   # do it, with a way back
ncfg confirm               # keep it
ncfg status                # what the machine looks like now
```

## What you need installed

**To build the daemon and the CLI** — Debian and derivatives:

```sh
sudo apt install build-essential pkgconf python3
```

The daemon and the CLI are **C** since 0266, so there is no toolchain here
beyond a C compiler, and the shipped package depends on `libc6` alone --
`ncfg tui` writes its own escape sequences rather than binding ncurses, and
`c/src/cli/tui_term.c` says why. `python3` runs the style gate and several
test scripts, not the daemon.

**`libdbus-1-dev` is needed for `adapter/netcfgd-nm`**, the shim that serves
NetworkManager's own D-Bus API. It is C over `libdbus-1` since 0276.

**`clang` is optional and is what `make fuzz` needs**, libFuzzer coming with
it. Without clang the fuzz targets' committed corpus still runs: `make check`
replays every input through the same target functions with the ordinary
compiler, which is the half that catches a regression (0277).

**Nothing here needs a Rust toolchain**, `make check` included. netcfgd was
first written in Rust and the C port replaced it; the Rust stayed in the tree
as the instrument that proved the C, and 0317 retired it with every gate that
built or compared it.

**To build the Qt client**, additionally `qt6-base-dev`. Note that the Qt
client links `libQt6DBus`, so the "no D-Bus" property above is the *core's*
and not the GUI's — that is Qt's own dependency rather than a choice made
here. The client is not in any package yet; `make install-gui` is opt-in.

## What you need at run time, and only if you use it

**None of these is required**, and nothing here is a package dependency.
netcfgd speaks netlink directly, so there is no `ip`, `iw` or `nft` in this
list — the programs below are ones it *manages*, each pulled in only by the
feature that needs it.

| feature | program | Debian package |
|---|---|---|
| DHCPv4, DHCPv6 | `dhcpcd` | `dhcpcd-base` |
| prefix delegation | `odhcp6c` | **not packaged in Debian** — see below |
| wifi, wired 802.1X | `wpa_supplicant` | `wpasupplicant` |
| access point | `hostapd` | `hostapd` |
| VPN tunnel | `openvpn` | `openvpn` |
| a workplace's VPN | `openconnect` | `openconnect` |
| DSL / PPPoE | `pppd`, `pppoe` | `ppp`, `pppoe` |
| router advertisement | `radvd` | `radvd` |
| DHCP server | `dnsmasq` | `dnsmasq-base` |
| cellular, MBIM | `mbimcli` | `libmbim-utils` |
| cellular, MBIM on OpenWrt | `umbim` | **not packaged in Debian** — it is OpenWrt's, and is the point of that helper |
| cellular, AT modules | none — a serial port is enough | |
| Bluetooth audio | `bluealsa` | `bluez-alsa-utils` |
| DNS: `dnsmasq` mode | `dnsmasq` | `dnsmasq-base` |
| DNS: `unbound` mode | `unbound` | `unbound` |
| DNS: `resolvconf` mode | any `resolvconf` | `openresolv`, or `resolvconf` |
| DNS: `openresolv` mode | `resolvconf` | `openresolv` specifically |
| DNS: `resolved` mode | `resolvectl` | `systemd-resolved` |

**`odhcp6c` is the one gap and it is deliberate.** Debian does not package it,
and netcfgd needs it for prefix delegation specifically because `dhcpcd`
cannot report a delegated prefix to a script — so the two are not
interchangeable, and `ncfg plan` says so rather than taking a lease that goes
nowhere. On OpenWrt it is already there.

`resolvconf` and `openresolv` are two modes, not two spellings of one. The
first hands a flat per-interface blob to *any* implementation of the
`resolvconf` interface; the second uses openresolv's own `private_interfaces`
and subscriber mechanism, which is the one that carries DNS **scopes**.
`openresolv` is the mode to recommend where there is no systemd.
`write_resolv_conf` needs nothing at all, which is why it is where an ordinary
single-link host should start, and `exec` needs only the script you point at.

---

# Documentation

- **[doc/first-run.md](doc/first-run.md)** — a laptop from NetworkManager to
  netcfgd, wired first, every command checked.
- **[doc/netcfgd.conf.example](doc/netcfgd.conf.example)** — every feature
  with its syntax, and compiled by the test suite.
- **[doc/socket-protocol.md](doc/socket-protocol.md)** — the control socket:
  what a client sends, what the daemon answers, and what an implementation has
  to get right.
- **[doc/interface-report.md](doc/interface-report.md)** — the contract a DHCP
  client, pppd script or VPN helper writes into.
- **[project.md](project.md)** — the implementation brief and the
  authoritative record of intent, including current status, what is proven and
  what is not, and how to work in this repository. It wins over the code.
- **[netcfgd-design.md](netcfgd-design.md)** — the reference design, and where
  the rationale lives.
- **[doc/decision/](doc/decision/)** — 156 decision records, each a question
  that was settled and the measurement that settled it.
- **[code-style.md](code-style.md)** — tabs, `snake_case`, lowercase
  filenames, and the kernel commit format.

Where a document and the code disagree, that is a bug in one of them worth
raising rather than quietly resolving.

# Copyright

Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>

**This is attribution and not a grant.** It says who wrote netcfgd, which is a
fact that vests automatically and gives nobody permission to do anything. What
you may do with it is the next section, and that is deliberately unsettled --
so this line must not be read as narrowing or widening it. `ncfg --version` and
`netcfgd --version` print the same line.

# Licence

Not yet settled, and deliberately not asserted here. There is no `LICENSE`
file, and no SPDX headers in netcfgd's own sources.
