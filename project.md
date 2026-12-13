# netcfgd — implementation brief

**Status: a proof of concept, substantially built, thoroughly checked, and still not proven.** Milestones M1 through M9 are worked, with the state of each in §7 and what to pick up next in §10. The design is what is under test, and **§10's *What would prove it* is the bar** — until those are met, this is a system that works everywhere it has been run and has not been run in the places that matter.

**Deferred is not broken, and this is the distinction to read the document with.** Size and multiple client implementations are both *refinements that come after the concept proves itself*, not promises being missed now. Reading a deferred measurement as a contradiction produces work nobody wanted: the 2.3 MB install against §10.2's sub-megabyte router figure is a measurement not yet taken on a target nobody has built for, and `size-budget.txt` is deliberately a **ratchet against drift** rather than a tier goal ([0024](doc/decision/0024-one-binary-and-what-a-megabyte-would-actually-cost.md), [0104](doc/decision/0104-the-four-megabytes-belonged-to-a-tier-that-was-dropped.md)).

**A proof of concept is not licence for bad code, and here the structure is half of what is being proven.** The concept is a config-driven reconcile loop; the *claim* is that it can be built in C with a frozen model, no mandatory dependencies, every parser fuzzed and the suite run under ASan and UBSan, and gates that catch their own blind spots. C refuses nothing at compile time that Rust's `forbid(unsafe_code)` once did, so what the language does not check has to be checked by something that runs (constraint 4). Code written carelessly now does not prove that claim, it hides it — and poorly written code is not something a later pass repairs cheaply. **Everything in `code-style.md` and §9 applies at full strength.** What a proof of concept relaxes is *scope and measurement*, never craft.

This document is the working brief; `netcfgd-design.md` is the reference design and holds all rationale. Where the two disagree, this document wins for *what to build*, the design doc wins for *why*.

*(The status line read "pre-implementation, nothing is built yet" until 2026-08-06, roughly two hundred commits after it stopped being true. §7 had been kept current throughout, so the file contradicted itself in its own header — see §10's note on a document nobody re-reads from the top.)*

**What it is, in one line:** a Linux network configuration daemon whose plain-text config is the single source of truth, whose runtime state is greppable files in `/run`, and whose behaviour is a visible reconcile loop (`plan` then `apply`, like Terraform for interfaces).

**Who this is for, and it is three groups rather than one.** Each has to be intuitive *on its own terms*, and a design that serves one by making another harder has not solved the problem:

- **People who edit the config file**, by hand, possibly over a serial console on a machine with no network. What they need is that the language be readable, that the errors say what to do, and that the documentation be reachable from the machine itself — which is what `/etc/netcfgd/netcfgd.conf.example` is for, and why its examples are compiled rather than trusted.
- **People who do not understand networking**, using the tray applet or a GUI — netcfgd's own, or NetworkManager's through the shim. They should never meet a permission wall, a tier, or a config file. Joining a network is the whole interaction, and anything they must know about netcfgd to do it is a defect.
- **People administering fleets**, using the netcfgd tools across many machines. **Settled in the simple case by the holder, 2026-11-03** ([0311](doc/decision/0311-fuzznet-is-the-store-and-the-estate-is-the-fleet.md)): the fleet is the fuzznet estate, and every node of one estate does what an authenticated operator of it asks. RESTCONF is no longer the multi-host answer; it stays at M9 as a northbound interface for sites that want one. Beyond the simple case -- partial authority, callers who are not estate operators -- is not settled. The first two groups still come first, so that daily use can find what the tests cannot.

**The near-term bar is daily use.** Everything except fleet administration should work well enough for the tool to be somebody's actual network configuration, because that is the only thing that finds what §*What would prove it* is about. That is the ordering to read §10's open items with.

**Getting started:** [doc/first-run.md](doc/first-run.md) — taking a laptop from NetworkManager, wired first.

**Handing a device away:** `device X { managed = false }` stops netcfgd operating on it and changes nothing; adding `on_unmanage = "clear"` removes everything netcfgd owns first, credentials included ([0035](doc/decision/0035-managed-false-means-it.md), [0037](doc/decision/0037-clear-then-unmanage.md)).

**Names:** project and daemon `netcfgd`; CLI `ncfg`; TUI is `ncfg tui` (a subcommand, not a separate binary); adapters `netcfgd-nm` and `netcfgd-restconf`; build tiers `netcfgd-embedded` / `netcfgd-full` (nano dropped, [0021](doc/decision/0021-no-nano-tier.md)); hook env prefix `NCFG_`. Language: **C11**, the GUIs C++17 on Qt Widgets. netcfgd was first written in Rust; the C port replaced it, and the Rust was deleted on 2026-11-09 ([0317](doc/decision/0317-the-rust-is-retired.md)). Decision records older than that still speak of crates and cargo: what they decided about networking stands, their Rust is history.

---

## 0. Do this first: reserve the names

Verified free on 2026-07-28: `netcfgd` and `ncfg` on GitHub, and on crates.io while netcfgd was Rust. Reserve before any public mention: create the org (or user repo) `netcfgd` and the repo `netcfgd` on GitHub. The crates.io names stopped mattering with [0317](doc/decision/0317-the-rust-is-retired.md): nothing of netcfgd is published there, and no crate is wanted.

The package names are Debian's and Alpine's (`netcfgd`, `netcfgd-gui`, `netcfgd-nm`), and the installed CLI is `/usr/bin/ncfg` whatever a package is called.

---

## 1. Hard constraints (violating these is a bug, not a tradeoff)

1. **Config files are the only authority.** Anything netcfgd does traces to a file under `/etc/netcfgd/`. Runtime state in `/run/netcfgd/` is derived and disposable.
2. **The filesystem reflects use, not capability.** A default install is `netcfgd.conf` plus `conf.d/`. Nothing else appears until a feature is actually used. CI enforces this against a fixture (§6).

   **One file sits in `/etc/netcfgd` that no feature created**, since 2026-08-20: `netcfgd.conf.example`, installed by `make install` and by the packages. It is netifrc's `net.example` shape — every feature, commented, in the directory being configured — and it is there for the machine this constraint is written for, which has no network and therefore no way to look anything up. The constraint is about *capability*: a directory that appears because a feature exists tells the reader netcfgd might be doing something, and this file cannot, because netcfgd never reads it. The loader takes `netcfgd.conf` by exact name and `conf.d/*.conf` by extension, and it is neither — asserted in `crates/netcfgd-compile/tests/example.rs` rather than left as a property somebody remembers. The footprint gate is unaffected either way: it runs against `tests/footprint/etc`, not against an install.
3. **Core has no mandatory dependencies** beyond libc and the kernel. No D-Bus, no glib, no polkit, no systemd. Adapters carry their own dependencies in their own packages.
4. **Netlink is reached through `c/src/sys/` alone, and what C cannot refuse is checked by running it.** This was `#![forbid(unsafe_code)]` everywhere except one audited crate, `netcfgd-sys` ([0012](doc/decision/0012-one-audited-crate-not-one-protocol.md)), until the Rust went ([0317](doc/decision/0317-the-rust-is-retired.md)). What it bounded was *audit surface*: one place where syscalls and pointer arithmetic live, reviewed to one bar. **In C that is a property, not a guarantee**: nothing refuses to build a pointer error in any file, so state the property and do not claim the guarantee.

   **What holds.** Netlink, generic netlink, ethtool, nftables, the radio and the tunnel device are reached through `c/src/sys/`. Fifteen parsers of outside input have a fuzz target each (`FUZZ_TARGETS` in `c/Makefile`), and `make c-test` replays their committed corpora; `make c-san` runs the suite under ASan and UBSan and `make c-32` as 32-bit code, both by hand. **What is gated, since 2026-12-12:** `tool/boundary_gate.py`, in `make packaging`, refuses a netlink socket opened outside `sys/`, and any other `socket(`, `fork`, `exec` or `posix_spawn` outside it in a file it does not name with a reason. Eleven files open sockets of their own -- Unix and UDP ones for the daemon's server, the node, the client and the supplicant, dhcpcd and OpenVPN control channels, and in rescue a raw ICMP socket and an `AF_PACKET` one -- and ten start programs, none of them in `sys/`. So the boundary is a list rather than a directory, which is the honest shape for it: the list only shrinks without somebody adding a line and a reason. It does not see `ioctl`, a device node or `/proc` opened, or a raw `syscall`. 0317's five deleted gates all have a counterpart in the C now (10.759).

5. **The desired-state document never contains secret material.** Only `SecretRef` indirections. This is invariant across local files, `/run` state, and any future wire transmission.
6. **The one-way rule.** No change to the model, config language or socket API may be justified *solely* by an adapter's needs (NM, RESTCONF/YANG, or anything else). If an adapter wants a concept, it must independently be something a local user would want in their own config file.

   **It governs adapters, and not netcfgd's own network-wide scope.** Settled by the copyright holder 2026-09-29, [0271](doc/decision/0271-the-one-way-rule-governs-adapters.md), because the literal reading refuses the site model on principle while quoting this rule correctly: *"this WLAN spans forty access points"* is not something a single-machine operator wants in their file and never will be.

   **The test is whose model a concept comes from, not which scope it serves.** An adapter is somebody else's design pressing inward -- NetworkManager's, RESTCONF's -- and this rule exists so that pressure cannot reshape netcfgd. Local and network-wide are both netcfgd's own use cases, stated co-equal by the holder, so neither is subject to it. **That is a boundary and not a loophole**: a concept does not escape this rule by being described as network-wide, only by being netcfgd's own. An adapter wanting a site concept is still an adapter wanting a concept, and still answers here.
7. **`ncfg plan` survives to the smallest build.** Not being a black box is the product; a black box on an embedded device with no console is worse than one on a laptop.
8. **Size budgets are CI gates from commit 1.** Budgets adopted later are budgets already blown.
9. **Virtual networking features that are not directly useful for real-world networking, or are not very common use cases, are deferred indefinitely.** An overgrown VM topology is not a use case, it is a failure. This is why Open vSwitch is not on any list; `ifb`, `veth`, `dummy`, `vrf` and `macvlan` are here already and earn their places. See [0036](doc/decision/0036-the-shim-is-not-the-roadmap.md).

---

## 2. The desired-state document

This is the load-bearing artifact. Everything hangs off it: the compiler emits it, the reconciler consumes it, the NM and RESTCONF adapters project onto it.

**Encoding.** JSON for humans and `/run` introspection; CBOR for compact/embedded storage. Identical schema. The canonical form is whole-host; the per-interface files in `/run/netcfgd/desired/` are projections for convenience, not separate documents.

**Determinism.** The same config must produce a byte-identical document. All lists sort by their declared key; field order is fixed by the schema; integers canonical; no floats anywhere; no map types with unordered iteration. This is what makes plan diffs and caching trustworthy.

**Versioning.** `schema_version` is `{major, minor}`. A consumer **rejects** a document whose major differs from its own, and **rejects any document containing a field it does not recognise** — silent field-dropping is forbidden. A remote producer must negotiate the consumer's version and emit at or below it.

**Not yet, though.** The version is pinned at **1.0 until netcfgd ships** ([0038](doc/decision/0038-versioning-starts-at-the-first-release.md)): a version is a promise to consumers and there are none before a release, so counting minor bumps through a schema still being designed measures effort rather than compatibility. Adding a field bumps minor *from the first release onwards*. What keeps a schema change visible meanwhile is the witnesses under `doc/schema/`, which move on every change and have to be blessed deliberately ([0020](doc/decision/0020-the-freeze-is-two-witnesses.md)) — the mechanism that was doing the work all along. There are **four**, not the two 0020 named: `Observed` and `Plan` had none until a field was added to one of them and nothing asked to be blessed, and the socket witness carried a comment claiming they were pinned elsewhere.

### 2.1 Types

```
Document {
  schema_version : Version            // {major: u16, minor: u16}
  generated_by   : string?            // informational only, excluded from equality
  globals        : Globals
  devices        : [Device]           // sorted by name
  interfaces     : [Interface]        // sorted by name
  networks       : [WifiNetwork]      // sorted by id
}

Globals {
  dns              : DnsPolicy
  on_drift_default : DriftPolicy      // = Reconcile; Report was the default
                                      // once and this line still said so
  confirm_default  : u32?             // seconds; commit-confirm default window.
                                      // Armed by a request that asks, and by a
                                      // change the daemon applies because the
                                      // configuration changed. Never at startup
                                      // and never for drift, for the reasons in
                                      // 0157. `--confirm-within 0` and a
                                      // `confirm = 0` in the file both say no
                                      // window (0094, 0157)
  hostname_policy  : enum { None, FromDhcp, Static(string) }
  control          : Control          // who may do what; see 0327
}

Control {                             // every tier defaults to Root; they nest
  view   : Principal                  // ask what the network looks like
  laptop : Principal                  // join, add, forget; radio, tunnel up/down
  root   : Principal                  // everything else, and it is root
}

Principal = Root | Any | User(string) | Group(string)
```

Written in a config as a `control` block inside `global`:

```
global {
	control {
		view   = "any"
		laptop = "group:netcfgd"
		root   = "root"
	}
}
```

A caller holding a tier holds the ones before it (0327); `observe`, `wifi`
and `admin`, the words 0327 replaced, are still read as the same three.
Everything defaults to `root`, so a machine that never edits this block behaves exactly as design §13 describes. The socket's mode and group follow the policy, and netcfgd complains loudly at startup if it cannot make the policy reachable — a config that says `group:netdev` over a root-only socket is a lie that costs an afternoon to diagnose.

```

DnsPolicy {                           // see doc/decision/0007
  mode      : enum { None, WriteResolvConf, Resolvconf, Openresolv,
                     Resolved, Dnsmasq, Unbound, Exec(string) }
                                      // no Auto: never guess where queries go
  servers   : [DnsServer]
  search    : [string]                // suffix completion; every mode
  domains   : [RoutingDomain]         // query routing; scope-capable modes only
  options   : [string]
  dnssec    : enum { No, Allow, Yes }?
  transport : enum { Plain, Tls, Https }?
}

DnsServer     { addr: IpAddr, port: u16?, sni: string? }
RoutingDomain { suffix: string, exclusive: bool = false }   // "." = catch-all
```

A per-interface `DnsPolicy` is a **scope**, not an overlay: globals are the
fallback scope and the most specific matching domain wins. It is never merged
into one flat list at compile time. A mode that cannot express routing domains
is a compile error when the config uses them, never a silent flattening — 0007
explains why that distinction is a security property rather than a stylistic
one.

```

Device {                              // the hardware, and what to make of it
  name     : string                   // "wlan0"
  match    : DeviceMatch?             // prefer matching over naming; see note
  managed  : bool = true              // false => netcfgd never touches it
  wifi     : WifiDevicePolicy?
  modem    : ModemPolicy?             // sim order and apn; see 0150, 0152

  // Moved here from Interface by 0155. The test that sorts a field between
  // the two: would this still mean something with nothing connected? An mtu
  // would; an address would not.
  mtu      : u32?
  mac      : string?
  link_settings    : LinkSettings?    // the `ethtool` block; speed, offloads
  kind     : InterfaceKind = Physical // what netcfgd creates, if anything
  master   : string?                  // bridge/bond membership -- a port
  qdisc    : QdiscPolicy?             // root qdisc, or an htb tree (10.1008)
  ingress_redirect : string?          // synthesised ifb; see 0023 amendment
  bridge_vlans     : [BridgeVlan]     // the `vlans` key; per-port filtering
}

DeviceMatch {                         // all present fields must match
  mac        : string?
  path       : string?                // e.g. "pci-0000:03:00.0"
  driver     : string?
  name_glob  : string?
}

WifiDevicePolicy {
  backend      : enum { Auto, Iwd, WpaSupplicant } = Auto
  autoconnect  : bool = true
  portal_check : string?             // an http:// URL to fetch; no default,
                                     // and never https -- a portal intercepts,
                                     // which is what TLS prevents (0095)
  regdom       : string?              // ISO 3166-1 alpha-2
  powersave    : enum { Default, On, Off } = Default
}

Interface {                           // what runs over a Device of the same
  name        : string                // name -- see 0155, and 0156 for `guard`
  enabled     : bool = true
  addressing  : [AddressSource]       // ordered; may be empty
  routes      : [Route]               // sorted canonically
  dns         : DnsPolicy?            // merges over globals
  hooks       : [HookRef]             // references only, never inline shell
  on_drift    : DriftPolicy?          // overrides globals
  probe       : ProbePolicy?          // does this link carry traffic; see 0119
  preference  : u32?                  // lower wins; ranks against a network's
                                      // `metric`, which is the same scale
  guard       : Guard?                // something depends on this; see 0010
  dot1x       : EapConfig?            // wired 802.1X; see 0008
  advertise   : RaPolicy?             // RA handoff to odhcpd/radvd; see 0009
  forwarding  : bool?                 // a sysctl; the firewall model is 0283's
  nat         : bool?                 // masquerade what leaves here; see 0022
}

InterfaceKind =                       // a Device's, since 0155
  | Physical
  | Bridge    { members: [string], stp: bool, forward_delay: u32? }
  | Bond      { members: [string], mode: string, miimon: u32? }
  | Vlan      { parent: string, id: u16, protocol: enum { Dot1q, Dot1ad } }
  | Vxlan     { id: u32, local: IpAddr?, remote: IpAddr?, port: u16? }
  | WireGuard { private_key: SecretRef, listen_port: u16?, fwmark: u32?,
                peers: [WgPeer] }
  | Pppoe     { parent: string, username: string, password: SecretRef,
                service: string?, ac: string? }        // see 0009
  | Dummy
  | Veth      { peer: string }

WgPeer {
  name         : string               // local label, for diagnostics
  public_key   : string
  preshared_key: SecretRef?
  endpoint     : string?
  allowed_ips  : [string]
  keepalive    : u16?
}

AddressSource =
  | Static    { address: string,       // CIDR, e.g. "192.168.1.10/24"
                peer: string?,
                preferred_lifetime: u32?,
                valid_lifetime: u32? }
  | Delegated { prefix: PrefixRef, suffix: string }   // see 0009
  | Dhcp4     { hostname_mode: enum { None, Send, SendFqdn },
                client_id: string?,
                metric: u32?,
                request_options: [u8],
                backend: enum { Auto, Dhcpcd, Udhcpc, Builtin } = Auto }
  | Dhcp6     { mode: enum { Managed, OtherConf },
                rapid_commit: bool,
                prefix_delegation: PdRequest? }
  | Slaac     { privacy: enum { None, PreferTemporary } }
  | LinkLocal

PrefixRef { source: string, index: u8 = 0, subnet: u16 = 0 }  // NEVER a value
PdRequest { hint: string?, length: u8? }

Route {
  destination : string                // CIDR or "default"
  via         : IpAddr?
  metric      : u32?
  table       : u32?
  src         : IpAddr?
  scope       : enum { Global, Link, Host }?
  onlink      : bool = false
  proto       : u8?                   // rt protocol tag; see §2.3
}

Guard {                               // see doc/decision/0010
  reason : string                     // what depends on it, in the operator's words
}

RaPolicy {                            // policy only; netcfgd never sends RAs
  backend      : enum { Auto, Odhcpd, Radvd, Exec(string) } = Auto
  prefixes     : [PrefixRef]
  managed      : bool = false         // M flag
  other_config : bool = false         // O flag
  dns          : bool = true          // RDNSS/DNSSL from the interface DnsPolicy
  lifetime     : u32?
}

WifiNetwork {                         // an SSID profile, not bound to a device
  id          : string                // stable key, usually the SSID as text
  ssid        : bytes                 // 0..32 octets; NOT guaranteed UTF-8
  hidden      : bool = false
  security    : Security
  priority    : i32 = 0               // higher wins
  autoconnect : bool = true
  metered     : bool = false
  bssid_pin   : string?
  addressing  : [AddressSource]
  routes      : [Route]
  dns         : DnsPolicy?
  hooks       : [HookRef]
}

Security =                            // wifi only; wired uses Interface.dot1x
  | Open
  | Psk { passphrase: SecretRef, proto: enum { Wpa2, Wpa3, Wpa2Wpa3 } }
  | Eap(EapConfig)
  | Owe

EapConfig {                           // top-level: EAP is not a wifi concept
  method             : enum { Peap, Ttls, Tls, Pwd }
  identity           : string
  anonymous_identity : string?
  password           : SecretRef?
  ca_cert            : string?
  client_cert        : string?
  private_key        : SecretRef?
  phase2             : string?
}

SecretRef {                           // NEVER a value
  provider : enum { File, Keyring, Pass, Exec }
  name     : string
}

HookRef {                             // NEVER inline shell; see §2.2
  phase   : enum { PreUp, Up, PostUp, PreDown, Down, PostDown,
                   Carrier, Lease, Roam, Portal, Drift }
  path    : string                    // absolute
  sha256  : string                    // content hash at compile time
  run_as  : string?                   // user; absent means root (the daemon)
  timeout : u32?                      // seconds
}

DriftPolicy = enum { Report, Reconcile, Ignore }
```

### 2.2 Why hooks are references, never inline shell

The DSL lets you write inline shell in a `post_up { ... }` block. The **compiler materialises those blocks into files** under `/run/netcfgd/hooks/` (tmpfs, regenerated on every compile) and the document carries only `{phase, path, sha256}`.

Three payoffs. The document becomes safe to transmit — a document that can carry shell is remote code execution with extra steps, and this closes that door structurally rather than by policy. The `sha256` lets drift detection notice that a hook script changed underneath you. And a build without the hook runner ignores hook entries rather than needing to parse something it cannot execute.

A received (non-local) document may reference only paths that already exist on the device, and the receiving side refuses hook entries entirely unless local policy opts in.

### 2.3 Knowing which objects are ours

Drift detection is meaningless if netcfgd cannot distinguish objects it installed from objects someone else installed. Two mechanisms:

**Routes:** set the netlink route protocol field (`rtm_protocol`) to a netcfgd-specific value on every route we install, and filter on it when computing observed state. Pick one constant, define it in `netcfgd-model`, and document it. Anything not carrying our tag is somebody else's route and is reported as foreign rather than reconciled away.

**Addresses:** modern kernels expose an address protocol attribute (`IFA_PROTO`); use it where available. Where it is not available, fall back to reconciling against our own recorded prior state in `/run`. Be explicit in `ncfg explain` about which mechanism produced the answer, because the fallback is weaker and the operator should know.

This needs verifying against the minimum kernel you intend to support — treat the exact attribute availability as an implementation question, not a settled fact.

---

## 3. Config DSL grammar

Lexically simple by design: no significant indentation, no expression language, no interpolation in the local dialect.

```ebnf
config        = { statement } ;
statement     = include | block | hook_block | assignment | comment | NL ;

include       = "include" , ws , string , terminator ;

block         = block_head , ws? , "{" , NL , { statement } , "}" , terminator ;
block_head    = identifier , [ ws , block_label ] ;
block_label   = string | identifier ;

assignment    = identifier , ws? , "=" , ws? , value , terminator ;

value         = string | number | boolean | secret_ref | list ;
string        = '"' , { char - '"' | escape } , '"' ;
number        = [ "-" ] , digit , { digit } ;
boolean       = "true" | "false" ;
secret_ref    = '"' , "@secret:" , [ provider , ":" ] , name , '"' ;
list          = "[" , [ value , { "," , ws? , value } ] , "]" ;

terminator    = NL | ";" ;
comment       = "#" , { char - NL } , NL ;
identifier    = letter , { letter | digit | "_" | "-" } ;
```

**Hook bodies are the one irregular production.** They contain arbitrary shell, so brace-counting would require parsing shell. Instead:

```ebnf
hook_block    = hook_phase , ws? , "{" , NL , shell_body , close_line ;
hook_phase    = "pre_up" | "up" | "post_up" | "pre_down" | "down" | "post_down"
              | "on" , ws , event_name ;
shell_body    = { any_line - close_line } ;
close_line    = "}" , NL ;          (* a line consisting solely of "}" *)
```

A hook body ends at **the first line consisting solely of `}`**. Unambiguous, requires no shell knowledge, and is trivially explained in documentation. Nested braces inside the shell are irrelevant.

**Top-level blocks:** `interface`, `network`, `device`, `access_point`, `rule`, `global`. The first four were the whole list when this section was written; `rule` and `access_point` became top-level when M4's inert features were closed, and this line was not updated with them. Found while writing `doc/netcfgd.conf.example`, whose examples are compiled — the two blocks were documented here as nested and the compiler refused them, which is the gate doing what it was built for.
**Nested blocks:** `wifi`, `dhcp`, `vlan`, `wireguard`, `peer` (inside `wireguard`), `bridge`, `bond`, plus hook blocks.

**Drop-in precedence:** `/etc/netcfgd/netcfgd.conf` first, then `conf.d/*.conf` in lexical filename order. Later wins for scalar keys. Lists replace rather than append unless the key is declared additive in the schema. An explicit `override` keyword before a block makes replacement intent visible; without it, redefining a block that already exists is a compile **error**, not a silent win. That last rule is deliberate — silent last-wins is where every config system becomes unpredictable.

**~~netifrc compatibility~~ — dropped, see [0019](doc/decision/0019-no-importers-for-config-stores-that-rewrite-themselves.md).** A second permanent parser behind a feature flag, for an audience that is mostly one distribution. What netifrc was worth has already been taken without it: [0001](doc/decision/0001-native-config-syntax.md) took the vocabulary and rejected the syntax, and [0011](doc/decision/0011-preup-runs-before-the-link-is-up.md) found the `preup` ordering trap, which is the most useful thing the comparison produced.

---

## 4. Reconciler action taxonomy

A plan is an ordered DAG of typed actions. Every action is idempotent by construction, carries the reason it exists, and declares its inverse so commit-confirm can revert.

```
Action {
  id         : u32
  op         : Op
  reason     : Reason        // which desired field differs from which observed field
  depends_on : [u32]         // ids earlier in the list; see the invariant below
  inverse    : Op?           // None => irreversible; plan warns loudly
}

**`depends_on` has one structural invariant: an action may only depend on an
action that exists and comes before it.** Execution follows the list, so a
correct plan satisfies it by construction and a violation is silent — the
planner declines to emit some actions (`u32::MAX`), and five internal
accumulators collect ids without asking whether they are real
([0097](doc/decision/0097-a-refused-action-is-not-something-to-wait-for.md)).
Every fixture in `netcfgd-plan` is checked against it, because the defect is
wherever the next edge is added rather than where the last one was.

Reason {
  interface : string?
  field     : string         // dotted path into the document, e.g. "addressing[0]"
  desired   : string         // rendered value
  observed  : string         // rendered value, or "<absent>"
}
```

**Ops:**

```
link.create      { name, kind, params }
link.delete      { name }
link.set_mtu     { name, mtu }
link.set_mac     { name, mac }
link.set_master  { name, master }
link.unset_master{ name }
link.up          { name }
link.down        { name }

addr.add         { iface, addr, lifetimes }
addr.del         { iface, addr }

route.add        { route }
route.del        { route }

backend.start    { kind, iface, params }      // dhcp4/dhcp6/wifi/wireguard
backend.stop     { kind, iface }
backend.reload   { kind, iface, params }

wifi.set_profiles{ device, profiles }
wifi.associate   { device, network_id }
wifi.disassociate{ device }
wifi.set_regdom  { device, country }

wg.set_device    { iface, private_key_ref, listen_port, fwmark }
wg.set_peers     { iface, peers }

dns.apply        { policy }

hook.run         { iface, phase, path, env }

commit.arm       { window_seconds }
commit.confirm   { }
commit.revert    { to_document_hash }
```

**Ordering rules** (the DAG edges the planner must emit):

1. `link.create` before any action referencing that link.
2. `link.set_master` before addressing the master, and before bringing the master up.
3. `link.up` before `backend.start` for DHCP — a lease needs a live link. Addresses may be added to a down link, so `addr.add` does not require `link.up`.
4. `addr.add` before `route.add` for routes whose next hop lies in that address's subnet. Routes marked `onlink` are exempt.
5. `wifi.associate` before any DHCP backend start on that interface.
6. `hook.run(pre_up)` before `link.up`; `hook.run(post_up)` after the last addressing action for that interface completes.
7. **Teardown is the reverse dependency order**: routes, then addresses, then backends, then links.
8. `commit.arm` is emitted first when a confirm window is requested, and `commit.revert` is precomputed at plan time — not derived after failure, when the network may already be unreachable.

**Failure semantics.** Execution stops at the first failed action. Progress is recorded to `/run/netcfgd/plan.last.json` with each action marked done, failed or skipped. The remainder is re-runnable: `ncfg apply` recomputes from current observed state and resumes cleanly. There is no rollback-on-failure by default — that is what commit-confirm is for, and conflating the two produces surprising behaviour.

**Empty plan is the normal case.** Applying an already-correct state produces zero actions, runs zero hooks, and touches nothing.

---

## 5. Repo layout

```
netcfgd/
  Cargo.toml                    # workspace
  gui/                          # Qt Widgets client, desktop and Android. C++17,
                                # qmake behind a Makefile, no CMake and no QML.
                                # Its own build; not in the Rust workspace and
                                # not in the size budget. See gui/project.md
  client/                       # C. The frontend layer under the widgets:
                                # connections, request matching, models. Shared
                                # by any client, and C so that anything can use it
  wire/                         # NOT OURS as of 2026-08-10, and never built:
                                # the remote protocol is `fuzznet`'s, frame and
                                # framing both. See doc/remote-access-
                                # feasibility.md, "Revisiting decision 6"
  agent/                        # C. On the netcfgd host: terminates the remote
                                # protocol and holds an ordinary local socket
                                # connection. The daemon itself is unchanged
  crates/
    netcfgd-model/              # document types, serde, canonical encode. NO I/O.
    netcfgd-compile/            # DSL -> model. Pure.
    netcfgd-sys/            # rtnetlink. ONLY crate permitted `unsafe`.
    netcfgd-observe/            # netlink + backend reports -> observed model
    netcfgd-plan/               # diff(desired, observed) -> Plan. Pure.
    netcfgd-apply/              # executes a Plan
    netcfgd-proto/              # control socket types
    netcfgd-host/               # reads /etc, writes /run, materialises hooks
    netcfgd-daemon/             # `netcfgd` binary
    netcfgd-cli/                # `ncfg` binary (incl. `ncfg tui`)
    netcfgd-testdir/            # a temporary directory that removes itself.
                                # A dev dependency only: nothing links it into a
                                # binary, so it is in no tier and costs the size
                                # budget nothing
  backend/
    netcfgd-dhcp/  netcfgd-supplicant/  netcfgd-wg/  netcfgd-dns/  netcfgd-ppp/
    netcfgd-hostapd/            # access points, added with M4's last inert feature
  adapter/
    netcfgd-nm/                 # milestone M7. Its own workspace and lockfile:
                                # excluded from the root, so its D-Bus stack
                                # cannot reach the core's twelve dependencies
    netcfgd-restconf/           # milestone M9 — LAST
    netcfgd-tde/                # TQt3 control module and tray. C++, not a
                                # cargo workspace, and it links the C client
  tests/
    fixtures/                   # config + observed snapshots -> expected plans
    footprint/                  # §6 filesystem-footprint fixture
  fuzz/
```

`netcfgd-host` is not in the original list and was added in M2. Both binaries need to read the config directory in the same order, write the same `/run` files and materialise hooks the same way; two copies of "which files are the config" is how `ncfg` and `netcfgd` come to disagree about what the config says. Keeping the filesystem side in one crate is also what lets the pure crates stay pure.

`netcfgd-tde` is not in the original list either, and it is the one entry under
`adapter/` that is not a cargo workspace. It is C++ against TQt3, it links
`client/`'s static library the way the Qt window does, and it depends on nothing
in `crates/`. The containment argument is therefore satisfied by construction
rather than by `deny.toml`: there is no lockfile through which a TDE dependency
could reach the core. It sits under `adapter/` because that is what it is -- a
projection of netcfgd onto somebody else's desktop, bound by the one-way rule in
§1.6 exactly as the NM shim is. `doc/tde-integration.md` carries why it is a
second front end rather than the Qt one repackaged.

The critical property: `netcfgd-model`, `netcfgd-compile` and `netcfgd-plan` are **pure and hardware-free**. The entire planner is unit-testable by feeding fixture configs plus fake observed snapshots and asserting on the action list. Build that harness first; it is what makes the rest safe to write.

---

## 6. CI gates — establish before writing features

**`make check` is the gate; `make check-ci` is the half a machine nobody owns
can honestly run.** One list of portable gates feeds both, so a gate added is
in both by construction rather than by somebody remembering. What `check-ci`
leaves out is the three budgets — they are ratchets on a *measurement*, and a
rented runner measures the runner: `rss` spreads 152 KB across runs of an
identical binary inside 360 KB of headroom, and `size` is deterministic for a
toolchain and not across them. Constraint 8 is not weakened by that. The size
budget is still a gate and still in `check`; what moves is *who is asked*, not
whether. `.github/workflows/check.yml` runs `check-ci` on a clean checkout and
builds and tests under musl, which is the platform that caught `kill -0`
calling a zombie alive — and it runs no live script, because a green tick over
a suite that skipped everything is the vacuous pass this section exists to
avoid.

**`make uninstall` deleted a file `make install` never wrote.** It removed
`/etc/netcfgd/netcfgd.conf`, and `install` creates the *directory* and stops —
netcfgd ships no default configuration, so that line could only ever delete
something a person wrote by hand. Measured on a staged tree: install, put a
config in place, uninstall, and it was gone. The same target had never heard of
`install-gui` or `install-modem-mbim`, so removing netcfgd left root-owned
binaries behind with nothing accounting for them.

Both directions are one defect — two lists kept in step by memory — so
`tool/uninstall_gate.py` compares them mechanically, and it is static: no
build, no root, no staging tree, so it runs in `check` on any machine rather
than only where a full install works. It refuses a path installed and not
removed, a path removed and not installed, **and an empty result**, since a
regex that matched nothing would report success exactly as loudly. All three
were made to fire, the third by putting the original config bug back.

**`make cross` is deliberately in neither list, and deliberately does not
skip.** `gui` and `deny` skip when their tool is absent because they run inside
`check` on machines that are not desktops, and a gate demanding Qt on a router
is a gate people delete. `cross` is the opposite case: nobody types it by
accident, so answering with silence would defeat the one thing it is for. It
attempts each half independently — the C client needs only a linker, the
workspace needs a Rust `std` for the target — reports what it built, names what
it could not, and exits non-zero when anything went unattempted.

Its first draft derived the linker name by dropping the triple's vendor field,
which is right for aarch64 and **wrong for arm**: Rust spells that architecture
`armv7` and Debian spells it `arm`, so the target advised `apt install
gcc-armv7-linux-gnueabihf`, a package that is not in the archive. It is a table
now, and a triple not in it is told it is unknown rather than handed a guess in
the same voice as the rows that are correct. **A diagnostic that confidently
names something nonexistent is worse than one that admits it does not know** —
the whole value of this target is telling somebody what to install.

| Gate | What it checks |
|---|---|
| Size budget | `make size`. **Total installed size, not per binary** — merging two binaries that each link most of the workspace makes the one binary bigger and the install a megabyte smaller, so a per-binary gate points the wrong way. It **ratchets**: the limit is the last measured size, and `size-budget.txt` carries a line per feature saying what it bought. The 3% tolerance is for compiler-version noise; spend it on a feature and the next feature fails the gate for the wrong reason. Design §10.2's 1 MB embedded target was measured as unreachable ([0021](doc/decision/0021-no-nano-tier.md), [0024](doc/decision/0024-one-binary-and-what-a-megabyte-would-actually-cost.md)) |
| RSS budget | `make rss`, `VmHWM` of the **release** daemon — what ships. It measured the debug one until [0098](doc/decision/0098-a-supplicant-that-bound-its-socket-and-stopped-answering.md), which made it sensitive to something it is not about: an *unused* dependency edge moved the debug figure ~190 KB while the release build stayed byte-for-byte identical. `size` already builds release and runs first, so this costs nothing. A **ratchet on a measurement**, not a tier target: §10.4's "< 4 MB RSS steady-state" is written *for nano*, and [0021](doc/decision/0021-no-nano-tier.md) dropped that tier — the same distinction `size-budget.txt` has carried since M5 and this gate had not ([0104](doc/decision/0104-the-four-megabytes-belonged-to-a-tier-that-was-dropped.md)). On **musl**, which is what the size posture targets and what the apk ships, the daemon peaks at **~2.9 MB** with ~205 kB of it anonymous; the glibc figure is ~4.2 MB because glibc is bigger. The gate prints all three numbers and pins VmHWM. **It is noisy in a way the size gate is not** — runs of an *identical* binary spread by hundreds of KB — so the limit carries a full noise band above the observed peak, and the measurements are in the Makefile so the next person can tell drift from spread |
| Filesystem footprint | `find /etc/netcfgd` on a fixture install with no optional features used must match a build compiled without those features |
| ~~Unsafe policy~~ | retired with the Rust it read ([0317](doc/decision/0317-the-rust-is-retired.md)) |
| Linkage | `make linkage`: the shipped binaries' `NEEDED` lists against two allow-lists — the daemon's is constraint 3 (libc and the kernel, one entry as built), the shim's is 0264's containment (libc plus `libdbus-1`, with libdbus *required* so the check cannot pass for the boring reason). Constraint 3 and the README's headline both promise the core needs nothing beyond libc and the kernel, and until this nothing checked it. It read `target/release/netcfgd` until 10.506, which made it a gate about an artifact nobody installs; ncurses and libgcc_s came off the list in the same change, being the Rust's and not the C's |
| ~~Supply chain~~ | `cargo-deny` and `cargo-audit` over the Rust lockfile; retired with it ([0317](doc/decision/0317-the-rust-is-retired.md)). The C links libc and the kernel, which `linkage` holds it to, and vendors fuzznet at a pinned commit |
| Packaging | `make packaging`: every path an init script names is a path that gets installed, every maintainer script parses **and is executable** (dpkg silently skips one that is not), and every `@TOKEN@` in a package template is one a recipe substitutes. `make deb` and `make apk-container` build real packages, with dependencies derived from the ELF by `dpkg-shlibdeps` and `abuild` rather than typed out ([0099](doc/decision/0099-a-package-installs-netcfgd-and-changes-nothing.md)) |
| Adapter containment | `make linkage` since [0317](doc/decision/0317-the-rust-is-retired.md): the daemon's `NEEDED` list against constraint 3 and the shim's with `libdbus-1` required, so an adapter's dependencies cannot reach the core. Design §9.2 asks for exactly this assertion; [0027](doc/decision/0027-the-shim-is-a-separate-workspace-and-libnm-reads-interfaces.md). `make nm-containment` asked it of the Rust lockfile until then |
| Fuzzing | `make fuzz`: the C parsers under libFuzzer and clang, with the committed corpus in `c/fuzz/corpus/` replayed by `make c-test` on any compiler ([0277](doc/decision/0277-a-fuzz-target-is-replayed-as-well-as-fuzzed.md)). The five `cargo-fuzz` targets and the Rust's randomised tests went with the Rust ([0317](doc/decision/0317-the-rust-is-retired.md)) |
| Determinism | same config compiles to byte-identical document across runs and platforms. `sh tests/determinism.sh` cross-builds and runs `ncfg show --json` on **x86_64, aarch64 and s390x**, all byte-identical (md5 `dccacd09181d5903e5eda91db2183207`). The platforms half had never been checked against a second platform at all; s390x is the one that counts, being the only big-endian of the three |
| Plan idempotence | applying a plan twice produces an empty second plan |

Size posture in `Cargo.toml`: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, static musl target. ~~Avoid `serde_json` in the nano tier — hand-roll a minimal CBOR codec there.~~ Measured at M5 and wrong: the JSON library is 29 KB, while the encoder and decoder generated from the model's types are 283 KB. A different codec saves nothing; see [0021](doc/decision/0021-no-nano-tier.md).

---

## 7. Milestones

Order matters: the model freezes before any adapter exists, so no adapter can shape it.

| # | Milestone | Contents |
|---|---|---|
| **M1** | Walking skeleton | `netcfgd-model` + DSL compiler + rtnetlink observe + planner + `ncfg apply --oneshot`. Wired static and DHCP only. Fixture test harness. Size/footprint CI live. **The whole model lands here in types, including the parts nothing implements until M3–M4** — DNS scopes (0007), `EapConfig` (0008), `Delegated`/`PrefixRef`/`RaPolicy` (0009) — because M4 is the freeze and a structural change after it is a major bump. |
| **M2** | Daemon and safety | `netcfgd` daemon, control socket, inotify reload, drift detection, hook runner, **commit-confirm**, `ncfg explain`, `ncfg monitor`. Flat DNS backends (`WriteResolvConf`, `Resolvconf`) so ordinary single-link hosts resolve long before scopes matter. |
| **M3** | Wifi and 802.1X | **wpa_supplicant backend; iwd deferred** — reversed from the original order, see [0014](doc/decision/0014-wpa-supplicant-is-the-floor-not-the-fallback.md): iwd is D-Bus-only and 0008 already commits wired 802.1X to wpa_supplicant, so one integration with no new dependency covers both. Secret providers, `ncfg wifi *`, and the control-tier policy that decides who may use them ([0013](doc/decision/0013-three-things-a-caller-may-be-allowed-to-do.md)). |
| **M4** | Link types, DNS scopes, router side | WireGuard, bridge/bond/VLAN/VXLAN polish. Scope-capable DNS backends (0007). DHCPv6-PD, `Delegated` resolution and RA handoff (0009). PPPoE via `netcfgd-ppp`. A read of the foreign formats against the model, in place of the importers that were dropped ([0019](doc/decision/0019-no-importers-for-config-stores-that-rewrite-themselves.md)) — the gap-finding was the part worth keeping. **Model, document schema and socket API freeze here** -- enforced by the witnesses under `doc/schema/`, see [0020](doc/decision/0020-the-freeze-is-two-witnesses.md). |
| **M5** | Embedded | ~~Getting `netcfgd-embedded` under 1 MB~~ — one multi-call binary took the install from 2.89 MB to 1.75 MB (40%); 1 MB measured as unreachable, [0024](doc/decision/0024-one-binary-and-what-a-megabyte-would-actually-cost.md). ~~procd integration~~ (done, `packaging/procd/`), ~~read-only-root support~~ (done: factory layer under the writable one, `ncfg reset`, `tests/live/readonly.sh`). ~~Nano consumer without compiler~~ — dropped, [0021](doc/decision/0021-no-nano-tier.md). ~~`uci` import~~ — dropped, [0019 amendment](doc/decision/0019-no-importers-for-config-stores-that-rewrite-themselves.md): OpenWrt provisioning generates uci and never reads it, and the factory config layer is the netcfgd shape of that flow. |
| **M6** | TUI | ~~`ncfg tui` including the interactive plan-preview pane~~ — done: four panes over the public socket only, 80x24, no colour required. Drawing and key decoding are ncurses behind a default-on cargo feature; with it off nothing links beyond libc ([0025](doc/decision/0025-the-audited-crate-is-the-libc-boundary-not-netlink.md)). |
| **M7** | NetworkManager shim | `netcfgd-nm`, tier 1 (`nmcli`, `nm-applet`, `plasma-nm` wifi flows). **Tier 1 is essentially there:** bus name, object tree, `ObjectManager` at `/org/freedesktop`, every device with its properties, `AccessPoint` objects with `RequestScan`, connection profiles with derived UUIDs, and activation -- all driven by a real `nmcli` in `tests/live/nm.sh`. The write path is in too: `nmcli connection add` writes a netcfgd `network` block, with the passphrase going to the secret provider and a `@secret:` reference into the block ([0030](doc/decision/0030-a-gui-is-an-editor-of-config-files.md)) — the files are `conf.d/nm-*.conf`, flat, because `conf.d` is not read recursively and making it so would be a core change justified only by an adapter. `GetSecrets` refuses, which is a security property rather than a gap ([0029](doc/decision/0029-a-profile-is-a-projection-and-secrets-do-not-travel.md)). The `AgentManager` secret bridge is in as well: an agent supplies a credential netcfgd lacks, it goes to the provider at 0600, and the block keeps its `@secret:` reference — inbound only, since `GetSecrets` still refuses ([0031](doc/decision/0031-the-secret-bridge-runs-one-way.md)). That closes tier 1. Tier 2 has started: `IP4Config`/`IP6Config` objects make a settings panel's Details tab show the addresses, gateway, routes and nameservers netcfgd actually applied ([0032](doc/decision/0032-the-details-panel-is-the-observation.md)). Static addressing round-trips too — a panel sees a profile's configured address and can write one back, with the default route moving between netcfgd's route list and NM's `gateway` field ([0033](doc/decision/0033-nm-splits-what-netcfgd-keeps-together.md)). Per-connection options round-trip too — metered, autoconnect priority and per-profile DNS, with an MTU named in the file as unexpressible rather than dropped ([0034](doc/decision/0034-libnm-validates-what-the-shim-projects.md)). **Tier 2 is done.** Tier 3 has started with the part that was a live defect: `Managed` now reads the document, and an unmanaged device reports `UNMANAGED` ([0035](doc/decision/0035-managed-false-means-it.md)) — which needed a core fix first, because `managed = false` did not actually stop the planner. **Tier 3 bounds the shim, not netcfgd** ([0036](doc/decision/0036-the-shim-is-not-the-roadmap.md)): VPN, modems and complete wifi are wanted in netcfgd and simply will not be projected through NM's interfaces. `AddConnection` creates wifi networks only. Each adapter is its own cargo workspace so its dependencies cannot reach the core, enforced by `make nm-containment` ([0027](doc/decision/0027-the-shim-is-a-separate-workspace-and-libnm-reads-interfaces.md)). A scan's security detail is lost at the socket, so the shim reads it from the document rather than growing the socket an adapter wanted ([0028](doc/decision/0028-the-scan-is-lossy-and-the-document-is-not.md)) -- and the socket's own scan has since carried it: each entry says `secured`,
`enterprise` and `owe`, which `ncfg wifi scan` and the TUI print as `secured`,
`enterprise`, `owe` or `open` (`ncfg_cli_access_point_security`). |
| **M8** | Desktop | GUI + tray applet; NM shim tier 2. **The shim half is done** (0032-0034). **The desktop half is in progress**: the GUI has a wifi tab, a tray applet, and adds a network itself (`8de3d003`, under the `laptop` tier). The permission overhaul the holder released on 2026-11-21 is [0327](doc/decision/0327-three-tiers-view-laptop-root.md): `view`, `laptop` and `root`, nested, with `root` called what it is (*Settled: the permission system's overhaul*). The GUI is Qt Widgets, C++17, desktop and Android from one source, in the style of the sibling `fuzzypickles`/`hydra`/`beerssh` trees -- brief in [gui/project.md](gui/project.md). Remote access was planned as an agent terminating a remote protocol beside an unchanged daemon; **0308 and 0309 superseded that**: fuzznet is linked into the daemon, which speaks fuzznet to local and remote clients alike (10.668, 10.676), and [doc/remote-access-feasibility.md](doc/remote-access-feasibility.md) is the earlier reading. |
| **M9** | **RESTCONF — last** | `netcfgd-restconf`: `ietf-interfaces`/`ietf-ip` mapping plus a netcfgd augment module, hooks read-only. Full NETCONF (SSH/XML) only if sites ask. **No longer the fleet answer** ([0311](doc/decision/0311-fuzznet-is-the-store-and-the-estate-is-the-fleet.md)): the fleet is the fuzznet estate, an authenticated operator managing every node of it; this milestone is a northbound interface for sites that want one. |

**The M4 freeze's four inert features are all closed**, after M6 rather than at M4 — the schema had to carry them before the freeze, the behaviour did not. Policy routing rules, `ipv6_token` and the ethtool offloads are netlink; access points are hostapd, configured by a generated file under `/run` ([0026](doc/decision/0026-an-access-point-is-a-file-hostapd-reads.md)). The rest of the `ethtool` block followed against emulated drivers -- link modes and rings on virtio-net (10.877, 10.881), wake-on-LAN on qemu's RTL8139C+ (10.917) -- so nothing in it is recognised and left unapplied.

**Access points carry a station list**, which is the single-host half of the Ubiquiti-style roaming [0036](doc/decision/0036-the-shim-is-not-the-roadmap.md) wrote down: forcing a client onto one access point means every other access point refusing it. `access_control { deny = [..] }` or `allow`, never both, because hostapd reads one file or the other ([0039](doc/decision/0039-a-station-list-is-one-list.md)). Changing the list converges over hostapd's control socket, with no restart and no deauthentication ([0041](doc/decision/0041-a-station-list-converges-over-the-control-socket.md)); only a change of `macaddr_acl` itself still restarts the access point, with a warning, for the reason §9's limits give.

**A WireGuard tunnel, a bridge, a bond and a VLAN are themselves in the shim**,
the four link kinds to stop being `GENERIC` — each on the same terms: NM defines an
interface for it, and netcfgd can answer every property on that interface from
what it already observes. WireGuard needed 0054 first; a bridge and a bond
needed nothing, because a `Slaves` list is the `master` field on every other
link read from the other end. **That is also the rule for what has not left**: an IP tunnel's interface wants
thirteen properties and netcfgd can answer eight, and adding the other five to the
model to satisfy a shim is the direction constraint 6 forbids
([0077](doc/decision/0077-a-type-leaves-generic-when-every-property-is-answerable.md)).
The VLAN did leave, once 0059 and 0060 gave the planner its own reasons to observe
an id and a parent. Its `interface` block is deliberately *not* a connection
profile, which is the radio rule read twice: an `802-3-ethernet` profile named
`wg0` is a thing in every client's list that is not an ethernet, and NM's own
WireGuard profile carries the peers and the private key, which this shim will
not project.

**And netcfgd shows who is connected.** `ncfg wifi clients` and a fifth TUI pane list the stations associated with an access point, read back over hostapd's control socket ([0040](doc/decision/0040-a-station-list-needs-a-station-list.md)). It is a live query rather than part of the observation, because there is no desired station list to reconcile against. The two halves are shown as one thing: a station that is on the deny list *and* connected is marked, which is 0039's restart gap made visible rather than silent. A station is named by the hostname in the lease netcfgd's own DHCP server gave it, where it has one (10.602); hostapd alone knows only addresses.

~~**Consequence of M9 being last, stated plainly:** multi-host management arrives at the very end, because conforming to RESTCONF *is* the multi-host answer (design doc §11.1).~~ **Superseded by [0311](doc/decision/0311-fuzznet-is-the-store-and-the-estate-is-the-fleet.md)**: multi-host management is the fuzznet estate, which netcfgd is a node of already (0308), with an authenticated operator in the simple case. M9 is still last, as a northbound interface.

---

## 8. Decisions that were blocking implementation

All six are answered. Each has a record under `doc/decision/` carrying the reasoning, the consequences and the alternatives that lost; those records are the reference, and this section is the summary. A decision is changed by writing a superseding record, not by editing the one that stands.

| # | Question | Answer | Record |
|---|---|---|---|
| 1 | Native syntax shape | **Blocks.** What transfers from netifrc is vocabulary, not syntax. The compat front end and `ncfg convert` were dropped in [0019](doc/decision/0019-no-importers-for-config-stores-that-rewrite-themselves.md). | [0001](doc/decision/0001-native-config-syntax.md) |
| 2 | Route protocol constant | **110** (`0x6e`), used for both `rtm_protocol` and `IFA_PROTO`, defined once in `netcfgd-model`. Minimum kernel 5.10; `IFA_PROTO` (5.18+) detected by read-back, never by version, with the `/run` fallback below that. | [0002](doc/decision/0002-object-ownership-tagging.md) |
| 3 | Nano tier at all | **No.** Re-decided at M5 against the measurement 0003 asked for: the compiler is 193 KB and decoding a compiled document is 283 KB, so nano would be larger than embedded and less legible. | [0021](doc/decision/0021-no-nano-tier.md), supersedes [0003](doc/decision/0003-nano-tier.md) |
| 3b | Masquerade / netfilter | **One nftables table, `netcfgd`, NAT only.** Never filtering, never a table it did not create. Amends 0009, whose objection was iptables-shaped. | [0022](doc/decision/0022-netcfgd-may-own-one-nftables-table.md) |
| 4 | Built-in DHCPv4 | **No.** Delegate to dhcpcd/udhcpc. The `Builtin` backend variant stays in the schema — unimplemented but recognised — because adding it after the M4 freeze is a major version bump. | [0004](doc/decision/0004-dhcpv4-client-sourcing.md) |
| 5 | Vocabulary | **`desired`/`observed`.** Decided by constraint §1.6: adopting NMDA's `intended`/`operational` would be justified solely by an adapter's convenience. `netcfgd-restconf` translates at its own boundary. | [0005](doc/decision/0005-state-vocabulary.md) |
| 6 | `addressing` list semantics | **Composition, with seven rules** covering multiplicity, what order is and is not for, metric derivation from list position, DNS merge, `LinkLocal` coexistence, the empty list, and per-source reconcile behaviour. | [0006](doc/decision/0006-addressing-list-semantics.md) |

Two of these carry work that has to happen at a specific time rather than whenever it is convenient:

- **The `Builtin` DHCP variant must exist in the schema before M4** (§7), because §2 has consumers reject documents containing fields they do not recognise.
- **Per-address source attribution in `/run`** is needed by both the pre-5.18 `IFA_PROTO` fallback (0002) and rule 7 of the addressing semantics (0006). It is one mechanism with two consumers, and the second should be known about before the first one's design is fixed.

The design doc's remaining open questions (§19.2) are not blocking and can wait.

---

## 9. Working in this repo

### Code style

Three rules, applying to all of it — the C of the daemon, the CLI, the client, the bridge, the helpers and the adapters, and the C++ of the GUI:

- **`snake_case`, not `camelCase`,** for identifiers this project defines, and with it the rest of the rule — no abbreviations, and one word per concept everywhere. Model field names become JSON keys, `/run` filenames and the dotted paths in a `Reason`, so a name invented inside a struct ends up in somebody's grep and can no longer be changed.
- **Tabs for indentation, spaces for alignment** — one tab per nesting level, spaces after the tabs for anything lined up within a line, so alignment survives at any tab width. No tab width is prescribed.
- **Lowercase filenames.** `snake_case.c` for sources, kebab-case for prose, except where a tool insists otherwise (`Makefile`, `README.md`).

Source, comments and commit messages are **ASCII**; write `--` where prose would use an em dash. Markdown documents are exempt and this one already is. That governs the repository, not the wire — an SSID is arbitrary octets (§2.1) and the parser must keep treating it that way.

**Full detail is in `code-style.md` at the repo root**, including why no formatter is run: `clang-format` rewrites tabs to spaces and cannot be configured out of it. `rustfmt` was used while the Rust was here, and went with it ([0317](doc/decision/0317-the-rust-is-retired.md)).

### Build and commit conventions

- **`make check` before committing.** `make style` alone is the cheap half, and the one that produces noise in someone else's diff when skipped.
- **Kernel commit format**, stated in full in `code-style.md` §8 and in the global source it copies. The subject is `subsystem: summary`, imperative, no trailing period, 75 columns, where the subsystem is the part of the tree with a slash for nesting — `plan:`, `nm:`, `tests/live:`. Body is prose wrapped at 75 explaining *why* the change is right and what was learned making it — including wrong turns, tests that passed for the wrong reason, and numbers that turned out to be guessed. `git diff` already lists what changed.
- **A trailer naming an artifact is content; one naming a person is theirs.** `Fixes:` and `Link:` point at a commit or a URL, assert nothing about anybody, and may be written freely. `Signed-off-by:`, `Reviewed-by:` and `Tested-by:` are statements a person makes about their own involvement, and are added by that person. Tooling or assistant attribution is refused outright, by `tool/hooks/commit-msg` as well as by the rule.
- **No docs-only commits.** Documentation rides along with the code commit it describes. Folding an accumulated session's findings back into this file is the standing exception.
- **Stage named paths; never `git add -A`.** That is the mechanism by which local editor state, scratch files and untracked notes end up in history. `.gitignore` covers the predictable cases and is not a substitute for reading `git status --short`.
- **Nothing containing real secret material is committed** — not in fixtures, not in test data, not temporarily. §2 makes the desired-state document secret-free by construction; the repository holds to the same rule, and a test fixture is the easiest place to forget it.

Changing any of the above is a convention change: raise it rather than adjusting the default in passing.

### The bodies were rewrapped, and every hash from `4c8eed0` changed

The 75-column body limit was stated here long before anything enforced it, and only the subject was ever checked — so this log accumulated **58 commits with a body line past 75**, wrapped at 76 to 80 columns. `tool/hooks/commit-msg` checks the body now, and those 58 were rewrapped to match.

**`master` no longer shares history with `origin/master`.** 67 commits were rebuilt, of which 50 were already pushed. A clone taken before this has a history that no longer exists here and must `git reset --hard` to it rather than merge, or git will present the two as parallel work and offer to combine them. The pre-rewrite tip is tagged **`pre-body-rewrap`**.

**It has since been force-pushed, and this paragraph used to say otherwise.** It read "nothing has been pushed" and stayed that way after the push, which is the failure mode a status line in a document has: `master` and `origin/master` now agree exactly, and `pre-body-rewrap` (`865bb8a`) is no longer an ancestor of `origin/master`, which is the check that settles it. So the remote carries the rewritten history, and any clone taken before it is the stale one. Verify rather than trusting this sentence in turn: `git merge-base --is-ancestor pre-body-rewrap origin/master` answers it in one command.

That the whole history was rewritten has a consequence outside this repository. **Every sha from before it is gone**: one quoted in an old note, an issue, a chat log or another tree will not resolve. The five cited inside netcfgd's own tracked markdown were remapped as part of the rewrite; nothing outside the tree was, and nothing can be.

Line breaks are the only thing that moved, and that is checked rather than asserted. New commits were built with `commit-tree` from the *existing* tree objects rather than by replaying diffs, so a tree cannot drift. Afterwards: all 335 trees identical and in the same order, `git diff` between the old tip and the new one empty, authors and both timestamps identical per commit, subjects byte-identical, and every message identical once whitespace is removed — 126,166 words before and after. The hook refuses 0 of 335 now, against 58 before.

Two details worth keeping. A run of two or more spaces is treated as **unbreakable**, because the three in this history sit inside quoted diagnostics (`qdisc.reset veth0  qdisc: <absent>`) and collapsing one would corrupt the output being quoted. And the rewrapper asks the hook which messages to touch rather than reflowing everything in range: a paragraph already wrapped at 70 is not wrong, and rewriting somebody's line breaks to fill 75 is churn rather than a fix. Without that it reflowed 65 messages instead of 58. The proof paid for itself before either of those was known — it refused the first run outright, on a line 423 columns wide, where the space-gluing had swallowed a whole paragraph into one unbreakable token.

### `situ` against the control socket, and why the answer splits

Re-evaluated 2026-08-07, while writing `doc/socket-protocol.md`, and the
answer changed on one half since `gui/project.md` §6.1 last looked. **situ has
grown text-protocol support** — `delimited-member`, `unbounded-scan`,
`scanned-predecessor`, with HTTP as its worked example — so a line ending at
`\n` is now something it can describe.

**The framing: yes in principle, and it validates a decision already taken.**
situ's `unbounded-scan` rule says a delimited member with no cap on the scan
takes an effect on read. That is `MAX_LINE` exactly: its model would have
*predicted* the bound this protocol needs, rather than the bound being noticed
because somebody thought about a hostile client. Worth recording even though
nothing changes, because a tool that derives a constraint you reached by
judgement is a tool worth trusting on the constraint you have not reached yet.

**The payload: no, and not for a reason that will age.** situ describes data
that already has a binary representation. A JSON object has no byte layout to
pin — members may be in any order, whitespace is insignificant, escaping
varies — and the protocol makes non-canonicality a *rule* rather than an
accident, because nothing hashes a socket message. Nearly every member would
come back `canonical := NonCanonical`, which is situ correctly reporting that
there is nothing here for it to be exact about. A schema pinning this
encoder's bytes would pin the encoder rather than the contract, and a second
implementation held to it would be wrong the first time serde reordered a
field.

**And the payload already has the mechanism a self-describing format wants**:
a witness generated from the daemon's own types. situ's value is exactness
about bytes; the witness's is completeness about shapes. They answer different
questions, and the socket needs the second. `wire/`'s binary frame is where
situ is the right tool here, unchanged from §6.1.

### `fmake` against `client/` and `gui/`, and why neither moved

Evaluated 2026-08-04, by running it rather than reading about it. `fmake` builds C and C++ from an unannotated tree, and both C directories here are the shape it is for: `client/` is an 89-line hand-written Makefile, `gui/` is qmake.

On a copy of `client/` it needed **no configuration at all** — it found the two sources and the `main()` in `tests/client_test.c`, compiled all three and linked a binary. That part is as advertised.

It is not adopted, for one structural reason and three local ones:

- **It builds programs, not archives.** `client/`'s entire output is `libncfg_client.a`, which `gui/` links; `fmake` linked the library sources *into* the test binary instead, and has no option to emit a static library. That alone decides it.
- `.build-flags` would be lost. It exists because a `make SANITIZE=1 test` followed by a plain build in `gui/` linked a sanitized archive into a binary with no sanitizer runtime — forty lines about `__asan_report_store1` and no clue why. A stamp file that objects depend on is a project-specific fact, not something an unannotated builder can infer.
- `DEBUG` and `SANITIZE` are checked for being *set*, never for a value, deliberately and identically to the sibling projects.
- `make test` runs the binary with an argument — `../doc/schema/socket.json`, the daemon's own witness — which is the whole point of that test.

`gui/` is not a candidate at all while Qt needs `moc`.

**That last sentence has been overtaken, and the correction arrived by way of
the README rather than by re-running the evaluation.** `fmake` builds the Qt
client now — `python3 ~/src/fmake/fmake` produces `netcfgd-gui`, the same
program `make gui` builds, from the twelve `gui/src/` sources, the eleven mocs
and both `client/` sources. So the moc objection is answered; the archive
objection above is not, and is still what keeps `client/` on its own Makefile
(fmake links the library sources into the binary rather than emitting
`libncfg_client.a`, which `make gui` builds first and links).

**Run against this tree on 2026-09-03**, as `harmonization.md`'s README rule
requires before the line is written: plain `fmake`, no flags, on a clean
`git archive HEAD` in a scratch directory. It compiled 49 translation units
and linked `netcfgd-gui`, a 656 KB ELF that starts and parses its arguments.
It also reported *"13 test programs not built by default ... `fmake test`
builds and runs them"*, which is the right default for a README line about
building the client. **Nothing failed, so there is nothing to signal to
fmake** -- the two limits below are scope rather than faults, and
`fmake.toml` already records them as reported.

Two cautions that belong with it, moved here from the README because they are
about building this tree rather than about using netcfgd:

- ~~**Not `/usr/bin/fmake`**, which is older than fixes this needs.~~
  **Measured 2026-09-03 and no longer true**: the packaged `fmake 1.0
  (2b3a3038)` builds the client from a clean `git archive HEAD`, exit 0, as
  does the checkout's `f18a5df2`. Both produce a working ELF. The caution was
  carried in the README unchecked for long enough to go stale, which is what
  the README rule's *try it before writing it* is for -- so the README says
  plain `fmake` now.
- **The daemon and the CLI are not fmake's, and that is not a gap to close.**
  They are a Cargo workspace of twenty-one crates; fmake drives rustc directly
  — one crate root, one artifact — so it resolves no workspace, no inter-crate
  dependency and nothing from a registry. `make build` is how the daemon gets
  built. What `fmake.toml` states is only the boundary between the two halves:
  which four directories hold the Rust, and that the client is called
  netcfgd-gui.

**What the check was worth anyway:** it sent someone to read `client/Makefile` against the dependency rules the family treats as load-bearing, and it holds — `%.o: %.c $(HEADERS)` and `tests/client_test: … $(HEADERS)` make every object *and the test binary* depend on both headers explicitly, so the stale-object-versus-library ABI trap cannot happen here. Verified by touching a header and watching the test binary rebuild. The first measurement of that said it did **not** rebuild, and was wrong: `stat` reports whole seconds, and the rebuild landed inside one. Nanosecond timestamps settled it.

### Verifying — the method, which has earned its keep

`make check` is the desk gate and `make live` is the one that finds things. The live suite runs each script in its own network namespace (`unshare -rn`), against a real kernel, with `NCFG_LIVE=1` turning skips into failures — without that variable a missing tool looks exactly like a passing suite.

**Prove every new gate can fail.** Break the thing it guards, watch the named check go red, restore. This has caught a long run of checks that passed for the wrong reason: a `make packaging` check that matched nothing, an unsafe-policy gate that globbed half the tree, a `rows <= 24` assertion that could not fail, a "foreign NAT rule survived" check that passed because the *kernel* refused the delete rather than the planner, and a `tui.py` assertion that pressing `w` shows "no scan" — which passed for as long as the pane existed, because the pane read a field name the daemon has never sent. A gate nobody has seen fail is not evidence.

Five corollaries, every one of them paid for, and every one the same disease in
a disguise that took a while to recognise -- which is why they are written out
separately rather than merged. A sixth is in section 10, because it is about
what a witness catches rather than about what a test does.

- **A check expecting "nothing there" is satisfied by the feature being broken.** Whenever a check asserts an empty or negative state, ask what makes the populated case appear at all, and assert that instead.
- **Watch for a check that passes because of a different protection than the one under test.** Breaking the `InQueue` arm of the NM shim's bus-name claim changed nothing, because `DoNotQueue` makes the refusal arrive as an `Err`.
- **A guard clause no test can make fail is untested code, not defence in depth.** Three shipped and were removed: a `WireGuard` kind check the observation already guaranteed, a `#`-comment branch the key match already handled, and a `>`-prefix skip in the OpenVPN management client that reading-until-an-answer already covered. Apply the break-it method to guard clauses, not only to tests — and where the guarantee is worth keeping, pin it with a test so it survives however the code is later written.
- **A negative check needs its positive, even when the negative is the interesting half.** The modem monitor's drop detection was checked by dropping the bearer; one character wrong in the label it matches makes it decide the bearer is down on the *first* poll, which satisfies that perfectly. The missing assertion was that it stays up while the bearer is up.
- **A gate that cannot see part of the tree enforces nothing there.** The `ascii` gate covered neither `helper/` nor `adapter/` and filtered by extension, so an installed script with none was invisible twice over. The schema witness could not see a new enum variant at all, twice — a witness is a *sample* and a sample cannot notice a variant nobody put in it. Both now fail to compile rather than fail to notice. The third instance was worse and is the one to remember: **`Observed` had no witness at all**, so a field added to the type the control socket actually sends moved nothing — and `socket.json`'s test said in a comment that the payload types were "pinned by their own crates", which was simply untrue. A sentence claiming coverage is not coverage, and it reads exactly like coverage in review.

**Prefer a real kernel and a reference tool over fixtures.** Every netlink bug here was found by writing to a kernel and reading it back, never by reading the encoder more carefully. Cross-check against `tc`, `ip rule`, `ip token`, `nft`, `nmcli`, `hostapd` — a round trip through netcfgd alone proves nothing when the same mistake is made in both directions.

Three techniques make that reachable without root or a clean machine:

- An uninstalled reference tool: `apt-get download <pkg>` then `dpkg-deb -x`. That is how the hostapd renderer is checked against a real hostapd 2.10 on a machine with no radio and no hostapd package — it validates its configuration *and* its ACL file before touching a driver, and names the line it dislikes.
- A tool that cannot be *run* at all still answers through `apt-get source <pkg>`. Reading hostapd's `src/ap/ctrl_iface_ap.c` changed the station parser twice over what `strings` implied. Guessing a wire format from `strings` is a step above guessing; reading the implementation is a step above that.
- **Every live script takes its working directory from `${TMPDIR:-/tmp}`.** All 36 of them, in one pass. They hardcoded `/tmp`, which made the suite unrunnable whenever that filesystem was full — and a 16 GB tmpfs shared with other work is full often enough to matter. The failure it produced was the wrong one twice over: unit tests failing with `StorageFull` in the two places that happened to exercise the change under review, and the live suite unable to start at all. **A suite that can only run in one directory cannot run beside anything else**, and the operator running it is who should choose where. `TMPDIR` rather than a new variable of our own, because every language runtime already honours it — the Rust tests picked it up with no change at all.
- **The C client test takes `TMPDIR` too, and had to grow a check to do it.** Its socket paths were `/tmp/ncfg-client-test-<pid>.sock`, and its buffer was already sized from `sun_path` with a comment saying why — but `snprintf` truncates silently, and **a truncated unix socket path is not an error, it is a different path** that two tests could then share. A hardcoded prefix always fit, so nothing had ever needed to look; an operator's `TMPDIR` carries no such guarantee. It refuses now, by name, and the binary exits 1 rather than running on a path it did not build. That is the general shape: **taking a value from the environment turns an invariant into an assumption, and the assumption needs a check the literal never did.**
- **Isolating the suite made its litter visible.** With the whole run under one directory of the operator's choosing, what it leaves behind is countable for the first time, and it was leaving four directories per run: `roam.sh` staged a datagram sender's socket in a fresh `tempfile.mkdtemp()` per event and never removed it. Nobody had seen it in six months of runs because `/tmp` is where everything else's litter is too. The check is one line — count what is left under `TMPDIR` after `make live` — and it is worth running occasionally rather than gating.
- A D-Bus client redirects to a private bus: `dbus-daemon --session --print-address --fork`, exported as **`DBUS_SYSTEM_BUS_ADDRESS`**, which GDBus honours in place of the system bus. That is how `tests/live/nm.sh` drives a real `nmcli` against the shim without touching the NetworkManager running the laptop.

**Fake only what cannot exist, which is a radio — never the protocol.** `fake_supplicant.py` and `fake_hostapd.py` speak the real `wpa_ctrl` wire format with replies copied from upstream source; the real daemons are driven elsewhere, which is what would catch a parser changing its mind. Anything needing a real association needs `mac80211_hwsim` and therefore real root: `sudo sh tests/live/hwsim.sh`.

**The suite runs on Alpine too** ([0100](doc/decision/0100-kill-0-calls-a-zombie-alive.md)): musl, busybox `ash`, in a container whose pid 1 does not reap. With the packages Alpine has — including hostapd and wpa_supplicant 2.11, both newer than Debian's — **every script that can run there passes** ([0103](doc/decision/0103-a-check-that-asserted-the-machine-rather-than-the-code.md)); the rest skip on packages the image lacks. **`slaac.sh` was reported as a second failure and is not one** — three scripts (`slaac.sh`, `dhcpcd.sh`, `pppoe-session.sh`) make their own namespaces and the Makefile runs them *bare*, so a sweep that wrapped every script in `unshare -rn` alike broke one of them and read the breakage as a defect. Run correctly it passes. `tunnel.sh` was the third and is closed ([0102](doc/decision/0102-a-test-fixture-with-a-deprecation-deadline.md)) — its own `.ovpn` was a static-key configuration that openvpn 2.7 refuses and 2.8 removes, so it drives a real TLS peer now and passes on 2.6.14 and 2.7.5 alike. That combination is the hostile one and is worth keeping: it is where `kill -0` was caught calling a zombie alive.

**35 of the 36 also pass as real root, in a privileged `debian:trixie` container** — every script the ordinary run skips for want of a package or a privilege, run with the package and the privilege. `ap.sh` drives a real hostapd, `wifi.sh` a real wpa_supplicant, `nm.sh` a real NetworkManager, `delegation.sh` a real kea-dhcp6-server. Three packages had to be found by running it rather than by reading: `libtinfo-dev` (the build will not link without it), `python3-gi` (`fake_agent.py` imports `gi.repository`, and without it two `nm.sh` checks fail with a traceback rather than a skip) and `systemd`, for the `busctl` three `nm.sh` sections need to read properties.

**The thirty-sixth is `hwsim.sh`, and it did not run.** `mac80211_hwsim` creates its radios in the network namespace the module is loaded from, which is the host's and not the container's, so the script finds no new phys and stops on its own precondition. Reaching it means `--network=host`, which is the isolation the container was for. The module *is* loadable from the container — that much was checked — and the script's own refusal to touch a module it did not load is what makes it safe to try later.

**So `-P` is not verified against a running hostapd** ([0110](doc/decision/0110-an-access-point-that-died-stayed-running-forever.md)). `ap.sh` proves netcfgd writes a configuration a real hostapd accepts and cannot go further, because a dummy has no radio and hostapd exits before it listens — so nothing in the suite has yet started a real hostapd with the flag. What holds it up is hostapd 2.10's own usage text, read out of the binary, and a unit test on the argument list. `hwsim.sh` is the only thing that would close it, and it is the one script that cannot run without real radios.

**`make live` exits 0 on both distributions, repeatably** — three consecutive full runs each, no failures in any. Debian: 38 passing, no failures, two skips (`hwsim` wants `mac80211_hwsim`, `delegation` wants `odhcp6c`). Alpine: **36 passing**, no failures, and three honest skips — `mac80211_hwsim` is not in the kernel, `pppoe-server` is not in Alpine's ppp packages, and `odhcp6c` is not packaged. `dhcpcd.sh` runs there now on the same dnsmasq fallback `dhcp.sh` uses. Getting both green took nine blockers, each hiding the next, and two were defects in netcfgd rather than in the suite. `dhcp.sh` used to stop the Alpine run — busybox there has `udhcpc`/`udhcpc6` and no server — and **falls back to dnsmasq now**, which found a defect in netcfgd rather than merely unblocking a script ([0108](doc/decision/0108-the-client-never-asked-for-the-search-list.md)): **udhcpc does not request option 119 and netcfgd never asked it to**, so search suffixes reached netcfgd only from `busybox udhcpd`, which pushes unrequested options. Against dnsmasq, ISC dhcpd or a router, 0067's feature silently received nothing. It passes `-O search` now. The script picks its own namespace, because dnsmasq drops privileges and `unshare -rn` forbids that, so the Makefile runs it bare.

The packages are `cargo rust ncurses-dev make git iproute2 python3 util-linux procps busybox-extras openvpn openssl hostapd wpa_supplicant dnsmasq dhcpcd ppp ppp-pppoe wireguard-tools radvd iw kmod py3-dbus py3-gobject3 networkmanager networkmanager-cli dbus` — `networkmanager-cli` separately, because `nmcli` is not in `networkmanager` there and `nm.sh` skips without saying which package. Two apparent failures in the first sweep were the harness rather than the tree: the Rust live binaries were invoked without the `$binary` the Makefile computes, and a container without `wpa_supplicant` turned all twelve supplicant tests into failures because `NCFG_LIVE=1` makes a skip fatal.

**Know what an ordinary `make live` skipped.** Three scripts need real root — `hwsim.sh` loads a module and moves a phy between namespaces, `pppoe-session.sh` opens `/dev/ppp`, `delegation.sh` binds ports 546 and 547 — and `make live` invokes each of them either way, so an unprivileged run prints three skips and a green suite. Three more skip on a package a machine may not have: `tunnel.sh` wants `openvpn`, `ap.sh` wants `hostapd`, `dhcpcd.sh` wants `dhcpcd` — and that last one skips for a second reason too, because dhcpcd drops privileges to an unprivileged user and a `unshare -rn` namespace has one uid in it. It makes its own namespaces for that reason, and an unprivileged machine needs `newuidmap` and a range in `/etc/subuid` before it can run at all. That is six scripts saying nothing, and the skip lines are the only place it is written down. **A privileged container closes all six** and does not touch the machine's own network — `docker run --rm --privileged -v $PWD:/repo -w /repo debian:trixie`, plus the packages each header names. A container also needs `libncursesw6`, which is not obvious from anything: the daemon links ncurses for the TUI behind a default-on feature ([0025](doc/decision/0025-the-audited-crate-is-the-libc-boundary-not-netlink.md)), so a bare image gets `error while loading shared libraries` and a test that looks like a daemon which will not start.

**Doing it found four defects, all in the suite rather than in netcfgd.** `delegation.sh`'s own build recipe stopped at `None of the required 'json-c' found` on a clean trixie. `hwsim.sh` **failed** rather than skipped where a kernel has no `mac80211_hwsim`, aborting the suite at the one moment somebody is running it properly — and the first repair of that asked `$PATH` rather than the machine, which skipped a machine that can run it. And `hwsim.sh` passed while leaving `netcfgd` and both supplicants running, because it killed by namespace and the background job's subshell is not in one; the run that showed it was still holding them ten minutes later, with the pipeline reading its output waiting on an end-of-file that could not arrive. None of the four is reachable without root, and three of them are the kind that leave a green suite.

**If a regression would make a test hang rather than fail, wrap it in `timeout`.** A stuck suite reports nothing, which is worse than a red one.

**`kill %1` does nothing in a script, and looks exactly like cleaning up.** Job
specs need job control, which is off in a non-interactive shell -- so a probe
ending `kill %1` leaves its daemon running and is reparented to init. Four
netcfgd daemons were found that way on 2026-09-07, aged 25 to 70 minutes, one
per pty render probe written while adopting qtty. Every one of those probes
also ran under `timeout`, which bounds the *foreground* command and not the
daemon it backgrounded -- the same shape as the note above about a timeout
around a container runner bounding the wrapper rather than the container.
Capture the pid: `daemon=$!`, `trap 'kill "$daemon"' EXIT`. Every saved probe
and every script under `tests/live/` already does, which is why none of them
leaked; the four that did were throwaway heredocs, and being throwaway is what
kept them from being read as carefully.

**`tool/probe_gate.py` refuses it now**, in `make check`: no `kill %N` or
`wait %N` in a live script, and no script that backgrounds a daemon without
reading `$!`. It reports what it inspected -- 60 scripts, 33 of which
background one -- and refuses to pass over an empty population, since a gate
that found no scripts would announce success in the same words. All three
checks were made to fail before it was wired in.

The second check is the property and the first is one symptom of it; the
second is also a heuristic and says so, because what it cannot see is whether
the pid captured is the *right* one. It names the daemons rather than
flagging every `&`, or a script backgrounding a `sleep` it never means to
reap would need an exception -- and a gate carrying exceptions has been
switched off by instalments.

**They were found by the orphan check rather than by anything going wrong**,
which is the argument for running `ps --ppid 1`, `df` and `lsof +L1` after
every suite rather than when something looks broken. And they were identified
by artifact rather than by name -- each daemon's own `NCFG_RUN_DIR` named a
scratch directory this session had created -- because killing netcfgd by
binary path is what cost this workspace 76 processes once, most of them
somebody else's.

### Known incompatibilities to carry forward

- **A netifrc `preup` that checks link state deadlocks under netcfgd's ordering.** Rule 6 runs `pre_up` before `link.up`, and the kernel returns `EINVAL` for `carrier` on a down interface, so `mii-tool`/`ethtool` checks cannot work there — and net.example's canonical `preup` aborts on "no link", which then prevents the bring-up that would have produced the carrier. The ordering stays. The warning was to have lived in `ncfg convert`, which [0019](doc/decision/0019-no-importers-for-config-stores-that-rewrite-themselves.md) dropped, so the incompatibility is documented and nothing converts. [0011](doc/decision/0011-preup-runs-before-the-link-is-up.md).
- **A supplicant must hold no state of its own.** wpa_supplicant runs with no persistent configuration and `update_config=0` set explicitly, and every network arrives over the control socket ([0015](doc/decision/0015-the-supplicant-holds-no-state.md)). iwd cannot be driven this way — it writes its own network database during connections and has no stateless mode — which is what blocks it, rather than the D-Bus cost ([0014](doc/decision/0014-wpa-supplicant-is-the-floor-not-the-fallback.md)).
- **netcfgd will never implement key management or EAP.** Permanently delegated, affirming design §1.5. Scan and BSS selection *could* become netcfgd's, and [0016](doc/decision/0016-which-half-of-a-supplicant-could-ever-be-ours.md) records the shape and the cost — pinning a BSSID defeats 802.11r fast transition, so it buys explainability and spends roaming quality.
- **netcfgd does not gate addressing on carrier, and gates routes where it matters.** A link is brought up and addressed whether or not a cable is present, as 0011 noted. But an interface with a `preference` -- the laptop's wired port beside its wifi -- gets no routes while it has no carrier, nor while its probe says it reaches nothing ([0119](doc/decision/0119-a-probe-is-an-observation-and-a-failing-uplink-loses-its-routes.md)), so an unplugged cable is not a black hole. Without a preference nothing is withheld, and a single-uplink server keeps its routes through a flap.
- **hostapd reads its configuration once, at startup.** There is no reload that keeps clients associated, so changing an `access_point` block — an SSID, a channel — means restarting hostapd, which deauthenticates everyone on the radio. The **station list is the exception**: it converges over the control socket with `DENY_ACL`/`ACCEPT_ACL` `ADD_MAC`/`DEL_MAC`, no restart and no `DEAUTHENTICATE` ([0041](doc/decision/0041-a-station-list-converges-over-the-control-socket.md)). Three things in hostapd 2.10's source decided that shape, and each would have been a defect taken from the documentation: `DENY_ACL ADD_MAC` **disconnects the station itself** (`hostapd_disassoc_deny_mac`); `SET deny_mac_file` **appends rather than replaces**, so re-pointing hostapd at the regenerated file would leave every past entry denied forever; and `hostapd_check_acl` **consults the accept list first and the deny list second whatever `macaddr_acl` says**, so the list the policy does not name is not inert and is converged to empty too.
- **`macaddr_acl` is the one field that cannot converge in place.** It is settable over the socket, but nothing disassociates on the change and nothing reports it back, so netcfgd would be converging a value it could never confirm — and converging the *lists* without it would apply a `deny` → `allow` edit as an open network. So netcfgd records the policy it started hostapd with, as a `# netcfgd policy: deny` line in the generated station list that `hostapd_config_read_maclist` skips, and a changed policy restarts the access point with a warning saying what that costs. The record has to sit at column zero and fit hostapd's 128-byte `fgets` buffer; a longer line is split, parsed as an address, and takes the access point down at startup. Checked against a real hostapd in both directions.
- **~~Nothing notices that an access point's *other* configuration changed.~~ Closed** ([0052](doc/decision/0052-a-daemon-is-compared-to-what-it-was-started-with.md)), passphrase included. The observation reads back what hostapd was started with, and an edited SSID, channel or stated band restarts it with the deauthentication warning. The secret is compared **in the observer**, which is the one place both halves are in hand, and what travels is a boolean -- the value is in neither the document nor the observation, and must not be in either. Two limits are left and both are deliberate: a **band the document does not state** is not compared, because an absent `band` means "work it out from the channel" and comparing what hostapd worked out would restart the radio on every reconcile; and a daemon **netcfgd did not start** has no record to compare against at all, which 0053 names as the next thing of this shape.
- **`ieee80211r` is absent from Debian's hostapd — the *access point* half.** The station half is a different build option in a different program, and it is present: a real wpa_supplicant 2.10 here accepts `FT-PSK`, `FT-SAE` and `FT-EAP` as `key_mgmt` values, checked against its parser rather than inferred from the strings looking standard. So netcfgd can *join* a fast-transition network on a distribution that cannot *serve* one, and the two questions must not be answered together.
- **`ieee80211r` is absent from Debian's hostapd.** Checked directly: not in the binary, and its parser rejects the option. OpenWrt's build generally includes it. So 802.11r fast transition is a per-distribution packaging question before it is a netcfgd feature, and any support has to detect it rather than assume — as [0026](doc/decision/0026-an-access-point-is-a-file-hostapd-reads.md) handles hostapd's other optional pieces.
- **~~There is no client hostname to show.~~ Closed (10.602):** `ncfg wifi clients` names a station by the hostname in the lease netcfgd's DHCP server gave it, and shows the MAC where no lease names it.
- **`wwan_hwsim` cannot test a modem protocol, which is what decided the modem design.** Read out of the running kernel's source: one `wwan_create_port` call, `WWAN_PORT_AT`, and its emulator does not parse commands — it looks for `A`, then `T`, echoes the line and appends `OK`. The core knows `MBIM`, `QMI`, `QCDM`, `FIREHOSE`, `XMMRPC` and `FASTBOOT` and the simulator creates none of them. So an MBIM backend would have been the first thing here with no live test, and [0044](doc/decision/0044-the-modem-helper-is-contained-the-way-an-adapter-is.md) supersedes [0043](doc/decision/0043-mbim-is-ours-and-the-quirks-are-a-table.md) on that basis.
- **A stopped daemon must not keep its secret.** hostapd's generated configuration carries the passphrase in the clear — it has no indirection for one — and `stop` used to leave it in `/run`. Now removed, whether or not the daemon answered, since a hostapd that *died* is exactly the case where nobody comes back to tidy up. The check had to move to `acl.sh`: `ap.sh`'s hostapd never starts (a dummy has no radio), so nothing is ever stopped there and the check could not fire at all.
- **`pppd` cannot be told to negotiate an address and not apply it.** `noip` disables IPCP and IP communication entirely; there is no "negotiate, let somebody else configure". So OpenVPN and PPPoE cannot be made symmetric about addressing, which is what [0047](doc/decision/0047-a-tunnels-address-stays-with-its-daemon.md) turns on — and routes, where `--route-noexec` and `nodefaultroute` both exist, are the half where symmetry is available and worth having.
- **A tunnel that is not up was dialled twice, since PPPoE was written.** Both the link-attributes pass and the contents pass called `plan_ppp_session`, so every apply of a session that had not come up ran `pppd` twice — and the fixture covering it asserted the action was *present* rather than how many there were. Found by adding a second tunnel type and watching the fake daemon get invoked twice; fixed for both, with the count now pinned.
- **A `link.up` on a device that does not exist yet fails first, and takes the tunnel with it.** It sorts before the `backend.start` that would have created the device, so the apply stops and the tunnel never comes up at all. That is why a tunnel with no link plans *only* the dial — a rule PPPoE already had and OpenVPN had to be taught.
- **`openvpn --help` lists 253 top-level options**, against hostapd's couple of dozen. That number is why netcfgd generates hostapd's configuration ([0026](doc/decision/0026-an-access-point-is-a-file-hostapd-reads.md)) and references OpenVPN's ([0046](doc/decision/0046-the-ovpn-file-is-the-operators.md)) — the same question answered opposite ways because the surface differs by an order of magnitude. A `.ovpn` is also a thing an operator is *given* rather than a rendering of an intent netcfgd holds, which is the `EapConfig` `ca_cert` treatment X.509 material already gets.
- **OpenVPN has a unix-socket text control protocol too** — `--management <path> unix`, with `signal SIGTERM` to stop it. That is the third daemon of this shape after `wpa_supplicant` and `hostapd`, and it is a *stream* socket where `wpa_ctrl` is a datagram one, so the client is new code rather than a reuse.
- **A scope with no mode of its own was dropped at delivery, silently.** `dns = "9.9.9.9"` on an interface compiles to a policy whose mode is `none` — the line says nothing about delivery — and the executor dropped such scopes while the plan reported applying them. An operator wrote a nameserver down and netcfgd ignored it, with nothing failing and nothing warning. Older than the modem work and found by merging the planner's and the executor's two copies of the scope list into one, which is the same class of defect `make executor-policy` exists to prevent. The mode was never a per-interface choice — `netcfgd-dns` refuses a delivery whose scopes disagree about it — so `none` on a scope with something to deliver can only mean "not stated", and it now inherits.
- **The interface report is a contract, and `doc/interface-report.md` is it.** `key=value` lines under `/run/netcfgd/reported/<interface>`, not JSON, because a writer is very often a shell script — wrapped around `umbim` or `mbimcli`, or handed its values in the environment by `openvpn` — and a shell script that must emit valid JSON is one that will one day emit invalid JSON. Unknown keys are ignored *as a promise*, so a writer can report `mtu=` before netcfgd knows what to do with it. Changing what the parser accepts changes what somebody else's script has to write. The modem's name came off the path, the document, the `AddressSource` variant and the config word together, because [0047](doc/decision/0047-a-tunnels-address-stays-with-its-daemon.md) says doing half of it leaves two names for one idea; `config = "reported"` is the only spelling accepted.
- **Modem support must not require D-Bus, because avoiding D-Bus is why people are here.** Design section 1 opens on NM pulling "D-Bus, polkit, glib, ModemManager [...] absurd on a server, a container, or an embedded box", and [0044](doc/decision/0044-the-modem-helper-is-contained-the-way-an-adapter-is.md) briefly wrote off the 16 MB router without noticing it had written off the target. [0045](doc/decision/0045-the-contract-is-the-decision-and-the-helper-is-plural.md) fixes it: the `/run` contract is the decision and the helper is plural. Verified — OpenWrt's `umbim` is `+libubox +kmod-usb-net-cdc-mbim +wwan` with no glib and no bus; Debian's `mbimcli` links `libmbim-glib`, `glib`, `gio`, `gobject`, `libc` and neither `libdbus` nor `libsystemd`, and has `--connect` and `--query-ip-configuration`. Its lack of machine-readable output is the honest cost, and it lives inside the helper.
- **D-Bus is not free, and the client library is the cheap part.** `libdbus-1-3` is 445 KB and pulls `libsystemd0`; a bus daemon has to be *running*, and it drags an XML parser, SELinux, AppArmor and audit — `dbus-broker` depends on `systemd-sysv` outright. In Rust, `netcfgd-nm`'s lockfile is 99 crates against the core's 12. What makes it affordable is not the size but the **containment**: a separate workspace with its own lockfile, which `make nm-containment` proves the core does not link. That wall, not the direction of the arrow, is what 0014 was really protecting.
- **ModemManager's only door is the system bus.** Not systemd: Debian's build does link `libsystemd` and `libpolkit`, but both are upstream build flags a distribution could turn off. D-Bus is not a flag -- there is no unix socket, no control file, nothing else -- so a modem backend built on it would put a D-Bus client *southbound*, on the daemon's side of the wall `make nm-containment` enforces. Decision 0014 declined iwd on the same sentence. [0043](doc/decision/0043-mbim-is-ours-and-the-quirks-are-a-table.md), superseded by [0044](doc/decision/0044-the-modem-helper-is-contained-the-way-an-adapter-is.md).
- **MBIM and QMI are not one thing.** `libmbim-glib4` is 920 KB and needs libc and glib; `libqmi-glib5` is 4667 KB, and QMI is Qualcomm's while MBIM is published by the USB-IF and is what Windows drives a modem with. 0036 called them jointly "large", which was wrong about half of it and is why the fork looked closer than it was.
- **A stranded credential is one netcfgd cannot get back, not one it can see.** The rule that stops a plan is narrow on purpose ([0042](doc/decision/0042-only-a-key-nobody-can-revoke-stops-a-plan.md)): a WireGuard private key is loaded into the kernel by netcfgd, readable back verbatim by root, and revocable only by every peer's administrator. Everything else the model carries is either revocable at one place the operator controls, or is a copy of material that stays in the secrets directory whichever policy is chosen — so refusing over it would ask somebody to decide something their decision cannot affect.
- **A default route is spelled `default` in both families, because that is all the kernel says.** A netlink dump carries no destination for a v4 or a v6 default route alike, so a desired `::/0` matches nothing observed: netcfgd added `::/0` and deleted `default` on every reconcile, forever, with both halves succeeding. It had shipped with the modem work and no fixture could see it — the harness's executor copies the destination it was handed into the observation, so both sides agreed. Only a real kernel normalises. The same rule now covers a report, which may say `default`, `0.0.0.0/0` or `::/0` and gets one spelling back.
- **`--script-security 2` is the difference between a tunnel that reports and one that silently does not.** OpenVPN 2.6 defaults to `SSEC_BUILT_IN`, which runs no user script at all; it says so once at verb 1 and then reports nothing forever. Nothing fails, nothing warns, and the routes simply never arrive.
- **`redirect-gateway` for IPv4 does not survive `--route-noexec`, and openvpn will not say it was asked for.** The `0.0.0.0/1` pair is added inside `add_routes`, which the flag skips, and the `redirect_gateway` variable is set in the same skipped branch. The IPv6 half *does* survive, because those four prefixes join the option list before the route list is built. Measured both ways against a real openvpn 2.6.14. The local answer is `routes = "default"` in the document, which is visible, ranked by `preference` and withdrawn with the tunnel — [0048](doc/decision/0048-a-tunnels-routes-arrive-through-the-report.md).
- **An operator's `.ovpn` that sets its own `--route-up` loses it.** netcfgd's argument comes after `--config` and wins, and nothing can warn about it without reading the file — which [0046](doc/decision/0046-the-ovpn-file-is-the-operators.md) forbids.
- **A scope states a DNS mode only to override, and the capability check used to forget that.** `global { dns { dns_mode = "dnsmasq" } }` with `interface vpn0 { dns { domains = [..] } }` was refused as "mode none cannot express routing domains" — naming a mode nobody wrote and no delivery would use — so the only way to split DNS down a tunnel was to repeat `dns_mode` in every interface block, which is a second place for the host's resolver to be stated and disagree. The compile-time twin of the delivery defect `dns::inheriting` fixed, and found the same way: by writing the config the documentation recommends.
- **A reported nameserver is gated more narrowly than a reported route.** netcfgd having started the writer is enough for a route and is deliberately not enough for a resolver ([0049](doc/decision/0049-a-server-may-name-resolvers-not-where-queries-go.md)). Anyone touching one gate should read why the other one differs before making them agree.
- **pppd hands the `ip-down` call the same environment as the `ip-up` call.** `IPLOCAL`, `DNS1` and `DNS2` all stay set; what it unsets is `OLDIPLOCAL` and `CONNECT_TIME`. A single script deciding "up or down?" from its environment cannot, which is why netcfgd generates two.
- **The rp-pppoe plugin opens `/dev/ppp` when it is loaded**, part-way through pppd's option parsing. So an unprivileged pppd never reaches the options *after* the `plugin` line, and "no unrecognized option" on a whole options file is a check that passes because nothing was parsed. `tests/live/ppp.sh` checks netcfgd's own options with the plugin line removed, and names the plugin's own as the part it cannot reach.
- **`pppoe-server` looks for its plugin at `/etc/ppp/plugins/rp-pppoe.so`,** and Debian ships it under `/usr/lib/pppd/<version>/`. The default therefore fails *inside the server's own forked pppd*, where a client sees a session that connects and then never starts IPCP; syslog is the only place that says why. `-g` names the path.
- **dhcpcd's own hooks run for every family, and `-C` is how you silence one.** A `DHCPv6` lease's `20-resolv.conf` rewrites `/etc/resolv.conf` exactly as a `DHCPv4` one does — measured against a real dnsmasq — so a client netcfgd starts for `dhcp6` needs `-C resolv.conf` where the `dhcp` client gets `-c` ([0072](doc/decision/0072-dhcpcds-own-hooks-are-replaced-or-silenced.md)). `-C <name>` matches `<name>`, `NN-<name>` and `NN-<name>.sh`, which is in `dhcpcd-run-hooks` and not in the manual page. `30-hostname` reads `$new_dhcp6_fqdn` too, so the hostname path exists on that family; option 39 is not in Debian's request list and nothing here could make it fire.
- **dhcpcd's pid file carries the family it was started with, and `-k` has to name the same one.** A client started `-4` writes `<rundir>/<iface>-4.pid`; `dhcpcd -k <iface>` looks for `<iface>.pid`, prints "dhcpcd is not running" and exits 1 — which is also exactly what a machine whose client is udhcpc says, so netcfgd ignored the status and could not stop the client it prefers ([0070](doc/decision/0070-a-client-is-stopped-the-way-it-was-started.md)). Also: **dhcpcd will not run under `unshare -rn`.** It drops privileges to an unprivileged user and a namespace with one mapped uid has nobody to become, so a live test needs real root or `unshare --map-root-user --map-auto`, which wants `newuidmap` and a range in `/etc/subuid`.
- **dhcpcd cannot report a delegated prefix to a script**, and never could. `$new_delegated_dhcp6_prefix` is the addresses it derived from one, filled from `ap->delegating_prefix` in `dhcp6.c`, and only on an interface it delegated to. `$new_dhcp6_prefix` — which netcfgd's hook read for years — is not a dhcpcd variable at all.
- **`kea-dhcp6` binds before duplicate address detection finishes and fails.** "Cannot assign requested address" on a link-local it can see with `ip addr`; the address is tentative for about a second after the link comes up. Anything starting a DHCPv6 server right after `ip link set up` has to wait for DAD.
- **The outer `IFLA_LINK` is not where every kind takes its parent.** A VLAN and a macvlan read it there; a tunnel reads `IFLA_GRE_LINK` or `IFLA_IPTUN_LINK` and a VXLAN reads `IFLA_VXLAN_LINK`, both inside their own nest. netcfgd sent the outer one for all of them, so `parent = "base0"` on a tunnel or a VXLAN produced a device with no underlay at all and a successful apply ([0060](doc/decision/0060-a-parent-is-one-word-and-two-attributes.md)). **A VXLAN is also the only kind that does not report its parent in the outer attribute**, so the reading half is split the same way the writing half is.
- **A geneve tunnel has no underlay interface.** No attribute for one in its family, and `ip` offers no `dev` either, so a `parent` on one could only be dropped -- it is a compile error now.
- **A VXLAN with no `port` in the document gets 8472, not 4789.** The kernel's default is the pre-standard port; `ip` defaults to the IANA one. Both are "whatever was chosen" as far as netcfgd is concerned, which is correct by the rules and is still a footgun: a host configured with netcfgd and one configured with `ip link add` will not talk unless the document says `port = 4789`. Not changed silently -- a default that differs from the kernel's belongs in a decision record, not in a patch.
- **A tunnel change must carry the whole `INFO_DATA` nest, because GRE and the ip tunnels reset what it omits.** A request carrying only `IFLA_GRE_REMOTE` leaves the tunnel with no local address, no TTL and no key — `ipgre_netlink_parms` fills a zeroed struct from whatever arrived — and an `ip6tnl` loses its encapsulation limit, a field netcfgd does not even model. geneve and VXLAN are the opposite and keep what a request leaves out. So netcfgd sends the nest creation would build, and the two rules cost it nothing either way ([0058](doc/decision/0058-a-change-carries-the-whole-nest.md)).
- **The fallback tunnel devices refuse every change.** `gre0`, `gretap0`, `tunl0`, `sit0`, `ip6tnl0` and `ip6gre0` exist in every network namespace once their module is loaded, and `ip_tunnel_changelink` answers `EINVAL` for anything asked of one. An operator who names an interface after one gets a failing apply. Not special-cased: nothing in the dump marks a fallback device, only six names that are a module's convention.
- **A GRE key of zero is a key, and the value cannot say so.** The kernel emits `IKEY` and `OKEY` for every GRE tunnel, zero included; the `GRE_KEY` bit in `IFLA_GRE_IFLAGS` is what says whether they mean anything. Reading the flag is what stops a document asking for `key = 0` from differing from itself on every reconcile.
- **A macvlan cannot be moved into or out of `passthru`, and its parent cannot be moved at all.** `macvlan_changelink` refuses the `passthru` transition in either direction with `EINVAL`; an `IFLA_LINK` naming a different parent is accepted and silently ignored. The other three modes move freely on a live device.
- **A VXLAN refuses its `port` on presence rather than on difference.** Restating the port it already has fails the whole message with `EOPNOTSUPP`, so a change built from creation's nest could never correct an endpoint. Its `id` is refused only when the value differs, and a group address in the other family is refused by name.
- **iproute2 prints the same protocol tag in two bases.** A route shows `proto 110` and an address shows `proto 0x6e`. The obvious assertion fails on a perfectly correct address.
- **`accept_ra=1` means "accept unless this interface forwards".** A host in an environment that starts with forwarding on ignores every router advertisement, and `ip addr` shows nothing that explains it. `accept_ra=2` is the other way to say it. netcfgd writes that value itself now, where a document asks for `slaac` and the advertisement would otherwise be ignored ([0073](doc/decision/0073-a-document-that-asks-for-slaac-makes-the-kernel-listen.md)) — and **a DHCPv6 client is not affected**, measured: `dhcpcd -6` solicits routers itself and took a lease on an interface with `forwarding=1` and `accept_ra=1`.
- **A host fills in the bottom 64 bits of an advertised prefix itself**, so the address is `2001:db8:1234:0:...` and a grep for `2001:db8:1234::` matches nothing. `proto kernel_ra` is the kernel saying where an address came from, and is the thing worth asserting.
- **A backend's *device* may not exist while the backend is running.** openvpn creates its `tun` seconds after starting, and a tunnel still negotiating has none at all — so anything planned from an interface's contents is skipped for exactly the tunnels that need it. The stale-configuration check for a `.ovpn` is a top-level pass for that reason, and the live test is what said so while every unit test passed.
- **The kernel's `SET_DEVICE` is a partial update and netcfgd used to send the whole device.** An attribute that is absent is left alone and the peer list is replaced only under `WGDEVICE_F_REPLACE_PEERS`, which is how `wg set wg0 listen-port` changes a port without touching a peer. A comment in `netcfgd-sys` said WireGuard "has no partial update that netcfgd wants", true while the only caller was link creation and false the moment there was a second.
- **A MAC-based allow list is policy, not security.** An address is asserted by the station and changed with one command. It keeps honest devices off a network and stops nobody who does not want to be stopped; anything that must be secure belongs in `wifi { .. }` where the key material is.

---

## 10. Where this is now, and what to pick up next

Kept current deliberately: this is the section to read after a break, and the one to rewrite rather than append to.

**What was true once is in `doc/journal.md`** (2026-11-21, by the holder's
rule of 2026-11-20), moved in three steps, each byte for byte. First the 227
numbered sections older than 10.840 that nothing in the tree cited, 13,279
lines; then the 196 older than 10.840 cited only from this file or the
journal, 14,278 lines (62,418 lines to 34,863). Then **401 of the sections
cited from the tree**, 25,290 lines (34,962 to 9,671): every `10.N` below
10.850 carrying no open marker and no `Decides:` line, with each
`project.md 10.N` citation of them in 287 files rewritten to
`doc/journal.md 10.N` in the same commit. The 10.x entries are dated
findings -- how something was found, measured and fixed -- and the design
they argue for is in `doc/decision/` and in sections 1 to 9 here, which is
why one rule could stand in for 401 judgements; the cut kept every entry
still marked open and everything from 10.850 on, the newest state of play.
Sections keep their numbers, so a bare `10.N` finds its section in one file
or the other.

### Where it stands, 2026-09-01

**Cellular is complete in software and has never met a modem.** The whole path
exists now -- `device wwan0 { modem { sim = [...], apn = "..." } }` parses,
refuses the characters that would break an AT command, renders into a saved
profile, chooses a source, falls back when 0119's probe says the link is dead,
cycles the link so `pre_up` acts on the change, publishes the choice to
`/run/netcfgd/modem/<device>`, and both helpers read it. 0150 and
[0152](doc/decision/0152-a-sim-source-is-kept-until-the-probe-says-otherwise.md)
are the design; the LTE section below is the knowledge behind it.

Every test of it drives a fake: a pty pretending to be a modem, a shell script
pretending to be `mbimcli`. **That is the gap, and it is hardware rather than
code.** Nothing in the tree is waiting on a decision before the modem path can
be tried on a real module.

**The profile renderer went from partial to complete in coverage.** Every field
of every type it consumes is rendered, refused, or deliberately omitted with a
reason in place -- checked by an audit worth re-running whenever a model type
gains a field. Getting there fixed **seven fields a saved profile was silently
dropping**, which turned out to be the real finding: `bridge_vlans`,
`Device::on_unmanage`, a network's `bssid`, `roam`, `config`, `routes` and
`dns`, and a route's `src` and `onlink`. `ncfg profile save` had been writing
incomplete profiles and reporting success. The round trip had not caught any of
them because no test had ever carried those keys.

**What to pick up next, in order.**

0. **fuzznet is the store and the protocol, and the estate is the fleet**
   (0308, 0309, 0311, 0312). Rewritten 2026-11-03, when the earlier steps
   here had all landed:
   - fuzznet is linked in, and a daemon with a node serves its store in
     fuzznet's loop by default (10.676, 10.684). `scope.h` stays a copy,
     held equal at compile time, for the include-path reason it records.
   - The seen recorder writes and reads in-process (10.674, 10.696), and
     UPnP is 0310's.
   - **The whole control vocabulary is one fuzznet procedure, `ask`** (0312,
     10.693), judged by the same gate as the socket. A caller on this machine
     is judged by its tiers and fuzznet's permit (10.688), and an operator of
     the estate by the node's `remote` block. A request longer than a line
     goes in pieces (10.695).
   - **The operator's side exists**: `ncfg hosts` (10.692), `status --at`
     (10.691), and `--at HOST` for every socket verb (10.694), with nothing
     falling back to this machine. A remote apply carries a window (only `--no-rollback`, 0316, does not), which is
     shown live to arm, confirm and revert (10.697). The GUI and the shim
     read the status over fuzznet first (10.690).

   **What is left**, in the order the aims give it:
   - ~~the fleet in the GUI is a box~~ -- **built** (10.698, 10.699, 10.710):
     the window moves between this machine and the estate's nodes, and a
     `fleet` tab shows them all at once and acts on them (10.713);
   - ~~events across the estate~~ -- **built** (10.703, 10.704): netcfgd
     publishes into fuzznet's per-node events, `ncfg monitor --at` reads them
     from a cursor, and the GUI and TUI follow a node by it;
   - **the control socket is only a no-node daemon's now** (0309, 10.738): a
     daemon with a node binds none. The Rust comparisons that used it went
     with the Rust (0317). A daemon whose node will not open keeps serving:
     it configures the network, binds the socket, and tries the store again
     every few seconds (`open_node` in `c/src/main/daemon_main.c`; 10.738);
   - **beyond the simple case** (partial authority, callers who are not
     operators), which is the holder's, as 0311 left it.

1. **Live with it on real hardware.** *What would prove it* is the bar and
   almost nothing on it has moved: no real radio, no day of somebody depending
   on this machine. **The modem half has moved and is now narrower than the
   rest** -- `helper/netcfgd-modem-at` was written against a real Quectel
   EG916Q-GL read out over its console, and what it has never done is carry
   traffic: that module's eUICC holds a bootstrap profile with no data
   entitlement, so every activation ends in a reject cause rather than a
   bearer. It needs a SIM with a live subscription and nothing else. The
   remaining items need a person and a device rather than a design.

   **No hardware is coming for a long time** (holder, 2026-11-02), so do not
   rank this item, or propose it as the next step: it waits on the holder.
   **The next hardware is expected to be a couple of OpenWrt routers**, possibly
   ones that need work before OpenWrt runs on them properly -- not yet
   scheduled. That makes the M5 embedded tier (procd, read-only root, the
   multi-call binary) the path that will meet a device first, rather than the
   laptop and modem paths.
2. ~~The renderer's last refusals~~ -- **answered, re-read 2026-10-28.**
   0029 had already said what a snapshot may contain: secrets do not travel.
   The renderer has since rendered `wireguard`, `openvpn`, `tunnel`, `pppoe`
   and `tun`, writing a secret as its `@secret:` reference and refusing only
   one with no name to refer to. This item stood open after both, which is the
   cost of a decision taken under another name (`working-practice.md`).
3. ~~The permission tiers~~ -- **done 2026-11-21**, released by the holder
   ("go ahead with the permission overhaul"): [0327](doc/decision/0327-three-tiers-view-laptop-root.md),
   under *Settled: the permission system's overhaul*.
4. ~~Being told *why* you are being stopped~~ -- **answered by placement,
   re-read 2026-10-28.** 0134 decided an unannounced stop holds, and 0163
   moved the one thing that needed the intent -- the commit-confirm window --
   out of the directory a stop deletes (10.49). Nothing consumes an intent
   now; if a consumer appears, it is that consumer's question.

**And what the holder answered 2026-10-28, from the project's goals rather than
as new decisions** -- recorded here so they stop reading as open:

- **`ncfg` is a client; the daemon applies.** A plain `ncfg apply` goes
  through the daemon whenever one is there, and runs in-process only with no
  daemon or with `--config-dir` naming another tree. That closes 10.41.2's
  hold, arms a document's `confirm = N` on the same path, and answers the
  bullet below about backends parented by a short-lived CLI.
- **Editing the file is protected by `confirm = N`, not by racing it**
  (10.41.3): `--confirm-within` after the watcher has applied a change should
  say so rather than arm a window over nothing.
- **A network's hooks mean "while on this network"** (10.34): its event
  phases fire on whichever interface is associated to it, and up and down map
  to association and disassociation.
- **0296's mechanism**: report (built), listen for `REG_CHANGE` to say who
  set the domain (built, 10.585); set a country only from a current location
  answer; a configured country is an explicit override and belongs in
  `global`, since the domain is per kernel.

**And one question rather than a task: could this run on a microcontroller?**
Put by the holder 2026-09-02. The core turns out to be portable already and the
`Op` enum carries no platform in it, and the C core's RAM, once the wall, measured
about 32 KB to parse, compile and plan a home router (2026-11-13). Its flash, and
the four calls that link the executor into it, are what a port meets first; hull's
boards are where it may be tested. *Asked: could this run on a microcontroller?*
below has the numbers.

**And a question for later research: could netcfgd cooperate with a UniFi
controller for wifi handover?** Put by the holder 2026-09-16. Nothing has been
investigated; what is known today is only the shape of where the answer would
have to come from. Handover between access points is decided between the station
and the APs, not by a controller: 802.11k gives the station a neighbour report,
802.11v lets an AP ask it to move, and 802.11r makes the move fast enough not to
drop a call -- all three are `wpa_supplicant` features netcfgd already drives,
and a UniFi controller's part is enabling them on its APs. So the interesting
question is not whether netcfgd can be handed a station by a controller (it
cannot; there is no such protocol), but whether the controller's API can tell
netcfgd anything the radio cannot see for itself -- which APs belong to one
network, which band and channel each is on, which are about to be taken down for
an upgrade. That is a roaming *policy* input, and 0239's `network_for` and the
roam watcher are where it would land.

**Read, 2026-11-03 (about an hour, no controller to try it on):** the
controller can tell netcfgd three things the radio cannot, and all three
are in the API people already use:

- **Which BSSIDs are one network, and on which radio:** each AP's
  `vap_table` in `api/s/{site}/stat/device` maps BSSID to ESSID and radio,
  and `radio_table_stats` gives channel, width, TX power, client count and
  airtime per radio. A station sees only what it has scanned; the
  controller sees every AP of the site, including ones out of range.
- **An AP about to go away:** firmware upgrades are a controller command
  (`cmd/devmgr` `upgrade`), and the controller announces them as events
  (`EVT_AP_Upgraded` and the AP's disconnect) on a WebSocket,
  `wss/s/{site}/events`, the same stream that carries `EVT_WU_Roam`. A
  roam policy could leave an AP the controller is upgrading before it
  drops, which no radio can know in advance.
- **Load:** per-radio client count and airtime, which 802.11k's neighbour
  report carries only if the AP fills it in.

What stands against it: **none of this is Ubiquiti's documented
interface.** The documented one -- the Integration API,
`/proxy/network/integration/v1` with an `X-API-KEY`, Network 9.x and
later -- lists sites, devices and clients and their actions, and the
community references do not show radio tables or the event stream in it.
The rich API is the controller's own web UI's: cookie login
(`/api/auth/login` on UniFi OS consoles), field names that change between
controller versions, and no statement of which account role may read it.
So it is possible, and it would be an optional input netcfgd polls or
subscribes to with an operator's credentials, against an interface its
vendor may change. Nothing here is a protocol a controller uses to hand a
station over; that still happens between the station and the APs. Sources:
the community API reference at ubntwiki.com
(`products/software/UniFi-controller/api`), Art of WiFi's notes on the two
APIs, and the event names as two client libraries use them.
**Deferred by the holder, 2026-11-23** ([0339](doc/decision/0339-live-rules-win-and-there-is-no-controller.md)):
*"If we do this at all, we delay it until later. As it is an endless churn
against a moving target."* Not built; a later decision starts from this reading.

**Settled by the holder here, 2026-11-24: one product for the host, and no
device refused for another's.** In their words: *"no we do not refuse devices
paired with other products, we write to the same fuzznet data stores and check
what services/subsystems they have if they also have netcfgd we definitely
need to show them. But if they don't they can still act as relay/retention or
other services for netcfgd."* So netcfgd passes `FZN_PRODUCT_HOST` (6, fuzznet
`aac57be5`, its sec 1429), as raidcfgd does (its `7468b40`), and devices paired
under 3 pair again; what netcfgd shows is chosen by the services a device
carries, and a device without netcfgd still serves as relay and retention. The
refusal fuzznet's sec 1419 measured at the remote hop is not the design. **How
the library is meant to be used is fuzznet's to state** -- the holder: *"inform
fuzznet to disseminate how the library is meant to be used and my corrections
as it holds authority"* -- told in its inbox, 20261124T1233Z, and its session.
**And since fuzznet `b85096f4` (its sec 1437; inbox 20261124T1614Z), product
no longer affects pairing at all**: on the holder's word in fuzznet's session
-- *"why would the different products running as root need to be paired
differently?"* -- fuzznetd composes every capability it checks under
`FZN_PRODUCT_HOST` whatever `--fuzznet-product` a daemon passes, so a device
paired with any consumer's daemon is admitted by every other serving the same
estate. netcfgd's 6 (10.926) is harmless and stays; devices paired under 3
before it re-pair once. Still open there, the holder's "too early to tell":
what a product is for beyond this, a host stating its services so a consumer
shows devices by them, and a host in several estates. That vendored fuzznet
is not yet at `b85096f4`; nothing here needs it.

**Zones are ours to build** (2026-11-24). This stood as a question for the
holder -- 0284's layer three, which 0339 left as "the zone grammar and how a
zone names a host" -- and, asked why it was not being built, the holder
answered with the question itself: it should not have waited. **What a zone
is was settled by 0284 already**: the distributed, purpose-driven layer --
"guest", "iot", "trusted", with reachability stated between them -- and
explicitly *not* a firewalld or `fw4` per-interface zone; 0339 adds that no
controller writes it, the nodes do. So: a zone is declared once for the
estate -- `zone "guest" { reach = ["internet"] }` -- and travels to every host
as configuration does; each host puts its own interfaces in zones
(`interface lan1 { zone = "guest" }`) and compiles the zones they are in into
forward rules, after its written rules and before its presets (0339's order),
and a host that cannot reach the estate keeps enforcing the last zones it had
(0284: never fail open). The per-host result resembles `fw4`'s zone
forwarding; the zone itself is the estate's. A zone naming hosts by address
can follow on slots. **Built: zones in 10.927, and the per-client cap they
decide in 10.928** (`client_limit`), 0284 having a client's limit and its
filter name one subject.

**Two things that were open, and are settled.**

- ~~**The generated profile's header contradicts the renderer.**~~ **Settled by the
  holder's rule of 2026-11-06, a config file records choices, not values (10.743):**
  the renderer was right and the sentence was false.
- **Settled by the holder 2026-11-23 ([0339](doc/decision/0339-live-rules-win-and-there-is-no-controller.md)):
  remove what has no behaviour or no obvious need, reach the rest.** The DNS
  `options`, `transport`, `dnssec` and a server's port and SNI are reached; every
  other field below is removed. The table in 0339 says why each. What follows is
  the entry as it stood.
  ~~**Twenty places in the model are verified unreachable from the
  configuration language, and that is a floor rather than a count**~~ -- it was
  seventeen until 10.172 found three more while rendering them, two of those
  by the very collision 10.171 had recorded as its blind spot. 10.171
  says why a cheap total here cannot be trusted: three greps were built for it
  and each was wrong in a different direction, because the question is
  interprocedural. The only exact instrument is the parser -- a one-block
  configuration through `ncfg show`, which compiles and touches nothing.

  **They divide by shape, and the division is what to decide first.**

      implemented, no way to ask      DnsMode::Exec (netcfgd-dns),
                                      RaBackend::Exec (netcfgd-ra)
      schema with no behaviour        Route scope/proto, PrefixRef::index,
                                      Dhcp4 hostname_mode/client_id/metric/
                                      request_options/backend,
                                      Dhcp6 mode/rapid_commit
      needs more than grammar         HookRef run_as, timeout
      the rest, recorded by 0258       DnsPolicy options/dnssec/transport,
                                      DnsServer port/sni, Device match

  Either the parser gains the keys or the schema loses the fields, and the
  schema is witnessed, so neither is a passing change. `run_as` needs one
  thing more than grammar: a materialiser that writes the script somewhere the
  named user can read, which 0700 under root is not. The example file
  documents a syntax for some of these that does nothing.

  **The first group is a pattern rather than a coincidence**: both are "hand
  it to a script" escape hatches, implemented end to end in a backend, and
  `RoutingRule::invert` was a third of the same kind before 10.168 closed it.

  **It was nine, and `RoutingRule::invert` is the one that closed** -- 10.168,
  by adding the parser arm, since every other layer already carried it and a
  rule somebody had installed inverted compared against a `false` that was
  never a choice. **Nothing here says the others go the same way**, and the
  paragraph above is why: `invert` had a behavioural fault to fix, while these
  are a question about whether the schema or the grammar is wrong. Closing one
  by implementing it is not a precedent for the rest.

  **And a field is reachable if anything sets it, which a key probe cannot
  see.** 10.170 measured `Device`'s `ingress_redirect` as unreachable -- it is
  an unknown device key -- and the compiler sets it for any machine that shapes
  its inbound line. Whatever settles this list, the instrument has to ask what
  writes a field rather than what parses a key.

  **It was nine, and `RoutingRule::invert` is the one that closed** -- 10.168,
  by adding the parser arm, since every other layer already carried it and a
  rule somebody had installed inverted compared against a `false` that was
  never a choice. **Nothing here says the other eight go the same way**, and
  the paragraph above is why: `invert` had a behavioural fault to fix, while
  these eight are a question about whether the schema or the grammar is wrong.
  Closing one by implementing it is not a precedent for the rest, and the
  count is in this entry rather than in a count elsewhere because this is the
  copy a reader would come to.
- ~~**`ncfg apply` without `--confirm` spawns backends as children of a
  short-lived CLI**~~ -- answered 2026-10-28: with a daemon running, a plain
  apply is the daemon's, so it parents what it starts. With none, the CLI is
  the only process there is to do it.

**Two lessons from this pass that generalise, both about checks rather than
code.** A coverage check keyed on a field *name* reports the union of every
type that shares it and calls it the intersection -- match `binding.field`, not
`field`. And a check should say **how far it looked**: the claim that
`Device::wifi` was unreachable came from reading a function with `grep -A 30`
when the arm was at line 798, reported with the confidence of something that
had looked everywhere.

### Asked: could this run on a microcontroller?

**Raised by the copyright holder 2026-09-02, on the observation that the helper
programs "are going to bite hard the day netcfgd needs to run on an embedded
system" -- and then sharpened past embedded Linux to an ESP32.** Nothing here
is a plan. It is what the tree measures when the question is put to it, so that
deciding does not start from zero.

**A trial on ESP8266 and ESP32 is wanted, later** (holder, 2026-11-02): after
the OpenWrt routers in section 10, and probably only once the holder's
HAL9001 is finished. HAL9001 is a microcontroller HAL at a higher level than
usual, meant to make switching between 8-, 16-, 32-bit and larger parts, and
between quite different architectures, seamless. It has had ATmega8, PIC16,
8051, MSP430 and STM32F103 support; in principle it is a better Arduino. The
ESP parts are the easy end for it, being far more capable than those. **What
the trial waits on is HAL9001's design, not a port**: it is meant to be the
right abstraction from the start rather than a moving target, and settling
one interface that also fits the small and odd architectures is the hard
part. A netcfgd port would then target an interface that does not move.
**Zephyr is a second path, to be evaluated** (holder, 2026-11-02): HAL9001
predates it, so Zephyr is both a possible target for netcfgd in its own right
and a source of knowledge for HAL9001's design. Not yet looked at here.

**And a place to test it is coming** (holder, 2026-11-13: "we may soon be able to test an
embedded version using hal9001 on hull or zephyr on hull"). hull boots microcontroller
boards from their firmware since 2026-11-13, `(tuning (pc (machine BOARD)))` -- the AVR,
Cortex-M and 8051 boards qemu and s51 emulate, built for hal9001, which runs its shell on
four of them, the STM32L475 of `b-l475e-iot01a` the newest. **What a netcfgd test there
needed a network, and **hull gave boards one the same day**: an ESP32 (hull 86b6007,
Espressif's `open_eth`, `hull esp fetch` once for Espressif's qemu; esp32, -s3, -c3, -c5,
-c6, -c61, -h2, -p4), `lm3s6965evb` (`stellaris_enet`, cdc2283) and `mps2-an385`
(`lan9118`, 88cc447), each with `(network nat)` and ports or one segment beside any other
hull machine, measured in hull's `make check-board` (inbox 0950Z, 1235Z). The STM32
boards, the L475 among them, have no network controller in qemu and still have none. A
firmware with a stack (Zephyr's, or lwIP under hal9001) is netcfgd's side, and is what
such a test now waits on. The core's RAM and size, below, are what it would carry.

**ESP32 is next on hull, and then in hal9001** (holder, 2026-11-13). The board is not in
upstream qemu -- Debian's 10.0 `qemu-system-xtensa` has no `esp32` machine -- but in
Espressif's fork, whose README says to "use `open_eth` network device" (`-nic
user,model=open_eth`, ESP-IDF's `CONFIG_ETH_USE_OPENETH`), with 2 to 16 MB of flash and
optional PSRAM. **So an ESP32 on hull can have a network, over Ethernet only**: the README
names no Wi-Fi model, and the ESP case here leans on `esp_wifi` for the supplicant and the
access point. A test there could check the core, DHCP over lwIP and NAT on the wired side;
the radio half stays a real-board question. Read 2026-11-13 from
<https://github.com/espressif/esp-toolchain-docs/blob/main/qemu/esp32/README.md>. What a
netcfgd evaluation would check is whether Zephyr's own network management
(interface events, Wi-Fi management, DHCP client and server) can carry the
portable `Op` intents, and which of the two ESP parts it supports. Its
tree is not on this machine, so what it would give netcfgd is unknown here. Read
what follows with the C port in mind: the measurements below were taken on
the Rust tree.

**The core is already portable, and nobody designed it that way.**
`netcfgd-model`, `netcfgd-compile` and `netcfgd-plan` depend on serde and
serde_json and nothing else, and their entire OS surface is 31 references, all
of them `IpAddr`/`Ipv4Addr`/`Ipv6Addr` -- which live in `core::net` since Rust
1.77. No `fs`, no `process`, no `thread`, no sockets. Declaring a state,
compiling it, and planning the difference is `no_std + alloc` territory today.
The plan/apply split forced that; it was not aimed at.

**`Executor` is one trait with one method**, `execute(&mut self, op: &Op)`, and
the `Op` enum carries no platform in it. Across its 48 variants every payload is
a `String`, a `bool`, an integer, or one of netcfgd's own model types. No
netlink types, no libc, no file descriptors.

**Classified against a target with lwIP and `esp_wifi`:**

    25  portable intent          implement against the target's stack
    22  feature absent there     never emitted, because the document
                                 cannot declare a bond or a qdisc on
                                 hardware that has none
     1  needs a process          HookRun, the only variant carrying a path

**The result that decides it: `BackendStart` carries no command line.** It is
`{ kind: BackendKind, iface }`, and `BackendKind` is nine roles -- `Dhcp4`,
`Supplicant`, `AccessPoint`, `Dns` and the rest. So "start the supplicant on
wlan0" survives the platform change untouched: on an MCU it is
`esp_wifi_connect()` rather than a `wpa_supplicant` process. That fell out of
0140 and 0143, which made a backend identifiable by role rather than by the
command line netcfgd composed, and it is the single reason a port is one file
rather than a redesign.

**Two blemishes, both cosmetic today.** `SysctlSetPrivacy`, `SysctlSetAcceptRa`
and `SysctlSetForwarding` are named after a Linux mechanism where the intent is
portable, and `SysctlSetAcceptRa { value: u8 }` carries the kernel's 0/1/2
encoding in its payload. `LinkSetOffloads` carries ethtool feature names as
free strings, which is the loosest thing in the enum -- in the never-emitted
22, so it costs nothing until it does not.

**RAM was the wall, and on the C core it is not one** (measured 2026-11-13). `make rss`
reports 508 KB as netcfgd's own on a Linux build carrying the socket server, the TUI and
every backend, and an ESP32 has 520 KB of SRAM, so the question was what parse, compile
and plan cost *alone*. A harness linking `libncfg.a`, parsing and compiling the home router
of `doc/first-run.md` section 10 (WAN by DHCP with a /56 delegated and NAT, a four-port
bridge, the LAN's DHCP server and advertisements), then planning it against five observed
links: **peak heap 25.7 KB, plus 4 KB of allocator overhead, and 5.8 KB of stack** under
valgrind's massif, glibc's included; 391 allocations, 74 KB in all over the run. That fits
an ESP32 with room for FreeRTOS, lwIP and the wifi stack, and the 128 KB of an STM32L4.
One document measured, so a bigger one scales from here rather than being known.

**Flash is the larger number, and four edges make it larger than it need be.** The same
harness links 397 KB of text and 82 KB of read-only data on x86-64 at `-Os` -- a proxy:
nothing here builds for a Cortex-M, having no libc for one, and Thumb-2 is usually
smaller. The 72 KB of `.data.rel.ro` beside it is the field tables, `static const`, writable
only because Debian builds position-independent; without PIC they are flash. **114 archive
members are linked, and the executor comes in by four calls**: the planner's `link.o` asks
`ncfg_apply_supported`, which takes `apply.o` and with it every backend, the supplicant,
the journal and the daemon's state; `nat.o` asks `ncfg_nft_firewall_matches` of the
nftables encoder; the dnsmasq backend's summary takes process handling; and `lower.o`
frees provenance through `host/state_files.o`, which brings the state directory, its lock
and the log. Stubbing the first three leaves 70 members and 361 KB -- `--gc-sections` had
already dropped what nothing called -- so most of the size is real compile-and-plan code,
and a port's first act is cutting those edges so the core links without the executor.

**The tools are the easy half, and that is the surprise.** Most of what netcfgd
delegates to on Linux is already inside ESP-IDF: `dhcp_start()` for the lease,
`esp_wifi` for the supplicant and the access point, `LWIP_IPV4_NAPT` for NAT,
lwIP for PPP, resolution and ping. Those tools exist on Linux because the kernel
deliberately holds no policy; on an MCU the stack is a library and the policy is
already yours. And `backend/` is five *driver* crates behind `BackendKind` --
`netcfgd-supplicant` drives `wpa_supplicant` over its control socket rather than
being it -- so an `esp_wifi` driver is a sibling crate rather than a
restructuring. `openvpn` and `radvd` have no counterpart and are features a
small router may simply not offer.

**What does not port is the two places where "a program" is the design, and
this is the open question rather than RAM.** `ProbePolicy` is
`{ command, args, interval, timeout, down_after, up_after, hold_down }`, and
0119's whole idea is that *an operator's program's exit status is the
observation* -- chosen so that netcfgd never has to decide what "working"
means. `HookRef` is the same one layer out: eleven phases, a `sha256` so
netcfgd knows the file has not changed, a `run_as` to drop to. All of it is
process vocabulary describing operator-supplied behaviour, and an MCU has no
processes to describe.

**The probe is load-bearing, which is what makes this hard rather than
merely awkward.** Its verdict is what 0152 consumes to fall back between SIM
sources and what decides which uplink wins, so it cannot be dropped as a
peripheral feature -- remove it and the cellular fallback and the preference
logic both lose their input.

**So the question to settle before any of this is attempted: what is a probe on
a machine with no processes?** A registered callback returning a verdict is the
obvious answer and it changes the property that made 0119 right -- an operator
could no longer change what "working" means without rebuilding the firmware.
That is a real loss and it belongs to whoever owns the design, decided
deliberately rather than discovered halfway through a port.

**And the helper pattern does not merely get expensive there, it stops
existing.** No fork, no exec, no `/run` contract, no shell hooks. Which is the
same direction the ModemManager rejection already pointed -- netcfgd owning the
wire protocol rather than shelling out -- and it is worth noticing which modem
path survives that test: **AT over a UART**, which `helper/netcfgd-modem-at`
already speaks and which is trivially in-process on an MCU. MBIM over a USB CDC
control endpoint is not.

### Wanted, not yet designed: restart without dropping the link

**Requested 2026-08-25 by the copyright holder, explicitly to be planned
before it is implemented.** Nothing here is a design; it is the requirement,
plus what was measured about the ground it lands on so that the planning does
not start from zero.

**The requirement.** netcfgd must be updatable -- package upgrade, daemon
restart -- without tearing down what is running underneath it. The case named
is the demanding one on purpose: a VPN over wifi, so an EAP association, a
supplicant, an address, a route table and a tunnel on top, several layers deep
and every layer someone would notice losing. Two halves: **stop without
pulling anything down**, and **take over the existing state on startup**
rather than rebuilding it.

**Half of it already holds, by omission rather than by design.** The daemon
installs no `SIGTERM` teardown and the unit has no `ExecStop`, so killing
netcfgd today leaves every link, address, route and backend exactly where it
was. That is the behaviour the requirement wants, and it is currently an
absence of code rather than a decision -- which means nothing protects it and
no test asserts it. **Anybody adding graceful teardown would be removing this
feature without knowing it existed.** Writing the property down and testing it
is the cheapest part of the whole job and should come first.

**Everything below this line was written before the work landed, and the work
landed.** 0134 settled that an unannounced stop holds, 0135 put the ownership
record where the kernel keeps it, 0136 gave a link its own mark, and the unit
carries `KillMode=process` and `RuntimeDirectoryPreserve=restart` today --
`tests/live/adopt.sh` runs the cycle with the record deleted. A deb upgrade
restarts a running daemon now, which is only safe *because* those landed. The
paragraphs that follow are kept because they are the reasoning that produced
them and the requirement they were answering; read them as history, and the
account of what was built as the ~1,600 lines further down that begin
"`RuntimeDirectoryPreserve=restart` was not a systemd-only patch."

**What is still open is the second half: netcfgd is not told *why* it is being
stopped.** An upgrade and a final stop are different intents, a `SIGTERM`
carries neither, and nothing yet writes an intent beside the state for the next
copy to read. That part of the requirement is unbuilt.

**The obstacle as it stood when this was written.**
`RuntimeDirectory=netcfgd` was set in the unit with no `RuntimeDirectoryPreserve=`.
Per `systemd.exec(5)`, the default is `no`, and the directories "are always
removed when the service stops". So `systemctl restart netcfgd` deletes
`/run/netcfgd` -- **the entire record of what netcfgd started and therefore of
what netcfgd owns**: the pid files, the observed backends, the ownership marks
that `Ownership::may_remove` consults. The daemon comes back believing it
created nothing on this machine. `RuntimeDirectoryPreserve=restart` preserves
across a restart and still cleans on a real stop, which looks like the answer
and is not obviously the whole one -- OpenRC and procd manage that directory
themselves and would each need their own treatment.

**The tension to resolve deliberately, not in passing.** Constraint 1 says
runtime state in `/run/netcfgd/` is *derived and disposable*. Adoption makes it
load-bearing across a restart, which is not the same as making it authoritative
-- the config files stay the only authority for what *should* be true -- but it
does mean a lost `/run` stops being harmless. What happens after a **reboot**,
when `/run` is genuinely empty and the machine is configured but unowned, is
the same question in its hardest form and needs answering in the same pass.

**Related machinery that already exists and should be read before designing:**
`--no-apply-on-start` and the latch in `start_up`, which already expresses
"come up and touch nothing"; [0052](doc/decision/0052-a-daemon-is-compared-to-what-it-was-started-with.md)
on comparing a daemon to what it was started with;
[0070](doc/decision/0070-a-client-is-stopped-the-way-it-was-started.md) on
stopping a client the way it was started;
[0079](doc/decision/0079-netcfgd-stops-restarting-what-will-not-stay-up.md)
on the restart counter; and `tests/live/revive.sh`, which already proves
netcfgd recognises its own supplicant by the pid file it wrote -- the
recognition adoption needs, in the one case where it exists.

**netcfgd should be told which of the two is happening, because the code paths
will diverge** (added by the copyright holder in the same conversation). Being
replaced by a newer copy of itself and being stopped for good are different
intents, and a daemon that treats them alike will eventually get one of them
wrong -- most likely by holding state for a stop that was meant to be final, or
by releasing it for a restart that was meant to be seamless.

**A daemon cannot infer this, and should not try.** `SIGTERM` carries no
reason, and systemd knows the difference internally -- it is what
`RuntimeDirectoryPreserve=restart` keys on -- without telling the service. So
the intent has to arrive as *information*, and the design question is which
channel carries it.

**Two channels already exist and already disagree in the right direction**,
which is a better starting point than it looks:

- **dpkg tells the maintainer scripts the reason as `$1`.** `prerm` receives
  `upgrade <version>` against `remove` or `deconfigure`, and `postrm` likewise.
  netcfgd's `prerm` already acts on it: it stops the service only for
  `remove | deconfigure`, with a header saying that pulling a package is not
  an instruction to take the network away. **On an upgrade it does not stop the
  daemon at all**, and `debian/rules` passes `--no-enable --no-start`, so
  nothing restarts it either -- the running process stays the old binary until
  somebody restarts it deliberately. That is a safe default and it is not the
  requested feature; it defers the problem rather than solving it.
- **systemd distinguishes restart from stop** for runtime directories, so the
  distinction the requirement needs is one the init system already models.

**So the shape to design is probably: the stopper says why, netcfgd records
it.** An operator or a maintainer script announces an intent -- over the
control socket, or as an argument to a stop path -- and netcfgd writes what it
was told beside its state, so the copy that starts next can read it. That also
answers the reboot case, since an intent recorded in `/run` is gone after a
reboot and its absence is itself the answer: nothing announced anything, so
this is a cold start rather than a handover. **The remote protocol is `fuzznet` as it stands, settled 2026-08-25.** Nothing
is forked and nothing is special-cased for this consumer; where fuzznet lacks
something, the working version moves across from `fuzzypickles` rather than
being written a second time here. fuzznet's own section 5 already expected this
-- it excludes rendezvous, hole punching and relays "on borrowed
justification", the borrowed justification being netcfgd's LAN-only staging
that expired on 2026-08-08, and says they stay out only because nobody has
built them there yet. **So there is no netcfgd-side protocol to design**, and a
gap found here is reported to fuzznet rather than worked around in `agent/`.

**Named as required the same day: remote logs, chunked file transfer, a remote
configuration database.** Chunked transfer is already fuzznet's section 4.4,
built against netcfgd's shape because netcfgd's responses forced it -- but that
chunks a *message*, where fuzzypickles' is content-addressed: hash-named,
pull-based, requester-coordinated, which 4.4 calls a different problem
outright.

**These are generic features, not netcfgd's vocabulary**, and the first reading
here said otherwise and was corrected by the holder the same day. Content
addressing is a bottom layer any file transfer builds on; distributed logs
serve any distributed program. That resolves fuzznet's admission test rather
than facing it -- a generic mechanism was never one consumer's vocabulary
asking to be promoted. **The wrong reading was wrong in the expensive
direction**: mistaking infrastructure for vocabulary is how a shared library
ends up with every consumer writing its own copy of the same thing.

**The entrypoint for both is `flog`** -- the holder's own logging library,
vendored in fuzzypickles, C99, with a pluggable output model and
`flog_output_file` and `flog_output_stdio` already in it. **So fuzznet must not
design a logging API.** A distributed log needs *transport* from fuzznet and
one more output from flog; a log API invented inside fuzznet would be a third
thing to learn and a second place for the family's diagnostics to diverge.
netcfgd uses no flog today and that is not an oversight to fix in passing: the
daemon is Rust, and whether the family's C converges on flog belongs to a
deliberate pass rather than to the tree that noticed it. Detail in
[doc/remote-access-feasibility.md](doc/remote-access-feasibility.md).

**There is an intended-state file and it is `/etc`, which is worth saying
because `/run` holds three things that look alike and have opposite rules**
([0139](doc/decision/0139-three-kinds-of-state-and-one-that-must-not-survive.md)).
The config is authoritative by constraint 1 and recompiled at every start, so
netcfgd picks it up after a crash because it never depended on anything else.
`/run/netcfgd/desired.json` is a projection written by five call sites so `cat`
can answer what netcfgd decided; **nothing reads it back and nothing should**,
since a reader would make `/run` a second authority. `owned.json` is a claim
about objects that exist, boot-scoped by 0138.

**`confirm.json` is the fourth thing and is deliberately not boot-scoped.** It
asserts that somebody applied a change and never confirmed it, and a reboot does
not make that false -- the configuration is still in `/etc` waiting to be applied
again, so if it is the change that takes the network away the reboot has saved
nobody. Boot-scoping it would remove the protection exactly where the outage was
worst. `confirm_window` deletes the file on confirmation, so one present at
startup is by construction unresolved.

**The code was right and the evidence was missing.** `confirm.sh` had eight
checks and killed the daemon only in cleanup, so `resolve_on_startup` -- the
recovery path for the recovery path -- rested on reasoning alone. Five checks
now, with `kill -9` so the daemon gets no chance to tidy up, and a window long
enough that it cannot expire while the daemon is dead; otherwise the test could
not tell "reverted because a window was found" from "reverted because it ran
out". The last check is the one easiest to omit: the revert must still stand a
reconcile later, since a daemon that reverted and then reconciled back to the
rejected config would pass everything before it and undo itself a tick later.

**And a fourth class of state has a rule before the code that needs it
exists.** netcfgd has no ratchet, nonce counter or session key today -- the
greps that appeared to find some were matching `FnOnce`, and WireGuard's session
state is the kernel's. The remote protocol with Monocypher is designed and not
built, so the rule is written now: **for that class, restoring the state is the
failure and losing it is the remedy** -- the inverse of everything else here.
Losing a ratchet costs a reconnection; restoring one reuses a nonce under the
same key. It never enters `/run/netcfgd`, which is world-readable
(`owned.json` at `0o666` in a `0755` directory) and where constraint 5's rule
about the *document* has no counterpart for the *record*. Boot-scoping is the
wrong tool, because a ratchet must die at process exit rather than at reboot.
And 0134's "hold by default" must not be inherited: for this class the safe
direction is to lose it.

**And dhcpcd, the one backend whose mark cannot be read from its process at
all** ([0143](doc/decision/0143-the-one-backend-that-cannot-be-read-from-its-process.md)).
It calls `setproctitle`, and that consumes the argv block **and the adjacent
environment block**: measured on a live orphan, `/proc/<pid>/cmdline` reads
`dhcpcd: wlp0s20f3 [ip4]` and `environ` comes back 4494 bytes with **zero**
non-NUL, against a control spawned identically that kept 4419 and its marker.
An environment marker fails twice over anyway, since an environment is
inherited and every privsep child and hook would carry it -- a scan would match
a set rather than a client.

**What survives is dhcpcd's memory of its own `-f`**, recited verbatim on its
control socket. So netcfgd passes `-f <run>/dhcpcd/<iface>-4.conf` and asks for
it back. That path is a **symlink to `/etc/dhcpcd.conf`**, because `-f`
replaces the operator's config outright and dhcpcd has no `include`; measured,
it reads the target's options through the link while reciting the link's path.
A dangling symlink is not a failure -- dhcpcd logs and applies defaults, exactly
as it already does where no such file exists. The symlink is re-created on
adoption, or a later `dhcpcd -n` reload reads a dangling path and silently
drops the operator's options.

**Three things the obvious implementation gets wrong, all measured.** Use the
**privileged** socket: 10.5.0 removed the unprivileged one as "a breaking ABI
change" and Debian sid ships 10.5.2 today. Do **not** parse the length prefix:
it is a native `size_t`, four bytes on 32-bit ARM and big-endian on MIPS. And
"read to the first NUL" is wrong too -- the prefix's low byte is printable for
any ordinary path, so `22 00 00 …` stops the scan after one character. That
third one was written, caught, and now has a unit test carrying the measured
bytes.

**The client count cannot prove this fix, and the test says so.** A second
`dhcpcd -b` against a running one is a silent no-op, so netcfgd reports success
whether it adopted or blindly re-ran. What proves it is the adoption message
and, more, **the refusal of a stranger** -- a client started with a config path
netcfgd did not choose. Both controls bite in opposite directions: removing the
probe fails adoption, widening the comparison wrongly adopts an operator's
client.

**The sandbox gate caught the new `/etc` path immediately**, which is what it
is for. `/etc/dhcpcd.conf` is classified read-only beside the supplicant's
certificates and for the same reason: netcfgd never opens it, it passes a path
and another daemon opens it in a sandbox this unit does not bound.

**It is prospective only.** A dhcpcd already running keeps the config path it
started with, so no existing orphan can be adopted -- this prevents the next
one rather than curing one that exists.

**udhcpc gets 0140's adoption too, and its version of the fault is worse.**
The shape is identical -- busybox does not call `setproctitle`, so netcfgd's
`-p <path>` survives whole in argv while the file it names sits in
`/run/netcfgd` and goes with a stop. What differs is the consequence: dhcpcd
refuses a second instance and udhcpc has **no instance lock at all**, so a
netcfgd that has lost the handle starts a *second* client. Measured: both run,
both take the same lease (same MAC, same client id, the server re-offers), and
the second overwrites the pid file -- so the first becomes permanently
unreachable. A later `backend.stop` then signals only the second, and with `-R`
that releases the lease and the generated script removes the address, leaving
the interface bare while a live client still believes it holds the lease and
will not re-add it until T1.

**The marker is the `-p` pid file path rather than the `-s` script path.** Both
are netcfgd's and absolute, but the script is also named in the environment of
every hook the client forks, so matching on it would match a set; `-p` is
carried by the client alone.

**`tests/live/udhcpc_orphan.sh`'s first version was vacuous and was caught
before it shipped.** It ran `ncfg plan`, which never starts a backend -- so the
adoption code was never reached, and the final count read 1 only because the
script had killed the second client itself. A check that cannot reach the code
under test passes whatever that code does. It runs a real `ncfg apply` now,
with a `dhcpcd` that exits 127 so the udhcpc arm is the one taken, and the
control confirms it: without the adoption branch, two checks go red including
"exactly one client carries netcfgd's marker".

**0134 was true of netcfgd and false of the machine, and that is corrected**
([0142](doc/decision/0142-systemd-kills-what-netcfgd-holds.md)). It said an
unannounced stop holds, and argued it from netcfgd's own source: no `SIGTERM`
teardown in the daemon, no `ExecStop` in the unit. Both facts are true and the
conclusion skips the init. The packaged unit set no `KillMode=` in 122 lines,
so systemd's `control-group` default reaped every backend on stop -- and with
`Restart=on-failure`, on crash too, which is the case 0134 calls decisive. The
VPN-over-wifi that record exists to protect was being dropped by `systemctl
stop netcfgd` the whole time it stood.

**The tests could not have caught it, and that is the lesson worth keeping.**
`orphan.sh` and `revive.sh` run netcfgd as a plain child inside `unshare`,
where there is no systemd and no cgroup. They prove the *daemon* tears nothing
down; they observe nothing about the *system*. **A true statement about netcfgd
stood in for a false one about the machine** -- checks that were real,
discriminating, and measuring one layer below the claim.

**It was found by reading a cgroup.** The orphaned `dhcpcd` that produced this
whole investigation sits in `session-c1.scope` -- a shell session, not a
service -- because a diagnostic script had run netcfgd in the foreground. Under
the unit it would have been reaped. So the orphans that motivated 0140 were an
artefact of how they were produced, and 0140 fixed a real defect before the
thing that makes it common was identified.

**The wireless fault the operator reports is diagnosed, and it was never an
association problem.** `netcfgd-exclusive.conf` was active on that machine, so
starting `netcfgd.service` stopped NetworkManager and `wpa_supplicant.service`
together -- correctly, that being what the drop-in is for. NetworkManager then
left `/run/NetworkManager/devices/*` behind with `managed=true` still in it,
having no `RuntimeDirectory=` and no `ExecStop=`, and netcfgd read those
abandoned files as a live claim and declined the radio. Every daemon that could
have configured the network was stopped, netcfgd included, by its own choice.
That is "when I start netcfgd, ping stops working", in full.

See [0145](doc/decision/0145-a-stopped-daemon-leaves-its-claim-behind.md). A
file says which interfaces; a live process says the claim is current; neither
is sufficient alone. `systemd-networkd` leaks the same way and more
deliberately, setting `RuntimeDirectoryPreserve=yes`.

**Taking the radio from a *running* NetworkManager is still open**, and the
refusal is correct while NM is up. It now names the whole-machine remedy beside
the per-device one, since an operator who installed the exclusive drop-in has
already said which they want.

**netcfgd has associated with a network, and until 2026-08-27 it never had.**
`tests/live/hwsim.sh` drives a real `wpa_supplicant` against simulated radios
in a private namespace, and it is the only test in the tree that puts a radio
under the wireless path -- eleven wifi tests use `fake_supplicant.py`, and
`wifi.sh` and `dot1x.sh` drive a real supplicant with no radio, so they verify
everything up to joining a network and not the joining. It needs real root, is
not part of `make live`, and had never been run. The suite had 935 passing
checks and not one had watched a station associate.

The first run failed at the first action, on netcfgd's own contention guard
claiming NetworkManager managed a virtual radio NM could not see. See
[0144](doc/decision/0144-an-ifindex-means-nothing-outside-its-namespace.md):
an ifindex is issued by a network namespace and means nothing outside it, and
`/run` is a mount rather than a namespace. The second run associated, took the
network the document named, negotiated SAE from a transitional offer, and
`ncfg` agreed.

**The test now runs to a working network rather than to an association**, which
is the difference the reported fault lives in: it takes a DHCP lease over the
radio from a real dnsmasq on the access point side, checks the server's own
lease file agrees, and pings the access point. Association and DHCP had never
been exercised together -- the wireless tests had no radio and the DHCP tests
run over veth.

Containing it took three runs and is worth knowing. dhcpcd 10.1.0 has no
`--dbdir` and its state directory is compiled in, so netcfgd cannot redirect it
and only a mount namespace can. `ip netns exec` unshares a *fresh* one per
invocation, and **`ncfg apply` goes through the daemon only when `--confirm` is
given** -- without it the CLI applies in its own process, so dhcpcd is the
CLI's child rather than the daemon's. A tmpfs over the daemon's
`/var/lib/dhcpcd` therefore contained nothing, measured: the daemon sat in
`mnt:[4026536358]` holding it while dhcpcd ran in `mnt:[4026536361]` and wrote
into the operator's real directory. The mount goes up in `innc()` now, so every
invocation gets it.

**The check that caught it was added in the same change that caused it.** The
test snapshots the host's lease directory before starting and compares
afterwards, because a tmpfs that fails to mount looks exactly like one that
worked until the lease lands. It failed twice before it passed, both times
correctly.

**That `ncfg apply` without `--confirm` spawns backends as children of a
short-lived CLI is recorded here as an observation, not a fault.** Those
processes are reparented to init the moment it exits and the daemon never owned
them, which is presumably why the adoption machinery exists -- but it means
which process owns dhcpcd depends on whether the operator typed a flag. Raised
with the holder; unanswered.

**The GUI can now answer the two questions an operator actually asked, and the
tray no longer lies.** "Where do I see the list of configured wifi networks"
had no answer in this program: the wifi tab is built on a scan, so a configured
network appeared only while it happened to be broadcasting. It has a saved
networks list of its own now -- network, security, priority, autoconnect, in
range -- read from the compiled document, which is the only place it is. "In
range" is blank rather than "no" when no scan has been run, because that and
"not in range" are different facts.

"Something is blocking dhcp or dns" turned out to be nothing blocking anything:
`dns { mode }` defaults to `none`, which means netcfgd does not touch
resolution, and that default is correct and was invisible. The machine's
resolv.conf still said "Generated by NetworkManager" long after NM was stopped.
The GUI reads the mode now and says so in a sentence -- "not managed by netcfgd
-- whatever wrote /etc/resolv.conf still owns it" -- and a `dns` tab sets it.

**Setting it needed no new protocol request, which is worth recording because
the first answer given was that it did.** `ConfigPut` already exists at the
`admin` tier, writing drop-ins with `check_content` refusing anything that
grants more than configuring a network; `ncfg config` has used it since 0127.
The only thing missing was that the C client could not reach it. So the change
adds no verb, no tier and nothing to the permission surface -- and
`ncfg_client_config_put` is the general foundation rather than a DNS-shaped
hatch, so a later settings tab writes its own block through the same guarded
path.

**Interfaces are configurable, which is where `preference` and link detection
live.** `preference` is which uplink wins -- it becomes the route metric, lower
is better, and it is how a wired cable takes over from wifi -- and nothing in
the program could set it. Its tooltip says so and says it is the opposite way
round from a wireless network's priority, since both are settable here now.

**Link detection is offered as a probe rather than as carrier, deliberately.**
netcfgd used to choose an uplink by carrier alone, and a cable into a switch
that has lost its own uplink has carrier and no path: netcfgd kept preferring
it while the wifi that worked sat at a worse metric doing nothing.
[0119](doc/decision/0119-a-probe-is-an-observation-and-a-failing-uplink-loses-its-routes.md)
answers that with a program whose exit status is the observation, and a failing
probe withholds routes exactly as a missing carrier does. So the dialog names
"carrier only" as a choice rather than leaving it as the absence of a setting,
and says what it costs.

It shows the command it will run rather than hiding it behind a friendly word:
`/usr/bin/ping -c 1 -I <iface> <host>`. The `-I` is not decoration -- netcfgd
runs the command as given and binds nothing, so a probe without it answers
about whichever interface the route table picked, which is the failure a probe
exists to catch. `live_interface_dialog` asserts that argv.

The tray built earlier already behaves correctly under this without knowing
about it: it reports `routed` from a default route in the main table, and a
probe-failing interface has its routes withheld, so the icon drops to amber on
its own. It never looks at carrier.

**Link-detection scripts are readable and writable from the gui, through the
daemon.** A probe is a shell script whose exit status is the answer, so the
dropdown is a directory listing rather than a list in the program -- which
means the gui, `ncfg` and any later front end offer the same set without anyone
keeping three lists in step -- and the editor is a plain text box, because any
form would either constrain what a program can express or lie about what is
running.

**`global` takes contributions from several files now.** It was the one block
a drop-in model had no answer for: `control`, `dns`, `hostname_policy`,
`remote` and `confirm_default` all live in it and are written by different
tools, and one file owning the block meant the first writer locked out every
other. `ncfg control set` got there first on any machine that had opened a tier
to a group, and after that the documented way to configure dns could not be
written as a drop-in at all -- which is how the gui's dns tab came to be
correct, tested and broken on the machine that asked for it.

See [0147](doc/decision/0147-global-is-a-singleton-several-writers-contribute-to.md).
Distinct sub-blocks combine; two files both naming `dns` is still an error,
because that is two files disagreeing about one setting. Only `global`:
`interface eth0` twice is two files each claiming a whole collection member,
and merging those would make the result depend on which keys each happened to
set.

## LTE: what one board's bringup taught, generalised

**A ping is not enough on a cellular link, and that is measured.** A modem
attached on the wrong APN produces a link where ICMP works everywhere and the
well-known resolvers accept connections, while every other address blackholes
the SYN with no reply at all. The example probe shipped days earlier pinged
`1.1.1.1` and `9.9.9.9` and would have called that link healthy. Both it and
the gui's new-script template say so now, with the rule the case teaches:
**probe the thing you actually need.** ICMP proves a path to something that
answers ICMP, which is a weaker claim than it looks and is exactly the claim a
broken cellular link still satisfies.

**A large class of modems offers neither MBIM nor QMI.** `AT+QCFG="usbnet"`
returning `(1,3)` means ECM and RNDIS only -- no `/dev/cdc-wdm*` and no
`/dev/wwan*` exist, so `helper/netcfgd-modem-mbim` cannot work on such a device
at all: there is no control node for `mbimcli` to open. That is an ordinary
Quectel configuration rather than an oddity, and it was the gap.
**`helper/netcfgd-modem-at` closes it** -- a second helper speaking AT over a
tty and writing the same interface report, which
[0045](doc/decision/0045-the-contract-is-the-decision-and-the-helper-is-plural.md)
already makes the supported way to add one. The measurements in this paragraph
are that modem's own, read out over its console rather than taken from a
datasheet, and so are the first entries in `helper/modem-quirks`.

**Nothing owning the link is the failure netcfgd exists for, observed
elsewhere.** On that board NetworkManager configured the ECM interface, took
the default route, then disowned the device and cancelled the lease so the
address could never renew; networkd was running and configuring nothing; and
the module's own `qcautoconnect` dialled a third context. Three contenders, no
owner. The modem-side one is invisible to `contention.rs` and is what
[0043](doc/decision/0043-mbim-is-ours-and-the-quirks-are-a-table.md)'s quirk
table is for. **It is built now** -- `helper/modem-quirks`, which carries what
this document's modem produced: a SIM reported inserted with the socket empty
while detection is off, `AT+CSIM` and `AT+CRSM` refused on every file while
`AT+CCHO` and `AT+CGLA` work, and an IMSI that moves under a multi-IMSI profile
while the ICCID does not. The table is where those live; this paragraph names
them and does not hold them.

**`helper/netcfgd-modem-umbim` exists now, and 0045 had been waiting for it
since it was written.** That record says the contract is the decision and the
helper is plural, and names `umbim` as the answer for a box that cannot afford
glib -- then nobody wrote one, so the only MBIM path was the expensive one.

**The number that makes it matter, measured rather than asserted:** `mbimcli`
links a chain of **6.77 MB beyond libc** -- gio 2.0 MB, glib 1.4 MB,
libmbim-glib 874 KB, pcre2 711 KB, with mount, blkid, gobject, selinux, z and
ffi behind them. netcfgd is 1.77 MB on aarch64 and design section 10.2 budgets
an embedded build at 1 MB, so one helper's dependency is about **four times the
daemon and seven times the target**. `umbim` is `+libubox +kmod-usb-net-cdc-mbim
+wwan`, no glib and no bus.

**The cost is concentrated rather than diffuse, which is the useful part.** The
AT helper needs a tty and a shell and nothing else; wpa_supplicant, hostapd and
udhcpc are on any OpenWrt image already; `ping` is a busybox applet. It was one
tool, and there is now a way round it.

**The sequence is OpenWrt's and is not a place to be clever.** `umbim` is
stateful across invocations where `mbimcli` is not: each call carries a
transaction id, and OpenWrt's own `mbim.sh` passes `-n` on every call except
the final disconnect. `caps`, `pinstate`, `subscriber`, `registration`,
`attach`, `connect`, `config` -- in that order, which `tests/live/umbim.sh`
asserts by name rather than trusting. Verified by dropping a step and watching
it fail.

**Two things the fake has to do that a forgiving one would not.** It returns a
v4 address without a prefix and a v6 address with one, because real firmware
does both and the report wants CIDR -- a bare address gets `/32` here, since
guessing wrong gives netcfgd an address it installs with the wrong mask, which
is worse than one it refuses. And it can be told to deregister, which is the
condition the monitor loop exists to notice.

**`helper/netcfgd-modem-at` fills the gap**, beside the MBIM one rather than
inside it, which is what 0045 makes the supported way. Its job is small and
deliberately so: set the APN, hold the bearer, and write **no interface
report** -- on ECM the module presents an ordinary ethernet interface and runs
its own DHCP server handing over the operator's address, so netcfgd wants
`config = "dhcp"` and nothing else. A helper reporting an address it did not
obtain would be a second writer for a job DHCP already does.

**The fake modem caught the helper lying, on its first run.**
`fake_at_modem.py` is a pty rather than a stub, so termios, CR-terminated
writes and byte-at-a-time reads are exercised; its `--wrong-apn` mode
reproduces the measured behaviour where a network accepts a request for an APN
the subscription does not carry and silently substitutes its own. The helper
reported `attached on im.cxn` while the context read back `xlm.cxn` -- printing
the APN it *asked for*, which is the same sentence for a working link and a
useless one. It reads back `+CGDCONT?` and reports what is in effect now, with
a loud warning when they differ.

**Writing the test found two bugs in the test**, and the second is the
dangerous shape. A stale pty path let a case run against a closed device; and
`wait` on a signal-killed process returns 143, which under `set -e` aborted the
script -- so the run stopped after the fifth check **with no failure reported**,
which looks exactly like a test that finished rather than one that died. Had it
been wired into `make live` before being run directly, the suite would have
gone green while skipping half the file. `dhcpcd.sh` records the same family in
an AND-list, so this is a repeat rather than a novelty.

**0043's quirk table exists, with one row, and the row says what it was
measured from.** `helper/modem-quirks` is keyed on the USB id, and its first
entry is `2c7c:6007` -- a Quectel EG916Q-GL whose firmware offers ECM and RNDIS
only, dials its own context, and bridges the operator address rather than
handing out a private one. A row nobody has run is a guess with a citation and
is worse than an empty table, so the file says that and asks for the evidence.

**The table explains and does not decide**, which is the design and not
caution. The helper waits for the module to dial and dials itself if it has
not, which is right whether or not the module autoconnects -- a helper that
chose from the table would behave worse on every module the table does not
know, and the unknown module is the one somebody is holding when it fails. The
first version of the helper never dialled at all, which worked only because the
one module measured happens to autoconnect.

**Both halves of the lookup are tested**, including the one that matches. A
lookup that has never found anything reports "unknown module" for every module
and looks exactly like one that works, so the test builds the sysfs shape a
real module has -- ids on the device *above* the interface the tty belongs to,
which is why the lookup walks up rather than reading one directory.

**Selecting between SIM sources belongs here, apart from the hardware poke.**
See [0150](doc/decision/0150-a-sim-source-is-chosen-the-way-an-uplink-is.md).
The component that solved it on that board had to reinvent constraint 1 to be
correct -- its configured preference "is never rewritten by the script" because
"a transient failure must not quietly redefine what was asked for" -- and when
a component rebuilds an architecture in order to work, the logic belongs in the
thing that already has it. Driving the mux line stays a `pre_up` hook, which
0011 documents by naming this case.

**0150's vocabulary is built, and the APN question is settled.** The holder
ruled that the APN belongs in the document, which closes a contradiction the
tree had been carrying: `helper/netcfgd-modem-mbim`'s header said the APN
lived in the helper "rather than in netcfgd's document ... netcfgd is told the
result, never asked for the parameters", while 0150 said the opposite. The
helper's header is corrected rather than left to be read as current.

    device wwan0 {
        modem {
            sim = ["esim", "socket"]
            apn = "im.cxn"
        }
    }

`ModemPolicy` is on `Device` beside the wifi policy, parsed by `lower_modem`,
rendered by the profile renderer from the day the field arrived rather than
joining the list of things a saved profile silently loses -- a cellular
machine is the one most likely to want a profile at all, since the APN differs
per SIM and the SIM order is the whole point of switching.

**Two values are refused and neither refusal is netcfgd being clever about
the value.** 0150 is explicit that an APN cannot be discovered or validated,
and nothing here tries to. What is checked is what netcfgd is responsible for
passing on: a SIM name reaches a `pre_up` hook and an APN reaches
`helper/netcfgd-modem-at`, which interpolates it into
`AT+CGDCONT=1,"IP","<apn>"` -- so a quote ends the command early and what
follows becomes another command. Quotes, backslashes and control characters
are refused where they are written rather than where they would detonate. A
SIM source listed twice is refused too, being two answers to "what next".

**The policy is built too, and its three defaults are
[0152](doc/decision/0152-a-sim-source-is-kept-until-the-probe-says-otherwise.md).**
0150 left them open and the holder's instruction was to choose and record
rather than ask again: a source has failed when **0119's probe says the link
does not work** -- not when the link comes up, because a modem on the wrong APN
produces a link that is up, addressed, and answering ICMP everywhere while
blackholing everything else; the **last source is where it stops**, since
wrapping turns a lapsed subscription into a modem resetting for ever and a
machine permanently rather than temporarily offline; and the choice is
**sticky**, because always retrying `sim[0]` makes a marginal primary flap at
the probe's period, and a SIM switch costs a modem reset where a route change
costs nothing.

**A modem with no `probe` block therefore never falls back**, which is
deliberate rather than a gap: 0119 leaves an unprobed link's verdict at `None`
-- "nobody asked" -- and switching a machine's SIM on no information is what
that rule exists to prevent.

**netcfgd says which source it wants through a file, not the hook
environment**: `/run/netcfgd/modem/<device>`, the mirror of
`/run/netcfgd/reported/<interface>`, same `key=value` format written
atomically. That reuses the contract `doc/interface-report.md` already defines
as the whole interface between netcfgd and a helper, rather than growing
`Op::HookRun` a second value, moving the plan witness, and creating a second
mechanism beside it.

**The link is cycled by the planner, which is what makes the fallback
automatic.** `pre_up` fires at bring-up and a failing link is still up, so
publishing the selection is not applying it. `PlanOptions::cycle` is the option
half: the daemon names the interfaces whose modem has advanced, and the planner
emits the teardown. Going through the planner rather than assembling an action
in the daemon is the whole point -- `managed = false` is enforced at the action
choke point (0035), so an unmanaged device cannot be cycled by a code path that
never asked, and there is a test that says so.

The teardown is `plan_disable` unchanged -- the same `pre_down`, address
withdrawal, `down` and `post_down` that `enabled = false` produces, because the
link really is going down. Its `link.down` folds into the bring-up's
dependencies so the order is `link.down`, `pre_up`, `link.up`; a hook selecting
a source on a modem about to be reset past it would achieve nothing.

**A `modem_list` verb and a `modems` tab, so the GUI can see any of this.**
Cellular had no client surface at all: no verb, no view, no way to tell which
SIM a machine was on or that a fallback had happened. The verb is `observe`
and reading only.

**The response keeps the preference and the choice apart, and that is the
design rather than a field count.** `sim` is the operator's ordered list from
the document and never moves on its own; `selected` is where netcfgd has got
to. Collapsing them into one "current SIM" would lose the question an operator
actually has when a modem will not attach -- whether it is on the source they
asked for, or has fallen through to a spare. `cycle_pending` is the third
state and is the difference between "netcfgd wants the other SIM" and "the
machine is on it".

**Joined by the daemon, not the client**, because the halves live apart: the
order is in the document and the choice is runtime state under `/run`. A client
stitching them together would be a second copy of a rule that belongs to the
daemon -- the same argument `probe_list` already makes about a gui listing its
own disk.

**There is deliberately no verb to choose a source.** Which one is in use is
netcfgd's answer to a failing probe, and letting a client pin it is a design
question about what then happens to the fallback -- not a missing accessor.
The tab shows; it does not steer.

**Four more tabs, for the document's remaining lists**: `profiles`, `rules`,
`bluetooth` and `hooks`. Three read the compiled document through new typed
accessors in `client/`, because the seam rule is that models live below the
widgets and a view that parsed JSON itself would be on the wrong side of it.

**`profiles` is not duplication of the tray menu.** The tray exists so that
switching costs one click for somebody who does it several times a day; the tab
exists so somebody can *look* at what the machine has -- where each profile came
from, and whether a shipped one has been shadowed by a local copy -- before
choosing. Two surfaces onto one verb, for two different questions. "None chosen"
is a row rather than an absence, because it is the default and it is the one an
operator reaches for when a profile has just broken something.

**`hooks` is flattened across interfaces on purpose.** A hook belongs to an
interface, but the question is "what runs on this machine, and when", and that
is a list rather than something to go hunting for one interface at a time. It
shows `runs as`, which design section 9 makes a privilege boundary rather than a
detail: a hook given no user runs as the daemon, which is root, and finding that
out by opening eleven interface dialogs is how it stays invisible.

**`rules` reads the document, not the kernel**, and says so. What netcfgd was
asked for and what the kernel currently has are different questions; the second
is drift's, and the plan tab answers it. A table mixing them without saying
which is which is how somebody concludes a rule is installed when it is only
configured.

**The simplification pass ran, and the duplication is gone.** Seven list views
share `ncfg_table_view` now: devices, modems, profiles, rules, bluetooth,
hooks and secrets. The measurement that prompted it was not an estimate -- the
block from `new QTableWidget` to `layout->addWidget(table)` hashed *identically*
across five of them.

**What is shared is the plumbing; what is not is each view's subject.** Turning
a row into strings is where a view earns its file: `secrets` decides that a
name with no file reads `MISSING`, `modems` decides that a selection which has
moved reads `switching`. A table that owned those would have five special cases
and no reason for any of them.

**The note went with it, because it is not decoration.** "No rows" cannot say
whether a machine has no bluetooth device or whether the daemon refused, and
those need different things done about them. It is one call now rather than a
habit each view has to remember.

**81 fewer lines of code, and net +2 lines of file** -- which is the honest way
round to report it. The files here are mostly explanation, so a line count
measures prose; what actually changed is that one implementation exists where
there were seven. `add_control` is a method rather than an exposed layout for
the same reason: the layout carries a trailing stretch, so `addWidget` would
put a button after it, which looks like a spacing bug and is an API that
invites one.

**Thirteen tabs became three groups**, which is the other half of the pass:

    machine        devices, wifi, modems, bluetooth
    configuration  global, access, dns, profiles, rules, hooks, secrets
    changes        plan, events

The split is the question an operator arrives with -- what does this machine
have and what is it doing with it, what has it been told to do, what is about
to change. A tab per fundamental thing was right while controls were missing,
because one that is absent cannot be found by anybody while one in the wrong
tab can; once nothing is invisible, a row of thirteen is a list to read rather
than a place to look.

**Nested tabs rather than a sidebar, because the second level is where the tabs
already were.** An operator who knew where `dns` was finds it in two clicks and
nothing had to be renamed.

**`access` sits next to `global` because they are one subject seen twice**:
`global` shows the control tiers read-only and `access` is where they are
edited. Apart, somebody reads a policy on one tab and hunts for where to change
it on another. And `dns` moved early rather than last -- it used to be last on
the argument that it is the one tab still useful while every other says no,
which is a reason to make it *findable*, and the end of a row of thirteen was
the opposite of that.

**Two things nesting breaks that a build will not catch.**
`tabs->currentWidget()` returns a *group* now, and a group draws nothing, so
everything asking "which tab is in front" descends one level -- through one
function, so nothing forgets. The status bar's `from == currentWidget()` was
the subtle one: left alone it would have matched nothing at all and quietly
dropped every pane's summary. And `currentChanged` is connected on all four tab
widgets, since switching `rules` to `secrets` never touches the outer one and a
pane refreshing only on a group change would be stale exactly when somebody
went looking at it.

**The style gate caught the conversion doing the wrong thing**, and was right:
the row-building continuations were indented with extra *tabs* where the rule
is tabs for structure and spaces for alignment. Rewritten as one `cells << x;`
per column, which needs no continuation at all and reads better than the
alignment would have.

**A deb upgrade restarts a running daemon now, and did not before.** Nothing
started or restarted either service: `--no-enable --no-start` suppressed
debhelper's start snippet along with everything else, so the old binary kept
running until somebody restarted it by hand -- a security fix reaching the disk
and not the process. The postinst does it itself, guarded on `$2` being
non-empty so a first install still starts nothing, and with `try-restart`,
which acts only on a unit that is already active.

**It is safe because 0134, 0135 and 0142 landed, not because a restart is
cheap.** `KillMode=process` leaves the supplicant and the dhcp client running,
and `RuntimeDirectoryPreserve=restart` keeps the record of what netcfgd owns.
Before those, this would have taken the network down on every upgrade and then
failed to recognise what was left.

**`netcfgd-nm` had no `prerm` at all**, so removing the package deleted the
binary and left a process holding `org.freedesktop.NetworkManager` --
NetworkManager then refuses to start, on a machine with nothing left to explain
why, and it clears at the next reboot, which is how it gets misfiled.
`dh_installsystemd` would normally generate that script and does not: `--no-start`
suppresses the stop snippet too, which is why netcfgd's own prerm is
hand-written. The shim's is now as well.

**The deb ships sysvinit scripts**, so a Devuan or `sysvinit-core` machine has
a way to run the daemon as a service. Before, `apt install netcfgd` there
installed a unit nothing reads, left no init script, and every maintainer
script no-opped on `[ -d /run/systemd/system ]`. One LSB script covers sysvinit
and Debian's OpenRC both; `packaging/openrc` is an `openrc-run` script for
Gentoo and Alpine and is not interchangeable with it. The shim's starts in no
runlevel at all, since starting it takes NetworkManager's bus name.

**`netcfgd` suggests `netcfgd-nm` and `netcfgd-gui` now, and recommends
neither.** apt installs Recommends by default, so recommending the shim would
put a package whose purpose is to displace NetworkManager onto every machine
that installs netcfgd. `netcfgd-nm` has always depended on `netcfgd` at an
exact version; nothing pointed the other way, so there was no way to discover
either package existed.

**The deb gate refused all of this, correctly, and had to learn a distinction.**
It refused *any* `deb-systemd-invoke` in a postinst, which was right while the
only reason one appeared was start-on-install. It now allows `try-restart` and
refuses everything else -- by the verb, because try-restart cannot start a
stopped unit whatever guard surrounds it, which is a property grep can rely on
where "is this inside an upgrade guard" is not.

**The first attempt at that check was blind and looked like it worked.** It
matched `deb-systemd-invoke +(start|restart)`, and what debhelper actually
emits is `deb-systemd-invoke $_dh_action` -- the verb in a variable. A package
built without `--no-start` passed it; the gate only appeared to fire because
the *enable* check caught the same build for a different reason. Written as
"any invocation that is not try-restart" now, and verified by building three
ways and watching it fire on two.

**`profile_save` and `secret_list`, the two verbs that had no socket at all.**
Both were CLI-only by construction rather than by decision, which meant a
machine with a gui could switch between profiles it already had and never make
one -- and a profile is most wanted on the machine somebody is standing in
front of.

**Saving is a verb rather than a `config_put` of a rendered file, and the
reason is stronger than `profile_set`'s: the caller does not have the text.**
What gets written is the effective document rendered back out, which only the
machine holding it can produce. So the whole routine moved from
`ncfg profile save` into `netcfgd_host::config::save_profile` and both callers
share it -- the CLI's own tests still pass through the moved code, which is what
says the move preserved it.

**The remedy in a refusal is the caller's words, not the library's.** Moving
the message lost `--replace` from what `ncfg` prints, which is worse than it
sounds: a flag the user cannot see is a flag they cannot type. Rather than
string-matching an error afterwards, `save_profile` takes how the caller asks
for an overwrite and puts that in the message. The CLI passes `` `--replace` ``
and the daemon passes a phrase about asking again.

**`secret_list` is names and never values, and the type is what guarantees
it** -- `SecretEntry` has no field that could carry one, which is stronger than
a rule saying not to fill one in. It is `observe`, which is weaker than it
first looks: the names are already in the document `Show` returns, since that
is where `@secret:` references live. What it adds is whether the file behind
each one exists.

**The union of stored and referenced is the point**, because the two faults
worth finding are opposite ways round. A referenced name with no file is a
network that will never join -- and it fails at association time with an error
about the radio rather than about the missing passphrase, which is why somebody
would go looking. A stored name nothing refers to is a credential still on the
machine after whatever wanted it was deleted. Neither was visible anywhere in
the program before.

**One walk of the document, in one place.** `ncfg secret set` already reported
which blocks refer to a name and the socket needed the same knowledge inverted;
two walks would be two chances to miss a shape when the model grows one, and it
has grown three since that walk was written -- stored certificates, a wireguard
peer's preshared key, and 802.1X on a wired port. `netcfgd_host::secrets` holds
it and the CLI calls in.

**A `global` tab, which is the last of the document's top-level things.** Not a
list, which is why it is a setting-and-value table rather than rows of
something: it is the frame the other tabs sit in. It carries the host-wide off
switch, the profile in force, the hostname source, the drift default, the
confirm window, and -- the reason it is worth a tab even where nothing is
settable -- `control` and `remote`, which say who may ask this machine to do
what. An operator who cannot see those cannot know why a client is being
refused.

**`networking = "off"` is its one control and it is the largest in the
program**, so it asks in the words a profile switch asks: every interface
disabled, links down, addresses withdrawn, and over a remote connection there
is no way back from here. It writes `50-networking` rather than sharing the dns
tab's file, which is 0147 working as designed -- several files contribute to
`global` precisely so two tools do not lock each other out. `on` is written
explicitly rather than by deleting the drop-in, so what is in force is legible
in the configuration instead of being the absence of something.

**The dns half is deliberately not repeated there.** It has its own tab, and
showing it twice would invite somebody to change it in the copy that is not
wired up.

**A tab per fundamental thing is the holder's rule for now**, especially where
the thing is a list, with a pass to simplify the window once every control
exists. The reasoning is worth keeping: a control that is missing cannot be
found by anybody, while one in the wrong tab can.

**Both helpers read the published file, which is what closes the loop.** Until
they did, the document held an APN that nothing consumed -- 0061's disease
again, one layer out. `--apn` still wins so a helper stays runnable by hand
against a modem netcfgd knows nothing about, but a disagreement is *said*
rather than silently resolved: an APN stale in a unit file quietly overriding
the document is precisely the confusion 0150 was settled to end.

**The `sim` half needed a consumer too**, and it is
`packaging/hook/sim-select.example` -- an example rather than a working hook,
because the two lines that matter drive a board's mux and netcfgd has no GPIO.
It is installed non-executable and named `.example` for a reason worth keeping:
a hook that ran and did nothing would look exactly like a SIM switch that
worked. It refuses a source name it does not recognise rather than bringing the
link up on whatever the mux was left on, which is the same failure wearing a
success.

**The shell gate did not cover what ships.** It read `helper/*` and
`tests/live/*.sh`, so `packaging/probe/default` and the new hook -- shell this
project installs onto other people's machines -- were parsed by nothing. Both
are in the list now, which took the count from 56 to 58.

**A cycle is not drift**, so a pending interface joins `reconciling_interfaces`
beside the `preference` exception already there, for the same reason: nothing
moved the machine away from its configuration. Left out, the cycle would be
planned and then dropped by `restrict`. The pending note is cleared after the
plan is applied rather than when it is planned, so a plan that could not run is
retried.

**The APN is provisioning data and cannot be discovered**, measured with a
control: `EF_ACL` empty and the APN Control List service not activated, while
`EF_UST` read successfully through the same channel. Nor from an offline
database, which carries public APNs only. And an invalid APN is silently
overridden with a default rather than refused.

## Bluetooth: networking and audio

**Asked for on 2026-08-30: Bluetooth networking, and Bluetooth audio with
multiple in and out, ALSA only and no PulseAudio.** Later, audio device
handover over fuzznet's streaming. See
[0148](doc/decision/0148-bluetooth-is-two-backends-and-an-adapter.md) for the
shape; what follows is where it has got to.

**Audio is not networking, and it fits anyway** because netcfgd owns devices
and links and delegates the work to backends it supervises. `bluealsa` is one
more of those, so netcfgd never touches a sample. `bluez-alsa-utils` is the
ALSA-only path and does the codecs; netcfgd implements no A2DP.

**The D-Bus question decided the architecture, and reading it properly gave a
better answer than the first sketch.** `backend/netcfgd-bluetooth` speaking
D-Bus is not available: the NM shim is a separate workspace precisely so zbus's
eighty-odd transitive crates never enter the core's `cargo-deny` graph, and
`make nm-containment` proves the core links none of it. So the core needs no
D-Bus at all -- adapters from sysfs, `bluetoothd` and `bluealsa` supervised
like every other backend, `bnep*` configured like any link -- and pairing and
profile selection go in an adapter of their own.

**Adapter observation is done.** `/sys/class/bluetooth` gives the adapter and
its rfkill node; an adapter is not a link, has no place in netlink, and so is
its own list rather than an `ObservedLink`. The switch is read from *inside*
the adapter's directory rather than searched for by type in
`/sys/class/rfkill`, which is the mistake the wifi reader records having made:
a laptop has a platform button beside the adapter's own switch and a search
finds whichever the filesystem returns first. The test fixture carries that
decoy, so it fails if that changes. Checked against real hardware: `hci0`,
`rfkill0`, `name=hci0`.

**The vocabulary is settled.** See
[0149](doc/decision/0149-a-bluetooth-device-is-a-block-like-a-network.md): a
Bluetooth device is a block like a network, labelled by a handle the operator
chose and carrying the address as a fact, so the wifi vocabulary and this one
teach each other. Multiple in and out falls out of that rather than being
added -- two `a2dp-sink` blocks are two speakers, each its own PCM to
`bluealsa`. `profile` is a closed set of five from the start, because the
configuration language is what cannot be changed quietly later.

**Three gates each caught something while it was written, and two were
mistakes that would have shipped.** The privilege gate reads the keys a block
accepts by scanning from `match ....key.as_str()` to the `unknown ... key` arm:
the new diagnostic said "is not a bluetooth key" instead, so the scan overran
and reported `leave` and `clear` -- keys that predate all of this -- as
unclassified. Then it reported `hfp`, `pan` and `nap`, which are profile
*values* in a nested match sitting inside that span. The answer was not to
widen a gate whose own documentation admits it matches on names and cannot see
context, but to stop one function parsing two things. The size gate then caught
3405 bytes and was satisfied at the measured figure rather than by riding the
3% tolerance, which is that file's own rule: the tolerance is for compiler
noise, and spending it on a feature makes the next feature fail for the wrong
reason.

**Next is the rig, before the feature.** Every wireless fault found this week
came from something that had never run, and netcfgd associated with a network
for the first time only after `hwsim.sh` was finally used. `hci_vhci` is the
`mac80211_hwsim` equivalent; Debian's `bluez` ships no `btvirt`, so two virtual
controllers cannot pair with each other out of the box and it is built from
bluez source for the tests.

`tests/live/bluetooth.sh` covers the first half and says in its own header what
a green run does not mean. It opens `/dev/vhci`, which autoloads the module and
creates one adapter for as long as the descriptor is held -- so killing the
helper is the whole teardown and an interrupt leaves nothing behind. It runs
**this build's** daemon rather than asking `ncfg status`, which would reach
whichever netcfgd owns `/run/netcfgd` and on a developer's machine is the
packaged one: the first version did exactly that and would have passed or
failed for reasons unrelated to the change under it. It names the new adapter
by diffing before and after rather than taking the last one sorted, because a
machine with a real `hci0` gets `hci1` and a machine without gets `hci0`.

**Pairing and audio are out of its reach**, which is written into the script:
one virtual controller has nobody to talk to. That is the `btvirt` step, and
until it exists a green `bluetooth.sh` means adapter observation works and
nothing more.

## Profiles: a directory, switched by hand

A **profile** is a directory of drop-ins layered over `conf.d`, so that one
machine can behave differently by location or by preference -- office, home,
offline -- without the operator editing the same files back and forth. It is
recorded in [0151](doc/decision/0151-a-profile-is-a-directory-and-it-is-switched-by-hand.md).

The design in one paragraph. `global { profile = "office" }` selects one;
the loader then reads `<config>/profile/office/*.conf` on top of the base,
factory layer first and runtime second, exactly the way it layers `conf.d`.
Selecting is an ordinary configuration write into a fixed drop-in,
`90-profile`, so the state is in the configuration where it can be read,
diffed and committed, `ncfg plan` shows what a switch would do before it does
it, and a reboot has nothing to forget.

**The default is that none is chosen** -- not a profile called `none`. The two
are different: an absent selection means the machine runs its own
configuration, which is what a machine that has never heard of profiles does.
A profile that configures nothing is a separate, ordinary profile
(`offline`), and a machine choosing it has said something.

**Switching is manual, and only manual.** Automatic switching invites the
feedback loop where a profile changes the network, the changed network
selects another profile, and the machine oscillates. If a reason to switch
automatically appears, it gets some other mechanism with its own damping --
not this one.

### The directive: an edit puts you on none; nothing automatic may

**Changing a setting by hand puts the machine on "none chosen". A change
netcfgd makes for itself must never move the selection.**

The first half is honesty. A profile is a preset, and the moment an operator
edits a value they have diverged from it; a machine that goes on reporting
`office` while running something that is not office is lying where it can
least afford to. So the edit takes the machine off the profile rather than
quietly redefining what `office` means.

**The running configuration does not change when that happens.** The profile's
drop-ins are folded into `conf.d` in the same step, as one generated file, so
the compiled document is identical before and after -- only the label moves.
Otherwise a one-line edit could drop every override the profile carried, the
link the operator is connected over included, as a side effect of changing
something unrelated. The fold is **proved**: compile before, compile after,
refuse the write if they differ.

The second half is what needed the rule. netcfgd writes its own configuration,
and a self-driven write clearing the selection would be a profile switch
nobody asked for, arriving through a change made for an unrelated reason. The
line is drawn at the actor: **a person's settings write clears the selection;
netcfgd's own writes leave it alone.**

A third case is neither, and is the one the loader guards: `override global`
replaces the whole block, so a hand-written file adding a search domain
silently discards `profile` with it ([0147](doc/decision/0147-global-is-a-singleton-and-its-parts-are-independent.md)).
That is an accident rather than an intention, so it is refused, with the file
named and `global` suggested instead. The guard watches only the drop-in
`ncfg profile` owns; a profile chosen by hand in another file is nobody's to
check against. Verified by neutering the comparison and watching the test fail.

### A profile is written by one command and no other

**Nothing writes into `profile/` except `ncfg profile save`.** Not a settings
edit, not the gui, not the shim, not the daemon. A profile may be carefully
crafted -- ordered drop-ins, comments, overrides that took an afternoon to get
right -- and none of that is recoverable from the running state once something
has helpfully rewritten it.

The workflow is three explicit steps:

    ncfg profile set office      # run it
    ...change settings...        # now on none chosen; office is folded in
    ncfg profile save office     # write what is running back, and select it

`save` is the only door into the directory, names the profile it writes, and
refuses to overwrite an existing one without being told to. It selects the
profile afterwards, because having just said what `office` means, being left
on none would be a surprise.

`save` moves the configuration rather than copying it: the fold is taken back
out of `conf.d`, so the old profile is not left in the base to stay in force
after switching away. What it writes is a snapshot of the effective document,
with `override` on the blocks the base still defines and not on the ones it
does not. It is verified before it is kept -- the loader is asked what the
machine now compiles to, and it must be what was running -- and if it is not,
the fold, the snapshot and the selection are all put back.

**The renderer is partial by design and refuses rather than drops.** It lives
in `netcfgd-compile` beside the parser so a key added to one is under the nose
of whoever adds it to the other. It covers globals, interfaces, wifi networks
and devices, **802.1X included**; what it cannot render it names -- wireguard,
tunnels, bonds, bridges, `access_point`, `rule`, dns transports -- and `save`
prints the list and writes nothing, leaving the operator to write that profile
by hand. Its gate is the round trip: compile text, render, compile again, and
the documents must be equal.

**EAP came off that list first, and it was the one worth taking first**
because the knowledge already existed in the tree: `wifi_profile::render` in
`netcfgd-host` had rendered an enterprise block since 0087, so refusing one
here meant a machine could be configured for a campus network by
`ncfg wifi add` and then could not have that configuration saved as a profile
-- the exact machine most likely to want one. The eight keys are written from
the model rather than from the `Profile` type, so the two renderers now
overlap on everything a network block can say.

**Extending it found the failure its own header rules out.** `bridge_vlans`
was neither rendered nor named: a switch port's per-port VLAN membership was
dropped in silence and `save` reported success. The round trip did not catch
it because no round trip had ever carried a `vlans` key -- the gate was real
and the case was absent, which is the vacuous pass wearing its usual costume.
It is not cosmetic. A port whose PVID is lost takes untagged ingress to a
different VLAN than it did before, and 0023's own note says the kernel accepts
a second PVID and moves it without reporting anything.

**The topology kinds render now** -- bridge, bond, vlan, vxlan, macvlan, vrf
and veth -- which leaves the tunnels. The split is by what they carry rather
than by effort: those seven say who they are made of and nothing secret, while
`wireguard` has peers and a private key and `openvpn` names an operator's
file, so those need a decision about what a snapshot may contain rather than
more keys.

**`preference` and `probe` render now, which matters more than the count
suggests.** Which uplink wins and how the link is judged to be working are the
two settings whose entire purpose is to differ between the office and home --
so a profile that could not save them could not express the thing profiles
were built for. `dot1x` came with them for nothing: the parser already shares
`WifiKeys` between a wired port and a wireless network, so the renderer shares
`render_eap`.

**`ingress_redirect` is refused and must stay refused**, which is different
from the rest of the list. It is not a config key: the compiler synthesises it
and the `ifb` device it points at from `ingress_bandwidth`, so rendering it
would make the next compile synthesise a second one on top of the first. What
a snapshot would have to write back is the `ingress_bandwidth` it came from,
and the document no longer holds that by the time the renderer sees it. A
derived field is not a missing feature, and treating it as one would be the
bug.

**Open, and not a worker's to settle: the generated file's own header claims
more than the renderer does.** It tells its reader the profile "says
everything explicitly -- including things a person would have left to a
default", while the code omits every value equal to a default -- `on_drift`,
`autoconnect`, `priority`, `networking`, the control and remote blocks, and
now the probe's numbers. Both behaviours are defensible and the round trip
cannot tell them apart, since a written default compiles equal to an absent
one. What is not defensible is the artifact describing itself wrongly to the
person reading it. The existing code's convention was followed here rather
than the header's wording, so the choice stays open rather than being settled
by whoever touched it last.

**A model default and a language default are not the same fact, and a bond is
where they differ.** `BondMode` has `#[default] ActiveBackup`, so the rule
used everywhere else here -- write a value only when it differs from the
default, since writing one back reads as a choice somebody made -- would omit
`mode` from a bond that used it. The *parser* requires `mode`, so that profile
would not compile. Caught by testing each kind twice, once with every optional
key set and once with none: the second is the case a renderer gets wrong in
the other direction, and it is the one nobody writes.

**The audit found a second one, and it is the worse of the two.**
`Device::on_unmanage` was neither rendered nor refused. `clear` is what an
operator chooses when the hardware is leaving their hands, and the default it
silently reverted to is `leave` -- so a machine restored from a saved profile
would walk away from a device without removing what netcfgd had put on it,
stranding a `WireGuard` key in the kernel and a supplicant's passphrases.
`render_device` also returned early when its body was empty, so a device whose
only setting was `on_unmanage` vanished from the profile entirely rather than
losing one line. Both are fixed and both have a test that fails without the
fix.

**Six model fields cannot be reached from the configuration language at
all**, which is 0061's disease in a place nobody had looked: `DnsPolicy`'s
`options`, `dnssec` and `transport`, `DnsServer`'s `port` and `sni`, and
`Device`'s `match`. (**Nine, as of 0258**: `RoutingRule::invert` is the
seventh, found when the rule editor had to decide whether to offer it, and
`HookRef`'s `run_as` and `timeout` are the eighth and ninth, found the same
way. None of the three is in the list below, because the renderer refuses a
document carrying a rule or a hook outright -- so unlike these six they were
never a renderer's problem. **`invert` has since been closed by 10.168** and
the count is eight; this measurement is left as it was taken, and the live
count is in the open questions near the top of this file, which is the copy
a reader comes to.) `lower_dns` reads four keys -- `servers`, `search`,
`domains`, `mode` -- and hardcodes `port: None, sni: None`; `lower_device`
never assigns `r#match`. Nothing else in the tree writes any of them either,
measured across `crates/`, `backend/` and `adapter/`.

**This paragraph said seven and named `Device::wifi` as the seventh, and that
was wrong.** `lower_device` parses a `wifi` block through `lower_wifi_device`;
the check that produced the claim read the function with `grep -A 30` and the
block arm is at line 798, past the window. The error is worth keeping rather
than quietly deleting, because it is the same failure as the audit's first
form directly above -- a measurement whose *reach* was too short, reported
with the confidence of one that had looked everywhere. **Say how far a check
looked, not only what it found.**

So the renderer's refusals for those seven are correct and **unreachable**:
they can never fire from a document the compiler produced. They are left in
place because the renderer takes a `Document` and not a config file, and a
refusal that cannot fire costs nothing while a missing one costs the silent
drop above. **What needs deciding is the model, not the renderer** -- either
the parser gains the keys or the schema loses the fields, and the schema is
witnessed and versioned, so neither is a passing change. Recorded rather than
acted on.

**Run properly, the audit found six more, and the renderer had been losing
more than it kept.** A wireless network silently dropped its `bssid` pins, its
`roam` policy, and its own `config`, `routes` and `dns`; a route silently
dropped `src` and `onlink`. The network ones are the worst of the set, because
a `network` block taking its own addressing and resolver is how a machine says
"on this SSID use this static address and this nameserver" -- so a profile
that lost them brought the machine back on DHCP against the wrong resolver,
which looks like a working network until something internal fails to resolve.
`onlink` has teeth of a different kind: it exempts a route from the ordering
rule that installs addresses first, so a route needing it simply fails to
install.

**`config` and `routes` are one implementation now, not two.** The network
side was rendering neither, and writing a second copy is how the two would
have come to disagree about what `slaac` spells -- the same trap `project.md`
already records between this renderer and `wifi_profile::render`.

**Every field of every type the renderer consumes is now rendered, refused, or
deliberately omitted with a stated reason.** The three that are omitted:
`Globals::profile`, because `ncfg profile save` writes the selection through
its own drop-in and a profile naming itself would make the loader choose
again; and `Document`'s `schema_version` and `generated_by`, which the
configuration language cannot express at all and the compiler regenerates.

**The audit's first form was wrong in the direction that hides things**, and
that is the part worth carrying. It searched the whole renderer for each field
*name*, so `WifiNetwork::addressing` was reported covered because
`interface.addressing` appears -- four of the six drops above were invisible
to it and were found only when a failing test printed a whole `WifiNetwork`
and the missing fields were sitting in it. **Match `binding.field`, not
`field`.** A coverage check keyed on a name shared between types reports the
union and calls it the intersection.

**The audit that found it is worth repeating whenever a model type gains a
field**: list the struct's fields, list the ones the renderer mentions, and
diff the two. Anything in neither the rendered set nor the refused set is
being dropped. `addressing` and `routes` look like false positives in that
diff and are not -- they are reached through a multi-line expression, which is
worth knowing before trusting the grep that produces the list.

**A stored certificate and a path are the trap in it.** `as_cert_source` tells
them apart by the `@secret:` prefix alone, so writing stored content bare
produces a filename that does not exist and writing a path through the secret
spelling produces a lookup that fails -- neither is a compile error, so the
round trip is what catches them. Proved by neutering the renderer and watching
the enterprise round trip fail.

Two things follow that are worth knowing before extending it. The round trip
is written from *text* rather than from model values, so it also proves the
renderer against what the parser accepts. And `wifi_profile::render` in
`netcfgd-host` renders a network block from its own `Profile` type, which is
now a second spelling of one this can produce from a `WifiNetwork` -- they do
not collide and neither is wrong, but they should become one. **That is more
true since EAP landed here, not less**: the two now say the same eight keys
in two places, and `netcfgd-host` already depends on `netcfgd-compile`, so
the direction of the merge is not in question. What is in question is the
input type, and it is a real design choice rather than a tidy-up -- the host
renderer writes a *new* file from what a client asked for, this one writes a
*snapshot* of what compiled, and the header comment and the one-line-versus-
block heuristic belong to the first and not the second.

### The one profile that can be shipped

**`offline` is shipped; everything else is per machine.** It is installed to
`$(DATADIR)/netcfgd/profile/offline`, so `ncfg profile list` shows it as
`(shipped)` and an operator's own copy at `/etc/netcfgd/profile/offline`
layers over it -- the factory-and-runtime rule, one directory down.

It is the only profile a package *can* ship, and the reason is worth stating
because it shaped the feature. Every other useful profile names this machine's
interfaces, and a package cannot know them. So "no networking" needed one
host-wide key rather than a list of interfaces:

```
global {
	networking = "off"
}
```

**Applied by the compiler, not the planner.** `networking = "off"` disables
every interface in the document as it is built, so `ncfg show` and `ncfg plan`
say what netcfgd actually wants. A planner rule would leave the document
describing a configuration something downstream quietly ignores, which is the
shape of every "netcfgd says it is configured and the machine is not" report.
The planner already had the rest: a disabled interface has its addresses
withdrawn and its link brought down.

**It is not `managed = false`**, and the difference matters at exactly the
moment somebody reaches for it. Unmanaged means netcfgd does not touch the
interface, so whatever address it had stays and the machine keeps talking.
`networking = "off"` means the links go down and the addresses go with them,
which is what choosing an offline profile is asking for.

**Nor is it "no profile chosen".** That is the default and means the machine
runs its own configuration; choosing `offline` is a statement. The two were
easy to conflate when the feature was described, and they are the two ends of
the range.

### The tray lists them, and it is the one admin-tier thing it does

**The tray's right-click menu carries a `Profile` submenu**: every profile the
machine has, the chosen one ticked, `None chosen` first, and the shipped ones
labelled `(shipped)` so an operator can tell a packaged profile from their own
before selecting it.

That is a deliberate exception to a rule the tray's own header states -- it
does nothing needing the `admin` tier, because a menu is the wrong place to
change a machine without showing the plan first. A profile is the right thing
to except: its entire value is being one click away, an operator moving
between office, home and offline does it several times a day, and a switch
that costs a window and a plan review each time is one they will stop making.

**It is not silent.** Switching asks first, naming the profile and saying that
the network is about to be reconfigured, because the daemon reconciles a
changed configuration on its own -- writing the selection *is* the change, and
there is no later step at which anybody would get to look. That confirmation
is the menu's stand-in for the plan.

**Two new socket verbs, and the reason they are verbs.** `profile_list`
answers what the machine has and what is chosen; `profile_set` chooses one or
stops using one. Both are asked of netcfgd rather than read off the client's
own disk, for the reason `probe_list` already gives -- a gui listing its own
`/etc/netcfgd/profile` would be showing the operator's laptop while
configuring a remote machine, and would then offer to switch that machine to a
profile it does not have.

`profile_set` in particular is a verb rather than a `config_put` of a known
filename. netcfgd owns the drop-in the selection lives in, and a client that
spelled that name would be a second copy of it, going stale the day the name
changes in a client nobody rebuilt. It also puts the check where the
directories are: a name with no profile directory is refused by the machine
that would have to read it. `ncfg profile set` takes the same verb, so the two
clients share one path rather than each writing the file their own way.

**Covered by `tests/live/profile.sh`**, against a real daemon over a real
socket -- twelve checks: both layers listed and attributed, a switch that
shows up in the compiled document rather than only in the file, a name with no
directory refused with what there is, the shipped `offline` profile turning
networking off and downing the link, and unsetting going back to none chosen
rather than to a profile called "none". It found the first thing it was
pointed at: switching is a configuration write, so the daemon refuses it to
anything but root, which is correct and which no unit test had exercised.

### What running it turned up

A profile directory is read **after** the base, so a profile that changes an
interface the base already describes writes `override interface eth0 { ... }`
-- a plain `interface eth0` is `already defined` and the profile does not load
at all. That is the language working as designed, and the diagnostic names
both files and suggests the word. It is worth knowing because it is the
opposite of the rule for `global`, and because it is the first thing an
operator writing a profile will hit.

## Settled: the permission system's overhaul

**Done 2026-11-21, released by the holder ("go ahead with the permission
overhaul") with the shape below already given:
[0327](doc/decision/0327-three-tiers-view-laptop-root.md).** `observe`,
`wifi` and `admin` became `view`, `laptop` and `root` in the config, on the
wire (`hello`'s `tiers`, the document's `globals.control` and
`globals.remote`), in `ncfg control` and in every client; the tiers nest; the
old words are still read as the same tiers; `check_content` stays and no
longer claims to make a tier survivable. Each inversion below is answered in
0327's *What this settles*. What follows is the argument as it stood while
the work was deferred, kept because 0327 rests on it.

### What the tiers actually mean

**Config access to a network configuration tool is root on that machine.** Not
approximately: the default route, the resolvers, NAT, forwarding, and which
access point an `@secret:` is offered to are all ordinary configuration, and any
one of them is a man in the middle. A machine whose traffic somebody else
chooses reaches root by an ordinary path -- a poisoned resolver, a poisoned
package source -- so refusing hooks and probes prevents the direct route and
leaves a short indirect one open.

**And remote config access to several hosts is root on all of them**, by the
same argument, at the scale that makes it worth doing.

So the model is three things and not a gradient:

- **view** -- reading, and nothing else.
- **laptop** -- what a person using their own machine must be able to do: join
  and leave networks, add one, take the radio on and off. **Wide and dangerous,
  and necessary anyway.** What bounds it is not a tier label but the *shape* of
  what it can send: typed requests carrying no configuration text, which is
  [0117](doc/decision/0117-adding-a-network-is-a-typed-request-not-a-written-file.md)'s
  principle used as the boundary rather than as a mitigation.
- **root** -- everything else, called root, with no pretence that it is less.

**The current design says otherwise and that is the thing to change.**
`authorize.rs` argues that `admin` is survivable because `check_content` refuses
privileged productions from a non-root caller. It does refuse them, and the
machine is still lost by the indirect route, so the tier is claiming a property
it does not have.

**On this machine right now, `admin = group:netcfgd`.** Under this model that
line hands root to that group, and it should be read that way rather than as a
middle setting.

### What it settles that was open

**Showing a stored credential stops being a question for anything at the root
tier**, because a caller who can already choose the machine's resolvers and
repoint an SSID gains nothing from being shown a passphrase. It stays a
question for the laptop tier, which is the one that is meant to be less.

**Settled by the holder, 2026-11-21: shown to `root`, hidden from everyone
else** ([0328](doc/decision/0328-a-stored-credential-is-shown-to-root-on-its-own-machine.md),
amending [0075](doc/decision/0075-a-secret-is-stored-by-a-command-that-never-shows-it.md)'s
"there is no `get`"). `secret_get NAME` is the `root` tier, refused from off the
machine by kind whatever `remote` opens (0029), and read through the same
resolver as `@secret:NAME`. `ncfg secret get NAME` prints the value alone.

### Inversions already met, as evidence for the pass

What follows is what this session met head-on rather than a survey.

- **`wifi_add` writes a `network` block and a credential at the `wifi` tier**,
  while `config_put` -- which can write the same block -- is `admin`, and
  `secret_put` is `admin` too. 0124 argues the case from the *shape* of the
  message, which is sound, and the result is still that the same two files are
  reachable from two tiers depending on which verb was used.
- **Setting `dns { mode }` is `admin`**, and it decides who owns
  `/etc/resolv.conf`. Adding a wireless network with a stored passphrase is
  `wifi`. The second is the more sensitive act and sits lower.
- **`nat = true` is ordinary configuration**, and it makes the machine forward
  other people's packets. A `hook` is privileged and needs root. Both change
  what the machine does to traffic; only one is gated.
- **`observe` defaults to `any` and carries station lists** -- other people's
  hardware addresses and signal strengths. `authorize.rs` names this itself: "a
  proximity sensor for anybody granted `observe`". It is reading, so it is in
  the reading tier, and what it reads is not the same kind of thing as an
  interface's mtu.
- **`admin` is not root and that is load-bearing**, so `check_content` refuses
  privileged productions from a non-root caller. But an `admin` caller can
  repoint an existing `@secret:` at an SSID they control and have the machine
  offer the handshake to their access point. Reading a credential is refused;
  mounting an offline attack on one is not.

Settled and not part of this: `Origin` is which socket a connection arrived on
([0128](doc/decision/0128-origin-is-which-socket-you-arrived-on.md)), so a
remote caller cannot present as local root -- there is no field to forge. That
boundary is sound and a reveal gated on local root would rest on it safely.

**Reading them needed a request too, and the first version got that half
wrong.** The listing was a local directory scan and the editor opened a local
file, so a gui connected to a *remote* netcfgd would have shown the operator's
own laptop while configuring a different machine -- and then saved an edit of
one machine's script onto another. `Origin::Remote` is real: clients arrive
from off the machine through an agent, so this was reachable rather than
theoretical. It is the same shape as reading an ifindex across a namespace
boundary, which this session had already found once.

**The invariant, stated by the holder and worth keeping here:** a client only
ever talks to netcfgd and writes its *own* files -- the config for reaching a
remote netcfgd, and exports the operator asked for. Any file that is netcfgd's
is written by netcfgd, and read from netcfgd.

`probe_list` carries it, at the `observe` tier because the scripts are 0755 on
disk and anybody on the machine can already read them. The daemon resolves the
shadowing, so each name appears once and is the one netcfgd would run, and the
text comes with the listing: they are a few hundred bytes each, and a second
round trip would buy nothing while allowing a list and a body to disagree.
`editable` says whether netcfgd would overwrite the file, so the dialog can
offer the right verb rather than promising something the next upgrade undoes.

**It needed a request, not a file write.**
[0127](doc/decision/0127-netcfgd-is-the-only-writer-and-the-socket-carries-the-rest.md)
is that a client cannot write system files, so a gui writing
`/etc/netcfgd/probe` itself would have been the fifth program with root's
permissions on what the daemon treats as its own. `probe_put` carries it, and
**it needs root rather than the `admin` tier**: a probe is strictly more than
the privileged *productions* `check_content` already refuses, since those name
a program and this one is the program. The dialog says so before the operator
types rather than after.

Reading is done from disk, which anyone may do: the scripts are 0755 so that
somebody debugging a link judged down can run one by hand, and a probe nobody
can run is one nobody can fix. Editing a shipped example writes the operator's
copy into `/etc` and leaves the original alone.

**A new script starts from a template rather than a blank page**, carrying the
two things that are not guessable -- `$1` is the interface and must be used,
because netcfgd runs the command as given and binds nothing; and the exit
status is the whole answer. Its addresses are documentation ranges and do not
work, deliberately: netcfgd ships no opinion about who a machine should talk
to, and an example carrying a real address gets copied.

**A probe now says why it failed.** Standard error went to `/dev/null`, so the
exit status said the link was down and the one thing the program had to say
about it was discarded. It is kept, tail-trimmed, and reported as
`probe_detail`.

**And a program that cannot be started is set aside rather than left
withholding routes.** Only failures to *start* count: a program that runs and
exits non-zero is the feature working, and a timeout is a failing link rather
than a broken script -- that is precisely the black hole 0119 is about. After
five failed starts the verdict is cleared to `None` and the reason recorded,
because withholding an interface's routes for ever over a typo in `command` is
how a probe takes a machine off the network and keeps it there. Loudly, which
is what the original "a typo quietly meaning always up" concern was really
about.

**`findChild` finds a widget nothing laid out, and a test built on it passed a
dialog that showed nothing.** An edit removing a dead field took the link
detection row's `addRow` with it, and the combo box sat orphaned through a
green run. `live_interface_dialog` asserts every field is in the form now, and
that check was verified against its own failure: removing the line produces
`FAIL link detection`.

**A probe that writes configuration writes it for every probe that runs
after.** `gui_wifi.sh` drives all of them against one daemon and one config
directory in glob order. The first version of `live_interface_dialog`
configured `radio0` with a probe pinging an address nothing answers, and
`live_wifi` then failed three checks about activating that radio, several
probes later, with nothing connecting the two. It uses a name of its own now
and removes its drop-in; nothing was lost, because every assertion is about the
text written and whether netcfgd compiled it, and an interface the machine does
not have compiles to a warning rather than a failure.

**Wireless networks are viewable, changeable and writable by hand**, from a
dialog that follows the same rule. `add_network_dialog` builds from a scan row
and fixes its security type at construction, so it cannot open a network the
document already holds and cannot add one that is not in range; both are things
an operator asks for. `network_dialog` does both, from one form, because "view
what this is set to" and "set one up" differ only in their starting values.

Every field whose values are a closed set is a list -- security, generation,
EAP method, addressing -- and free text is allowed only where the value
genuinely is free: an identity, a certificate path, an SSID in hex. Each of
those is refused if it carries a quote, a backslash or a newline, so a key the
dialog did not choose cannot be introduced through a value.

**The credential is never shown and never re-entered.** netcfgd keeps the
passphrase in the secret store and the block holds `@secret:<id>`, so rewriting
the block leaves it alone and blank means keep. `live_network_dialog` asserts
both halves of that: the reference survives an edit, and the passphrase never
appears in the configuration file. The first would be a silent failure -- a
rewrite that dropped the reference takes the network off the air at the next
apply with nothing on screen to say so.

The name is read-only once there is something to edit, being the block's name
and the drop-in's filename: changing it would write a second network and leave
the first. Defaults are not restated -- `autoconnect = true` is written only
when it is false -- because a block that spells out every default is one nobody
can read for what is unusual.

**The modes are a fixed list and not a text box, and that is the privilege
decision rather than a convenience.** A box wired to `ConfigPut` would be
[0117](doc/decision/0117-adding-a-network-is-a-typed-request-not-a-written-file.md)'s remote
code execution with a nicer font. The tab composes the block from a key it
chose, so nothing an operator typed reaches the daemon, and `live_dns` asserts
the written file carries no `hook` and no `run_as`. It asserts the *daemon's*
answer as well as the file: read back through the compiled document, so a
drop-in netcfgd wrote and could not compile fails rather than passes.

And the tray drew green on *association alone*. See
[0146](doc/decision/0146-connected-means-routed-not-associated.md): three
states, and "connected" means a default route in the main table rather than a
supplicant that has joined something. On the machine that reported this the old
icon was green throughout, while every address and route on the radio was
`[Foreign]` and DNS came from a file a stopped NetworkManager had written.

**Two of the live tests were reading the developer's machine, and both were
this session's own doing.** 0145 made a NetworkManager claim require a live
process as well as a state file. `displace.sh` and `gui_wifi.sh` fake a claim
by writing the file and read liveness from the real `/proc`, so their result
turned on whether *this* machine was running NetworkManager: they passed the
day 0145 landed, and failed the first time netcfgd was left holding the radio.
Same machine, two days, opposite answers. `NCFG_PROC` existed for exactly this
and was not applied to them. Both now supply the process half from their own
fixture, holding it constant so the device file is still what makes the banner
come and go -- a fixture that made both appear together would have propped the
test up rather than fixed it.

Measured before fixing: nine live scripts write NetworkManager device files and
only `displace.sh` writes `managed=true`. The other eight assert *no*
contention and are unaffected.

**`slaac.sh` was intermittent, and the fix was not a blanket timeout.** It
passed 6 of 6 standalone on an idle machine and failed 2 of about 5 under `make
live`, always at the router-advertisement wait and never with the router's
link-local still tentative -- so the advertisement was late rather than absent.
The bound was 15 seconds against a 5-second advertisement interval, three
advertisements' slack against a suite running dozens of namespaces. `wait_for`
takes a bound now and only that wait gets more; the duplicate-address-detection
waits are bounded by the kernel rather than by scheduling and keep the old
figure. Raising all of them would have hidden the next real failure.

**Four tests this session reported success while testing less than they
appeared to**, which is worth stating as one fact rather than four: `hwsim.sh`
had never been run, eleven wifi tests drive a fake supplicant that never
declines, `gui_wifi.sh` runs only when the GUI is built, and `displace.sh` was
asking the host about itself. A test that cannot run, or that fails
intermittently, is a test that cannot disagree with you.

**Choosing between saved networks works, and asking that question found two
faults nothing else had.** `hwsim.sh` stands up a second access point on a
third simulated radio, declares both networks with `priority = 1` and
`priority = 100`, and checks netcfgd moves the station to the preferred one and
still knows the one it left. The preferred network is deliberately the one the
station is *not* already on: a document that was ignored entirely would leave it
where it was, so "stayed put" reads as failure rather than as a pass it could
fall into.

Two findings came out of it, neither visible from reading the code, and both
open:

- **Networks reach the supplicant only when the supplicant is started.**
  `populate_supplicant` has exactly one caller, in the `backend.start` handler.
  A `network` block added to the document afterwards is never pushed, and
  `ncfg apply` reports "nothing to do" -- correctly, because the planner has no
  operation for it. Measured: the second network was absent from
  `list_networks` entirely. **This contradicts
  [0015](doc/decision/0015-the-supplicant-holds-no-state.md)**, which says
  networks arrive "at apply time ... and are removed by `REMOVE_NETWORK` when
  the document stops asking for them" -- a reconcile that does not exist.
  Flagged rather than resolved: whether `ncfg apply` grows a `wifi.networks`
  operation is the holder's decision.
- **A supplicant that exits cleanly leaves the radio unconfigurable.** It
  removes its own pid file; `read_backend_liveness` reads a missing pid file as
  "cannot tell" and leaves `running` true; the dead socket then makes it
  `running and silent`; and the restart is refused. Only
  `ncfg apply --restart-wedged` recovers it. Reachable by any clean exit -- a
  `wpa_cli terminate`, a SIGTERM, a crash that runs its handler.

  **The obvious fix is the one that comment exists to prevent.** Reading an
  absent pid file as "not running" would start a second dhcpcd beside the first
  on every machine where netcfgd holds no file for one. A fix has to be
  per-backend: `pid_by_marker` answers for a supplicant and
  [0143](doc/decision/0143-the-one-backend-that-cannot-be-read-from-its-process.md)
  says it cannot for dhcpcd, which destroys its argv. That spans 0080, 0140 and
  0143 together, so it is a design decision rather than a patch.

Neither would have appeared in `make live`: all eleven of its wifi tests drive a
fake supplicant, which never exits and never declines.

**This is a lab, not the operator's hardware.** The fault reported there is a
different one and remains open: netcfgd runs in the host namespace, the guard's
check passes, and NetworkManager genuinely does hold the radio.

**A test written today could have killed processes on the host, and did try
to.** `dhcpcd_orphan.sh` finds dhcpcd by its *executable*, because dhcpcd
destroys its own argv and leaves nothing unique to match on -- every other
scanning test here filters on a path under its own `mktemp` directory, which
nothing outside can carry. Without a pid namespace, `/proc` shows the whole
machine, so its cleanup trap signalled every dhcpcd on the box, including the
one holding the operator's default route. Under `unshare -r` those kills failed
with EPERM against real root; that is luck, not design, and as root they would
have landed.

It unshares `--pid --fork` and remounts `/proc` now. Measured: the host had
four dhcpcd processes and the namespace sees zero. **The backend with no marker
is the one whose test has no safe filter** -- not a coincidence, and the reason
the isolation has to carry the weight instead. This is `running-code.md`'s
failure exactly: a script whose job is to break things reaching outside its
sandbox, written by the session that had just finished citing that document.

**And netcfgd gives back a radio it took before the other manager declared
itself.** The guard refuses an interface another manager claims, but it learns
that from files `NetworkManager` writes *once it has decided* it owns a device
-- and netcfgd starts `Before=network-pre.target`, so it can reach the guard
first. The radio looks free, netcfgd takes it, NM declares a moment later, and
two supplicants on one radio drop the association.

**Nothing was looking again.** Once netcfgd holds a backend the plan says
"nothing to do" for that interface, and `reconcile_drift` returns early on an
empty plan -- so the check had to go on the tick itself rather than inside the
reconcile. `converge` was the wrong place too: it runs only at startup.

**netcfgd stops only its own process**, which is what keeps this inside
`contention`'s rule that netcfgd reports rather than acts. Nothing here touches
another daemon; what is given back is a radio netcfgd took in a window where it
could not have known better, and holding it is the thing making the machine
unusable.

**The fake supplicant had never handled `TERMINATE`**, which is how netcfgd
stops one (0014: a daemon is stopped through its own interface). So no test in
the suite could verify that stopping a supplicant works at all -- found because
this one asserted a released radio's supplicant was gone and it was still
there. It answers `OK` and then exits, in that order, because a client that
gets no reply cannot tell "stopped" from "wedged" and that is exactly the
distinction 0141 turns on.

**The reported fault, found at last, and it was the guard asking the wrong
question.** 0125 says netcfgd will not take a radio from a manager that is
still running, and `start_supplicant` implemented that by looking for a control
socket at `<ctrl>/<iface>`. **NetworkManager drives wpa_supplicant over D-Bus,
so on a machine where NM owns the radio no per-interface socket file exists at
all.** The directory is empty, the guard concludes the radio is free, and
netcfgd starts a second supplicant on an interface NM is actively using.

**Measured from the daemon's own journal**: `Successfully initialized
wpa_supplicant`, then one second later `wlp0s20f3: carrier lost`, then dhcpcd
deleting the address and the default route, and the machine off the network.
netcfgd had **already printed** that NetworkManager manages the interface --
the finding was there and nothing acted on it. The socket the old guard
sometimes did find was netcfgd's own, left by an earlier run, which is why this
looked guarded while it was not.

**So the guard asks who *claims* the interface**, which netcfgd can answer from
NM's own state files under `/run/NetworkManager/devices/<ifindex>` -- the same
detection that was already producing the warning. `contention` moved from
`netcfgd-host` down to `netcfgd-apply` to make that possible, since the
dependency arrow runs the other way, and is re-exported so no caller changed.

**It also made every supplicant test depend on the host's NetworkManager.**
`dot1x.sh` uses `lo`, and a developer machine has NM state for index 1, so the
guard fired for real reasons in a test that meant nothing by it. Eight scripts
now isolate `NCFG_RUN_ROOT` the way they already isolate the config and run
directories; `displace.sh` points it at a tree it populates deliberately, and
that is where the new case is asserted -- a manager that claims the radio and
leaves **no socket at all**.

**Three of this session's changes composed into a trap, measured on the real
machine, and both halves are fixed.** netcfgd started, adopted a supplicant
that `KillMode=process` had left alive, could not reach it, displaced
NetworkManager's working one in doing so, and then declined to restart it
because 0141 makes that a person's decision. The radio was captured by a dead
process and NetworkManager was locked out of it too -- `ping` went from ok to
FAIL and stayed there. Each change is defensible; together they let a corpse
hold a radio permanently.

**Adoption now requires reachability.** A process carrying netcfgd's marker
that cannot be talked to is not an adoption candidate. Declining costs
nothing by comparison: netcfgd refuses the radio, says why, and whoever can
still drive it keeps it. Only the supplicant is probed, because it is the one
kind with a cheap non-destructive question and a known failure -- inventing a
liveness probe per backend on no evidence would be a check nobody should
trust.

**The test for it needed two things removed, not one.** Deleting the pid file
alone leaves `owned.json` saying the backend is running, so the plan is empty
and the adoption code is never reached -- the first control passed with the
guard removed, which is a control that could not fail.

**And the sandbox was stopping dhcpcd doing its job**, which netcfgd's own
journal said three times and nobody had read: `ps_dropprivs: chroot: ...
Operation not permitted`, `failed to drop privileges`, `script_runreason:
Permission denied`. dhcpcd is built with PRIVSEP and has no flag to disable
it, so the bounding set has to allow `CAP_SYS_CHROOT`, `CAP_SETUID` and
`CAP_SETGID` -- **for the daemons netcfgd spawns, not for netcfgd**, which is
already root and chroots nothing. Capping a child below what it needs is how a
sandbox stops a daemon doing the one thing it was started for: without the
hook, no lease is installed and the interface waits for carrier forever.

**The unit sets `KillMode=process` now, and the sequence was the decision.** It
said `control-group` first -- the behaviour the machine already had, made
explicit rather than inherited -- and stayed there while netcfgd could not
re-adopt every backend, because **holding what cannot be re-adopted is worse
than not holding it**: a held dhcpcd renews against whatever manager comes
next, measured at one lease a minute for two hours and thirteen addresses.

**Every backend answers now**, which is what unblocked the flip. The
supplicant, udhcpc, openvpn, radvd and hostapd are found by a path netcfgd
composed sitting in their own `argv`; dhcpcd is asked over its control socket
(0143). The last three came free: `backend_pid_file` already returned a pid
file **and the marker that proves the process is netcfgd's**, so one branch in
`start_backend` covers them rather than three patches.

**The weak markers are excluded by shape, not by a list of names.** The two
DHCP clients get `iface` as their marker -- `backend_pid_file`'s own words are
"the weakest marker netcfgd uses" -- and `eth0` is a short string an unrelated
command line could contain, so scanning `/proc` for it would reach an
operator's process. Only an absolute path qualifies, which means a backend
added later is refused by default rather than included by oversight. A unit
test asserts the shapes both ways, and turning a weak marker into a path fails
it.

**What the flip buys: `systemctl stop netcfgd`, and therefore every package
upgrade, stops taking the network down.** That is the whole of 0134, and it was
false for as long as the line was absent.

**`tests/live/killmode.sh` checks the declaration, not the behaviour, and says
so.** The suite runs unprivileged and a root-only test would skip everywhere,
which reads as coverage while being none. Checking the declaration is still
worth it because the defect *was* an absent setting. Both controls bite:
removing the line fails two checks, and a unit that disagrees with the record
fails a third -- the latter only after the record gained one declarative `Set:`
line, because the record necessarily discusses the value it does not set and a
prose grep passed whichever value the unit carried.

**The reboot case was an assumption about a filesystem, and is now a check**
([0138](doc/decision/0138-a-record-outliving-its-boot-is-wrong-not-stale.md)).
0135, 0136 and 0137 each closed by saying a reboot clears `/run` and the kernel
state together. That is true because `/run` is conventionally a tmpfs -- a
convention, not a property netcfgd verifies, and `NCFG_RUN_DIR` can point the
whole thing at a persistent directory by an ordinary mistake.

**What a surviving record costs is not staleness.** A claim about an object
that is gone is harmless; the danger is that parts of it *match something new*.
The record says netcfgd owns `10.0.0.5/24` on `eth0`, the machine reboots, an
initramfs or an operator puts that address there, and netcfgd believes it
installed an address it did not. That is the hazard 0135 cited when rejecting
`StateDirectory`, and a `/run` that merely happens to persist is
indistinguishable from one that was meant to.

**For addresses, routes, links and `tc` this is already moot** -- all four carry
kernel marks now and none consults the record first. **The sysctls are why the
decision exists**: no mark, no way to get one, so a surviving record is the one
thing that could make netcfgd revert a `forwarding` that `sysctl.d` set at boot.

So `owned.json` records `/proc/sys/kernel/random/boot_id`, stamped by
`write_owned` rather than by its callers -- a record that forgot which boot it
belongs to is one that fails open. Both unknowns mean *do not judge*: an empty
field is a file from a netcfgd predating this, and an unreadable `boot_id` is a
kernel that offers none, and discarding on either would lose ownership for a
reason unrelated to a reboot. Discarding is holding, per 0134.

**Tested by forging the boot id**, which is not a shortcut around the mechanism
but the mechanism itself. Both halves asserted, since a netcfgd that discarded
every record would pass the first two checks. One precondition had to be
established rather than assumed, and it is the kind that makes a test lie:
netcfgd records having set a sysctl only when setting it was an *action*, so a
test that asks for `forwarding = true` where forwarding is already on writes no
record and every check after it measures nothing.

**And the last two rows are closed: a `tc` handle is a field netcfgd was not
using** ([0137](doc/decision/0137-a-handle-is-a-field-netcfgd-was-not-using.md)).
The root qdisc takes handle `6e:` and the ingress redirect's `matchall` filter
takes handle `110`, both read back and merged with the record. That is the third
and fourth use of 110 after the protocol tag and the `netcfgd:` alternative
name -- one number, four shapes. The handle and **not** the filter's priority:
priority 1 is load-bearing, because a redirect that runs after another filter
has stolen the packet does nothing, and overloading it would trade a correctness
property for a bookkeeping one.

**Merged rather than replacing, unlike addresses.** An unmarked address is
legible -- somebody else's tag or none, both meaning "not ours" -- and an
unmarked qdisc is ambiguous, since it may be one an older netcfgd installed
before it stamped handles. Dropping the record would make every one of those
foreign on the day this ships.

**What it cost, and it was found by six unrelated checks failing.** Naming a
handle turns `NLM_F_REPLACE` into a *change* of the qdisc already wearing it,
and a qdisc cannot change kind -- replacing `fq_codel 6e:` with `cake` at the
same handle returns `EINVAL`, and `tc` fails identically with "Invalid qdisc
name", so it is the kernel's rule rather than a netcfgd bug. A rate change on
the same scheduler works fine; only a change of *scheduler* fails, which is a
config edit somebody made. `set_root` catches `EINVAL`, removes the root and
retries, which reopens the window `NLM_F_REPLACE` was chosen to close -- one
round trip of unshaped traffic, and only on a scheduler change. **That trade is
the decision**: a qdisc stops being a one-way door and pays with a brief window
on an operator-initiated change. Worth arguing with if a shaped uplink carrying
voice makes it the wrong way round.

**The residue turned out to be one row, not four, and it is bounded on both
sides.** 0135's table listed sysctls, DNS scopes, qdisc and ingress as
ownership that could not be re-derived; measuring each corrected two of them.

**DNS is not residue.** `Op::DnsApply` is the only DNS operation in the tree
and there is no teardown path at all, so `observed.dns` is an idempotence check
rather than an ownership one -- losing it costs one identical rewrite of a file
netcfgd was going to keep writing anyway. It had been grouped with the sysctls
because it sits beside them in `OwnedState`, which is a fact about a struct and
not about behaviour.

**`RuntimeDirectoryPreserve=restart` was not a systemd-only patch.** Neither
the OpenRC script nor the procd one removes `/run/netcfgd` -- OpenRC creates it
with `checkpath` in `start_pre`, procd with `mkdir -p`, and neither has a stop
hook touching it. systemd was the only init deleting the record, so fixing
systemd closed the restart exposure everywhere.

**What genuinely cannot be re-derived is the sysctls, with qdisc and ingress
alongside**, because a value has no field to stamp and no property list to
mark. Both cases answer, though: a restart keeps the record on all three inits,
and a reboot clears both sides together -- sysctls return to kernel defaults and
a qdisc goes with its link, so a netcfgd that has forgotten it set forwarding is
running where forwarding is no longer set. The same symmetry that makes a reboot
safe for addresses.

**Measured, because the planner's own comment calls it a one-way door.**
Dropping `forwarding = true` with the record intact plans one step and turns it
off; with the record deleted it plans nothing and forwarding stays on for ever.
`tests/live/sysctl.sh` asserts the working half **and the limit**, so that a
future change making netcfgd revert an unrecorded sysctl fails a test and gets
read against 0134 before it ships. Both halves verified by breaking them.

**And a link carries its own mark now, which was the last piece of ownership
living only in `/run`** ([0136](doc/decision/0136-a-link-carries-its-own-mark.md)).
A link has no protocol field for 0002's tag to stamp, so every link netcfgd
creates gets an alternative name instead -- `netcfgd:<name>`, written with
`RTM_NEWLINKPROP` and read back from the ordinary link dump. Matched by prefix
rather than whole string, because the suffix records what the link was called
when netcfgd made it and a rename must not read as a change of owner. Marking
is best-effort and its failure is printed rather than propagated: an unmarked
link falls back to the record, which is where every link was before.

**Two things that cost an afternoon each and are worth not re-learning.**
`dev_valid_name` was expected to reject a colon in an alternative name and does
not -- `netcfgd:nc0` is accepted by a 6.12 kernel and resolves without shadowing
the real name. And `RTM_NEWLINKPROP` parses its nest **strictly**: a container
attribute without `NLA_F_NESTED` is refused with a bare `EINVAL` that says
nothing about nesting. `IFLA_LINKINFO` on `RTM_NEWLINK` goes through the
lenient path, which is why netcfgd had sent unflagged nests since it was
written and had never met this. The constant already existed in `netcfgd-sys`,
private to the ethtool module under a comment saying that family's parsers
require it -- the same discovery made once before, where the second discoverer
could not see it. It is in `wire` now with both callers using it.

**Which parts of the network are netcfgd's own survives a restart, because the
kernel holds the answer** ([0135](doc/decision/0135-the-kernel-holds-the-ownership-record.md)).
`RuntimeDirectory=netcfgd` with the default `RuntimeDirectoryPreserve=no` means
systemd deletes `/run/netcfgd` on every stop, so the restarted daemon had the
network and not the note. Measured: with the record kept, a stale address and
route are removed; with it deleted, both are held.

**The diagnosis was one field over from where it looked.** Ownership already
survived -- `address_ownership` is tag-primary exactly as 0002 intended, and
routes read `rtm_protocol` on every supported kernel. What did not survive is
`origin`, which came only from the record, and every teardown path gates on
`origin == Static` *before* it gates on ownership. The restarted daemon could
tell the address was its own and not that it was allowed to remove it.

**The tag now implies the origin, with the record still winning where it
exists.** That is sound because the tag has exactly one producer per object
kind -- `Op::AddrAdd` is the only caller of `add_address`, `Op::RouteAdd` the
only caller of `add_route`, and both record `Origin::Static`. Being a property
of the tree rather than of the function relying on it, it is asserted by
`tool/tag_producer_gate.py`, which fails both on a second producer and on a
producer that stops recording the origin. `tests/live/adopt.sh` runs the cycle
with the record deleted, and keeps a foreign address alongside throughout --
without that, a netcfgd that removed everything would pass every other check.

**The reboot case answered itself and was the easiest, not the hardest.** After
a reboot `/run` is empty and so is the kernel state: both sides clear together,
and the machine is a cold start with nothing to adopt. The dangerous case was
only ever the restart, where the kernel state survives and the record does not.
`RuntimeDirectoryPreserve=restart` is in the unit as well, for the residue the
kernel has nowhere to stamp -- sysctls, created links, DNS scopes -- which
fails toward holding and is a leak rather than a fault.

**The default for an unannounced stop is settled:
it holds** ([0134](doc/decision/0134-an-unannounced-stop-holds.md)). netcfgd
leaves the network as it is and the next copy adopts it; releasing happens only
when something says so. The argument is asymmetry, not preference -- holding
when release was wanted leaves a configured machine nobody manages, which is
visible and recoverable, while releasing when hold was wanted takes down the
connection the operator would have used to put it back. A crash cannot announce
itself, so the unannounced default *is* the crash behaviour, and a daemon that
tears down on exit converts every one of its own bugs into an outage.

**Not started, and not to be started without a plan.**

### State

**Read this first after a break, and rewrite it rather than appending to it.**

**Then the packages were installed on a real machine, and the first thing that
happened was the client being refused anyway.** The policy was set, the group
joined, and the socket came out `root:root` mode 0660 while the configuration
said `group:netcfgd`. The mode was right and the group was not, which narrows
it to the chgrp: giving a file to a group the process is not a member of needs
**CAP_CHOWN even as root**, and `netcfgd.service` granted only `CAP_NET_ADMIN`
and `CAP_NET_RAW`. Section 2.1's "lie that costs an afternoon" was being
manufactured by the unit, on the configuration `debian/postinst` recommends.

Three things about it are worth keeping:

- **Only systemd was affected.** OpenRC and procd restrict no capabilities and
  running from a shell as root has them all, which is every way netcfgd had
  ever been exercised. No test ran it as the packaged service, so nothing saw
  it. `make packaging` checks it now, keyed on `chown_group` being present in
  the daemon rather than on a rule somebody remembers.
- **The daemon was right and said so**, and the message was invisible to the
  person who needed it: under systemd it goes to the journal, which an
  ordinary user cannot read without `adm` or `systemd-journal`. The one
  sentence explaining the failure was unreadable by exactly the audience
  hitting it. Not acted on -- the capability is the fix -- but it is the
  shape of a real gap for the non-technical audience, who will never run
  `journalctl`.
- **A second bug made the first harder to read.** `named_groups` did not
  deduplicate, so the recommended policy -- one group named for two tiers --
  reported "the control policy names 2 groups (netcfgd, netcfgd) ... Members
  of the others will not be able to connect", warning about others that do not
  exist. A diagnostic that fires on the configuration the package recommends
  is one people learn to scroll past.

**0127's collapse is done for the CLI and not for the shim.** `ncfg wifi add`
and `ncfg secret set` ask the daemon when one is listening and write the file
only when none is -- inverted from what they did, where the local write was
the rule and the socket the exception, which had it backwards: the ordinary
case on a running machine is a client with no permission to write system
files, because that is what a client is. What the local write is still for is
the machine being configured before netcfgd runs on it, by somebody at a
console with no network.

**`ncfg control set` keeps its direct write, and that is a consequence of 0127
rather than an exception to it**
([0129](doc/decision/0129-the-administrator-mode-survives-on-a-better-footing.md)).
The classification made the control policy root-only, so asking the daemon
reaches the same refusal by a longer route -- and a version requiring the
daemon could not run before the daemon does, which is the bootstrap deadlock
this session opened by fixing. 0118's two ways to be allowed and 0120's red
frame therefore survive, on a better footing than they had: they rested on a
filesystem fact, and they now rest on a property of the configuration
language.

**An operator asked whether they were being spoofed, and the display was the
reason.** Two `OpenPC.se` rows in the scan pane: one access point, 2.4 GHz and
5 GHz, addresses differing by one in the fourth octet -- and the pane drew them
as two lines identical but for a few dBm, which is also exactly what an evil
twin looks like. The question was the right one to ask of that display and the
wrong one for it to have prompted.

The pane groups by **name and security** now, one heading per network with the
radios under it, each carrying its band, address and mobility domain. Security
is part of the key rather than only printed in the heading: two entries with
the same name and different security are not one network, and an open clone of
a secured one is the evil twin that can actually take traffic. Collapsing that
pair would hide the single difference worth acting on.

**It groups by nothing cleverer, deliberately.** Adjacent addresses and a
shared manufacturer prefix read as "one access point" and are convention rather
than fact; the mobility domain is unauthenticated bytes in a beacon. Grouping
on either would be the display asserting something it cannot know, so the
members are shown and the reader draws the conclusion with the evidence in
front of them.

**The grouping found a worse bug than the one it fixed.** `connect` indexed the
scan entries by the selected *line*, and once headings and detail rows existed
the nth line stopped being the nth entry -- so selecting a heading below the
first group would have joined a different network. There is one grouping now,
which says what each line stands for, and a test walks every line asserting the
entry it names is the one it displays.

**And the earlier claim that grouping would be a security loss was wrong.** It
was put to the holder that a spoofer gains the same either way, which is
correct: with WPA2/WPA3 an impostor cannot complete the handshake without the
key, so the security is in the crypto and not in how a list is drawn. The real
cost of grouping is diagnostic -- detail a person occasionally needs -- and
that is answered by grouping *and* showing the members.

**The mobility domain is read where there is one** (802.11r). It is asked for
only where the scan flags already say the access point does fast transition,
because the id lives in `BSS <bssid>` rather than `SCAN_RESULTS` and costs a
round trip each -- with fifty networks in range, asking all of them would slow
every scan to serve something almost none of them have. It is shown as a claim
beside the address and used for nothing: it says the operator configured these
to roam as one, which is worth knowing when they do not.

**EAP-TLS could never have worked, and the test that would have shown it did
not exist.** Writing one -- rendering a *complete* TLS network rather than
asserting a missing-field error, which was the only EAP-TLS case there was --
produced this:

```
SET_NETWORK 0 private_key "-----BEGIN PRIVATE KEY-----
```

Wrong twice. wpa_supplicant's `private_key` names a **file it opens**, per its
own README (`private_key="/etc/cert/user.prv"`), so key material there is a
filename that does not exist. And a PEM is multi-line, which terminates the
line-based `SET_NETWORK` command in the middle and corrupts everything after
it on the control socket. The password branch already guarded against exactly
that with `passphrase_is_sendable`, and the TLS branch did not -- the wrong way
round, since a password is usually one line and a private key never is.

`ncfg wifi add --eap tls` invited it: the prompt offered "the path
wpa_supplicant should load, **or the key itself**", and only the first can
work. Both are fixed -- the guard is on both branches and the prompt asks for
a path -- so the broken case is a sentence rather than a corrupted
conversation.

**The real answer is built.** All three certificate fields are now a
`CertSource`, which is either a path on this machine or a reference to content
netcfgd holds, and the resolver produces a filesystem path for both -- passing
a path through and writing stored content under `/run/netcfgd/certs` at 0600
first. wpa_supplicant opens all three as files, so a path is the only thing
that ever reaches it.

**The two forms are not equivalent, and the classification draws the line.** A
path is an instruction to open a file as root, so it stays privileged and a
caller who is not root cannot send one. A `@secret:` reference names something
netcfgd already has because a caller gave it, so it grants nothing new and is
ordinary. That is the entry 0127 predicted would stop being a guarded case and
become a non-case, and it is the only conditional row in the table -- the
reason depends on the *value*, not the key.

So an enterprise network is reachable from a desktop client for the first
time: `ncfg secret set corp-key < client.key` and a `network` block naming
`@secret:corp-key`, with nothing on the client's disk that root has to read.

`private_key` gained the path form in the same change, which it never had --
it was a bare `SecretRef`, so an operator with a key already in `/etc/ssl`
could not name it.

**`wifi_add` carries the enterprise half now, so an enterprise network is a
typed request rather than a document.** Certificates as content made the
credentials reachable; the request did not, so a client with them still had to
send `config_put` -- a `network` block written as text -- and that is the
admin tier. The distinction is 0117's: a request carrying configuration text
is remote code execution and a request carrying an SSID, a method and an
identity is not, so the second belongs in the `wifi` tier a distribution can
give every desktop user and the first does not. A member of the `netcfgd`
group can join the corporate network without being able to decide who else
may.

Every certificate in the block is **the name of a stored secret and never a
path**, and there is no field a path could be written in -- which is what
makes it a property of the protocol rather than a rule somebody enforces. The
CLI refuses a path before it prompts, so the operator who types one is told
`ncfg secret set` rather than discovering later that root read a file for
them.

**There is deliberately no `private_key` field, and it is the one a reader
looks for first.** The first cut had one, and it was dead on both ends: for
`tls` the private key *is* the credential, stored under the network's own id,
and the profile writes `private_key = "@secret:<id>"` from that. A second
field naming a different stored secret would be a second answer to one
question. The interesting case is not the caller who fills in one of them, it
is the caller who fills in both and disagrees with themselves, leaving the
daemon to pick -- so the field is gone and a comment in its place says why,
which is cheaper than freezing it into the wire and finding out.

Verified end to end rather than in a fixture: a non-root caller in the
`netcfgd` group ran `ncfg wifi add eduroam --eap peap --identity
you@corp.example --phase2 mschapv2` against a running daemon, and the daemon
wrote the `network` block with `password = "@secret:eduroam"`.

**Fast transition is offered wherever it can be, which it never was before.**
`key_mgmt` is a list of modes netcfgd is *willing* to use rather than one it
demands: the supplicant intersects it with what the access point advertises and
picks from what is left. netcfgd named only the base mode, so 802.11r was
excluded from every network it configured -- and because 802.11r is negotiated
at association, a supplicant that did not offer it cannot change its mind at
the first roam. Every roam between access points in one mobility domain was a
full reauthentication, which on an enterprise network is a fresh EAP
conversation with the authentication server. The `FT-` variant is now named
beside each base mode, and a BSS that does no fast transition is unaffected
because the mode simply is not in the intersection.

**The failure this could have caused is a network that will not join at all,
which is worse than a slow roam**, and the place it would have come from is
management frame protection: fast transition over SAE requires it. It does not
happen here, and the reason is that the arms were already right. `wpa3` sets
`ieee80211w=2` and is the arm that names `FT-SAE` alone; the transitional arm
names `FT-SAE` beside plain `SAE` under `ieee80211w=1`, where an access point
offering SAE at all requires the protection and negotiates the same result.
`FT-PSK` imposes no such requirement.

**"Why not just use a library?" has a measured answer now, and it needed one**
([0133](doc/decision/0133-reuse-was-never-the-question-the-form-of-reuse-was.md)).
0016 marked key management and EAP never ours on the strength of implementation
risk -- KRACK, Dragonblood, the cost of a TLS stack -- and that argument is weak
against reuse, because it is aimed at writing code nobody proposed writing. The
question actually put to the project was why not link what exists.

**Reuse was never the question; the form of reuse was.** netcfgd already reuses
wpa_supplicant -- that is what 0014, 0015 and 0091 are. The choice is a process
behind a control socket versus code linked into the daemon, and two measurements
settle it. `wpasupplicant` 2:2.10-24 ships no shared library, no archive and no
headers, so reuse in library form is not on offer: the real comparison is a
vendored fork of hostap against a distribution package that somebody else
patches.

**And the fork loses on maintenance, not on dependencies -- the record was
corrected on 2026-08-25 to say so.** It first argued that vendoring drags
OpenSSL and libdbus into the core, which `make linkage` would refuse. That
overstates: hostap's crypto backend is pluggable and `CONFIG_TLS=internal`
links no TLS library at all, so what `objdump` shows on the shipped binary is
Debian's build configuration rather than hostap's requirement. Reading a
distribution's choices as a property of the software is the exact mistake 0043
recorded about ModemManager, made here in the other direction. What decides it
instead are two measurements that do not depend on how anyone configures a
build: the minimum vendored set for EAP and key management is **171,885 lines
against netcfgd's 81,957**, more than twice the size of the project absorbing
it; and Debian carries three CVE patches on a release from January 2022, one of
them **CVE-2023-52160, the PEAP client's Phase 2 authentication** -- the exact
code path netcfgd would vendor it for, the one `tests/live/enterprise.sh`
exercises, and one a hostile access point can reach. Vendoring moves that
security watch to this project in perpetuity; running the distribution's build
means a machine that takes updates gets the fix without netcfgd knowing there
was one.

**Digging into hostap without taking it is a different proposal and is
accepted.** Reading it for how it splits the problem -- EAP method
registration, the pluggable `crypto_*` backend -- costs nothing and is worth
more if netcfgd is ever rewritten in C. Reject the dependency, keep its
knowledge (0043).

**What it weakens is worth knowing.** 0016's middle rows -- scan and BSS
selection -- were marked "could be ours" partly on effort, and available
libraries reduce effort. What still blocks that path is behavioural rather than
practical: pinning a BSSID defeats 802.11r fast transition, and no library
changes that.

**A supplicant that dies under an activated radio comes back, and that is
tested too.** `tests/live/revive.sh` is written against the symptom directly:
the GUI said "cannot reach supplicant for wlp0s20f3" with dead buttons while
`ncfg wifi radios` on the same machine answered "netcfgd's". Those two facts
together are the whole report -- netcfgd believes it owns the radio, and there
is no socket to reach -- and every client fails identically, because every
client goes through that socket. The test starts the daemon on a radio it owns,
kills the supplicant, removes the socket, and checks netcfgd starts another one
unprompted: a new pid, the pid file naming the live process, the radio reported
as netcfgd's, and a scan returning.

**The stale pid file is what it actually guards.** netcfgd's handle on its own
supplicant is the pid file it told it to write, and a pid file outlives the
process it names -- so the failure is not "netcfgd does nothing" but "netcfgd
reads a pid file, concludes a supplicant is running, and does nothing", which
from outside is the same thing. The negative control is that bug exactly:
dropping the `pid_of` check in `netcfgd-observe`'s `host.rs`, so a pid file's
existence alone means running, fails the four revival checks and leaves the
three baseline ones passing.

**Taking a radio over when the other manager lets go is tested now, and it
works** -- which narrows a report it had been blamed for.
`tests/live/displace.sh` starts a supplicant netcfgd did not start, checks
netcfgd declines the radio and says who is holding it, then kills that
supplicant and checks netcfgd takes over on its own: its own supplicant
running, matched by the pid file it was told to write, the radio reported as
netcfgd's, and a scan returning through it. No apply is run in the second half
on purpose -- the daemon reconciles by default, so taking a free radio is
something it should do unprompted.

**The half that was missing is the release, not the guard.** `dot1x.sh` covers
netcfgd declining a live foreign supplicant, and that is the half that protects
a working machine. Nothing covered the other side, and a guard that declines
and never stops declining is indistinguishable from a daemon that does not work
-- which is exactly how it was reported: "netcfgd stops working if I don't have
NetworkManager running".

**The first negative control for it was unreachable and passed.** Forcing the
guard to fire always changes nothing once the socket is gone, because the guard
only runs when the socket exists -- so the control exercised a branch the second
half of the test never reaches. A control that makes netcfgd start no supplicant
at all fails five checks, including the one that matters.

**The GUI says when another daemon has the radio, and finding out why it could
not was the interesting part.** netcfgd has known all along -- `contention.rs`
reads the files `NetworkManager` and `systemd-networkd` leave in `/run`, and
the plan warning says "two daemons on one interface will fight ... **so this
will look like the config working intermittently**", which is the reported
symptom word for word. But that warning was rendered *client-side by `ncfg
plan`*: the CLI computed contention itself and printed it beside the daemon's
warnings, so the one client that read `/run` was the one that needed it least,
and no other client could see it at all.

It is in the plan the daemon serves now, one warning per interface so a client
can filter by the one it is showing. The wifi tab carries it as a banner above
the table -- a standing condition, not a status line, which is where the last
thing that happened goes -- and repeats it after a failed scan, which is the
moment it bites: another manager taking the interface out of the supplicant
makes the control socket vanish for that window, and netcfgd's refusal is then
"is `wpa_supplicant` running?", which is true and the wrong question.

**The live test invents a contender rather than needing one.** What
`contention.rs` reads is a file, and writing one is the whole of what a running
NetworkManager contributes to this question -- so the probe writes it, refreshes,
and takes it away again, checking the banner appears, names the daemon, carries
the command that hands the radio over, and goes when the claim does.

**Two things that cost a round each, both worth knowing before writing another
namespaced test.** `/sys/class/net` is not per-namespace unless `/sys` is
remounted, so inside `unshare -rn` it still shows the parent's links and the
dummy created a moment earlier is not there -- the ifindex has to come from
`ip`. And a widget in a window nobody showed reports `isVisible() == false`
whatever it was told, so what a probe must ask is whether the view *hid* it.

**The add dialog is driven against a real daemon too, which closes the last of
the wireless surface.** `add_network_enterprise.cpp` checks the *form* -- which
fields appear, which button is enabled, what a method change does to the
widgets -- and stops where the socket begins. `live_add_dialog.cpp` presses
`Add` and asserts **the file on disk afterwards**, because that is the thing a
network is: `wifi_add` can be well formed and still produce a `network` block
that says something else, which is precisely what the round-trip check exists
to catch and what it got wrong.

Both cases, because they take different routes through the dialog: a
passphrase network must end up with `@secret:` and not the passphrase, and an
enterprise one must end up with `eap = "peap"`, the identity, the inner method
and `password = "@secret:<id>"`. Making the dialog stop sending its `eap` block
fails four of them.

**The `Choose...` button's payload is checked without driving its modal.** A
file chooser is not something a probe can press through, so what is asserted is
what the button does *with* the file: the content crosses as a secret under a
name and the daemon writes it at 0600 -- and a path never crosses, which is the
property that makes it safe for a client to offer at all.

**The driver finds probes rather than listing them**, the way `gui/Makefile`
finds the headless ones, so the next one needs no edit; each gets its own build
directory, because two qmake projects in one directory overwrite each other's
Makefile.

**The 802.1X path has one too, where the worst fault of the milestone was.**
`tests/live/enterprise.sh` stores a certificate over the socket, adds an
enterprise network naming it, joins, and asserts what arrives on the control
socket. The property is the one `private_key` got wrong: wpa_supplicant opens
`ca_cert`, `client_cert` and `private_key` as **files**, so what must reach it
is a path -- and content there was a filename that does not exist plus a
newline through a line-based protocol, corrupting every command after it.

The test asserts the path the supplicant was *actually given*, read back out of
what it was sent, rather than a filename guessed here -- the first version
guessed `certs/corp-ca` and the file is `certs/ca.pem`, so it was checking its
own assumption. And it checks the materialised file is 0600 in a 0700
directory, holds what was stored, and that the certificate's content never
appears on the socket at all. Putting the old behaviour back fails six checks,
including `and the inner method` -- which is the corruption itself, the
newline breaking the commands that followed.

**It found `--ca-cert @secret:NAME` had never worked.** `cert_as_written`
returned `None` for a stored reference, with a comment saying the text "cannot
be compared by value ... it is a match by construction". The caller compares
`wrote.is_some() && wrote != got`, so `Some("@secret:corp-ca") != None` and the
write was refused -- with netcfgd's own message blaming the round trip: "did
not survive being written and read back. This is a bug in netcfgd." It was a
bug in the *check*, which treated "cannot compare" as "did not survive". The
`@secret:` form is exactly what `render` writes, so it is rebuilt and compared
for real now, which is the stronger check as well as the working one.

**And the fixture was logging credentials it exists not to log.**
`fake_supplicant.py` redacted `psk` and `sae_password` under a comment about
never writing a passphrase to a log -- and an enterprise network sends
`password` and `private_key`, neither of which was in the list.

**The GUI has a live test now, which is the client the report was actually
about.** `tests/live/gui_wifi.sh` builds `gui/tests/live/live_wifi.cpp` and
drives the real `ncfg_wifi_view` by clicking its real buttons, against a real
netcfgd on the same fake radio `wifi_journey.sh` uses. The other probes under
`gui/tests/` are widget logic with no daemon: they check that a state produces
a rendering, *given the state*. Whether the state ever arrives -- whether
pressing `scan` fills the table, whether `activate radio` leaves a supplicant
running -- is a join, and every fault this milestone was in a join.

It asserts the sequence an operator performs: with nothing configured, scan
and join are refused and activate is offered; pressing activate leaves the
radio netcfgd's; the table fills; selecting an unconfigured network offers
`add` and not `join`. `isVisible()` is deliberately never asserted -- a widget
in a window nobody showed is not visible, and a probe that checked it would be
checking its own harness.

**It found the thing that would have made every wireless button dead.** The C
client decided "is this a radio" by guessing from the name and kind --
`kind == "wlan"`, or a name beginning `wl` -- while the daemon had been putting
the kernel's answer on the wire since `ObservedLink` gained `wireless`. They
disagree on any interface whose name does not begin `wl`: a renamed adapter, or
a radio a test invented. The GUI's interface list was therefore empty on a
machine netcfgd was managing perfectly well, and with an empty list every
wireless control is disabled and nothing says why. The client reads the
daemon's field now and keeps the guess only as a fallback for a daemon older
than it. Proved by putting the guess back: five checks fail.

**Two harness traps, both worth the comment they now carry.** The probe links
`libncfg_client.a` and `make` did not consider it a dependency, so it ran
against a stale client and reported a fault that was no longer in the tree --
`PRE_TARGETDEPS` fixes that. And `make -C gui test` globs `tests/*.pro` and ran
the live probe with no daemon, which fails at "the view can reach netcfgd" and
says nothing about the view; it lives in `gui/tests/live/` for that reason
alone.

**Every wifi fault this milestone was found by hand, and now there is a test
that would have found them.** `tests/live/wifi_journey.sh` runs the journey a
person takes on a machine with nothing configured -- list the radios, activate
one, scan, add a network, join it -- and asserts **the machine** rather than
the artifacts: is a supplicant running, does a scan return, did the network
reach it. That is the distinction every one of these faults hid behind. A unit
test asserts the file, the request or the plan, and each fault was a correct
file, a correct request and a correct plan that changed nothing.

**The step no test could perform was netcfgd starting a supplicant.** `nm.sh`
fakes a radio and a control socket, but the *test* starts the fake -- so the
one action that had broken was the one nothing exercised. Two seams were
missing and both are now there: `NCFG_WPA_SUPPLICANT`, because
`supplicant_binary()` searched `/usr/sbin` before `PATH` and could not be stood
in front of on any machine that has wpa_supplicant installed; and
`fake_supplicant.py` understanding netcfgd's own command line, so it can *be*
the supplicant netcfgd starts rather than one a test started first.

**Checked by breaking it, four ways.** Removing `wifi add`'s activation fails
four checks; dropping the `interface` block fails activation outright;
restoring the old `report` default with no synchronous apply fails six,
including "netcfgd started a supplicant" and "a scan returns access points".
The fourth control -- removing only the synchronous apply -- correctly still
passes, because the reconcile loop starts the supplicant a moment later and the
test asserts the outcome rather than the timing.

**And it immediately found two things.** `why_no_supplicant` had a fourth copy
of `/sys/class/net` hard-coded, written before `netcfgd_sys::radio` collected
the other three, so it asked the real machine while everything around it asked
where `NCFG_SYS_CLASS_NET` pointed -- and therefore declined to explain
anything on a test radio. And activating a radio applied the *whole* interface
plan, so it ran `dhcpcd` on a link that had not associated yet and **failed**:
handing netcfgd a radio was refused because DHCP had not finished on it. That
one only broke under `make live`, which puts `/sbin` on `PATH`, and not in a
plain shell where `dhcpcd` is not found -- the same code, breaking or not
depending on whether a binary could be located. Activation starts the
supplicant and nothing else now; the loop does the rest.

**netcfgd applies its configuration now, and re-applies what has deviated**
([0132](doc/decision/0132-netcfgd-applies-its-configuration.md)). Every
symptom of this milestone was one fault seen from a different angle: a
configuration written, a plan that was correct, and nothing that ran it.
"Cannot reach the supplicant" and "the buttons don't work properly" are the
same sentence -- a wifi pane whose controls are all disabled because the radio
has no supplicant, on a machine whose configuration says it should have one.

`DriftPolicy::Report` was the default, on the reasoning that "over-claiming
ownership deletes somebody's manual change, under-claiming only costs
convenience". Both halves were wrong. The first is a fear the design already
answers twice -- `Ownership::may_remove` lets netcfgd remove only what netcfgd
created, and the planner's guards refuse a disruptive action without consent --
and the second cost the program its purpose: a daemon that watches its own
configuration go unimplemented is a very careful observer.

**The verification loop was built, documented and unwired.** `TICK_MS`'s
comment says the tick "catches anything neither netlink nor the config watcher
reports, and it is what makes a missed event cost seconds rather than forever",
and the loop matched `Command::Tick => {}`. Consuming it is what makes this
verify-and-fix rather than apply-and-hope: the plan computed on each pass is
the verification and its actions are the fix.

**`--no-apply-on-start` had to become a latch**, or it would delay acting by
one tick and no more -- and the protected *first* apply it exists for could not
happen. It holds until an explicit apply arrives. **Only the acting is held**:
the first version gated the observation too, which is worse than not looking,
because the daemon went on planning against what it saw at startup and answered
`apply` with work for a machine that had since moved. `hooks.sh` caught it --
its tampered hook was never reached, because the apply's plan predated the
tampering.

**Two live checks described a machine that no longer exists.** `nm.sh` deleted
a dummy and waited for it to leave NetworkManager's device list; netcfgd makes
it again within a tick, so it hands the interface over with `managed = false`
first. `confirm.sh` asserts nothing is configured before the first apply, which
is what the latch preserves. Both are the decision working rather than
breaking.

**The documented way in works now, and it is one command.** The question
above is settled by the copyright holder: **the code is right** -- an
`interface` block is netcfgd's statement that a link's configuration is its to
manage, and a `device` block is policy *about* hardware rather than a claim on
it -- so the example and `ncfg wifi add` were the incomplete halves. Both take
the interface block now, and `ncfg wifi add` writes whatever the radio is
missing rather than only the network.

**Which radio, when there are several, is asked rather than guessed.** One
radio and it is used; two and it refuses, listing them, with `--interface` to
say which. **No radio at all is not a refusal** -- writing configuration for
hardware that has not arrived is what this command on a machine being prepared
is for, and the planner skips an interface that is not there.

**Activation is said, not done quietly.** Adding a network can now hand a radio
to netcfgd, which is a bigger change than the network that prompted it and not
what somebody typing `ncfg wifi add` asked for in so many words. The report
names the radio and the command that hands it back.

**One fact, in one place.** `netcfgd_sys::radio` owns "is this a radio", which
the observer, the executor and `ncfg wifi add` all needed -- the first two had
their own copy of the same `Path::exists` and the third would have been a
third. The root is a *parameter* rather than read from the environment inside
the predicate, and that was not the first design: an environment variable
worked until two tests set it at once, which is a race whose loser depends on
the scheduler. A field on `Options`, beside `config_dir`, has no such problem.

**The test asserts the outcome, and the fixtures stopped reading the
developer's machine.** `what_add_writes_on_a_fresh_machine_plans_a_supplicant`
compiles what the command wrote and asks the planner; skipping the activation
fails it. And `fixture()` grew a radio of its own, because `add` reading the
host's `/sys/class/net` found a real one no fixture mentioned and activated it
-- turning one socket request into two and failing a test about *routing* for a
reason that had nothing to do with routing. A test that passes on a build
machine and fails on a laptop is not a test.

**Both requests take the socket.** A client that sent the network to the daemon
and wrote the radio's own blocks itself would be obeying 0127 for half of what
it does, which is exactly the shape that produced "read-only file system" from
the other side. `activating_a_radio_goes_over_the_socket_as_well` watches both
requests cross and asserts `conf.d` is empty afterwards.

**Seven messages had tabs embedded in them.** Multi-line string literals whose
`\` continuations were lost render the source's own indentation into the text
-- they compile, nothing fails, and the output has tab runs in the middle of
sentences. Four came from this session and three date from 2026-08-02. All are
fixed; the rewrite is mechanical and the rendered text was checked against a
real run.

**Activating a radio wrote half a configuration and reported success.** The
`device` block alone plans nothing: the planner walks `desired.interfaces`, so
a device nothing has an `interface` block for is never visited. Every layer
passed -- the request was well formed, the tier was right, the file was
written, the pane redrew -- and the operator got "cannot reach the supplicant"
with no reason. Measured with `ncfg plan` against the real radio: `device`
alone answers "nothing to do", and adding the interface answers
`backend.start wlp0s20f3 wifi: Supplicant`.

The test that now guards it asserts the **outcome** rather than the text: it
compiles what activation writes and asks the planner what it would do.
Comparing the block against an expected string would have passed just as
happily against the broken version, which is the whole lesson -- a test of a
generator that checks what it generated rather than what that does is a test
of nothing. Commenting the `interface` block out of the generated text fails
it.

**This was a symptom of something larger, and it is settled now.** The shipped
`netcfgd.conf.example` documented wireless as `device` plus `network` and no
`interface` block, and `ncfg wifi add` wrote a `network` block and nothing
else. Both configured **nothing**: measured, device + network planned "nothing
to do". So the documented way in had never produced a working radio, which is
the same wall the original report hit from the other side.

Two readings were recorded here, held open deliberately because which one was
wrong was a real question and the person who knew was not the one who noticed.
**Answered by [0155](doc/decision/0155-a-link-is-the-unit-of-configuration.md),
which took the second: the planner was wrong.**

A `device` block is not policy *about* hardware, it is the hardware -- and
since pass 1b it says what netcfgd creates, so creation, enslavement, qdiscs,
ingress shaping, backend start and teardown are all driven from the device
list. A device with no interface block is visited, which it had to be for a
reason neither reading anticipated: an `ifb` carries no address and never
will, so requiring an interface for it meant an `Interface` holding eleven
fields of `None`. And an interface with no device block of its own now gets
one synthesised, so the two lists join on the name rather than one of them
being optional.

The first reading was not merely the loser; it was the one this document
asserted, which is why the entry is rewritten rather than appended to. A
reader finding both would believe whichever sounded more careful, and the
stale one always does.

Activation writing both blocks was the stopgap while this was open. It is now
what the model asks for rather than a workaround, and the example's shape --
`device` plus `network` -- is correct as documented.

**0127's writes had never once worked on a packaged install, and the reason
was one line in netcfgd's own systemd unit**
([0131](doc/decision/0131-the-unit-forbade-what-the-architecture-requires.md)).
`ReadOnlyPaths=/etc/netcfgd`, under the comment "netcfgd is the only authority
and netcfgd never writes to it, so the init system enforces what the code
already promises". That promise was 0069's, and 0127 reversed it: netcfgd is
the *only* writer now. So `config_put`, `secret_put`, `config_delete`,
`secret_delete`, `wifi_add`'s block and credential, and `radio_set` were all
refused by netcfgd's own sandbox -- on every systemd machine, and in no test,
because every test writes into a temp directory.

**It surfaced as a client appearing to break the rule it was obeying.** The
GUI reported "cannot write /etc/netcfgd/conf.d/radio-wlp0s20f3.conf: read-only
file system", which reads as a client writing files behind the socket's back.
It was not: the request went over the socket exactly as 0127 requires, the
*daemon* tried to write, and the daemon's error travelled back verbatim.
That verbatim relay is right and this is the argument for it rather than
against -- the message named the file and the reason, which is what made the
fault findable in one step.

**The same file had a second, older copy of the mistake.** It chose
`ProtectSystem=full` over `strict` on the reasoning that "strict would make
/etc read-only, and the DNS backends legitimately write there". Backwards:
`systemd.exec(5)` says `full` is what mounts /etc read-only, and `strict` takes
the whole hierarchy. The setting delivered exactly the hazard the comment named
it to avoid, so `/etc/resolv.conf`, `/etc/dnsmasq.d` and `/etc/unbound` were
unwritable too. Two wrong beliefs about one setting, in one file, neither
caught by anything.

**`tool/sandbox_gate.py` is the fourth of the "two lists agree" gates** --
after `uninstall_gate.py`, `dbus_policy_gate.py` and `privilege_gate.py` -- and
it is the one whose failure was most thoroughly invisible: a test cannot see
it, because a test writes to a temp directory by construction. It reads every
`/etc` literal in non-test, non-comment source and requires each to be
allow-listed or classified read-only, and reports allow-list entries nothing
uses. Both bugs fail it.

**Both panes offer the switch, and both stop lying about why they are
empty.** The wifi pane in each client said "no wireless device in the
configuration" and stopped -- describing the problem to somebody standing in
front of the fix, on a machine whose radio is sitting right there.

The TUI lists radios above the networks, but **only when there is something to
do about one**: a machine whose radios are all activated and answering gets its
pane back, because hardware above the networks on every working machine is
clutter that pushes the useful part down the screen. `c` acts on the selected
row and what it does follows the *row* rather than the pane -- activating a
radio and joining a network are the same intent from the operator's side, so
the footer says `c use` and the row says which. That needed the row tag to grow
from `Option<usize>` into a `Row` enum; a line that stands for nothing, a
radio, or a network is three cases, and the previous shape could only say two.

The GUI gets an `activate radio` button that is **shown only when activating
could work** and disabled when it could not, with the reason on the status
line. Scan, join, add and disconnect are now gated on the radio being
*netcfgd's* rather than merely existing, which is the same boundary the join
button already drew for 0013.

**The wording lives in one place**, `ncfg_radio_row::state()`, for the reason
`display` exists on a scan row: three clients each formatting their own
sentence is how they end up disagreeing about one radio. The GUI probe checks
the four states there rather than the button wiring, which needs a daemon.

**The third state is the one the tests are about.** Not activated with a
supplicant answering means another manager holds the radio, and netcfgd
declines those -- so a client that renders only "activated" and "not
activated" sends somebody to press a button that cannot work. Both panes name
who to stop instead, and both suites assert the two unactivated states are not
the same sentence.

**Which radios netcfgd manages is now a switch a person can flip, per radio.**
The alternative considered and rejected was claiming every wireless interface
not marked `managed = false`, which fixes a fresh machine with no steps at all
-- and gives an opt-out you must write *before* netcfgd touches the radio,
which is the wrong way round on a machine with more than one. A laptop with an
internal radio and a USB dongle for something else is the ordinary case, not
the exotic one, so the answer has to be positive selection.

The mechanism was already there: a `device <name> { wifi { } }` block is that
selection, and after the fix above it is sufficient on its own. What was
missing is that it could only be written by hand. `Request::Radios` lists every
wireless interface the kernel reports with what netcfgd is doing about each,
and `Request::RadioSet` takes one on or hands it back by writing or removing a
`radio-<name>` drop-in.

**Typed, so that it lives in the `wifi` tier.** What activation writes is a
`device` block, and a client that sent one as *text* would be sending
configuration -- 0117's remote code execution, and `admin`. An interface name
and a boolean can name no hook, no path and no `run_as`, so the shape of the
message is what bounds it, exactly as it does for `wifi_add`: a member of the
`netcfgd` group can turn on the radio in their own laptop without being able to
decide who else may.

**Three states, not two.** A radio nothing has activated but where a supplicant
is answering belongs to another manager, and netcfgd declines those rather than
taking them -- so reporting only "not activated" would invite an `activate`
that changes nothing. `supplicant` is netcfgd's answer rather than the
machine's, and deliberately: the probe is a connect to a control socket that
`wpa_supplicant` gives to one group, so a daemon running as an ordinary user
reports `false` for a supplicant plainly there. Measured that way against the
real radio on the machine that reported the fault. That is the honest answer to
"can netcfgd reach it", which is the question the field is for.

**netcfgd would take a radio from a supplicant it did not start, and that had
to be fixed before anything could claim radios more widely.** `start_supplicant`
read "a control socket with no netcfgd pid file behind it" as "stale, remove
it". Stale is only one of the two things it can be: the other is another
manager's supplicant, which is what `NetworkManager` runs. Removing the file
takes away the rendezvous point every one of that supplicant's clients uses,
leaves the process running with no socket, and then binds a second supplicant
to the same path -- two supplicants on one radio, which is worse than either.

It is nearly unreachable today, because netcfgd only manages radios the
document declares and such a machine is not usually running NM as well. Any
scheme where netcfgd claims radios more freely makes it the **default** path on
every desktop.

The two cases are told apart by asking: a socket that answers has a live
supplicant behind it. So a live one is declined with a sentence naming what to
stop, and a dead one falls through and is cleared exactly as before --
[0080](doc/decision/0080-a-control-socket-outlives-the-process-that-bound-it.md)
is about a supplicant that *died*, and a dead one does not answer.

**The test for it took three attempts, and the first two proved nothing.** The
first deleted the supplicant's pid file, which is not where netcfgd remembers
having started a backend -- that is `owned.json` -- so the plan said "nothing
to do" and the code under test never ran. The second forgot both, reached the
code, and checked that the socket still existed: it does either way, because
without the guard netcfgd deletes it and a second supplicant binds the same
path a moment later, so the file is back and looks untouched. What
discriminates is that **no second supplicant is started**, which is the harm
itself rather than a trace of it.

**Scanning needed a supplicant, and a supplicant needed a network to join --
which is a loop, and it was closed the whole time**
([0130](doc/decision/0130-a-radio-gets-a-supplicant-before-it-has-anything-to-join.md)).
A managed radio with no `network` block got no supplicant, on the reasoning
that one handed nothing is a process running for no reason. True, and only half
the question: netcfgd scans over the supplicant's control socket, so with no
supplicant there is no scan, and with no scan there is no way to find the
network whose absence is the reason there is no supplicant. A machine whose
wifi already worked went on working. A machine starting from nothing could
only begin by hand-writing a `network` block for a network it could not look
at.

**It went unnoticed because NetworkManager was running.** NM adds the
interface to the system `wpa_supplicant`, which creates
`/run/wpa_supplicant/<iface>`, so every scan netcfgd did was borrowing a
supplicant it had not started and had no opinion about. It surfaced the first
time somebody stopped NM -- the thing 0125 exists to make possible -- and the
report was "I stopped NM and after that I couldn't scan any networks". The
machine had one drop-in in `conf.d`: the `global { control { .. } }` block
`ncfg control set` writes. No `device` block, no `network` block, so no
supplicant netcfgd would ever start. **This is the second bootstrap deadlock of
this shape**; the first was `ncfg control set` refusing to run for want of a
configuration on an install that ships none.

**Both predicates moved together and that was the whole risk.** The planner
decides to start a supplicant and `supplicant_wanted` decides whether a running
one is wanted; they are deliberately the same test, and its comment says that
disagreeing "makes netcfgd start a supplicant and kill it on the next
reconcile, forever".

**Dropping the condition exposed a second bug that the first had been hiding,
and only the live suite could see it.** `radios` was "a `device` block with a
`wifi { }` section", which is not the same as "an interface that is a radio":
`portal_check` lives in that section and is meaningful on anything, and
`tests/live/portal.sh` puts one on a **dummy** interface. While `has_networks`
was also required nothing was planned there either way; without it netcfgd
tried to start a supplicant on a dummy. So `ObservedLink` gained `wireless`,
read from `/sys/class/net/<name>/wireless` -- the same test `start_supplicant`
already made to choose a driver, moved to where the planner can see it. `kind`
could not have served: a real radio is a plain device and reports an empty kind,
exactly like an ethernet port. Every unit test passed throughout.

**The scan failure explains itself now.** "no control socket at ...: is
wpa_supplicant running?" is true, unhelpful, and points at the wrong program --
the question is not whether somebody started a supplicant but why netcfgd did
not, and only the document knows. A radio with no `wifi` policy is told so with
the block to add; one marked `managed = false` is told that instead.

**What this does not fix is the machine that reported it.** It has no `device`
block at all, so it is still one step short: the fix covers "declared the radio,
nothing joined yet". Making netcfgd claim a wireless interface nobody's
configuration mentions is netcfgd taking ownership of hardware by default --
which is what displacing NetworkManager implies and is not a thing to start
doing as a side effect of a bug report. Open, and recorded in 0130 as the
holder's.

**The TUI left the terminal unusable by two routes, and neither was the one
that got looked at first.** `q`, `SIGTERM`, `SIGHUP` and `SIGINT` were all
clean and stayed clean. What was not:

- **`^\` -- `SIGQUIT`.** `cbreak` leaves `ISIG` on, so it arrives as a signal
  whose default dumps core and dies with nothing run. `signals.rs` blocks
  `SIGINT` and argues for it on exactly the grounds that apply here -- a key a
  person can press -- and `SIGQUIT` sits next to it and was missing. It is
  blocked now, and still terminates: the pending signal is delivered when the
  mask is restored, after `endwin` has run, so `^\` does what `^\` means and
  the terminal survives it.
- **A panic.** `signals.rs` names this hole in its own header -- "the release
  profile's `panic = "abort"` means a panic does too" -- and nothing closed it.
  Measured on a release build with a deliberate panic: `SIGABRT`, with `ECHO`,
  `ICANON`, `ICRNL` and `ONLCR` all still off, so the message explaining the
  crash was printed into a terminal that could not show it. A panic **hook**
  fixes what a destructor cannot, because a hook runs before the abort. It
  restores and then chains to the previous hook, so the panic still reports
  itself -- onto a terminal that works.

**Two flags were being restored and never checked.** `tui.py` tested `ECHO`
and `ICANON`; `nonl()` also turns off `ICRNL` and `ONLCR`, and a shell with
`ONLCR` off prints a staircase. All four are checked now, on all three
signals.

**What is still dirty is deliberate.** `SIGKILL` cannot be caught. `SIGALRM`,
`SIGUSR1` and `SIGUSR2` still leave the terminal raw, and blocking them would
mean ignoring a signal somebody chose on purpose that means nothing to this
program. The line drawn is *signals a person can produce at this terminal*,
plus the crash path.

**Two of the three reproductions were measuring the harness, which is the part
worth remembering.** The first said `^Z` broke the terminal: the probe's child
was not in the pty's foreground process group, so `^Z` was never turned into a
signal at all -- it was read as a byte, the TUI carried on, and the probe's own
`kill()` fallback fired. The fix written on the strength of that -- blocking
`SIGTSTP` and driving suspend and resume through the event loop -- was reverted
after a rebuilt binary showed ncurses installs its own `SIGTSTP` handler and
had been restoring the terminal correctly all along. The second said the TUI
broke when the daemon died under it; it does not, it stays up and says
`cannot reach the daemon`, and the probe killed it for still running. **A probe
that kills the thing it is measuring reports the kill.** The harness prints
`killed=True` beside each result now, so a case that says nothing cannot be
read as if it said something.

**The GUI can add an enterprise network, which was the last client that
could not.** The socket and the CLI carried the whole thing and
`add_network_dialog` had no EAP field at all, so the answer to "can I join the
corporate network from the tray" was no and nothing said so. It has a method,
an identity, a password, an outer identity and an inner method now, and the
`proto` control is *absent* rather than disabled on that arm -- it pins the
generation protecting a passphrase, an enterprise network negotiates its own,
and the daemon refuses the pair. A control that cannot be used is a question
the operator still has to read.

**The scan says which kind of credential, because the daemon knew and was not
telling.** `ScanEntry` gains `enterprise`, read from the flags the supplicant
already parses (`WPA2-EAP-CCMP`), and without it a client had no way to tell a
corporate network from a home one -- so it asked for a passphrase the operator
does not have, and gave them nothing to do. The C client carries it, the GUI's
security column says `enterprise` as a third word beside `secured` and `open`,
and the dialog decides its fields from it.

**That third word found a real defect in the TUI, not just a wording gap.** The
grouped pane keyed on `(name, is-it-secured)`, so an SSID carrying both a
passphrase network and an 802.1X one -- an ordinary arrangement at a site with
staff and guest access -- merged them into one row reading `secured  2 radios`.
The enterprise access point was presented as a second radio of the passphrase
network, and selecting the row got whichever came first. The key is the
displayed *word* now, so it cannot be coarser than what a reader sees, and the
word itself comes from one function all three clients call. Proved by removing
it: with `enterprise` mapped back to `secured` the new test fails and prints
the merged row.

**Certificates are named, never chosen from disk -- and a `Choose...` button
now bridges that, which is 0127 in one control.** The file is read *here*, by
whoever is running the window, with their own permissions; what crosses the
socket is the content, under a name derived from the file. The daemon never
learns the path, so nothing asks root to open a file chosen by somebody who is
not root.

`ncfg_client_secret_put()` is the call that was missing, and it is the one
request in the C library whose buffer is **sized rather than fixed**. Every
other request builds into 2048 bytes on the stack; a certificate is what this
one exists for and a PEM is kilobytes, so a fixed buffer would have refused
exactly the case worth having -- and refused it as "does not fit in one
request", which reads like a protocol limit rather than a client's own.

**The tier is the interesting part, and it is not the one the dialog operates
in.** Storing a secret is `admin`; adding a network is `wifi`. The difference
is the blast radius of the *name*: `wifi_add` writes a secret it also names,
for a network it is creating, and `wifi_profile::install` refuses outright if
either the network file or the secret already exists -- so it cannot touch
anything that was already there. `secret_put` writes any name the
configuration might refer to, including one a `wireguard` block reads, which
0042 calls the one thing on a machine nobody can get back.

So the button is **present and disabled** where the connection holds only
`wifi`, with a tooltip naming the tier and the command somebody who has it
would run. Absent would have told the operator nothing; enabled would have
failed after they had chosen a file. The field still takes a typed name, which
is the case where an administrator stored the certificate already.

**Replacing is asked, never assumed**, and the daemon is what asks: only it
knows the name is taken, so the refusal comes back and becomes the question.
That is 0042's rule reaching the GUI without the GUI having to know it.

**The name derivation had a bug the test caught.** `corp ca (1).pem` became
`corp-ca-1-`: the trailing `)` was replaced by a separator that nothing
stripped. `usable_id` would have accepted it, so this was not a refusal
waiting to happen -- it was a secret stored under a name nobody would
recognise as that file.

**And the check on it is deliberately not the one that was easy to write.**
The C++ probe derives a name and compares it against a restatement of
`usable_id`'s rules written in C++ by the same hand, which is one witness
wearing two hats and would go on passing if both halves were wrong together.
So the exact strings it expects are also put to the *real* `usable_id` in
`netcfgd-host`, which judges them. A rule change fails one, a derivation
change fails the other, and neither drifts quietly.

**One seam neither suite covered is closed too.** The C client's test asserts
the bytes it writes against a staged server that answers `ok` to anything, and
the Rust witness asserts what Rust emits and accepts. Between them sat the
question that matters -- whether netcfgd can read what the C client writes --
and nothing asked it. `frozen.rs` now parses the C test's expected strings
verbatim. Proved by changing only the *wire* name of `secret_put`'s `value`
with `serde(rename)`, which leaves every construction site compiling and fails
this test alone; renaming the Rust field instead breaks compilation before any
test runs, so that control could not have discriminated.

**A comment naming a function that does not exist got written and caught.** The
first draft of the C client's header said certificates were put there "with
`ncfg_client_secret_put()`", which is not in the library -- the failure of
pointing a reader somewhere and having them conclude they misread something.
Found by grepping for the name before believing it.

**The client half of 802.11r is not the half §10 already had a note about.**
That note says `ieee80211r` is absent from Debian's hostapd, and it is -- but
that is hostapd, and this is wpa_supplicant, a different build option in a
different program. Asked directly of a real one: 2.10 here accepts all three
`FT-` modes. The first probe used said otherwise and was worthless -- `strings`
on the binary found no `FT-PSK`, and no `WPA-PSK` either, which is a mode that
demonstrably works. A probe incapable of a positive returns a negative that
reads exactly like a finding. What settled it is a live test that sends every
`key_mgmt` string netcfgd can emit to a real parser, next to an existing one
that sends `NOT-A-REAL-MODE` to the same parser and is refused -- so the
acceptance means something.

**`config_put` has a client**: `ncfg config put NAME [FILE]` and `ncfg config
rm NAME`, reading a file or standard input. The name is what netcfgd files it
under and never a path -- the file is read *here*, by whoever ran the command,
with their own permissions, and what crosses the socket is the text. A request
carrying a path would be a request to read a file as root, which is a much
larger permission than "add this to the configuration", and a test asserts the
path does not cross.

**The size gate had 487 bytes of tolerance left when this landed**, and
`size-budget.txt` is ratcheted with what the growth bought. That file's own
header warns about exactly this: the 3% is for compiler-version noise, so a
feature that spends it makes the *next* feature fail for a reason that is not
its own. The entry above it in that file exists because nobody ratcheted for
sixty commits and the gate went red long enough to stop being read.

**`netcfgd-nm` was the last of the four and is converted too.** It wrote
`conf.d/nm-*.conf` itself and could, because it runs as root to own
NetworkManager's bus name -- which is exactly why it would have gone on doing
so unnoticed: a writer with permission never fails, so nothing inside the shim
would ever have reported it. Its own atomic writer is deleted rather than left
unused, so the socket is now the only route it has, and `tests/live/nm.sh`
proves it with a real `nmcli` against a real daemon: "a static address written
from a client becomes a config line" can only pass over the socket now.

Removing that writer nearly cost two properties nothing else tested --
atomicity, and a credential's 0600 mode. Neither had a test in
`netcfgd-host`, where the code now lives, so the shim's tests moved rather
than went. A refactor that deletes the last check of something is the way
coverage disappears without a diff showing it.

**The first real evaluation happened, and the wall it hit was the first three
minutes.** An operator installed the package, joined the `netcfgd` group, and
could not configure wifi: the client was refused, `ncfg` reported no
configuration in `/etc/netcfgd`, and `nmtui` could not see netcfgd at all.
Three separate causes, and none of them was in the part of the system that
had been tested hardest.

- **The bootstrap was deadlocked.** `ncfg control set` is the one command
  that opens the socket to a desktop user, it is the command `debian/postinst`
  prints, and it read the current policy through the CLI's `compile`, which
  refused an empty source set with `no configuration found`. So the only
  documented way out of the root-only default could not run until a
  configuration existed, on an install that deliberately ships none. **A
  zero-byte `netcfgd.conf` was the entire difference**, which is what
  identified the check as testing "are there files" rather than "is there
  configuration".
- **Three callers of `load_layered` disagreed about the empty directory**,
  which is precisely the drift §5 created `netcfgd-host` to prevent, landing
  one level above the crate that was meant to prevent it. The daemon compiles
  an empty source set to the default document and serves a socket from it;
  `ncfg wifi add` returns `None` and writes the first file, with a comment
  saying why refusing "would be a fine joke and a useless tool"; `compile`
  made it fatal for seven of twelve commands. The CLI even disagreed with
  itself — `compile_with_provenance`, the near-identical sibling, has no such
  check, so `ncfg explain` answered on an empty directory and `ncfg show`
  refused. Fixed to match the other two, with the diagnostic demoted rather
  than deleted: `plan` now says the directory is empty under its answer, so
  the case the error was right about — somebody pointing `--config-dir` at the
  wrong place — does not read as "nothing to do".
- **No test constructed the fresh-install state.** `control.rs`'s test helper
  is documented as "a config directory with a compilable document and nothing
  else" and writes `netcfgd.conf` before every control test. The one state
  every install passes through was the one state nothing exercised.
- ~~**The NM shim is not installed by anything.**~~ **Fixed**, and it was the
  clearest case of a milestone recording the wrong property: `netcfgd-nm` had
  no install target, no unit, no bus policy and no package, so M7's "tier 1
  and tier 2 are done" was true about the shim's *behaviour* -- measured
  against the private bus `tests/live/nm.sh` starts -- and said nothing about
  whether anything could reach it. `nmtui` on an installed machine never
  could. It is a `netcfgd-nm` binary package now, with its own bus policy and
  a unit that carries the conflict, per
  [0125](doc/decision/0125-displacing-networkmanager-is-a-runtime-switch-and-nothing-else.md).

**Adding a network is the `wifi` tier now, not `admin`
([0124](doc/decision/0124-adding-a-network-is-the-wifi-tier-because-0117-made-it-safe.md)).**
0013 put it in `admin` because writing config meant writing a file that could
name a hook, called that a gap in the same paragraph, and wrote "until that
exists, adding a network is `admin`". 0117 built what it was waiting for --
a typed request that cannot express a hook, a path or a `run_as` -- and then
kept `admin` on 0013's *definition* of the tier rather than on the danger the
definition was avoiding. What moved is the definition. `Apply`, `Confirm`,
`Revert` and `Reload` stay `admin`, so the tier gained exactly one `network`
block and one secret. The CLI's own `ncfg wifi add` still writes the files
directly and still needs write access to `/etc/netcfgd`; routing it through
the daemon is unfinished and 0124 says why it is not free.

**`/etc/netcfgd/netcfgd.conf.example` is installed**, in netifrc's
`net.example` shape: every feature, commented, in the directory being
configured, for a machine with no network to look anything up with. netcfgd
never reads it. **Its examples are compiled by the test suite**, which is the
half netifrc's cannot do -- a commented example is documentation nothing
executes, so it goes stale silently and the reader has no way to tell. The
convention is netifrc's own: `# ` is prose, `#` followed by anything else is
config, and each contiguous run is compiled on its own. Writing it against
the compiler rather than from memory **caught fifteen wrong examples in the
first draft**, including two blocks this document had listed as nested that
are top-level (§3, now corrected), `ethtool` toggles that are three-valued
strings rather than booleans, an `advertise` block that needs a prefix
reference, and a `dhcp` block that does not exist at all. Every one of those
would have shipped as a manual describing a language netcfgd does not speak,
to the reader least able to check.

**Where this stands, as of the last rewrite.** The software is built, checked
in ways it had not been — every parser fuzzed, the daemon run on three
architectures, the gates covering what the packages actually ship — and the
last pass closed **the two unbounded resources reachable from outside it**.
What has still never happened is the thing §*What would prove it* is about:
nobody has run netcfgd against a real radio, on a real router, or as the
network configuration of a machine they depend on.

**rustfmt and clippy are installed on this machine now**, so `make check`
runs both for real rather than skipping them. The skip that f4f9007 added was
right — it took the suite from dying at gate 2 of 17 to running all
seventeen, which is where five defects came from — and it cost something
measurable: two files in 7bc6b84 went to the remote with formatting the gate
could not check, and would have failed CI. **A gate that skips is a gate whose
burden moves somewhere else**, and here it moved onto nobody.

**`make live` has since been run and is green** — 30 scripts pass, 8 skip on
named missing packages or on needing real root, nothing orphaned, no disk
moved. It is recorded under the open items below with what it found, and the
short version is that it verified the one change that had shipped with only a
mechanism-level check behind it.

**The last pass was about checks that reported the wrong thing, and it started
with one that could not report at all.** `make check` could not run on this
machine: it died at gate 2 of 17 because neither rustfmt nor clippy ships with
a distro rustc, so fifteen gates had no way to be reached. `gui` and `deny`
already skipped loudly for a missing tool and these two hard-failed instead,
which was the tree not applying its own settled rule. Everything below was
found *after* that was fixed, which is the argument for fixing it first.

What the working gates then found, in order of how much it matters:

- **An `include` cycle killed the daemon.** `add_file` followed every include
  with nothing tracking what it was already inside, so a file including itself
  overflowed the stack — and `reload` is a socket request, so an admin-tier
  client could ask for it. Two earlier commits had bounded nesting *inside* a
  file; nobody had bounded it *across* files, and `MAX_NESTING_DEPTH` existing
  is probably why: a bound that holds within a document and not between
  documents is not a bound on the recursion the program performs.
- **A hook could stall everything.** `hooks::run` waited on `Command::status()`
  with no bound, on the single-threaded loop, so a hook that never exits took
  `status` and `plan` with it — the two commands an operator reaches for when
  the network stops ([0123](doc/decision/0123-a-hook-that-never-exits-is-killed.md)).
- **Nothing bounded the connection count.** One OS thread per accept, uncounted,
  in a process holding `CAP_NET_ADMIN`, while `MAX_LINE` bounded a single
  connection for exactly that reason.
- **The daemon accepted request members nobody defined**, while its payload
  structs refused them — the strict half facing already-parsed bytes and the
  permissive half facing the socket.
- **Both clients called a VLAN a radio.** `wlan0.10` inherits its parent's
  name, and the rule said "kind first, name second" while the code wrote an
  *or*. `make conformance` could not catch it: both implementations were
  written from each other, so they agreed about a wrong answer.

**The method that matters more than the list.** Three of those were found by
reading a comment and checking whether the code did what it said. Three of them
I got wrong first and caught by running the check rather than trusting it — a
fmt fix that left `adapters` still stopping the suite, a `tc` reported missing
when it was in `/sbin`, and a hook timeout that killed the shell and left its
`sleep` running while the suite reported exit 0 with 815 passing tests. **Every
assertion about return values can pass while the thing you bounded carries on**;
`running-code.md`'s look at what is still running afterwards is what saw it.

**Two writers of `/run` were the last pass's find, and both were structural.**
`ncfg apply` and the daemon are separate processes and both record what netcfgd
owns. The staged write shared one temporary name, so one writer's bytes were
renamed into place by the other's rename
([0121](doc/decision/0121-a-temporary-named-after-its-target-is-one-path-for-every-writer.md));
the read-modify-write around it took no lock, and because `absorb` only ever
adds, a stale read **restored** a record the other process had just dropped
([0122](doc/decision/0122-ownership-is-changed-under-a-lock-because-two-processes-change-it.md)).
Ownership licenses every destructive act in a plan, so that is the unsafe
direction, not the safe one.

**And the method that found them is the thing to carry.** They came from
*reading the code the open item pointed at*, not from reproducing the failure:
five container runs of the full suite passed, the instrumentation added to
catch `qdisc.sh` in the act has still never fired, and the two defects took an
afternoon of reading the mechanism the brief had already named. **When an
intermittent failure has a written hypothesis, read the hypothesis before
re-running the experiment.** Neither fix is claimed to be that failure — but
both structural routes to its symptom are gone, so a recurrence now means
something nobody has looked at.

**A gate had been red for about sixty commits and nobody had run it.** `make
size` was 68 KB over a budget whose whole purpose is to force the conversation
at the moment the number moves; the growth was four ordinary features, and
attributing it honestly took thirteen release builds. A ratchet only ratchets
if somebody turns it. `make check` is green end to end again.

**The remote protocol has left this tree**, which changes what netcfgd is
responsible for rather than what it does. `fuzznet` authors the shared IPC and
network protocol for fuzzypickles, netcfgd and a planned `raidcfgd`;
`wire/` was never built here and is not ours,
[doc/shared-protocol-brief.md](doc/shared-protocol-brief.md) is what netcfgd
asks of it, and the local socket is explicitly not part of the bargain.

**Open and named**, with their evidence, further down: the `qdisc.sh` container
failure (both structural mechanisms now closed, and it has not been caught in
the act), the unreproduced `ingress.sh` one, the licensing gap lintian
confirms, and the decisions that are the maintainer's rather than a worker's —
see *Waiting on a decision* at the end of this section.

**Three added by the last pass, and the first is the largest gap in what is
verified.**

- ~~**`make live` has not been run.**~~ **Run, and green**: 30 scripts pass, 8
  skip, exit 0. Nothing was orphaned to init, `/` did not move off 80%, and
  the count of deleted-but-open files was identical before and after — the
  three checks `running-code.md` asks for, and the third is the one that once
  hid 693 GB here.

  **It paid for the sbin PATH fix immediately**, which is the change that had
  been verified only at the mechanism level and said so. `tunnel.sh` had never
  once exercised the real openvpn sitting in `/sbin`; it passes now. `qdisc.sh`
  and `dhcp.sh` likewise, and `qdisc.sh` would previously have *failed* under
  `NCFG_LIVE` on a `tc` it could not see rather than skipped. Three scripts
  that silently did nothing now run.

  The 8 skips each name their own remedy and are worth knowing before reading
  a green suite as full coverage: `dhcpcd`, `hostapd`, `nmcli`,
  `wireguard-tools` and `uidmap` are not installed here, and `hwsim`,
  `pppoe-session` and `delegation` need real root. **`hwsim.sh` is the
  association test**, so a green `make live` on this machine still says nothing
  about the radio — which is the same gap §*What would prove it* names, reached
  from a different direction.

  Two `/tmp/ncfg-*` directories were left behind and neither was the suite's:
  both came from deliberately killing or crash-aborting a test process during
  falsification, where `TestDir`'s cleanup on `Drop` cannot run. A property of
  crash-testing rather than a defect, and worth expecting rather than
  investigating next time.
- ~~**`run_as` is the same defect the hook timeout was, unfixed.**~~ **The
  runner honours it now**, and it was worse than an unread field: design §9
  states under privilege separation that hooks "run as a configurable user,
  not blindly as root", and every hook ran blindly as root — a stated security
  property the code did not have, cited elsewhere in its absence as the reason
  `wifi_add` may not carry a path or a hook. The drop is `setgroups`, `setgid`,
  `setuid` **in that order**, because `setgroups` needs the privilege being
  given up and doing it last leaves a process out of uid 0 but still in every
  group root belongs to. It fails closed in both directions: an unknown user
  does not run at all, and the drop happens between fork and exec so a failure
  there fails the exec.

  **What remains is reachability, and it needs two decisions rather than a
  worker.** A hook block is `phase { verbatim shell }` — `ast::Hook` carries
  phase, body and span and the body is captured raw, so there is nowhere to
  put an attribute without inventing grammar, which
  [0123](doc/decision/0123-a-hook-that-never-exits-is-killed.md) argues against for
  a case nobody has met. And a materialised hook is written 0700 root-owned,
  so a hook dropping to another user could not read its own script. **Five places
  promised a "default from globals"** — the model, this file's schema block,
  `doc/socket-protocol.md`, `netcfgd-proto`'s `WifiAdd` doc and decision 0117
  — and there is no such globals key and never was. All five now say what is
  true: absent means the daemon's own user. Correcting two and leaving three
  was the first attempt, which is the same fix-one-copy failure this document
  already records against the `raidcfgd` fact.
- **What a laptop should expect, asked directly.** Wired is the proven half
  and `doc/first-run.md` is the sequence for it. Wifi has never met a real
  radio. Suspend and resume have never been run. ~~The confirm window expired
  during a suspend and reverted on resume~~ -- **decided and built, 10.665**:
  a window pauses while the machine sleeps.

**Still true from the pass before, and it keeps paying.** Three things recorded
as blocked on hardware were blocked on *privilege* or on *a toolchain*, and a
container supplies both. **Before recording an item as needing hardware, check
whether it needs root or a rustup.**

Below this line is the accumulated record of earlier passes, kept because the
findings are durable even where the narrative is long. Their lessons live in
*Things that are true and non-obvious*.

`client/` and `gui/` are a C library and a Qt Widgets window speaking the pinned socket
([gui/project.md](gui/project.md)), and writing them against `doc/schema/` rather
than against the Rust types found three things nothing here could have:

- **`Request::Reload` had been in the protocol, the witness and the authorisation
  table since M2, and no shipped client could send it.** `ncfg reload` exists now,
  and exposing it found the daemon answering a rejected config with `ok`
  ([0081](doc/decision/0081-a-request-nobody-can-send-is-not-a-feature.md)).
- **Every operation had two names.** A plan serialised its op as serde's
  `snake_case` of the variant, a journal stored `Op::name()`, and nothing saw both
  until a GUI drew a plan above the journal its apply returned. The tags are the
  names now ([0082](doc/decision/0082-one-operation-has-one-name.md),
  [0083](doc/decision/0083-the-tag-is-the-name.md)) -- and that turned up
  `ncfg tui` having rendered the wrong word since it was written.
- **The TUI's tests told it what the daemon sends.** Hand-written fixtures, in the
  last crate not reading `doc/schema/`, and wrong twice over. They read the
  witness now.

Before it, ten pieces of work on the laptop list, every one of them
started by asking what an operator would actually hit rather than what the roadmap
said next. The tenth was one line on that list -- "the dhcpcd script has never been
run by dhcpcd" -- and running it found three defects rather than the nothing a test
gap usually finds. **netcfgd could not stop a DHCP client**, in two different ways:
a dhcpcd, because the pid file carries the address family and the stop did not name
it ([0070](doc/decision/0070-a-client-is-stopped-the-way-it-was-started.md)); a
DHCPv6 client, because `stop_backend` had no arm for one at all
([0071](doc/decision/0071-a-client-with-no-socket-is-stopped-by-the-pid-it-wrote.md)).
And **a DHCPv6 lease rewrote `/etc/resolv.conf`** behind netcfgd, which is 0066's
contention on the family nobody had run
([0072](doc/decision/0072-dhcpcds-own-hooks-are-replaced-or-silenced.md)).
None of the three could have been caught by anything here: nothing had ever run a
real dhcpcd, and the test that runs a real odhcp6c stopped it with `pkill`. Before
them:
four config keys that compiled and did nothing
([0061](doc/decision/0061-a-key-that-compiles-does-something-or-says-it-does-not.md)),
**rfkill** — a radio that is switched off looked exactly like a network that would
not associate, and checking it put the first real wifi hardware under test here
([0062](doc/decision/0062-a-blocked-radio-is-reported-and-not-unblocked.md)) — the
**`down`, `lease` and `carrier` hooks** (0063, 0064, 0068), **DHCPv4 with busybox**,
which had never worked at all
([0065](doc/decision/0065-udhcpc-needs-a-script-and-netcfgd-writes-it.md)), **what
a lease says about names** (0066, 0067), and **joining a network without an editor**
([0069](doc/decision/0069-adding-a-network-is-writing-a-file.md)).
Nearly every one found a defect older than the work itself — including netcfgd
overwriting a working `/etc/resolv.conf` with an empty one, up hooks running on
every reconcile, and a DHCP fallback that got a lease and configured nothing.
Before it, the session that **closed**
[0057](doc/decision/0057-a-link-kind-is-compared-like-a-daemon.md)'s list and
found that a VXLAN's and a tunnel's parent had never reached the kernel at all
([0060](doc/decision/0060-a-parent-is-one-word-and-two-attributes.md)):
every link kind's own settings are now compared against what the kernel holds,
the VLAN last and by the only route the kernel allows — deleting the interface
and making it again
([0059](doc/decision/0059-an-interface-is-remade-when-the-kernel-will-not-change-it.md)).
It is the last answer to the question the sessions before it kept finding new
places to ask: **is what is running still what the document says?** What follows
is organised by subject, not by the order it was built in.

**Milestones.** M1–M6 are done. M7's NetworkManager shim has tiers 1 and 2
complete and tier 3 bounded rather than built — and **tier 3 bounds the shim,
not netcfgd** ([0036](doc/decision/0036-the-shim-is-not-the-roadmap.md)),
which is the single easiest thing in this repository to misread. VPN, modems and
complete wifi are wanted in netcfgd and will simply not be projected through
NM's interfaces.

**The M4 freeze's inert features are all closed**, router advertisement last.
Everything the model carried and nothing implemented now has an implementation
and a test that ran against the real daemon.

#### The reporting contract

`/run/netcfgd/reported/<interface>`, `key=value` lines, documented for somebody
who has never read this source in
[doc/interface-report.md](doc/interface-report.md). Something that is not
netcfgd brings an interface up and writes down what the far end gave it;
netcfgd reads that file and treats it as it treats a lease. It is not a modem's,
though a modem helper wrote the first one — the name came off the path, the
document, the model variant and the config word together, because doing half of
it leaves two names for one idea
([0047](doc/decision/0047-a-tunnels-address-stays-with-its-daemon.md)).

Four keys: `address`, `gateway`, `route`, `dns`. There will not be one for a
routing domain
([0049](doc/decision/0049-a-server-may-name-resolvers-not-where-queries-go.md)):
a resolver is information netcfgd could not have had, and *which names use it*
is a decision about where every query on the machine goes, which a remote server
does not get to make by connecting.

**Two gates, and they differ on purpose.** A route is installed when the
document asks for `reported` addressing *or* when netcfgd started the writer —
a tunnel reports through a script netcfgd generated, run by a process netcfgd
started. A **nameserver** needs more: the addressing must come from the report,
or the interface must have a `dns` block. A route down a tunnel goes down that
tunnel; a nameserver changes where names resolve for the whole machine. Anyone
finding the two disagreeing should read 0049 before making them agree.

#### What netcfgd runs, and what it leaves alone

**Cellular** works end to end and nothing in it is netcfgd's protocol: a helper
connects the bearer and writes a report, netcfgd installs what it says and
withdraws it when the report empties. The helper is deliberately plural
([0045](doc/decision/0045-the-contract-is-the-decision-and-the-helper-is-plural.md))
— `helper/netcfgd-modem-mbim` is a reference, and `umbim` or ModemManager are
equally valid writers. netcfgd never speaks MBIM, QMI or D-Bus
([0044](doc/decision/0044-the-modem-helper-is-contained-the-way-an-adapter-is.md)).

**There are three reference helpers now**, which is the first real test that the
report is a contract rather than one script's output format:
`helper/netcfgd-modem-at` speaks ECM plus AT, for the large class of modems that
offer neither MBIM nor QMI and have no control node for `mbimcli` to open at
all. **Some of this has met hardware and the connected path has not** — that
helper's exchanges, its APN readback from `+CGCONTRDP` and its drop detection
were written against a real Quectel EG916Q-GL, whose eUICC carries a bootstrap
profile with no data entitlement, so every activation ended in a reject cause
and no bearer has ever come up. It reports no addressing on purpose: on ECM the
module runs a DHCP server and the host takes a lease, so a helper reporting an
address it did not obtain would be a second writer for a job DHCP already does.

**A helper must not retry a failed activation, and hardware supplied the
argument.** A failure carries a cause and the causes are not equivalent --
`+CEER: "ESM",29,"ESM_USER_AUTHENTICATION_FAILED"` and
`+CEER: "ESM",33,"ESM_REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED"` both came from
a real network on a real subscription, and neither is transient. 3GPP attaches
back-off timers that a client is required to honour, T3396 for ESM and T3402
for EMM, so **retrying through one is how a subscription gets temporarily
barred** — which turns a configuration problem into an outage nobody can debug
from the device. So the helper prints `AT+CEER` and exits, which
[0045](doc/decision/0045-the-contract-is-the-decision-and-the-helper-is-plural.md)
already prescribed; what was missing was the reason, and a modem supplied it.

**And an argument about what "complete" would have to mean here, offered by the
bring-up that produced the AT helper as their opinion rather than as a
proposal.** Back-off handling and SIM PIN retry counters are the two places
hand-rolled cellular code does damage software cannot undo -- three wrong PIN
attempts means PUK, and no amount of correct code afterwards reverses it. Any
serious attempt to stand in for ModemManager has to implement both properly;
**a component that does neither and says so is honest, while one that does them
badly is worse than the thing it replaces.** That is not an argument against
the cellular half, and it is the reason this project's half is a contract with
plural writers rather than a modem stack: netcfgd installs what a report says
and owns neither timer.

**An OpenVPN tunnel**: netcfgd owns the lifecycle and never reads the `.ovpn`
([0046](doc/decision/0046-the-ovpn-file-is-the-operators.md)) — 253 top-level
options against hostapd's couple of dozen, and a file an operator is *given*
rather than a rendering of an intent netcfgd holds. The address stays with the
daemon as a DHCP lease's does; the **routes** are netcfgd's, through
`--route-noexec` and a generated `--route-up` script, with a metric from
`preference` so a tunnel can be ranked against a wired link
([0048](doc/decision/0048-a-tunnels-routes-arrive-through-the-report.md)). The
one thing openvpn will not report is IPv4 `redirect-gateway`; the local answer
is `routes = "default"` in the document, and `tests/live/tunnel.sh` checks that
recommendation rather than leaving it as advice.

**A PPPoE session** dials and now hangs up — it could not until something
dialled one. pppd has no control socket, so netcfgd reads the pid file pppd
wrote for the interface and checks `/proc/<pid>/cmdline` names the options file
netcfgd generated before signalling anything, which is a stronger claim than
"not by name" rather than an approximation of it. `usepeerdns` is on, because
the belief that kept it out — that it rewrites `/etc/resolv.conf` — was wrong;
it writes pppd's own file, and what it is for is `DNS1`/`DNS2` in a script's
environment. Two generated scripts, not one: pppd hands the `ip-down` call the
same environment as the `ip-up` call.

**An access point** is a file hostapd reads
([0026](doc/decision/0026-an-access-point-is-a-file-hostapd-reads.md)), with a
station list that converges over the control socket without deauthenticating
anybody ([0041](doc/decision/0041-a-station-list-converges-over-the-control-socket.md))
and a live client list that makes it usable
([0040](doc/decision/0040-a-station-list-needs-a-station-list.md)).

**A router advertisement** is the same bargain: netcfgd renders radvd's
configuration and radvd sends the packets. `advertise { prefixes = ["@pd:wan0"] }`
on the LAN. odhcpd is refused by name rather than handed radvd's file.

#### The router story, end to end

`config = "dhcp6 pd_length 56"` on the WAN and `@pd:wan0=::1/64` on the LAN: the
ISP delegates, odhcp6c reports through the hook netcfgd generated, netcfgd
derives the address, radvd advertises the prefix, and a host on the LAN
configures itself
([0051](doc/decision/0051-the-request-half-of-a-delegated-prefix.md)).
`tests/live/delegation.sh` runs all of it against a real kea, a real odhcp6c and
a real radvd.

**Prefix delegation is odhcp6c's.** dhcpcd cannot report a prefix to a script at
all — its `$new_delegated_dhcp6_prefix` carries the addresses it *derived*, which
is the deriving decision 0009 makes netcfgd's — so a document asking dhcpcd for
one is refused by name
([0050](doc/decision/0050-a-delegated-prefix-is-odhcp6cs-to-report.md)).
odhcp6c is not packaged for Debian and builds from source in two minutes;
`delegation.sh`'s header says how.

**And when the ISP renumbers, everything derived from the prefix moves** — the
LAN's address and what is being advertised. That is a reload for radvd, which
re-reads on `SIGHUP`, so nothing on the wire is disturbed.

#### Is what is running still what the document says?

The question this project keeps finding new places to ask. Five kinds of answer
now exist, and the shape of each is worth knowing before adding a sixth.

**A supplicant is checked the same way, and that took a pid file**
([0080](doc/decision/0080-a-socket-outlives-the-process-that-bound-it.md)): it is
reached through a control socket, and a socket outlives the process that bound it.
The *start* path had the same bug — it treated the socket as proof of a running
supplicant, so a killed one could not be replaced at all. hostapd is left out on
purpose, because nothing here can start a real one.

**And it stops trying after five**
([0079](doc/decision/0079-netcfgd-stops-restarting-what-will-not-stay-up.md)),
which is the defect the paragraph below introduced and the same session closed: a
daemon that dies as fast as it is started produced 181 starts in twelve seconds on
an interface set to `reconcile`. The count is of consecutive starts that did not
lead to a live process, cleared the moment one is seen running — so a flapping
daemon is still restarted indefinitely, and one that never comes up is not.

**A daemon netcfgd started may simply be gone**, and until
[0078](doc/decision/0078-a-record-is-a-memory-and-a-process-is-a-fact.md)
nothing looked: `running` came from netcfgd's own record in `/run`, so a tunnel
killed by the OOM killer left a document saying it should be up, a machine where
it was not, and a reconciler reporting convergence. The observation checks the pid
now — for the backends netcfgd holds one for — and the planner restarts what has
gone. **A kind with no handle is left alone**, which is `None` is not `false`
deciding a design for the third session running: a `DHCPv4` client may be dhcpcd,
whose pid file is in its own compiled run directory, and reading "no file" as "not
running" would start a second dhcpcd beside a live one on every machine that uses
one.

**A daemon netcfgd started** is compared against the file netcfgd generated for
it ([0052](doc/decision/0052-a-daemon-is-compared-to-what-it-was-started-with.md),
[0053](doc/decision/0053-a-file-netcfgd-does-not-read-can-still-be-hashed.md)).
An edited SSID, channel, band, passphrase, advertised prefix or `.ovpn` is
noticed. The act differs by daemon and that difference is not cosmetic: radvd
reloads and costs nothing, hostapd restarts and every station is deauthenticated,
which the plan says in those words.

**A kernel object netcfgd configured** is compared against what the kernel
reports ([0054](doc/decision/0054-a-kernel-object-is-compared-like-a-daemon.md),
[0057](doc/decision/0057-a-link-kind-is-compared-like-a-daemon.md),
[0058](doc/decision/0058-a-change-carries-the-whole-nest.md)). This is
where 0053 guessed wrong — it expected the next gap to be a backend netcfgd does
not start, and it was a **WireGuard device**, which netcfgd creates itself.
Everything that makes one a tunnel went over generic netlink inside
`link.create` and never again, so an edited listen port did nothing and **a peer
deleted from the config kept its access** while `ncfg apply` said there was
nothing to do: a wrong answer shaped like a completed revocation. The same was
true of every other link kind's own settings; a bridge, a bond, a macvlan, all
seven tunnel kinds and a VXLAN are closed now.

**What a kind will take is per attribute, and asking is the only way to know.**
Fourteen attributes across seven families answer four different ways — taken,
refused loudly, refused *silently*, and taken only in some directions. A
macvlan's mode moves among three of its four modes and is refused in either
direction between one of those and `passthru`; a VXLAN refuses its `port`
**whenever the request mentions it**, at the value it already has. So what
netcfgd sends is the whole nest its own creation would build, minus exactly the
attributes the kernel refuses on a device that exists — which is what leaves an
edited endpoint applicable while the id beside it is only reported.

**And the families disagree about what a request leaves out.** GRE and the ip
tunnels **reset** every attribute a change omits; geneve and VXLAN keep them.
That is why the nest goes whole rather than one field at a time, and it is a
measurement `ip` actively hides — see the entry under "true and non-obvious".

**A secret netcfgd loaded** is compared by *digest*
([0055](doc/decision/0055-a-secret-can-be-hashed-too.md),
[0056](doc/decision/0056-a-peers-secret-is-recorded-per-peer.md)). 0054 said a
rotated WireGuard key needed curve25519; it does not. The question is not what
public key a private one derives but whether the secret has moved since netcfgd
loaded it, and netcfgd answers that by recording `sha256` of what it handed the
kernel, at 0600 under `/run`, and hashing the store again on the next
observation. 0053's trick played on a secret rather than a file: it hashed bytes
it was forbidden to *interpret*, this hashes bytes it is forbidden to *keep*.
Every secret a WireGuard device holds is covered, the peers' preshared keys
included, recorded per peer and keyed by the public key — the only name the
kernel and the document share.

**Safe because of what the secret is, not because the technique is safe.** A
WireGuard key is 32 octets of kernel randomness with no dictionary behind it. A
*passphrase* is the opposite, which is why an access point's is still compared in
memory and written down nowhere. Anyone reaching for the digest on a third secret
has to make that argument again.

Three rules hold across all five, and every one was paid for:

- **The comparison goes where both halves already are.** A secret and an unread
  file cannot reach a pure planner, so those comparisons happen in the observer
  and only a boolean travels.
- **`None` is not `false`.** No record, an unresolvable secret, an unreadable
  file and a device netcfgd did not configure are all "could not check", and
  nothing is restarted, rekeyed or replaced on one.
- **What the document does not state is not compared.** An absent band, listen
  port or forward delay means "whatever was chosen", and comparing it against
  what *was* chosen rebuilds the thing on every reconcile. This mistake has now
  been made and caught three times.

**And where the kernel will not change a thing at all, the interface is remade.**
A VLAN's id and tag protocol are set at creation and `vlan_changelink` ignores
them afterwards, which is the kernel's worst answer: it takes the request and
does nothing. So the planner deletes the interface and makes it again, and the
passes below it put back everything that went with it — addresses, routes, the
client that was leasing, the members that were enslaved — because they run
against an observation the doomed interface is no longer in
([0059](doc/decision/0059-an-interface-is-remade-when-the-kernel-will-not-change-it.md)).
An interface that exists as an entirely *different kind* takes the same road; that
was silent too, and worse, because netcfgd brought somebody else's device up and
called the network configured.

**Only a link netcfgd created is ever thrown away.** This is the one destructive
thing in a plan, and the ownership rule that governs addresses and routes governs
it: a link netcfgd has no record of creating gets a sentence and is left alone. A
guard refuses the whole sequence, delete and backend stop together, rather than
half of it.

**Nothing on that list is silent any more.** A macvlan's and a VLAN's parent were
the last of it, and they are remade like a VLAN's id
([0060](doc/decision/0060-a-parent-is-one-word-and-two-attributes.md)) — while a
VXLAN's and a tunnel's move in place, because a parent is one word in the document
and two different attributes to the kernel.

#### What the config says and what happens

**A key that compiles does something, or the plan says it does not**
([0061](doc/decision/0061-a-key-that-compiles-does-something-or-says-it-does-not.md)).
The `ethtool` block has said which of its fields are inert since it landed, and
that is why nobody has ever been confused by it. Four keys had no such sentence:
two are now implemented (`slaac privacy prefer_temporary`, which writes
`use_tempaddr` per interface, and `hostname = "name"`, which sets the running
hostname), and two are reported with the reason (`hostname = "dhcp"` needs a lease
netcfgd never sees; `portal_check` would need netcfgd to fetch a hard-coded URL,
which is the operator's decision and not a default).

**And `config = "slaac"` now makes the kernel listen**
([0073](doc/decision/0073-a-document-that-asks-for-slaac-makes-the-kernel-listen.md)).
`accept_ra` defaults to "accept unless this interface forwards", so SLAAC on a
router's WAN — or in a container, which usually forwards — obtained no address at
all while `ncfg apply` reported success. netcfgd writes `2` where an advertisement
would otherwise be ignored and nowhere else, so an ordinary laptop has no sysctl
written and no line in its plan; an interface that stops asking gets the kernel's
default back, and one netcfgd never wrote is left alone, `0` included. The reading
is two files — the value means nothing without the interface's IPv6 forwarding —
so both halves are combined in the observer and only the answer travels. The write
goes **before** `link.up`, because the kernel does not solicit a router on an
interface whose advertisements it would ignore — written afterwards, the address
waits for the router's own timer. And the warning that used to tell an operator to
set the sysctl by hand is gone: it was true when written, false the moment this
landed, tested by nothing, and it read the *document's* `forwarding` field, so it
never fired for a container that forwards without being asked.

**All eleven hook phases fire**, and the machinery that made a phase which
*cannot* say so in the plan is still there for the next one added. `pre_up` and
`post_up` were the first two. `up` is the newest
([0076](doc/decision/0076-the-up-hook-is-the-moment-a-link-is-live-and-bare.md)),
and it earns a phase of its own by having a moment of its own: the link is up and
nothing is addressed. **The addressing waits for it**, which is what makes that a
fact rather than emission order — and the price, a slow hook delaying the
addresses, is in the phase's documentation rather than left to be discovered. The
warning that lists which phases fire now reads the list instead of naming two by
hand; it had said "only `pre_up` and `post_up`" since before `down` landed. `down` and `post_down` joined them in
[0063](doc/decision/0063-the-down-hooks-run-before-the-interface-goes.md), where the
ordering is the whole point: teardown is the *last* thing in a plan, so a teardown hook
runs while the interface still has its addresses and routes — which is what lets it
unmount a share. `pre_down` joined them in
[0096](doc/decision/0096-taking-an-interface-down-is-more-than-one-moment.md), which
gave disabling an interface the five steps the phase names describe: `pre_down` while
everything still works, `addr.del` for what netcfgd installed, `down` with the
addresses gone and the link still up, `link.down`, `post_down` with nothing left to
stop. **`down` moved** in that change — it used to run before netcfgd removed anything,
because netcfgd removed nothing — so a `down` hook that needs to reach the network
belongs in `pre_down` now.

**`lease` and `carrier` are the two event phases**, and they share one mechanism.
`lease` fires on an address netcfgd did not install
([0064](doc/decision/0064-a-lease-is-an-address-netcfgd-did-not-install.md)), which
is the only way netcfgd can know a lease arrived — it never sees DHCP. `carrier` fires
when the cable comes or goes
([0068](doc/decision/0068-a-carrier-hook-fires-where-the-cable-matters.md)), which
nothing else reported, and *where* it goes in the plan depends on which way it went:
gained after the addressing, because a script that reacts by connecting somewhere
needs the network to work; lost early, before the teardown withdraws anything.
`NCFG_REASON` is `up` or `down`, and the first observation fires it, which is what
`ifplugd -i` does.

**One `/run` record serves both**, and every event phase after them: `hook_state`,
keyed by interface and phase, is what makes an event hook fire once per event rather
than once per reconcile. It was the lease's alone for two commits until `carrier`
arrived wanting the same thing with a different value in it, which is the signal to
generalise rather than duplicate. It is written whether or not the script succeeded,
because a hook that kept the plan non-empty would be a plan that never converges.

**And the up hooks now fire only when netcfgd is bringing the interface up.** They
were unconditional, so a converged interface ran them on **every apply** — the
second plan was never empty, against §4 — and a *disabled* interface ran them too,
in a plan that went `pre_up`, `link.down`, `post_down`, `post_up`. Both were found
by putting hooks in front of a real kernel, and neither was visible to the
idempotence gate: the one fixture with hooks called `plan` and `simulate` by hand
instead of going through `settle`.

**`Device.match` is unreachable from the config**, and that is now written down
rather than looking like a feature: the model carries `mac`, `path`, `driver` and
`name_glob`, and the language has no syntax for any of them, so an operator who
tries gets a compile error. Implementing it means reading a driver name and a
device path out of `/sys`.

#### DHCPv4, which nothing had ever driven

**A lease's nameservers and search suffixes reach the resolver through the report
contract**
([0066](doc/decision/0066-a-lease-reports-its-nameservers.md)). Both clients run a
netcfgd-generated script that writes `dns=` into `/run/netcfgd/reported/<iface>`, and
0049's existing gate delivers them to an interface that asked with an empty
`dns { }` block. No new mechanism and no new gate: only the reporting half 0049 left
for later, so a modem, a tunnel and a lease all arrive the same way.

**A search suffix is not a routing domain**, which is 0049 split in two
([0067](doc/decision/0067-a-suffix-is-not-a-routing-domain.md)). It refused
`dhcp-option DOMAIN` as authority over where queries go; on the wire that option is
usually the weaker thing — what to append to a bare name. So `search=` is a report
key now, under the *same* gate as a server, and the argument is what makes it safe:
if you took the network's resolvers they already answer everything, so appending a
suffix adds nothing; if you kept your own, a lease that could set the search list
would make `wiki` resolve as `wiki.evil.example` through your trusted resolver. The
gate keeps the two together. A routing domain is still refused and still has no key.

**It was worse than a missing feature.** With the mode the first-run guide
recommends, netcfgd overwrote a working `/etc/resolv.conf` with a file containing one
comment and no nameservers — measured — while the plan said `dns.apply` and warned
only that it could not be undone. A delivery with no servers in it now says so, and
where a report offered some, it names the interface and the one-line fix.

**And dhcpcd had been fighting netcfgd for that file all along.** Its own
`20-resolv.conf` hook writes `resolv.conf`, so on any machine where netcfgd's DNS
mode owns it, both wrote and whichever ran last won. `-c` replaces dhcpcd's hook
directory, which ends that — and stops `30-hostname` taking the hostname from a
lease, which 0061 had refused in the config while dhcpcd did it anyway.

**netcfgd generates the script busybox `udhcpc` needs**
([0065](doc/decision/0065-udhcpc-needs-a-script-and-netcfgd-writes-it.md)). Before
that it invoked the client with no `-s`, and busybox has no configuration step of
its own — so on a machine with busybox and no dhcpcd, `config = "dhcp"` obtained a
lease and configured nothing while the plan reported success. Two more halves of the
same defect: the client could not be *found* on Debian, which packages busybox as one
binary with no `udhcpc` symlink, and it could not be *stopped*, because `dhcpcd -k`
does nothing to a udhcpc and there was no pid file to find one by.

The script does what dhcpcd does and no more — the address and the default route,
untagged, so the lease is the client's under either client and the `lease` hook needs
no case for both. It leaves the MTU alone (the document owns it), leaves
`resolv.conf` alone (netcfgd's DNS backend owns it), and removes **only the address
it added**, where a stock `deconfig` flushes the interface and would take a static
address with it.

**All three survived because nothing in the suite had ever driven a v4 client.**
`tests/live/dhcp.sh` now does: `busybox udhcpd` on the far end of a veth pair, a real
DISCOVER/OFFER/REQUEST/ACK, and netcfgd's own script putting the address on. It needs
no package a machine with busybox does not already have.

**And now the other client is driven too, which found the same defect again**
([0070](doc/decision/0070-a-client-is-stopped-the-way-it-was-started.md)).
`tests/live/dhcpcd.sh` runs a real dhcpcd against the same busybox server. 0065 had
fixed "a udhcpc cannot be stopped" and left standing, unnoticed, that **a dhcpcd
could not be stopped either**: its pid file carries the family it was started with,
`dhcpcd -k <iface>` looks for the name without one, and "dhcpcd is not running" is
also what a machine whose client is udhcpc says — so the status could not be checked
and was not. Dropping `config = "dhcp"` reported a stopped backend while a real
client kept the address and went on renewing the lease. One constant now names the
family for both the start and the stop, and a unit test reads the start arguments and
asserts the stop agrees.

**And a tunnel that had not finished starting could not be stopped either**
([0074](doc/decision/0074-a-daemon-that-cannot-answer-is-still-running.md)),
which is the third instance in one session of one question. `--daemon` returns at
the fork and the management socket is bound by the child a moment later; a stop in
that window found nothing listening, said so, and left the daemon holding the
link. netcfgd passes `--writepid` now and falls back to the pid when the socket
does not answer — checking `/proc/<pid>/cmdline` against *this tunnel's socket
path* rather than the interface name, because `vpn0` is a string an unrelated
command line could contain.

**The pattern is worth stating once**: netcfgd could stop the daemons it could
reach, and had no answer for the ones it could not. A dhcpcd under a pid file name
it did not expect, a DHCPv6 client with no arm at all, a tunnel that had not
finished starting.

**The DHCPv6 half was worse and is closed too**
([0071](doc/decision/0071-a-client-with-no-socket-is-stopped-by-the-pid-it-wrote.md)).
`stop_backend` answered `Dhcp6` with "not implemented in this build", so dropping
`config = "dhcp6"` was a *failed apply* with the client still holding the lease.
dhcpcd takes `-6 -k`; odhcp6c has no control socket, no `-k` and no `-x`, so netcfgd
tells it where to write its pid and stops it by that — sharing udhcpc's one function
rather than growing a second copy of it. A stopped odhcp6c releases the delegation,
calls its script once more with nothing bound, and the prefix file empties itself,
which is the path the hook's own comment described and nothing had run.
`delegation.sh` used to tear down with `pkill -f odhcp6c` and a truncated prefix
file — the test doing by hand the two things netcfgd could not do, which is how it
stayed hidden through every green run.

**And dhcpcd was fighting netcfgd for `resolv.conf` on the other family too**
([0072](doc/decision/0072-dhcpcds-own-hooks-are-replaced-or-silenced.md)). 0066
ended that contention for `DHCPv4` by replacing dhcpcd's hook directory; the
`DHCPv6` client got nothing, so a `dhcp6` lease rewrote the file netcfgd owns —
measured, against a real dnsmasq. It is silenced now rather than given netcfgd's
script, and the reason is the report rather than dhcpcd: `/run/netcfgd/reported/`
is one file per interface, written whole, so two clients on one interface would
clobber each other's `dns=` lines on every renewal. What dhcpcd does about its own
hooks is a type with two arms now, and no third one meaning "nothing".

**The test runs dhcpcd once with its own hooks first**, which is what makes the rest
of it mean anything: without `-c`, a lease sets the machine's hostname to
`leased-name.lan.example` and rewrites `/etc/resolv.conf` — both measured, in a UTS
namespace and behind a bind mount so neither reaches the machine. Only then is
"netcfgd's hook left them alone" worth asserting. It is also the first check here
that `preference` reaches a lease's default route, which it can only do through
`dhcpcd -m`: netcfgd does not install that route, the client does, and busybox has no
equivalent.

#### The radio, and what netcfgd will not switch

**A blocked radio is named, with the remedy for the switch that blocked it**
([0062](doc/decision/0062-a-blocked-radio-is-reported-and-not-unblocked.md)).
`ncfg status` prints a line when the radio is off, `ncfg explain interface` says so
before the addresses — a blocked radio has none — and a plan gives the remedy,
which differs: a soft block clears with `rfkill unblock wifi` and a hard block is a
physical switch nothing in software will move.

**netcfgd will not unblock one.** It could — clearing a soft block is an 8-byte
write to `/dev/rfkill`, no `unsafe` and no privilege beyond group `netdev` on
Debian. It does not, because a soft block is somebody's deliberate act: the
aeroplane switch, the function key, the desktop's toggle. A daemon that reads "wifi
off" as a state to correct turns the radio back on in a cabin because a config file
mentions a network. The same rule as `Ownership::may_remove`, applied to a switch.

**A laptop has two `wlan` switches and only one of them is the card's.** The Dell
this was measured on reports `dell-wifi` beside `phy0`; netcfgd reads the phy's own,
because that is the one the driver obeys. Whether blocking the platform button
propagates to the phy is **not measured** and is written down as unknown — finding
out means switching off the radio of the machine running the test.

#### Storing a credential

**`ncfg secret set NAME` writes the file a `@secret:` reference points at**
([0075](doc/decision/0075-a-secret-is-stored-by-a-command-that-never-shows-it.md)),
with echo off and at 0600, and says which blocks refer to the name — or that
nothing does yet, which is how a typo is caught at the moment it is made rather
than as "no such secret" from a backend an hour later. An existing secret is
refused rather than replaced unless `--replace` says so: one of the things this
stores is a WireGuard private key, which nobody can get back. There is no `get`,
and asking gets a sentence explaining why rather than an unknown-subcommand error.

The prompt is 0069's, *moved* rather than copied — both commands call one reader,
and breaking it shows the value in the transcript of both. Design section 3.3 had
specified this command since before there was a compiler; the help pointed at it
while it did not exist, which is 0061's disease in a help string and is now two
diagnostics that point at something real.

#### Joining a network

**`ncfg wifi add SSID` writes the config file, and the daemon is not involved**
([0069](doc/decision/0069-adding-a-network-is-writing-a-file.md)). It cannot be:
`netcfgd.service` mounts `/etc/netcfgd` read-only and nothing in the protocol writes
configuration — which is the shape 0030 settled when the NetworkManager shim needed
the same thing. So a client writes one `network` block into
`conf.d/wifi-<id>.conf`, the passphrase into `secrets/<id>` at 0600, and the daemon
notices by inotify. Forgetting a network is `rm` on that file.

**The passphrase is never an argument**, because `ps` shows one to every user on the
machine and the shell writes it to a history file. On a terminal it is prompted for
with echo off — a new `EchoOff` guard in `netcfgd-sys::term`, next to `is_terminal`
for the reason that module exists: constraint 4's crate is where the libc boundary
lives, not where netlink lives. The termination signals are blocked for exactly as
long as echo is off, so `^C` aborts *after* the terminal is restored rather than
instead of it. On a pipe it is one line of standard input, which is what makes the
command scriptable.

**What it writes, it reads back**: the whole configuration is compiled again through
the daemon's own loader, and if the result does not compile or does not contain the
network asked for, both files are removed and the compiler's diagnostic is the error.
A generated file that does not compile takes every other interface with it.

**An id is a label, a filename and a secret name at once**, so the strictest of the
three wins — no quote, no backslash, no control character, no `/` and no `..`, the
last two because a secret's name is a path under `secrets/`. An SSID that fails is
refused with the fix: `--id` gives a plain label and the SSID is kept exactly, as
hex, which is the mechanism the DSL already had.

#### Roaming, which is how wifi always worked

An ESS is several access points sharing one SSID, and a station picks whichever
it hears best. netcfgd could not ask for it
([0089](doc/decision/0089-a-station-picks-the-loudest-access-point-and-netcfgd-must-say-so.md)):
`wpa_supplicant` roams within a network block by itself but **only while a
`bgscan` module is asking it to look**, and nothing here set one — grepped, in
every crate and every test. So every netcfgd station re-selected only after the
link had gone, which is roaming by first losing the network.

`roam { signal = -68; interval = 20; slow_interval = 240 }` on a network, with
`-70`/`30`/`300` as the defaults. **Intent, not a module name**: the operator
says how weak is weak and how often to look, and the backend renders
`bgscan="simple:..."` the way it renders everything else. Off unless asked for,
because a background scan costs airtime and a router with a radio does not move.
Pinned or roaming and never both — `bssid` and `roam` are two different requests,
and the check sits where the whole network is known rather than inside the `wifi`
block, since one is a network key and the other is not.

Measured against a real `wpa_supplicant` 2.10, and the question is sharper than
it looks: netcfgd writes no config file for a station, it sends `SET_NETWORK`.
A key the file parser takes is not necessarily one the socket takes, and the
failure would be roaming silently off with the daemon reporting success.

~~**Still missing:** an access point identified *only* by BSSID.~~ **Done**
([0090](doc/decision/0090-a-network-may-be-named-by-its-access-points.md)).
`bssid` takes one address or a list: **one pins, several choose**, which are
different keys to `wpa_supplicant` (`bssid` refuses everything else,
`bssid_accept` limits selection and picks by signal) and rendering a list as a
pin would join one and never move. That also corrects 0089 by half — a *pin*
contradicts a roam policy, a *list* does not, and "any of these, whichever is
loudest" is exactly what an operator who listed their site wants.

`ssid = "@bssid"` says the name is not the operator's to state, and netcfgd
reads it off `SCAN_RESULTS` before configuring. **That is arithmetic, not
convenience**: `wpa_supplicant`'s wildcard-SSID example is annotated "plaintext
APs only", because WPA derives its key from the passphrase *and* the SSID. No
`SCAN` is issued — a scan costs seconds and interrupts traffic, and this runs
inside an apply — so an access point that is not in the last results is reported
as unseen, with its address in the message. Addresses that advertise different
names are refused: two networks, and one passphrase cannot be right for both.

The `roam` hook still does not fire (0084).

#### What a client may do, asked once

`hello` reports the control tiers a connection satisfies
([0092](doc/decision/0092-a-client-is-told-what-it-may-do.md)). Before it, the
only way for a client to learn what an operator was allowed to do was to try it
and read the refusal — so a window offered an apply button whose first effect was
a no, which is what `gui/project.md` §4 asks against.

**Three independent answers, not a level.** 0013's tiers are group memberships:
a machine may grant `admin` to a group somebody is in and `wifi` to one they are
not, so reporting a maximum would claim a permission they do not have. The gate
is that `granted` agrees with `check` for every tier and every peer — two
answers to "may I" is exactly what this would otherwise create.

A daemon too old to answer grants nothing, and the GUI reads that as *permitted*
rather than as denied. Stated in the code, because the instinct is the other way:
being refused explains itself and a greyed-out button does not.

#### Explaining it

`ncfg explain` follows the indirections. An address the document named by
reference — a report, a delegated prefix — says which file the value came from,
so the next question has somewhere to go. An interface says which backends are
running, what they were started with, and whether anything behind them has
moved. `ncfg status` and the TUI's device pane both mark what was *reported* and
not applied, which is the difference between "the network gave us nothing" and
"netcfgd has not acted on it".

#### Credentials and the schema

Walking away from a device is decided rather than defaulted: `managed = false`
on a device holding a **WireGuard private key** stops an apply with its own exit
code until the operator says which they meant
([0042](doc/decision/0042-only-a-key-nobody-can-revoke-stops-a-plan.md)) — the
one credential that is both irrevocable from this host and something the
operator's choice can change.

The schema version is pinned at 1.0 until the first release
([0038](doc/decision/0038-versioning-starts-at-the-first-release.md)). What
does the work is the **four** witnesses under `doc/schema/`, which move on every
change and need a deliberate `make schema-bless`. Two of them are new:
`observed.json` and `plan.json` are the other things a `Status` response carries,
and nothing had ever pinned either while the socket witness claimed in a comment
that something did.

All four are exhaustive now rather than sampled: each goes through a match that
stops the file compiling when a variant appears, and the payload-heavy socket
responses carry an *empty* payload — enough to pin the tag and the framing, with
the contents left to the witness that owns them.

#### A second implementation is a protocol review

`client/` is the first consumer of netcfgd's socket written outside this
workspace, and building it found three defects in the *protocol* rather than in
itself. None was reachable from here, and the reason each hid is the same: every
program that read a plan had been written in the same workspace as the program
that wrote it.

**A request nobody can send is not a feature.** `reload` was pinned, authorised
and handled, and no client offered it. Nothing was red because nothing compared
the two lists; the daemon reloads by inotify, so the gap was not in the
behaviour but in the *answer* -- a config that does not compile said so to the
log while the person holding the editor was told nothing. Exposing it found the
socket answering from `state.diagnostics` where the truth was in the event, so a
config a revert had rejected got "reloaded; the configuration compiles"
([0081](doc/decision/0081-a-request-nobody-can-send-is-not-a-feature.md)).

**Two names for one operation, invisible from inside.** The plan's op tag was
serde's `snake_case`; the journal's was `Op::name()`; `ncfg plan` printed the
second and `ncfg plan --json` emitted the first. It took a screen showing a plan
above a journal to put `link_create` four lines from `link.create`. The repair
was a field first ([0082](doc/decision/0082-one-operation-has-one-name.md)) and
then the rename it recorded as somebody's to authorise
([0083](doc/decision/0083-the-tag-is-the-name.md)) -- which found `ncfg tui`
drawing the snake tag since the day it was written, with a hand-written fixture
asserting the dotted one and passing.

**And the rename traded one risk for a subtler one**: two lists of forty-seven
strings with nothing making them agree. The gate that forces them earned itself
on its first run, on the one unit variant among forty-eight that the mechanical
edit had skipped.

#### What the gates have been worth lately

Several sessions in a row have found more in the *tests* and in the measurements
than in the code, and the patterns are worth carrying rather than rediscovering.

**The most productive question came from outside the roadmap.** "What is missing
for this to be a daily driver on a Debian laptop?" found four config keys that
compiled and did nothing, a DHCPv4 fallback that obtained a lease and configured
nothing at all, netcfgd overwriting a working `/etc/resolv.conf` with an empty
one, dhcpcd's own hooks fighting netcfgd for that same file, and up hooks running
on every reconcile against the brief's own words. Not one of those was on any
list, and no gate was red for any of them. **Ask what an operator hits, not what
the milestone says next** — and when the answer is a list, take it one item at a
time with a decision record each, because six of the ten items found a defect
older than the work itself. The tenth is the cleanest example of why the list is
worth finishing rather than skimming: it was written down as a test gap — "the
dhcpcd script has never been run by dhcpcd, and a machine with the package would
close this in one run" — and running it found that the client could not be
stopped at all.

**Asking the kernel beat reading the previous session's table.** 0057 wrote down
seven measurements and told the next session to ask again; asking corrected two of
them and turned up the question nobody had asked at all — what happens to the
attributes a change request leaves out. Two of the answers would have shipped as
defects: a macvlan mode netcfgd would refuse to move, and a VXLAN whose endpoint
could never be corrected because the nest carried a port the kernel refuses to
see. The session after it found its own defect the same way — not from a test, but
from asking what *else* would fall into the safe direction of a new comparison,
which is how an interface existing as the wrong kind turned out to be invisible.

**A gate can be blind because its input does not contain its subject.** Past ten
instances now, across four sessions, and the disguise changes every time. The
plan-idempotence gate had never seen a document with a hook in it. A fixture
asserted a hook ran *after* the addressing, which list order gives for free. A
live carrier test plugged the cable in on an interface that already had its
address, so the ordering could not fail either way. An rfkill field said where a
value came from and was filled in from the variable the search *started* with. And
no test had ever passed a global option before a positional one, which is why two
copies of "which flags take a value" had drifted apart unnoticed. A check about a
thing has to contain the thing, with a value that is not the default. Its mirror
image turned up in the same run: `wifi add`'s rollback cannot be reached by *any*
input, every invalid block being refused earlier by name, so only a patch that
rendered the block without its closing brace could tell whether it worked. Where
input cannot reach a check, a patch can, and until one has, it is a comment.

**And the suite has been run as root**, in a privileged container, which is still
the only way three of the scripts run at all. All three pass. Getting there found
four defects, every one in the suite and three of them leaving a green run
behind: a build recipe that does not build, a preflight that failed where it
should skip, its repair which then skipped where it should run, and `hwsim.sh`
passing while leaving a root `netcfgd` and two supplicants alive. The socket
witness had the hole its own comment claimed to cover, too — three responses were
pinned by nothing anywhere, and all three lists now go through an exhaustive
match.

### What would prove it

The status line calls this a proof of concept. That is only meaningful with a
bar attached, or it never graduates — so this is the bar, and every entry is
something that has **never been done**, not something that failed.

**Passing the suite does not count**, and the reason is the whole point. 696
unit tests and 37 live scripts is a lot of evidence, and the live ones drive a
real dhcpcd, dnsmasq, hostapd, openvpn and wpa_supplicant. But the radio is
`mac80211_hwsim`, several daemons are fakes, and every run has been x86_64. The
tests are *disciplined* and not yet *validated against reality*, which is a
different property and the one this list is about.

- **Nobody has run netcfgd against a real radio.** Association is proven end to
  end against virtual radios; a real card, real drivers and real firmware have
  never been tried. `doc/first-run.md` says so at the top and calls step 5 the
  least proven thing in it.
- **Nobody has used it as their machine's network configuration.** Not a day, on
  hardware they depend on, with the failure modes that only appear when a
  machine moves between networks.
- **It has never run on the class of device it was designed for.** The design's
  §10 wants an OpenWrt-class device and §10.2 budgets `netcfgd-embedded` at
  ≤ 1 MB; the install measures 2.3 MB. §10.2 already says what to make of that —
  those are "**budgets to validate, not measurements**" — which is this
  section's framing, written into the design before any code existed and then
  lost from the brief.

  **The whole tree now cross-compiles for aarch64, and there are numbers.**
  There was previously no target at all, so mips and arm had not merely failed,
  they had never been attempted. The C client builds clean — 49,800 bytes, and
  clean under `-Wconversion -Wsign-conversion`, which is worth more than it
  looks because aarch64's plain `char` is unsigned where x86_64's is signed, so
  those two warnings have now been satisfied under both conventions rather than
  one.

  The **Rust half needed a container**, for the same reason the networkd check
  did: this machine's rustc is a distro build carrying one target with no
  rustup, so no cross `std` can be added to it. A `rust:1-slim-trixie` image has
  one. `netcfgd` for `aarch64-unknown-linux-gnu` is **1,774,416 bytes** against
  2,267,672 installed on x86_64 — about 22% smaller, and still **1.77× over
  §10.2's 1 MB embedded budget**, which is the first measurement that number has
  ever had on an architecture it was written for.

  Two things came out of doing it. The TUI needs the *target's* ncurses, so a
  cross build fails at `-lncursesw` until `libncurses-dev:<arch>` is installed
  or the TUI is compiled out — `make cross` says so now, having hit it. And
  **the size gate would be blind on aarch64**: `--no-default-features` produces
  a genuinely different binary, 23 KB less text and none of the 22 ncurses
  symbols, at *byte-identical* file size, because aarch64 links with 64 KB
  segment alignment. size-budget.txt already records that x86_64's 4 KB pages
  hide changes smaller than a page; on this target the blind spot is sixteen
  times wider, so a 1 MB budget has about sixteen distinguishable steps in it.

  Running is still untried, on any architecture. A cross build proves the tree
  compiles for another machine, which is the step before anybody can try it,
  not a substitute for trying.
- **No modem bearer has ever carried traffic** — Next item 1, and narrower
  than "never met hardware", which this line said until the AT helper falsified
  it. `helper/netcfgd-modem-mbim` is still written entirely against a fake
  copied from libmbim's own output and has seen no modem;
  `helper/netcfgd-modem-at` was written against a real Quectel EG916Q-GL, and
  what neither has done is bring up a bearer.
- **Suspend and resume have never been exercised**, per item 3, and it is the
  most-travelled path a laptop has.
- ~~**systemd-networkd detection has never been run against systemd-networkd.**~~
  **Done, and it needed no hardware** — only real root, because networkd drops
  privileges to `systemd-network` and cannot start in a user namespace, which is
  why it had gone unchecked. A privileged container ran systemd 257 over two
  dummy links, one with a `.network` and one without; `crates/netcfgd-host/
  tests/networkd/` holds the files it wrote, and the test uses those rather than
  a hand-written approximation.

  Two findings. The detector is **right** — `configured` for the claimed link,
  `unmanaged` for the other — and there is a **third state nobody had written
  down**: `pending`, a link networkd has seen and not decided about, which
  persisted for the whole run rather than flickering past. It is deliberately
  not a claim, and that is now a measured decision instead of an untested
  assumption; treating it as one fails the test. And every link file opens with
  `# This is private data. Do not parse.`, which netcfgd parses anyway — a
  trade, since the supported routes are `networkctl` and D-Bus and constraint 3
  keeps a bus off the mandatory path. What a format change costs is a warning,
  not a network.

Two things follow from this list, and both change what to work on.

**The bar and any future rewrite want the same work.** A rewrite is a
translation problem when the semantics are settled and the tests are accurate,
and a design problem when they are not — so every item here is simultaneously a
graduation criterion *and* the prerequisite for a rewrite ever being a safe
thing to attempt. There is no tension between proving this and refining it
later; there is a sequence, and this is the first half of it.

**The clients are the blocker, which is why item 5 outranks its number.** Every
entry above needs somebody living with netcfgd on real hardware, and today the
interface for that is `ncfg` plus a five-pane TUI, against a GUI that is a
three-tab viewer and a shim whose value assumes a NetworkManager applet the
operator does not have. **Nothing else on the list can start until the tools to
evaluate it exist.**

### Next, roughly in order

**Every item on this list is now closed, refused, or blocked on hardware.**
Items 4, 5, 6 and 7 are done; item 2 is half built and half refused with a
reason
([0077](doc/decision/0077-a-type-leaves-generic-when-every-property-is-answerable.md));
items 1 and 3 have needed hardware since they were written — a modem and a
laptop respectively, and nothing has been written for suspend/resume at all.

**So the next worker should not start here.** Start at *What would prove it*,
and before assuming an entry there needs hardware, check whether it needs root
or a toolchain instead: three entries that looked hardware-bound were not.
What is left on this list that is *not* hardware is in *Waiting on a decision*
below, and none of it is a worker's to settle.

**Item 5 is the top of this list regardless of its number, and the only entry
not blocked on anything.** The clients are behind what already sits underneath
them, and the operator this was written for has no NetworkManager applet — so
the shim, which the roadmap treated as the desktop answer, is not the fallback
that reasoning assumed. It ranks first because *What would prove it* cannot
start without it: every remaining item on that bar needs somebody living with
netcfgd on real hardware, and the tools to do that are what item 5 is about.
**Build the clients, then evaluate, then refine.**

**Item 6 is the wall a first evaluation hits**, and it arrived from somebody
asking whether the thing was ready rather than from any gate: a default install
refuses its own client and misdiagnoses why.

**Item 7 was the first entry here to arrive from asking what a network daemon
ought to do** rather than from a defect or a measurement, and it is now built.
What it cost was one term in a condition the planner already had, which is
what a feature looks like when the shape underneath it is right.

Where the last six pieces came from instead, in order: **a live flake nobody had
chased to the end**, and then each fix exposing the next
([0109](doc/decision/0109-a-daemon-that-does-not-answer-has-not-stopped.md)
through [0114](doc/decision/0114-one-second-is-one-constant.md)) — a stop that
reported success without asking, an access point that could never be noticed
dead, a deadline that stalled the whole machine, a watcher talking to netcfgd's
own sockets, a contract that created the artefact it warns about, and a
dismissal written in a sentence that turned out to be wrong. Four of those six
were found by **re-reading something this document already said** and measuring
it rather than believing it. That is the seam worth working when the list is
empty: the notes that say what *would* happen, the reasons for a deferral, and
the sentence that disposes of an alternative in half a line.

1. **Run the modem path against a real modem.** Everything is written and
   nothing has met hardware: `helper/netcfgd-modem-mbim` drives `mbimcli`
   against a fake whose output is copied from libmbim's own `g_print` calls.
   What no test can reach is a modem that does not behave — the 43 vendor
   plugins ModemManager carries are the measure of how common that is
   ([0043](doc/decision/0043-mbim-is-ours-and-the-quirks-are-a-table.md)).
2. ~~**The shim's remaining device types, which have everything they need now.**~~
   **Half done, and the other half is refused with a reason**
   ([0077](doc/decision/0077-a-type-leaves-generic-when-every-property-is-answerable.md)).
   A **VLAN** is a `.Device.Vlan` now: libnm asks for four properties and netcfgd
   observes all four, the id and the parent only because 0059 and 0060 needed them
   for the planner — constraint 6 in the direction it is meant to run, with no
   model change. An **IP tunnel stays `GENERIC`**: libnm asks for thirteen and
   netcfgd observes eight, with no encapsulation limit, flags, flow label, fwmark,
   path-MTU-discovery bit or TOS anywhere in the observation *or* the document.
   The item above was written from what netcfgd happens to observe rather than
   from what libnm asks for, which is the lesson: **a type leaves `Generic` when
   *every* property on the interface is answerable, not the ones somebody listed.**

3. **What a laptop still wants, in the order it will bite.** Settled so far: the
   four inert config keys (0061), rfkill (0062), the `down` and `post_down` hooks
   (0063), the `lease` hook (0064), DHCPv4 with busybox (0065), a lease's
   nameservers and search suffixes (0066, 0067), the `carrier` hook (0068) and
   joining a network without an editor (0069), an enterprise network from the
   command line (0087) and the rfkill event stream (0093). **What is left is one item, and it is the
   first that was never a defect report**: every entry below it is closed, ten of
   the fifteen found a defect older than the work itself, and suspend/resume is
   here because somebody asked what a laptop does that this tree has never
   simulated — not because anything went wrong:

   - ~~**dhcpcd's generated script has never been run by dhcpcd**~~ — **closed**
     ([0070](doc/decision/0070-a-client-is-stopped-the-way-it-was-started.md)),
     and it took one run on a machine with the package, as predicted. What it found
     was not in the script: **netcfgd could not stop a dhcpcd at all**, because the
     pid file carries the family and the stop did not name it. `tests/live/dhcpcd.sh`
     drives a real one now.
   - ~~**A DHCPv6 client is not stopped at all**~~ — **closed**
     ([0071](doc/decision/0071-a-client-with-no-socket-is-stopped-by-the-pid-it-wrote.md)).
     dhcpcd takes `-6 -k`, the family being 0070's rule with a parameter; odhcp6c
     has no socket and no `-k`, so it is told where to write its pid and stopped by
     it, sharing udhcpc's one function rather than a second copy of it.
     `delegation.sh`'s teardown used to be `pkill -f odhcp6c` and a truncated
     prefix file — the test doing the two things netcfgd could not — and is an edit
     to the document now.
   - ~~**dhcpcd's own hooks still write `/etc/resolv.conf` from a DHCPv6 lease**~~
     — **closed**
     ([0072](doc/decision/0072-dhcpcds-own-hooks-are-replaced-or-silenced.md)),
     and measured before it was fixed: a real dnsmasq, a real `dhcpcd -6`, and
     `nameserver 2001:db8:44::53` in the file netcfgd owns. The v6 client is
     *silenced* (`-C resolv.conf -C hostname`) rather than given netcfgd's script,
     because the report is one file per interface and two clients on one interface
     would clobber each other's `dns=` lines on every renewal. ~~What a v6 lease
     says about names therefore still reaches nothing~~ — **closed**
     ([0086](doc/decision/0086-two-clients-on-one-interface-need-two-files.md)),
     and the fragment directory that record named is what it took. `reported/` is
     still one file per interface and still the documented contract, with one
     writer by construction; `reported.d/<interface>/<source>` is where netcfgd's
     *own* generated writers go, because netcfgd starting a second client on one
     interface is a situation only netcfgd creates. **A v6-only network resolved
     nothing at all** until this — dnsmasq sent it, dhcpcd received it, and the
     hook that would have used it was the one 0072 silenced. It also deleted
     `DhcpcdHooks`: with the v6 client given a script, nothing constructs
     `Silence`, so every dhcpcd netcfgd starts gets `-c` and there is no argument
     for one that does not.
   - ~~**One hook phase still does not fire**~~ — **every phase fires**
     ([0096](doc/decision/0096-taking-an-interface-down-is-more-than-one-moment.md)).
     `pre_down` was the last, and building it found that the fix was bigger than
     a hook: netcfgd's plan for disabling an interface was `link.down` alone, and
     `link.down` **flushes IPv6 and leaves IPv4 behind**, so a disabled interface
     kept a stale address netcfgd still recorded as its own — in one family and
     not the other. The teardown a `pre_down` hook needs and the fix for that
     address are one change. `portal` was the one before
     ([0095](doc/decision/0095-a-portal-check-fetches-the-operators-url.md)),
     which also closed the last of 0061's inert keys: `portal_check` is an
     operator's `http://` URL rather than a boolean, netcfgd has no default,
     and `https` is **refused** because a portal detects by intercepting and
     TLS exists to stop interception — an `https` probe reports no portal on
     exactly the networks it is for, which is 0061's own example corrected. `roam` was
     the third and now fires
     ([0091](doc/decision/0091-a-roam-is-something-the-supplicant-tells-netcfgd.md)),
     from a watcher thread attached to each radio's control socket. **Push, not
     poll, and that was worth re-checking rather than inheriting**: netcfgd asks
     a station nothing during an observation, so the alternative meant a
     `STATUS` round trip per radio on every netlink event — and it could still
     miss a station that moved and moved back between two of them. Unlike
     `drift` it is *not* de-duplicated: drift is a condition that persists and a
     roam is a thing that happened, so a station that moved back and forth
     moved twice.
     `drift` was the fourth and now fires
     ([0084](doc/decision/0084-the-drift-hook-fires-where-nothing-is-applied.md)),
     and it is the only one of the eleven that is **not a plan action**: under
     `on_drift = "report"` netcfgd applies nothing, so a planned hook would never
     run and the policy whose entire purpose is "tell me, do not touch it" would
     tell nobody. It fires from the daemon at detection, once per drift rather
     than once per netlink event — measured, because without that guard three
     unrelated link add/deletes turn one hook run into seven.
     `up` was the fifth and fires
     ([0076](doc/decision/0076-the-up-hook-is-the-moment-a-link-is-live-and-bare.md)):
     the one moment where the link is live and nothing is addressed, which is
     what `pre_up` cannot see and `post_up` is too late for. 0063's machinery for
     reporting a phase that *cannot* fire stays, and the test that a config using
     all eleven draws no warning now fails if a twelfth is added unwired.
   - ~~**`ncfg secret set NAME` does not exist**~~ — **closed**
     ([0075](doc/decision/0075-a-secret-is-stored-by-a-command-that-never-shows-it.md)).
     The value is never an argument, never echoed, and the file is 0600 from the
     moment it exists; an existing secret is refused rather than replaced unless
     `--replace` says so, because one of the things it stores is the key 0042
     calls irrecoverable. It also says which blocks refer to the name, which is
     what turns a typo into a sentence instead of a backend failing an hour later.
     0069's prompt *moved* rather than being written twice, and the two
     diagnostics that pointed elsewhere now point at the command — which is what
     the item was really about. **Nothing forgets a network** either: `rm` on the
     file is the whole of it, and an `ncfg wifi forget` would take the secret with
     it the way the shim's delete path does.
   - ~~**An enterprise network cannot be added from the command line.**~~ —
     **closed**
     ([0087](doc/decision/0087-an-enterprise-network-is-a-form-and-a-flag-list-can-hold-it.md)).
     "A form and not a flag list" was the right diagnosis and the wrong
     conclusion: the form part is that *which* fields are needed depends on the
     method, and that is expressible as refusals — TLS presents a certificate,
     the other three present a password, and every method needs an identity.
     The prompt follows the method too, because a PEAP password typed into a
     prompt saying "passphrase" is a network that never joins. What it found is
     the better half: **netcfgd could not configure an EAP network that pinned
     no CA certificate**, because the compiler pushed a `Diagnostic` — the only
     severity it has, and fatal — under a comment reading "Not an error". 0017
     had rejected exactly that behaviour and 0008's model has `ca_cert :
     string?`. It is a plan warning now. `dot1x` on a wired port is still an
     editor job, and is a smaller one: no SSID, no priority, no hidden flag.
   - ~~**`accept_ra` is unmanaged**~~ — **closed**
     ([0073](doc/decision/0073-a-document-that-asks-for-slaac-makes-the-kernel-listen.md)).
     The kernel's default means "accept unless this interface forwards", so
     `config = "slaac"` on a router's WAN — or in a container, which usually
     forwards — obtained no address while the apply reported success. netcfgd
     writes `2` where an advertisement would otherwise be ignored, nowhere else,
     and hands it back only where it wrote it. `tests/live/slaac.sh` drives a real
     advertisement from a real dnsmasq.
   - ~~**Nothing reads `/dev/rfkill`'s event stream**~~ — **closed**
     ([0093](doc/decision/0093-a-switch-being-flipped-is-not-something-to-wait-for.md)),
     and this was the last item on the laptop list. *Blocking* a radio usually
     takes the interface down, so netlink reported it; **unblocking** one
     produced nothing at all until something else happened, so a machine could
     sit with a working radio and a plan still saying it was off. A watcher
     reports `KernelChanged` — the same answer netlink gets, because what
     changed is something an observation already reads. Read-only
     structurally: the write path on that device blocks every radio, and not
     opening for writing is how 0062's "report, do not overrule" stays a
     property of the code.

4. ~~**The "is it still what the document says?" question has one open corner
   left.**~~ **Closed — every corner of it has an answer now.** Daemons, kernel objects, secrets, unread files and now *whether the
   process is there at all*
   ([0078](doc/decision/0078-a-record-is-a-memory-and-a-process-is-a-fact.md))
   all have an answer. Twice this list has predicted the next one and been wrong —
   0053 guessed at a backend netcfgd did not start, and the answer was a WireGuard
   device it creates itself; then the question turned out not to be about
   configuration at all, but about a pid. What is genuinely left:
   - ~~**a supplicant and an access point are not liveness-checked**~~ — the
     supplicant is, in both senses: alive
     ([0080](doc/decision/0080-a-socket-outlives-the-process-that-bound-it.md))
     and **answering**
     ([0098](doc/decision/0098-a-supplicant-that-bound-its-socket-and-stopped-answering.md)).
     0085 recorded the second as "a real piece of work rather than a line", and
     re-measuring rather than believing that is what closed it: `connect_within`
     already pings inside the connect with the deadline as a parameter, and
     `netcfgd-observe` already depends on a backend crate for exactly this shape
     of question. A wedged supplicant has a live pid, a socket on disk, and looks
     from every other angle exactly like one that has not associated yet. The
     first half
     ([0080](doc/decision/0080-a-socket-outlives-the-process-that-bound-it.md)):
     `-P` gives it a pid file, and that turned up a second defect hiding behind
     the first — the *start* path also treated the socket as proof, so a plan that
     had correctly decided to start one found the dead supplicant's socket and did
     nothing. ~~**hostapd is deliberately left out**~~ — **closed**
     ([0110](doc/decision/0110-an-access-point-that-died-stayed-running-forever.md)).
     The reason it was left out — nothing here could run it, because `ap.sh`'s
     hostapd never starts on a dummy and a real radio needs `hwsim.sh` and real
     root — was true when 0080 wrote it and stopped being true when 0109 needed
     a fake hostapd in a particular state and produced one with a signal. An
     access point was the **one backend netcfgd could never notice had died**:
     `running` came from the record, `backend_pid_file` had no arm for it, so
     nothing ever contradicted the record. A hostapd that crashed stayed
     `running: true` for as long as netcfgd was up, the planner had nothing to
     do, and 0079's restart could not fire. It takes `-P` now, the fake takes a
     `--pidfile` to match, and `acl.sh` kills one with `SIGKILL` so that every
     artefact says it is there except the pid;
   - ~~**a daemon that is alive and wedged still counts as running**~~ — **closed**
     ([0085](doc/decision/0085-a-daemon-that-does-not-answer-is-not-running-well.md)),
     and it was not a missing check. netcfgd has asked hostapd for its station
     lists on every observation since 0052, under a one-second deadline, and
     **threw the failed round trip away** — the answer was computed every time
     and `running: true` went on the socket over the top of it. `answering` is
     an `Option<bool>` beside `running`, separate for 0078's reason: one is a
     fact about a process and the other is a fact about behaviour. It is a
     warning and deliberately **not a restart** — netcfgd cannot tell a wedged
     daemon from a slow one, and `acl.sh` has already seen a *healthy* fake miss
     that deadline under load, so acting on the reading would take working
     access points off the air on busy machines. Supplicants answer it too
     ([0098](doc/decision/0098-a-supplicant-that-bound-its-socket-and-stopped-answering.md)),
     and each kind that gains a round trip gains its own noun in the warning in
     the same change — "the backend on wlan0" is the least useful true thing
     available on a machine running both;
   - ~~**restarting is unconditional**~~ — **closed in the same session, because
     it was a live defect rather than a future concern**
     ([0079](doc/decision/0079-netcfgd-stops-restarting-what-will-not-stay-up.md)).
     Measured rather than reasoned about: a daemon that lived half a second, on an
     interface set to `reconcile`, went from 1 start in twelve seconds before 0078
     to **181** after it. netcfgd tries five times and then stops and says so. What
     it deliberately does *not* stop is a daemon that comes up and dies later —
     each of those is a real event and restarting is the right answer.
   - **Suspend and resume: measured on a real S3 since 2026-11-11 (10.809).**
     Closing the lid is the most-exercised path a laptop has and the only item
     here that arrived by *asking what was missing* rather than by a defect.
     `make hull-suspend`, on hull's `(sleep true)`, now answers all four
     questions below on a 150-second suspend to RAM: the station rejoins as fast
     as a plain supplicant does, the lease that ran out asleep is renewed, the
     rfkill watcher still hears, and the confirm window pauses (10.665). Its
     rig check found one fault first (10.791). **What is still unmeasured**:
     s2idle, which hull does not wake yet; hibernation, which hull can do and the
     rig does not ask; a real radio rather than mac80211_hwsim, whose access
     point stops beaconing across a resume (10.809); and the one resume watched
     on the holder's laptop (10.338) stays the only one on hardware.

     Much of what it needs exists by construction, which is why this is a
     verification item rather than a feature. A resume brings the link down and
     up, so netlink reports it; the loop has a five-second backstop for anything
     netlink does not say; the rfkill watcher catches the hardware block many
     laptops apply across a suspend; and the confirm window is an absolute
     `deadline_epoch` in `/run/confirm.json` rather than a monotonic timer, so it
     keeps running while the machine is asleep instead of freezing — the trap a
     `CLOCK_MONOTONIC` deadline would have walked into, since that clock does not
     advance across a suspend and `CLOCK_BOOTTIME` is the one that does.

     ~~What that same design does next has not been decided~~ -- **decided by
     the holder and built, 10.665**: a window pauses while the machine sleeps,
     so the operator who opens the lid has the time that was left rather than a
     revert. Wall-clock still means a resume-time NTP correction can move an
     open window's deadline.

     Worth measuring specifically, in the order it will bite: whether a lease that
     expired during the suspend is renewed or silently stale; whether the
     supplicant is still associated and, if not, how long netcfgd takes to notice;
     whether the rfkill watcher's blocking read survives the suspend or returns an
     error nothing handles; and what the confirm window does across the lid.
     `tests/live/` cannot suspend a machine; `make hull-suspend` does (10.809).

     ~~The fourth was a unit test on a clock somebody moves~~ — **done**, and it
     needed a seam before it needed a test. `expired` and `remaining` read
     `SystemTime::now()` *inside* the comparison, so neither "the machine slept
     through the window" nor "something moved the clock" could be expressed at
     all; `expired_at` and `remaining_at` take the clock as an argument and the
     original two delegate. **The unreachable case, not the unimportant one** —
     which is worth remembering the next time a gap looks like nobody caring.
     The window closes across a sleep, and the wall-clock cost is pinned beside
     it: stepped back an hour, a window with 60 seconds left has an hour and a
     minute. Neither is asserted to be *right*, because that is the decision
     above that nobody has made.

5. **The three UIs, and the one of them that is a prototype.** Two gaps found by
   building the tree rather than reading it, and one correction to who the
   clients are *for*.

   - **The GUI is far behind its own client library.** `gui/` builds cleanly
     (`cd gui && make` against Qt 6) and offered **three tabs — devices, plan,
     events — and three actions: `device`, `up`, `down`**, while `client/`
     underneath it already implemented apply, confirm, revert, plan-of, monitor,
     tiers and hello. The window was never blocked on plumbing, so the cheapest
     real progress is spending what is already there.

     **A wifi tab is the first of that spent** — scan, join, disconnect, and a
     radio's current state, in the TUI's vocabulary so that the two clients name
     one thing once. The wireless half of `client/` did not exist either and was
     written with it: the C library had no wifi call at all, only the generic
     request, so the models went below the seam where 0116 and `gui/project.md`
     section 3 both say they belong. **Which links are radios moved down with
     them**, because "is this a radio" is not a visual question — though it is
     now the same heuristic in two languages, which is exactly the drift 0116
     names and does not yet fix.

     What it still cannot do is **add** a network, and that is a boundary rather
     than a gap: the socket has no request for it, because 0013 puts joining a
     known network in the `wifi` tier and 0069 makes adding one *writing a file*.
     So no passphrase is entered and none can be read back (0029, 0031), and an
     access point with no `network` block is listed, greyed, and given no join
     button rather than a refusal after the fact.

     **And this is the blocker for daily-driving, with a real decision under
     it.** `ncfg wifi add` writes `conf.d/wifi-<id>.conf` at 0644 and a secret
     at 0600 into the config directory, which is root's. A GUI running as the
     desktop user cannot do that, and the socket deliberately offers no way to
     ask the daemon to. So an operator can join networks somebody already wrote
     config for and no others -- which on a laptop means every new café needs a
     terminal. The options are not obviously ranked and each gives something
     up: a privileged helper (a polkit-shaped dependency constraint 3 avoids),
     an `admin`-tier socket request that writes config (making the daemon an
     editor of its own authority, against constraint 1), or the shim's route,
     where a privileged adapter already accepts exactly this from a desktop
     ([0030](doc/decision/0030-a-gui-is-an-editor-of-config-files.md)) and
     netcfgd's own GUI would be the odd one out. **Settled in
     [0117](doc/decision/0117-adding-a-network-is-a-typed-request-not-a-written-file.md)**:
     a `wifi_add` carrying typed fields, never config text and
     never a path, because a config file may name a hook whose `run_as`
     defaults to root — so the cheapest option, a group-writable config
     directory, is group-writable root code execution and the obvious answer is
     the one that quietly grants the most. **Built**, with the renderer, the
     paths, the id validation and the compile-it-back check moved to
     `netcfgd_host::wifi_profile` so there is one writer.

     The move immediately justified itself. The round-trip check compared the
     enterprise fields one by one; a first pass at sharing it kept only "a
     network with this id exists", and the test whose own comment says breaking
     that comparison leaves every other test green is what caught the loss.
     Validation lives **inside** the writer rather than in its callers, because
     with a socket request the caller is a remote client and an id is joined
     onto a directory twice. Driven against a real daemon: a network written
     with an `@secret:` reference and the credential at 0600, a duplicate
     refused, and `../../../tmp/pwned` refused with nothing written.

     ~~**What is left is the clients.**~~ **Done.** `ncfg_client_wifi_add` takes a
     typed `ncfg_network_t` and is the only call in that library carrying a
     secret -- it wipes its request buffer through a volatile pointer, because a
     plain `memset` to a local about to leave scope is a write a compiler may
     drop. The GUI's dialog opens from a selected scan row, so the SSID is the
     exact octets the radio saw rather than something retyped: a network whose
     name does not render as text is precisely the one somebody types wrongly.
     The passphrase field is `Password` echo and is cleared before the dialog
     closes, and `add` is offered only for a row with no `network` block --
     the mirror of `join`, which is offered only for a row that has one.

     Driven against a real daemon: a secured network written with `@secret:` and
     its credential at 0600, an open network written with **no secret file at
     all**, a duplicate refused by name, and an SSID of `cafe\0` keeping its hex
     because the label cannot carry the trailing NUL.
   - ~~**M8's tray applet does not exist.**~~ — **written**, and it is the one
     thing a GUI gives that `ncfg` and `ncfg tui` structurally cannot: an
     answer to "am I on the network" costing no window and no command, on a
     desktop that has no NetworkManager applet to fall back to. State at a
     glance, disconnect, show, quit -- and since 10.590, joining a saved network
     in range. **It does not scan on its own** -- a scan blocks for seconds and
     transmits probe requests, and doing that because somebody opened a menu
     would be wrong twice, so a scan is a menu entry the operator chooses --
     and it offers nothing needing the admin tier bar the profile switch,
     because a menu is the wrong place to change a machine without showing the
     plan first. Absent tray, `create()` returns nothing and the
     window behaves as it always did; `--tray` on a desktop without one
     complains on stderr and shows the window, which is the daemon's own
     convention rather than a modal that blocks startup on the machines least
     likely to have somebody in front of them. The icon is painted rather than
     shipped, so the tree still has no image assets.

     ~~**Unverified: the icon itself.**~~ **The icon is verified; the menu is
     not, and the split is measured rather than assumed.**
     `QSystemTrayIcon::isSystemTrayAvailable()` is false under *both* the
     offscreen and the minimal platform, so `create()` returns nullptr and
     there is genuinely no object to drive — the menu, the refresh and the
     disconnect do want the laptop. The **icon does not**, because this tree
     paints it rather than shipping it, so `gui/tests/tray_icon` renders both
     states and compares pixels.

     **What that checks is not that something was drawn.** It is that the two
     states draw something *different* — an indicator identical connected and
     disconnected is not an indicator, and it would pass any test that only
     asked whether a pixmap came back. Both breaks were run: painting both
     states in one colour fails "the two states are not the same picture", and
     removing the arcs and the dot fails the ink counts at 0 pixels against 136.

     `painted_icon` and `state_icon` left the anonymous namespace to become
     statics on the class, which is the cost of this and worth naming: they are
     the only part of the tray reachable without a host, and the header says so
     rather than leaving a reader wondering why they are public.

     **A verified non-finding, since it looked like this tree's recurring
     bug.** `state_icon` falls back to the painted icon when
     `QIcon::fromTheme(name).isNull()`, and a wrong emptiness test is the shape
     that has bitten here twice — a link-local making "has an address" true
     forever, and an empty action list making "nothing to do" true on the one
     plan consent exists for. Measured against a hand-built theme that exists
     and lacks `network-wireless`: `isNull()` is correctly true, and a name the
     theme *does* have comes back non-null with a 22x22 pixmap. The test is
     right, and this is recorded so nobody re-derives it.
   - **The shim is not the fallback it was assumed to be.** The reasoning that
     tier 1 and 2 cover a desktop assumes the operator *has* an NM applet, and
     this one does not — the current tool is `nmtui`. So **`ncfg tui` is the
     surface that matters**, `netcfgd-nm` is worth much less than its
     completeness suggests, and 0036's ceiling means no NM client will ever drive
     a VPN, a modem or an access point anyway. Weight the native clients
     accordingly.

   **Design them against `fuzzypickles`, which has the same three apps and
   solved the layering.** Its `cli/`, `tui/` and `gui/` all sit on one C
   `client/`, and its `tui/Makefile` states the rule outright: *"Deliberately
   thin: everything non-visual lives in client/, shared with the others."*
   netcfgd has the same four directories and does **not** follow that rule --
   `ncfg` and `ncfg tui` are Rust inside `crates/netcfgd-cli`, and only the GUI
   uses the C `client/`. **Two implementations of one socket protocol**, which is
   the shape that produced [0082](doc/decision/0082-one-operation-has-one-name.md)
   and [0083](doc/decision/0083-the-tag-is-the-name.md) when a plan and a
   journal disagreed about what an op was called, and the shape section 10
   already records under *two lists of the same thing have already drifted*.

   What is **not** settled, and is a decision rather than a task: the Rust CLI
   shares `netcfgd-model` and `netcfgd-proto` as types, which a C client cannot,
   and constraint 7 wants `ncfg plan` in the smallest build. Rewriting `ncfg` in
   C to match the sibling would trade a real property for symmetry. The
   harmonisation worth having may be the *shape* -- three thin apps, one
   vocabulary, nothing non-visual in a view -- with both clients pinned against
   `doc/schema/socket.json`, which is the witness that already catches this
   class of drift. **Raise it before building it**: this is a cross-project
   design question, and `harmonization.md` is explicit that extracting or
   aligning shared technology is its own deliberate piece of work rather than
   something done while in one repo. **`make conformance` is the first half of
   the prerequisite 0116 names** — it diffs what the two clients extract from
   one witness, so the vocabulary they share is checked rather than promised.
   The protocol *specification* is still missing, and remains what a third
   implementation would need. **Settled in
   [0116](doc/decision/0116-a-client-that-needs-the-model-is-rust.md)**: the
   shape harmonises, the language does not, and the dividing line is the model
   — `ncfg` needs the compiler and planner locally so constraint 7 keeps it
   Rust, while `ncfg tui` is a pure socket client and a *new* socket-only client
   should prefer C over `client/`. The TUI is deliberately not moved.

6. **A default install refuses its own client, and says the wrong thing about
   why.** Every tier defaults to root
   ([0013](doc/decision/0013-three-things-a-caller-may-be-allowed-to-do.md)),
   the socket's mode follows the policy, so a desktop user opening the GUI is
   refused — and was told `Permission denied. Is the daemon running?`, which
   sends them to `systemctl` and the journal for something that is in a config
   file. **The diagnostic is fixed** in both clients, and the Rust one had the
   sentence written four times, three of them terse: one diagnostic in four
   places is one that is right in at most one of them, and this was wrong in all
   four for the case that matters.

   **What to do about the wall itself is
   [0118](doc/decision/0118-two-ways-to-be-allowed-and-one-of-them-is-visible.md),
   decided and half built.** The group half is done: the package reserves
   `netcfgd`, empty, and `ncfg control show|set` writes the policy typed —
   three principals, never config text, for the reason `wifi_add` is typed.

   **Building it found a language constraint the decision had not anticipated,
   and it is worth knowing beyond this feature.** A drop-in cannot adjust one
   key of `global`: §3 makes redefining a block a compile error and `override`
   replace it *whole*, deliberately, so that last-wins is never silent.
   Measured, because the failure is quiet and severe — `override global {
   control { ... } }` beside a `global` naming `write_resolv_conf` compiled to
   `mode: none`. **Writing a policy drop-in on a configured machine would take
   that machine's name resolution away in order to change who may open a
   socket.** So `set` writes the file only where no `global` block exists, and
   otherwise refuses with the exact `control { ... }` text to paste. Editing a
   block inside a file a person wrote is the other answer, and splicing the
   file that decides who may configure the network is its own piece of work
   rather than a detail of this one.

   **Both halves of 0118 are built.** `ncfg control set` edits the `global`
   block where it lives, with the invariant that the compiled document may
   differ in `globals.control` and nowhere else -- and breaking the splicer to
   *move* a line did not fire that check, correctly, because the meaning was
   unchanged; only swallowing a key did. The client's access tab is the other
   half: read-only until `Administrator Mode...`, then live inside a red frame,
   with Apply shelling out to that same typed command through pkexec, kdesu or
   `sudo -A`, and printing the command where none of those exists.

   **0118's shape, restated**, because it is the part of this item worth
   remembering: two ways to be allowed — a reserved group the packages create
   empty, and an administrator mode in the client on KDE 3.5's pattern,
   read-only until the operator authenticates as root, **surrounded by a red
   frame while it is live**, editing the `control` block and nothing else. The
   frame is the argument: polkit prompts per action and leaves nothing on screen
   saying whether you are privileged *now*, and a mode is a thing you can look
   at. It does not contradict 0117's refusal of a privileged helper, because
   that refusal rested on `wifi_add` being strictly better — and you cannot ask
   the daemon for permission to ask the daemon, so the option that lost on merit
   there wins here on necessity.

   ~~**The frame has never been drawn.**~~ **It has now, and this was never
   blocked on a laptop.** Qt's offscreen platform runs the real paint path, so
   `gui/tests/access_frame` builds the view, drives `unlock` through the
   meta-object rather than reaching past it to the private setter, and *counts
   pixels*: 5,468 of `#c00000` while privileged and **zero** before. A mode
   nobody can look at is the feature not existing, which is why this one
   property of 0118 is worth a pixel test instead of a state assertion.

   **The pair is what makes it evidence.** Breaking the frame to never be red
   fails "the red frame is drawn"; breaking it to be red *always* fails "no
   administrator red on screen" — and that second one is the bug that matters,
   because a border that is always on says nothing about whether this window is
   privileged now. A one-sided test would have passed it. Both were run. The
   probe also hard-codes the colour rather than reading the constant out of the
   code under test, which would have agreed with it however it changed,
   including into something that is not red.

   **Reading TDE's actual code found that the frame meant the wrong thing, and
   [0120](doc/decision/0120-the-red-frame-is-a-process-boundary.md) fixes
   it.** In `ConfigModule::runAsRoot()` the red frame surrounds a **separate
   process running as root**, started by `tdesu` *before* the frame exists and
   embedded through XEmbed. netcfgd's reddened on a bool, with nothing
   authenticated and no privileged process anywhere — 0118's own text said
   "read-only until the operator authenticates as root" and the code did not do
   that. The frame is a **credential boundary made visible**; a border that
   reddens because a client set a flag says nothing, because the client could
   set the flag at any time. The operator's version of the same argument: an
   editor that opens before authentication is a form that lies about what it
   can do.

   So `Administrator Mode` now starts `ncfg control helper` through the
   elevator, and the frame reddens **only on `ready uid=0`** — a checked claim
   about the process on the other end, because an elevator that silently did
   nothing would otherwise put a red frame around an unprivileged window.
   Editors open on that same event and nothing else; Apply writes three typed
   principals down the pipe with no second prompt; the protocol ends at
   end-of-file, so the helper cannot outlive the window that authenticated it.
   **Qt still never runs as root** — 0118 refuses that and 0120 keeps the
   refusal, which is why the privileged half is a toolkit-free subcommand
   sharing the CLI's one `write_policy` rather than a root GUI.

   TDE's concrete details came with it: the palette built *from* red with the
   Background role put back, so the border is red while the interior keeps the
   theme's colour (a stylesheet border cannot do that — it also restyles the
   children); `Box | Raised` at `lineWidth 2, midLineWidth 2`; and the
   uncoloured framed notice for the *unprivileged* state, which is the half of
   the pattern easiest to leave out and what keeps red meaning one thing.

   **The probe drives all of it through PATH**, which is what chooses the
   elevator: a fake `pkexec` saying `ready uid=0` for the privileged case and
   one saying `ready uid=1000` for the case that must be refused. Neither needs
   root or a session. Breaking the uid check fails exactly one assertion;
   reddening unconditionally fails four.

   **It found a crash on its first run.** `waitForFinished` runs an event loop,
   so the helper's `finished` signal was delivered *inside* `stop_helper`,
   `helper_finished` nulled the member, and the rest of `stop_helper`
   dereferenced it. The pointer is taken into a local and the member cleared
   first now. That path runs on every normal exit and had never been executed.

   **The privileged half is tested as a parser and as a process.** Its grammar
   is a unit test stating what it *refuses* — a shell command, a path, a file,
   wrong arity, a bad principal, `SET` in capitals — because "the one command
   works" is the easy half and "nothing else does" is the half that matters
   when the process is root. A second test proves a refusal writes nothing at
   all, which is a different claim from returning an error. Breaking the verb
   check fails exactly one line; breaking the arity check fails a different
   one, each named in the assertion.

   `tests/live/control_helper.sh` drives the real process for what a unit test
   cannot reach: the ready line, end-of-file ending it, and **a bound on what
   it will read**. That last one was a genuine gap — the helper used
   `lines()`, which allocates whatever it is sent, in a root process reading a
   pipe. `netcfgd-proto` bounds the socket at `MAX_LINE` for exactly this
   reason and the helper had no bound at all. It is 4 KB now, sized to a verb
   and three principals rather than to memory, and over it the helper says so
   and **stops rather than resynchronising**: whatever follows an over-length
   line is the tail of something nobody can parse, and treating that as fresh
   input is how a parser gets fed a command its sender never wrote. Removing
   the bound makes the script fail with a 5 MB principal in the diagnostic,
   which is what it looks like when it is missing.

   **The elevator's *choice* is verified; its *prompt* is not, and the two
   were being counted as one unverified thing.** `QStandardPaths::findExecutable`
   reads PATH, so PATH is the whole harness and the order is a table:
   `pkexec`, then `kdesu`, then `sudo -A`, then nothing. The last case matters
   most — **`sudo` without `SUDO_ASKPASS` is refused**, because it would ask
   for a password on a terminal a GUI does not have and wait forever with
   nothing on screen. That guard is one `&&`, and dropping it fails exactly the
   assertion that names it. Whether a real agent's dialog behaves still wants a
   session; which program gets asked never did.

   **Building the probe found a real defect beside it, and it is the kind this
   item is about.** The `this user` row took its name from `$USER`. That is not
   identity: any parent process may set it to anything, it survives an `su`
   that does not reset it, and some session launches do not set it at all —
   while this string decides *whose* name is written into a policy granting
   access to configure the network. Measured, all three cases: with `USER=root`
   the environment says `root` and `getpwuid(getuid())` says the real account,
   so the client wrote `user:root` **under a label reading `this user`**; with
   `USER` unset it wrote `user:`, which `Principal::parse` refuses — correctly,
   but only after the operator has been asked for a root password.

   It asks the kernel now, and refuses before elevating rather than after. The
   probe makes the environment lie, which is the only way that proves anything;
   putting `$USER` back turns three of its four assertions red and leaves the
   fourth green, because the fourth is the one that agrees either way on a
   machine where the environment happens to be honest. **This was the only such
   site in the tree** — checked across the Rust, C and C++ sources, not
   assumed.

   Two things found by wiring the probe in. `gui/`'s `clean` was
   `rm -rf $(BUILD_DIR)` with no check that the variable is non-empty and
   relative, which build-and-commit.md requires of exactly this shape; it
   refuses both now. And the GUI was building at qmake's default **`-O2`** —
   the guidelines ask for `-Os` and say that in a Qt project file it means
   saying so rather than accepting the default. Saying so took the binary from
   360,216 to 291,712 bytes, **19% for two lines**.

7. ~~**An uplink is chosen by carrier, and nothing ever asks whether it
   works.**~~ **Built** ([0119](doc/decision/0119-a-probe-is-an-observation-and-a-failing-uplink-loses-its-routes.md)),
   and small because the planner already had the answer: it withheld a
   preference-ranked interface's routes without carrier, and a link failing a
   probe is a black hole for the same reason, so the condition grew one term.
   A probe is an observation, the exit status is the answer, and the counts are
   asymmetric config — three failures to withhold, two successes to restore.
   `None` is not `Some(false)`: a link nobody probed keeps its routes.

   Two things worth carrying forward. The keys are `down_after`/`up_after`
   because **`up` and `down` are reserved hook phases** — `down = 2` inside a
   block parses as the head of a hook body, which is a grammar collision rather
   than a naming preference. And both new fields are `skip_serializing_if`, so
   the witness samples carry them *filled*: the same gap the scan report had,
   avoided rather than discovered this time.

   Both things 0119 left open are now built. **`hold_down`** is a minimum dwell
   in seconds, zero by default, and it exists because the counts are not the
   whole brake: a link alternating in *runs* — three bad, two good, three bad —
   satisfies both counts and moves the default route every cycle, just at a
   longer period. The dwell suppresses the change and not the running, so the
   counts stay current and the verdict at expiry reflects what has been
   happening rather than one stale result. **`ncfg explain` names the command**,
   beside carrier rather than after the addresses — it answers the same question
   and is the harder one to guess at, since a link with carrier and no routes
   reads as a netcfgd bug until something says a program was asked and said no.

   The dwell's test is the flapping link itself, and it is a **pair**: with no
   dwell the verdict changes nearly every run, with one it changes once. The
   first is what makes the second mean anything — deleting the enforcement turns
   the dwell test red and leaves the no-dwell test green, which was checked
   rather than assumed. It compiles its config from text rather than building a
   struct, so it also proves the new key survives the lowering.

   ~~**An uplink is chosen by carrier.**~~
   netcfgd has **no reachability probe and no probe-driven failover**, and this
   is a gap rather than a decision — no record refuses it, and the words
   `failover`, `mwan` and `dead gateway` appear nowhere in the tree. The only
   `ping` in it is `wpa_supplicant`'s control-socket `PING`, which asks whether
   a *daemon* is answering, not whether a *route* works.

   What exists is adjacent and is not this. **`preference` ranks uplinks and
   switches on carrier**, which is what a laptop wants when a cable is unplugged
   and useless when the cable is plugged into a switch that has lost its own
   uplink — the carrier is up, the link is dead, and netcfgd keeps preferring it.
   **`portal_check`** fetches a URL **once**, when the interface becomes
   addressed, and fires the `portal` hook; it is captive-portal detection, not a
   repeating health check, and its result feeds a hook rather than the planner.
   Hooks are **outputs**: an `on carrier` hook can run `curl` today and has no
   way to tell the reconciler what it learned. That missing direction is the
   feature.

   It earns its place on the constraints rather than despite them. Constraint 9
   asks whether something is common real-world networking, and dual-WAN failover
   is one of the most-installed things on an OpenWrt box; constraint 6 asks
   whether a local operator would want it in their own file, and "use the cable,
   but fall back to LTE when it stops reaching anything" is exactly that. It
   needs no new dependency: netcfgd already runs as root and already executes
   hook programs, so an arbitrary checker — `ping`, `curl`, `wget`, a script —
   costs nothing the hook runner does not already pay.

   **The shape that fits this architecture: a probe result is an observation,
   never desired state.** The config says what to prefer and under what
   condition; the probe outcome joins observed state beside carrier and address;
   the planner does what it already does with a difference between the two. That
   keeps §2's determinism intact — the *document* stays byte-identical from the
   same config, and only the observation moves — and it means `ncfg plan` can
   explain a failover in the same sentences it uses for everything else, which
   is the product.

   Four things to get right, and they are where every implementation of this is
   wrong first:

   - **Hysteresis is the feature, not a refinement.** A probe-driven failover
     that flaps is worse than none, because it moves the default route under
     live connections. It needs consecutive-failure and consecutive-success
     counts and a hold-down, and those belong in the config where an operator
     can see them, not as constants.
   - **A reachability probe is the opposite of `portal_check`, and conflating
     them is a bug.** [0095](doc/decision/0095-a-portal-check-fetches-the-operators-url.md)
     makes portal detection plain `http://` **because** a portal intercepts and
     TLS prevents exactly that. A reachability probe wants the opposite
     guarantee — that it reached the real destination — so it wants TLS, or a
     known response, or both. Two questions that look alike and want contrary
     transports.
   - **It changes the route the operator may be connected through**, which is
     the hazard commit-confirm exists for, except netcfgd initiates it. Whether
     an automatic failover arms a window, and what reverting one would even
     mean while the probe still fails, is a decision to make before the code.
   - **An exit status is the contract.** `ping`, `curl -f` and a custom script
     already agree that zero means reachable, which is why an arbitrary program
     works here at all -- and it is the same shape as `HookRef`, so the probe
     should be a reference with a hash and a timeout rather than an inline
     command line (§2.2).

Longer-range direction is in [0036](doc/decision/0036-the-shim-is-not-the-roadmap.md) and governed by constraint 9: VPN's second half (ipsec, where strongswan and libreswan disagree about nearly everything), complete wifi as configuration surface over `wpa_supplicant`/`hostapd`, teaming stays dropped in favour of bonding, Open vSwitch is out, and SNMP switch management is a fleet-tree concern rather than a single-host one. [0115](doc/decision/0115-the-way-back-in-is-not-ours-to-configure.md) closes the other half of that question and one next to it: serving SNMP is refused because M9 already picks RESTCONF as the northbound answer, and **IPMI is refused because a BMC is the way back into a machine you have locked yourself out of** — netcfgd cannot tell a BMC setting it made from one the BIOS screen made, and a bad change to the way back in survives the reboot that would otherwise undo it. It passes constraints 3, 6 and 9, which is why it needed a record rather than a sentence.

### Waiting on a decision

**Added at the end of the pass that diagnosed CI**, and each is genuinely the
holder's rather than a worker's:

- **The Actions billing state.** Private repositories meter Actions minutes and
  this account's are blocked, so six private trees run nothing while the two
  public ones still execute. Nothing in any tree can fix it, and until it is
  fixed **no remote check exists for netcfgd at all** — the local `make check`
  is the whole of it, and it does not read `.rs` for style.
- **`debian/copyright` names no copyright holder**, which is what lintian's
  `copyright-without-copyright-notice` reports on every package build. It is
  arguably a document a reader looks in, so the attribution directive would
  reach it — but it also asserts `MIT OR Apache-2.0` for a tree that states no
  terms, so adding a holder would complete the attribution half of a file whose
  licence half nobody here can validate. `Cargo.toml` and the Alpine template
  assert the same terms. **Three files declare a licence for a holder the tree
  never names**, and that is the one packaging finding standing between this
  and a distributable package.
- ~~**One commit is committed and unpushed**: `eb0af01`, the copyright
  attribution on `--version` and the README.~~ **Pushed**, as `7303f74` -- the
  sha differs because it was rebased on the way. Left here with its original
  number rather than deleted, because a note naming a commit that exists
  nowhere is what sent the next reader looking: `git log --grep` for `eb0af01`
  finds nothing, and the natural conclusion is that the work was lost rather
  than re-hashed.
- **The profiles thread exists under two sets of shas, and the older set is
  what older notes name.** `19446fb`, `9944640` and `5974a8c` were committed
  in `/home/nabbe/src/netcfgd` on 2026-08-31 and never pushed from there; the
  same three reached `origin/master` on 2026-09-01 as `6546f27`, `afbde94`
  and `c89f0d5`, rebased onto the style-gate thread that tree had never
  fetched. Recorded for the reason the entry above is: `git log --grep` on an
  old sha finds nothing, and the natural conclusion is that the work was
  lost rather than re-hashed.

  **The two trees are reconciled, and the notes calling one of them
  dangerous are spent.** `/home/nabbe/src/netcfgd` was reset to
  `origin/master` on 2026-09-03, having stood three ahead and sixty-eight
  behind. Nothing was discarded that is not published: `git cherry -v
  origin/master master` reported all three as already upstream by patch-id,
  corroborated independently by the three subjects appearing in
  `origin/master` at identical author dates under different shas, and by an
  empty `git diff master origin/master` over every file the three touched.
  The old shas stay reflog-reachable there. A merge would have conflicted in
  `Makefile` and `adapter/netcfgd-nm/src/client.rs` re-applying changes that
  were already present, which is the trap the patch-id check exists to spot.



Not work anybody should do unasked. Each is recorded where it arose; they are
gathered here so a new session does not have to find them.

- ~~**`make check` has one flaky test, and the flake is a real race in the
  daemon.**~~ **Fixed where the hook is run, not where the test is.** ETXTBSY
  is the fork/exec window: `execve` refuses a file any process holds open for
  writing, netcfgd materialises hooks under `/run` and spawns backends from
  other threads, and a `fork` duplicates every descriptor into a child that
  has not reached its own `exec` yet. `O_CLOEXEC` does not close that gap --
  it closes the descriptor *at* exec, and the gap is before it.

  What it cost was not a confusing message: `pre_up` is a veto phase, so a
  spurious failure to start stops the transition and an interface does not
  come up for a reason nothing in the log explains.

  The spawn retries for about 84 ms, which is far beyond one fork-to-exec and
  short of anything a real fault would need. The test reproduces the race --
  a second holder of a write descriptor, released after 40 ms -- rather than
  asserting the constant, since a test that checked the number would pass with
  the retry deleted. Removing it fails with the reported symptom verbatim.

  **Hooks are the only write-then-exec in the tree**, which was checked rather
  than assumed: every other `Command::new` runs a program netcfgd did not
  write -- hostapd, dhcpcd, openvpn, a probe the operator named. So one fix
  covers the class.

- ~~**Whether clients send typed documents or config text.**~~ **Both, and the
  text half is built**: `config_put` carries a name and configuration, netcfgd
  chooses the path, and `authorize::permitted` classifies the text before it
  lands. The typed half is `wifi_add` and whatever follows it -- the general
  case and the specialisations, rather than a choice between them.

  **The gate that matters is not the tier.** `config_put` is `admin`, and a
  site that opens `admin` to a group -- which is the stated intent for local --
  would be handing out root if config text could carry a hook. So the content
  gate needs *root on this machine*, never the tier, and never anything from
  off the machine whatever the remote policy says.

  Two things were found by breaking it deliberately. Removing the content gate
  from the daemon failed **no test**, because every test called `check_content`
  directly: a correct function nobody invokes. `authorize` now exposes one
  `permitted`, which is what its own opening line always claimed -- "one place
  to read and one place a mistake can be" -- and a test asserts both gates are
  behind it. And an em dash reached a doc comment, which the `ascii` gate
  caught; the section sign it replaced had come from a heredoc.

  The binary half is deferred and needs nothing new: §2 already provides for
  it, JSON for humans and CBOR for compact storage, so the wire gains an
  encoding rather than a schema.

  What made either safe is the classification
  ([0127](doc/decision/0127-netcfgd-is-the-only-writer-and-the-socket-carries-the-rest.md)),
  now built in `netcfgd-compile`'s `privilege` module: given parsed text it
  returns every production granting more than "configure this machine's
  network", so a caller who is not root is refused with the reason.

  **The inventory found a seventh production the audit had missed.** Six were
  enumerated by reading the compiler; `tun { owner, group }` was found by
  reviewing the generated list of all 163 keys, and it is netcfgd as root
  handing a tunnel device to a principal the caller chose. It is neither a
  path nor a command, which is why an audit looking for those walked past it.
  `vxlan { group }` is a multicast address and nothing to do with it -- the
  same word twice, which is the second reason the table is keyed on the block
  and not the key. The first is `config`: an addressing list in an interface,
  an `.ovpn` path in an `openvpn` block, and a key-only table would classify
  one of them wrongly and silently.

  `tool/privilege_gate.py` ties the classification to the compiler's own key
  set, so a key added later is classified or the build fails. That is the
  `tier_of` construction reproduced for a language whose keys are strings and
  cannot be an enum to be exhaustive over.

- ~~**Whether netcfgd coexists with NetworkManager or displaces it.**~~
  **Settled by the holder: displace, and the drop-in is not enabled by
  default.** What "displace" means is
  [0125](doc/decision/0125-displacing-networkmanager-is-a-runtime-switch-and-nothing-else.md)
  and it is deliberately the smallest reading -- which daemon is running, and
  nothing about packages or files. The question that shaped it was the
  holder's: how do you get NetworkManager back when netcfgd is not working.
  Every property the way back rests on is measured in the record rather than
  assumed, because a recovery path nobody has checked is one that gets checked
  on the day it is needed.

- **Licensing.** `Cargo.toml`, `debian/copyright` and the Alpine template all
  declare `MIT OR Apache-2.0`, and the repository states no terms at all: no
  `LICENSE`, no SPDX header anywhere in its own code. `debian/copyright` also
  carries **no `Copyright:` line**, which lintian reports as
  `copyright-without-copyright-notice`. Three files assert terms on behalf of a
  copyright holder the tree never names, and naming one is not a thing to infer
  from a git log. `harmonization.md` already lists licensing as unresolved
  across all these projects.

- **Hide or grey out `Apply` while unprivileged.** TDE hides it; netcfgd greys
  it. This project's own rule is that a refusal explains itself and a greyed
  button does not, so the two conventions disagree.
  [0120](doc/decision/0120-the-red-frame-is-a-process-boundary.md) records
  the disagreement without settling it.

- ~~**How local and remote callers are told apart.**~~ **Done:
  [0128](doc/decision/0128-origin-is-which-socket-you-arrived-on.md).**
  Origin is which socket a connection arrived on -- observed, not claimed, so
  there is no field to forge and nothing to evaluate. The remote socket exists
  only when a `remote` policy opens something, which is constraint 2 applied
  where the difference is a security property. The *tiers* are booleans over
  0013's three rather than principals, because every remote caller arrives as
  the agent and `user:alice` would be a sentence the daemon cannot evaluate.
  The division it creates: **the agent authenticates, the daemon bounds**, and
  the bound holds when the agent is wrong.
  [0159](doc/decision/0159-who-may-open-a-socket-is-not-who-may-use-it.md)
  adds the one principal that block does carry -- `agent`, who on *this*
  machine may open the socket, which `SO_PEERCRED` answers like any local
  principal -- because the socket's mode had been taken from the local
  `control` block, and a remote connection never consults it.

  It reverses §5's "the daemon itself is unchanged", which was right while
  remote meant reading state and wrong once 0127 let a remote caller send
  configuration.

- ~~**Whether the Qt client gets a package.**~~ **Done: `netcfgd-gui`, behind
  the build profile `pkg.netcfgd.gui`
  ([0126](doc/decision/0126-the-gui-is-a-build-profile-because-the-client-is-shared.md)).**
  This entry said splitting the source package was the usual answer, and it
  is, and it is wrong here: `gui/Makefile` links `../client`, which is the
  shared C frontend the daemon's own `conformance` and `cross` gates also
  build. A source package rooted at `gui/` could not see it and would have to
  carry a copy -- so the packaging separation would have been bought with a
  duplicated C library, and the gate that compares two client implementations
  would have been comparing one against a fork of itself. `make deb` still
  needs no Qt; `make deb-gui` sets the profile.

- **Whether the three clients should share one implementation.**
  [0116](doc/decision/0116-a-client-that-needs-the-model-is-rust.md) settled
  that the *shape* harmonises and the language does not, and **deferred the
  TUI moving with a named trigger**: "wanting the TUI and the GUI to share
  pane logic rather than merely agree about it". **The holder has now asked
  for exactly that** -- a Qt-like widget toolkit shared across the terminal
  and desktop clients, so that complex things like file browsers and edit
  fields exist once. The deferral has expired on its own terms.

  The choice of toolkit spans this tree and fuzzypickles, so it is signalled
  to `claude-guidelines`' list rather than picked here. What netcfgd can say
  is what it costs and buys locally: the TUI is a pure socket client of
  ~1,230 lines touching no model crate, so it is the one client that could
  move; `ncfg` links ncurses only because the TUI is a default feature, so
  moving it out makes the smallest build toolkit-free unconditionally; and
  §*Names* calls the TUI "a subcommand, not a separate binary", which a
  toolkit in another language would change.

- **The remote protocol is authored elsewhere, and that part is settled.**
  `fuzznet` produces the shared IPC and network protocol for fuzzypickles,
  netcfgd and a planned `raidcfgd`; what netcfgd needs from it is
  [doc/shared-protocol-brief.md](doc/shared-protocol-brief.md). **The timing
  was the whole of the benefit**: `wire/` had never been built here, and the
  2026-08-04 plan was to *copy* that design into netcfgd's own C, so consuming
  a library means the second implementation is never written. Decision 6 of
  `doc/remote-access-feasibility.md` §8 is retired accordingly and `wire/`
  leaves this tree — netcfgd consumes `fuzznet`'s frame and holds no opinion on
  how it is described, only requirements on it. **The local socket is not part
  of any of this**: `doc/socket-protocol.md` §3.1 argues why newline-delimited
  JSON is a stated product property rather than a placeholder.

  What is genuinely still open and is the maintainer's: whether `agent/` ships
  in netcfgd's own packages, which is now a question about exposing a network
  service rather than about packaging. And whether `agent/` exists at all is
  a separate open question: it is a layout entry and a design, with no
  directory in the tree, so a sibling planning against it as a consumer is
  planning against something undecided. `raidcfgd` **does** exist now, which
  retires the risk this sentence used to name — it said "two real consumers and
  one imagined one", and the imagined one has a repository, a remote and an
  entry in the private-project list.

- **Man pages.** `lintian` reports `no-manual-page` for both binaries. Held
  deliberately until the software is proven: documenting an interface that has
  not survived contact with hardware documents guesses.

### Things that are true and non-obvious

- **A filter can remove the very thing you are about to claim is absent.** Auditing what the `.deb` installs, `dpkg -c | grep -v "/$"` was used to see the files -- and `dpkg -c` marks directories with a trailing `/`, so that filter removed every directory. The conclusion drawn was that the package never creates `/etc/netcfgd`, which was then written up as a first-five-minutes defect: the `postinst` tells the operator to write `/etc/netcfgd/netcfgd.conf` into a directory nothing had made. A one-line `debian/netcfgd.dirs` was about to be added. **`./etc/netcfgd/` was in the package all along**, put there by `debian/rules` calling `make install`, which is also why the package and `make install` cannot drift apart -- the rules file drives the Makefile rather than repeating a file list. The probe was structurally incapable of showing the thing whose absence it was cited for, which is the failing-check rule wearing an ordinary shell pipeline. **Before concluding something is missing, check that the command you ran could have shown it.**

- **A `pkill -f` pattern matches any process whose command line merely contains it, including the one running the `pkill`.** Cleaning up two orphaned `sleep 300` processes left by a deliberate crash-test, `pkill -f "sleep 300"` killed the shell that issued it: the wrapper's command line contained the string as *data*, because the heredoc being executed mentioned it. The session's own command died with exit 144. This is the mirror of the `openvpn.sh` entry above, where a pattern matched nothing; here it matched the hand holding it. `ps` gives exact pids in the same breath as the evidence that something is orphaned, and killing by pid cannot match a command line that is only talking about the process.

  A related property, expected rather than investigated next time: **deliberately killing or crash-aborting a test leaks its `TestDir`**, because cleanup runs on `Drop` and a process stopped by a signal or a stack overflow never runs it. Two `/tmp/ncfg-*` directories from falsification runs were mistaken for a live-suite leak before their names were read.

- **CI has never been green, and its red was two real defects nobody owned.** 77 runs, 0 successes. `gh run list` shows them all as `failure` in the same column, but they are two different things and the list cannot tell them apart. The recent ones did not run at all — *"the job was not started because recent account payments have failed"*, an account-level billing state that blocks Actions minutes on private repositories, which is why only the two public trees still execute. **The earlier ones executed and failed for real reasons**, and the earliest predates this session's first commit, which was documentation-only — so the red is older than any work done here and had never been diagnosed. Both halves are now diagnosed, from the logs:

  - **glibc, `make check-ci`** ([31759139671](https://github.com/funklord/netcfgd/actions/runs/31759139671)) failed at the **clippy** gate, not at `fmt`: `` `format!(..)` appended to existing `String` `` at `crates/netcfgd-sys/src/wire.rs:284`, under `-D clippy::format-push-string`. **Already fixed** — the line is gone and `cargo clippy --workspace --all-targets -- -D warnings` passes on the current tree.
  - **musl, `cargo test`** ([31160730900](https://github.com/funklord/netcfgd/actions/runs/31160730900)) failed to *link*, not to compile: `ld: cannot find -lncursesw` and `-ltinfo`. The Alpine job installs `rust cargo make gcc musl-dev python3 git` and no ncurses, while the TUI links `ncursesw`. **Still open, and it is a workflow gap rather than a code defect** — the same shape `make cross` already records, where a cross build fails at `-lncursesw` until the target's ncurses is installed or the TUI is compiled out. Fix by adding `ncurses-dev` to that job's `apk add`, or by building it `--no-default-features`.

  So when billing is restored, **expect glibc green and musl still red**. That is a prediction with a named cause, and it is the cheapest thing to check first.

- **A guessed diagnosis with the right shape was still wrong, and one log settled it.** The glibc failure was reasoned about as formatting: rustfmt is absent from a distro rustc, CI installs it by name, and the local gate could not see what it never ran — a hypothesis with the right shape and one confirming instance, since installing rustfmt locally did immediately surface two files that had reached the remote unformatted. It was clippy. Same family, different gate, different defect. **The confirming instance is what made it persuasive and it was not evidence about this failure at all.**

- **`gh run view --log` returns nothing here; `gh api repos/OWNER/REPO/actions/jobs/<id>/logs` returns everything.** Both were tried on the same job. The first was read as "the logs have expired", which was stated as fact and was false — the tool was wrong, not the data. `gh run view <id>` gives the job ids to feed it.

- **Duration says nothing about whether a run executed.** Run `31820932952` was blocked and took **1m36s**; run `31160730900` executed sixteen steps in **40s**. The bands overlap completely, so a fast run is not a blocked one and a slow run is not an executing one. The separator is `gh run view <id>` and looking for `Set up job`: zero steps means blocked whatever the clock says. A duration is a property of the queue, not of the work — it measures how long something waited before being cancelled. This killed a heuristic that had been adopted into the shared guidelines on one repository's sample, and the entry there records why: a proxy validated on one queue is validated on one queue.

- **Nothing had ever gated this tree's Rust, and now it does.** `.rs` joined
  `indent_suffixes` in `b5f2723` and `NO_COLUMN_HEURISTIC` gives it the checks
  that need no parser, so `make style` reads 148 Rust files where it used to
  read none. The finding below is kept because it is what the fix was for, and
  because its last sentence is the part that generalises -- a gate's green is
  evidence only about the files it actually opened. The predicted 118 false
  positives did not appear: the heuristic that skips them is why the count of
  files "without the column rule" exists.
- **The finding, as it stood.** `.rs` is absent from `style_gate.py`'s `indent_suffixes` *and* its `text_suffixes`, so all 144 tracked `.rs` files are invisible to `make style` — not the tab rule, not trailing whitespace, not the final newline, not ASCII. The file count it prints has never included them. **Proved rather than inferred**: space indentation, trailing whitespace and mixed tabs were added to a `.rs` file on purpose and the gate still reported every file conforming. So a green `make style` is not evidence about a `.rs` file, and every citation of it in this document that accompanied a Rust change was true and covered none of the Rust.

  What has actually been checking it: `cargo` — the compiler, the test suites, and `clippy`/`fmt` **only since somebody installed them here**, which is when two already-pushed files turned out to be misformatted. Measured across all 144: zero space-indented, zero trailing whitespace, zero missing final newline, zero non-ASCII, zero space-before-tab. **A clean bill sustained by hand with nothing enforcing it** — which is worth knowing precisely, because it means the next Rust file added is unguarded too. The suffix list lives in the shared gate and a project overriding `indent_suffixes` locally replaces the whole list rather than extending it, so a local fix goes stale the day the shared default gains a suffix; it is signalled for a deliberate cross-project pass. If that pass lands, expect **118 space-indent findings here, all false** — 106 of them inside the `--help` string literal in `crates/netcfgd-cli/src/lib.rs`, because the gate skips string lines for Python and relaxes the heuristic for C and C++, and a language with neither gets the strictest check with the least knowledge.

- **A field the model carries and nothing reads bounds nothing, and reads as though it does.** `HookRef` has had `timeout: Option<u32>` since the model was written. Both construction sites hardcoded it to `None`, no config key lowered one, and `hooks::run` never looked at it — so a hook ran under `Command::status()` with no bound at all, while the type said otherwise. Because the reconcile loop is single threaded and calls the executor inline, a hook that never exits stalled *everything*: no `status`, no `plan`, no reply to any request, in a process holding `CAP_NET_ADMIN` — the two commands an operator reaches for when the network stops are the two that could not answer. Bounded in [0123](doc/decision/0123-a-hook-that-never-exits-is-killed.md), sixty seconds by default, `SIGTERM` then `SIGKILL`, and the phase decides what the failure means exactly as it does for a non-zero exit. **The first version of that bound killed the wrong process**, and the lesson is its own: a hook is a *script*, so `sleep 300` inside it is a grandchild the shell forked, and signalling the child killed the shell while the work carried on reparented to init. The bound freed the daemon and not the machine — a distinction no assertion about return values can see, and the suite reported exit 0 with two orphans behind it. Found by `running-code.md`'s check for what is still running afterwards; fixed by giving the hook its own process group; asserted by reading `/proc/<pid>/cmdline` for the grandchild, because `kill -0` calls a zombie alive and a grandchild reparented to init is exactly that case. **`run_as` on the same struct had the identical shape and is fixed too**: it was also always `None` and never read, and where an unread `timeout` merely failed to bound, an unread `run_as` meant a hook that asked to drop privilege did not — against a design that says in as many words that hooks "run as a configurable user, not blindly as root". The runner drops with `setgroups`, `setgid`, `setuid` in that order and fails closed both ways. What is left is reachability, which needs config grammar and a materialiser that does not write the script 0700 root-owned.

- **"Needs hardware" is often "needs root" or "needs a toolchain", and a container supplies both.** Three items recorded here as blocked turned out not to be. `systemd-networkd` would not start under `unshare -rn` because it drops privileges to `systemd-network`, a user no user namespace can map — in a privileged container it runs, and checking netcfgd's detection against a real one found a third link state (`pending`) nobody had written down. `cargo-fuzz` and cross-compilation both wanted a nightly toolchain this machine's distro rustc cannot provide; a `rust:1-slim-trixie` image has one, and running the fuzz targets for the first time found two real crashes. **Before recording something as hardware-blocked, ask what specifically is missing.** Real hardware is a short list: a radio's firmware, a modem, a machine that suspends.
- **A fix verified only against the input that found it is verified against one input.** The config parser's stack overflow was fixed by bounding block nesting, the regression test passed, and all one hundred and sixteen existing tests passed. Re-running the fuzzer against the fix crashed again in under five minutes on `parse_value` → `parse_list` → `parse_value`: the same defect down a path a block counter could not see. **Re-fuzz after fixing, seeded from the corpus that found it** — a fresh search that happens not to look in the same place proves nothing, and the confirming run is only evidence because it started from the corpus that had crashed in seconds.
- **Undirected random draws never reach boundary values, and a parser's bugs live there.** `random.rs` had been calling `error_code` on random bytes since it was written and never found `-i32::MIN`, because two thousand draws hit a specific four-byte value about twice in ten billion times. Coverage feedback walks straight to it, because a boundary sits on a branch edge. The stable stand-in now **enumerates** extremes at every aligned offset rather than hoping, and catches the crash the fuzzer found without a fuzzer.
- **A clean fuzz run and a target that reaches nothing look identical from outside.** `backend_ipc` reported 2.35M runs and no findings, which means nothing until you know the parsers were executed. Checked by putting a deliberate panic behind one event-line value in a throwaway copy: the fuzzer found it. **A negative result needs its own positive control.**
- **Read the diagnostic's own format before diagnosing from it.** `qdisc.reset veth0  qdisc: <absent> (was noqueue)` was read as "the kernel reports no qdisc". `Reason::unwanted` renders the **desired** value first, so `<absent>` was the *configuration* asking for no qdisc and `noqueue` was what was observed. Two fixes were built on that misreading, one of them committed with a claim it did not support. The field order is in `action.rs` and takes ten seconds to check.
- **A gate can be checking a file the package does not ship.** `packaging` ran `sh -n` over `packaging/debian/`, the pre-debhelper generation, while dpkg shipped `debian/`. They had already diverged — the reserved-group `postinst` reached one copy and not the other — so the maintainer scripts that actually run had never been parsed by anything. **When a gate names a path, check that path is the one in the artifact.**
- **An uninstall that removes what install never wrote destroys somebody's work.** `make uninstall` deleted `/etc/netcfgd/netcfgd.conf`, and `install` only ever creates the *directory*: netcfgd ships no default configuration, so that line could only delete a file a person wrote by hand. The same target had never heard of two `install-*` targets either. Both directions are one defect — two lists kept in step by memory — and `tool/uninstall_gate.py` now compares them mechanically, refusing an empty match set in either direction.
- **The size gate is blind below the linker's segment alignment, and that is sixteen times wider on aarch64.** Two builds differing by 23 KB of text and twenty-two dynamic symbols produced *byte-identical* files, because aarch64 aligns segments to 64 KB where x86_64 uses 4 KB pages. A one-megabyte embedded budget therefore holds about sixteen distinguishable steps on the architecture the budget is for. Two identical numbers with no explanation were nearly written down as "the same".
- **The multi-call binary picks its program from `argv[0]`, so a path ending in anything else is refused.** Copying it to `ncfg-x86` to compare two architectures produced a clear refusal rather than a wrong answer, which is the design working — but it means any harness that renames the binary must give each copy its own directory and the name `ncfg`.

- **A warm-up that runs before the thing it warms is not a warm-up.** `acl.sh` sent one round trip nobody read, at the end of `start_fake` — which runs before `seed_run_state`, so netcfgd did not yet believe an access point was running, never read an ACL, and never touched the fake. It missed the one moment it existed for, the Python interpreter's first reply. Moving it after the run state was not enough either: the configuration is written later still, and a plan with no configuration says so and reads nothing. It waits for [0085](doc/decision/0085-a-daemon-that-does-not-answer-is-not-running-well.md)'s warning to stop being true now, which is netcfgd itself reporting that the read succeeded inside the real one-second deadline. **A readiness check should assert readiness, not perform an action and hope.**
- **`ncfg apply` returns when netcfgd has sent a command, not when the other end has logged it.** Checks that read a fake's log immediately after an apply are reading a file the fake has not reached yet, which is a race that only opens under load. The assertions that a command *did* arrive wait for it; the ones that it did **not** must never wait, because there is nothing to wait for and the wait would cost its full bound on every run.
- **A reason not to do something has a shelf life, and nothing tells you when it expires.** 0080 left hostapd out of the pid-file liveness check and said why: nothing in the tree could produce a hostapd in a state worth checking. That was true, and it stopped being true the moment [0109](doc/decision/0109-a-daemon-that-does-not-answer-has-not-stopped.md) needed a hostapd that was running and silent and made one by signalling the fake. Neither change knew about the other, and the item sat on the list reading "deliberately left out" with a reason that had quietly become false — while **an access point was the one backend netcfgd could never notice had died** ([0110](doc/decision/0110-an-access-point-that-died-stayed-running-forever.md)). A deferral is worth re-reading rather than re-trusting, and the trigger is not a schedule: it is any change to the thing the reason was about.
- **A readiness wait that does not clear its marker can match the previous run's output.** `acl.sh` launched its fake with `> fake.log` and waited for `ready` to appear there — but the redirect is opened by the *child*, after the fork, while the wait runs in the parent, so the first `grep` can match the **previous** fake's `ready` and return before the new process has run a line. Harmless for as long as nothing downstream needed the new process to have done startup work; the moment it wrote a pid file, three runs in eight failed and the failure moved from check to check depending on which section lost the race. **And the instrumentation kept curing it** — every diagnostic cost a few milliseconds of startup and the failure vanished, six and eight clean runs against three in five without. A bug that disappears when watched is telling you it is about *when*, which is worth reading as a clue rather than answering with a bigger sample.
- **A dismissal in a sentence is a claim — the third time, and the tell has not changed.** 0112's sweep disposed of two remaining callers in half a line: "`ncfg wifi` is an operator's command where a scan legitimately takes that long, and `populate_supplicant` talks to a supplicant it has just started." The second half was reasoning. `populate_supplicant` runs inside `start_backend` on the apply path, and "just started" only proves the supplicant answered *one* `PING` — measured against a fake that answered it and then nothing, **every command after the connect timed out at ten seconds flat**. Against a real `wpa_supplicant` those same commands answer in **0.07–0.13ms**, four orders of magnitude inside a one-second deadline, so there is no busy supplicant the shorter one can fail ([0114](doc/decision/0114-one-second-is-one-constant.md)). After 0079 and 0111 the tell is unmistakable: **a claim about what would happen, written in the calm voice of something already checked.**
- **A break that leaves the behaviour intact reads exactly like a test that cannot fail.** Verifying the gate above, the first break — setting the client's `timeout` field back to the default — did not turn it red, and the honest reading was not "the test is weak" but "the break missed". The blocking is `recv` honouring the socket's *read timeout*; `self.timeout` governs only the deadline that skips unsolicited events. Two mechanisms, one of which looks like the one that matters. Breaking `set_read_timeout` fails it with `waited 10.120029335s`. **When a break comes back green, suspect the break before the gate.**
- **A contract can create the artefact it warns about.** `doc/interface-report.md` tells every writer to stage the file in the report directory and `rename(2)` it over the target, "because netcfgd may read at any moment and a half-written file is a file it will believe" — and the same directory is not negotiable, since a rename is atomic only within one filesystem. So the contract *requires* the half-written file to sit in the directory netcfgd reads, then never said what to call it, and the reader took every entry as an interface name. Measured: a report for an interface called `.eth0.tmp.1234` carrying a nameserver out of a file still being written. **netcfgd's own four generated writers staged at `<report>.tmp`**, so the product created the artefact its own reader misread, on every lease renewal. A leading dot now, and readers skip anything dotted — a `.tmp` suffix rule would have silently dropped the report of a VLAN legitimately named `eth0.tmp`, which is the same defect pointing the other way ([0113](doc/decision/0113-the-file-the-contract-hides-is-in-the-directory-it-reads.md)). **The document described what writers must do and never described what netcfgd would then see.**
- **A fixture being right is not the product being right.** `report.sh` had staged its report under a leading dot since it was written, with a comment quoting the contract — while the writers netcfgd generates did not. A test more careful than the code it exercises never fails: it is testing its own good manners. The window it politely closed is the one the product left open on every machine.
- **A directory listing is an interface, and this one had no schema.** The roam watcher rescans `wpa_supplicant`'s control directory for radios it is not yet attached to, and took **every entry** as an interface name. Not every entry is one: a datagram client has nowhere to be replied to unless it binds an address of its own, and netcfgd binds it *in that same directory* — so the daemon's own in-flight connections sit in the listing beside the supplicants. Connecting to one blocks for the whole timeout, because the far end is a live process that is not a server (measured: three `PING`s in twenty-five seconds, one per timeout, forever) — and **the `PING` is delivered into that client's reply queue**, where it is not an event, so `request` can hand it back as the answer to a command it really sent. Everything else netcfgd reads has a shape it checks; a `read_dir` looks like it needs none ([0112](doc/decision/0112-not-everything-in-the-control-directory-is-a-radio.md)).
- **Break the gate and read *which* assertion fires.** Twice in two days a gate passed while testing nothing: `start_fake`'s warm-up matched the previous fake's `ready` (0110), and a unit test whose subject was never constructed — `connect_within` checks the remote exists *before* it binds, so with no server socket there was no reply socket to observe and the loop over what was seen ran zero times. Both looked exactly like passing tests. What catches this is not reading the test, it is breaking the thing it guards and checking that the failure message names the property you meant.
- **An open note is a claim, and claims get measured — this is the second time.** 0109 ended with a paragraph explaining why a stop's ten-second timeout was being left alone: true about the design, right about the precedent, and wrong in the one clause that could have been checked in ten minutes ("so it does not hold the reconcile loop"). It does. A failed stop is retried on the next reconcile, and the reconcile loop is what runs it — so with a wedged access point recorded, **pulling the cable took 12.2 seconds to switch to wifi against 106ms with nothing wedged**, the carrier event sitting behind a `PING` in a stop for an unrelated interface. That is the stall 0085 measured at 10.2s on the ACL read and cured with a deadline; the read got one and the stop kept a default sized for `SCAN_RESULTS`. One second now, both stops, 3.0s wedged ([0111](doc/decision/0111-a-stop-is-not-a-scan.md)). Same shape as 0079's "a backoff needs state that needs a home", and **the tell is the same both times: a note that says what *would* be needed rather than what is happening now.**
- **A daemon that does not answer has not stopped, and netcfgd said it had.** The flake above did not go away entirely: one run in ten still failed the check that stopping an access point asks hostapd to `TERMINATE`, with the apply reporting `ok backend.stop` and the fake's log holding six bytes -- `ready`, and nothing sent to it. Producing the state deliberately rather than waiting for load to produce it (`SIGSTOP` on the fake: a hostapd that is running, has its socket bound, and does not answer) made it deterministic and showed three wrongs at once. **The operator is told the access point stopped while it is still on the air**, `ncfg apply` exits 0, and **the run state comes back with no backend in it**, so nothing will ever try again. One line: `Err(_) => Ok(())`, under a comment justifying it that is true and does not cover it -- "nothing listening" is about a socket that is *not there*, and `connect` opens with a `PING`, so a wedged daemon fails there rather than at `TERMINATE`. Absence and silence are separate answers now, decided by one function shared with the identical shape in the supplicant stop, and a failed stop is fail-stop -- which leaves the backend recorded, so a re-run retries ([0109](doc/decision/0109-a-daemon-that-does-not-answer-has-not-stopped.md)). **When a race is a state rather than a timing, produce the state**: saturating twelve cores gave one failure in ten and a log that could be read two ways; `SIGSTOP` gave it every time in eleven seconds with nothing to interpret.
- **"The apply did not converge" was the wrong reading, and the diagnostic that produced it was taken at the wrong moment.** `acl.sh` under heavy load looked like netcfgd failing to apply an `access_control` action; the wedged-daemon warning was absent, which seemed to rule out the one-second ACL deadline. It did not: the warning was sampled *after* the failure, by which time the fake had warmed up and was answering. The real cause was a section that restarts the fake and goes straight into a measured apply **without any `write_config`** — so a warm-up attached to `write_config` never ran there, and the coldest process in the script was the one nobody warmed. Warming after `seed_run_state` as well took it from five failures in eight to one. **A diagnostic taken after the fact describes the state afterwards, which is not the state that failed.**
- **A trap that kills a daemon and then removes its directory races the process it just signalled.** The daemon writes a pid file, a socket or a log on the way out, `rm -rf` reports "Directory not empty", and **a non-zero exit from a trap fails the whole run with every check above it passed** — a verdict line saying "all checks passed" immediately above `make: *** Error 1`. It stopped `make live` from three different scripts and on *both* distributions, so it is not busybox's rm being fussy. Every cleanup that signals something now retries the removal for five seconds and says so if the directory outlives that. Swept by pattern across 23 scripts rather than one at a time, because the ones not yet bitten are the point.
- **The absence of a message can be the evidence, and an extractor that only looks forward throws it away.** A failing suite run reported `expected: eth-lan, actual:` with nothing — and the informative part was that **no timeout diagnostic appeared above it**, which proved the wait had *succeeded* and the check's own second read caught a gap while the daemon reinstalled the routes. The container harness was showing only the lines after a `FAIL`; it keeps the whole log now. **Wait-then-assert samples twice**: collapse them so the wait reports its own outcome and there is no second read to disagree with the first.
- **A counter-proof has a premise, and a machine can falsify it.** `dhcpcd.sh` runs dhcpcd without netcfgd's silencing to show its hooks would otherwise rewrite the resolver file — but `20-resolv.conf` opens with *"Support resolvconf(8) if available"* and hands off when one exists, writing nothing. So the check reported an untouched file as though netcfgd's silencing had failed. It passed with dhcpcd alone and failed with the suite's full package set, which pulls in **openresolv**: deterministic both times, and read as a flake until the package owning `/usr/sbin/resolvconf` was looked up. Both counter-proofs check their premise now.
- **A test with one implementation of its scenery is testing that implementation too, and does not say so.** `dhcp.sh`'s DHCP server was `busybox udhcpd`, which pushes every configured option whether the client asked or not. Adding dnsmasq as a fallback -- for an unrelated reason, to let the script run on Alpine -- cost four checks and exposed the cause: **busybox `udhcpc` does not request option 119, and netcfgd passed no `-O`**, so against any server that honours the request list the search suffixes never arrived. Option 15 is in the default list, so a single domain always did, which is what made it look like it worked. Nothing was wrong with the code that reads a search list or the code that delivers it; the gap was in what netcfgd asked the network for ([0108](doc/decision/0108-the-client-never-asked-for-the-search-list.md)). Third instance of this shape, after `tunnel.sh` against openvpn 2.7 and the fake supplicant against 0080.
- **Targeted sampling beats whole-suite sampling by two orders of magnitude, and can exonerate an operation.** A once-seen failure in `nm.sh`'s static-profile checks would have taken hours to chase at ~30 seconds a run and 44 clean runs already spent. Hammering the one operation inside a single run -- 60 add-and-delete cycles per run -- gave samples at a hundred times the rate. **660 of them: 240 quiet; 240 with every core three to four times oversubscribed and netcfgd re-reading its configuration ~1850 times per run; and 180 under sustained disk writeback of 80-140 GB per run with tmpfs churn beneath it. None failed.** Combined with reading the handler -- `AddConnection` calls `store::write` synchronously, before it replies, so there is no queue race to have -- that is enough to say the operation is sound and stop, rather than inventing a fix for a mechanism nobody has seen. **A negative result needs its conditions proved too**: the first hostile run reported nothing but a clean count, which is what a run whose load never started also reports -- so the load average, the completed reload count, the megabytes written and the `MemAvailable` low-water mark are printed beside the verdict. Worth knowing before repeating it: `/tmp` here is tmpfs, so pressure on the directory the test writes to is *memory* pressure and not disk, and the two have to be applied separately.
- **One action that always fails silently skips every action ordered after it, including unrelated ones.** Execution stops at the first failure by design (section 4), and `nm.sh`'s fixture guarantees a failure: the `Prompted` network references a secret that does not exist, because the secret-agent tests need it to. `dns.apply` is ordered after `backend.start radio0`, so the global nameservers were never delivered and a panel correctly showed none -- presenting as three unrelated panel checks failing together, about two runs in ten. Section 4 also gives the remedy it was not using: the remainder is re-runnable, and one further `ncfg apply` delivered it every time, where ten seconds of waiting never did. **A test that asserts on what was applied has to establish that it was applied.**
- **A test double that stops running is invisible to every gate this project has.** `fake_agent.py` was left referring to a function deleted in the same commit, raising `NameError` before it registered, and `make check`, `make style` and `make adapters` all passed -- none of them runs a live script. The live run that would have caught it had been done before the cleanup rather than after. This is `build-and-commit.md`'s "never conclude a test passes from a build step that did not run it", in the form where the thing that did not run is a fixture rather than a test binary.
- **You cannot ask the caller a question while it waits for your answer.** The NM shim asks a secret agent for a passphrase from inside `ActivateConnection`, before returning — and nmcli registers a secret agent of its own for `connection up`. When the shim asked *that* one, nmcli could not answer until the call it was blocked on returned, and that call was waiting for the answer. A circular wait unwinding at GDBus's 25-second default, intermittent because it depended on which agent the list yielded first. Real NetworkManager avoids it structurally: it returns the active-connection path first and asks during the asynchronous activation, by which time the caller is free ([0107](doc/decision/0107-you-cannot-ask-the-caller-a-question.md)).
- **A stall that stops happening when you add a `println` needs a recording that costs no syscall.** Two guesses at this bug were wrong, and the second could not even be tested: `eprintln!` checkpoints in the handler produced eighteen clean runs against something that had reproduced twice in four. An in-memory ring — monotonic timestamp plus `&'static str`, dumped afterwards by a watchdog thread — did not perturb it, and localised the wait to a single line on the fifth run. **Prove the instrument before trusting it**: an injected eleven-second sleep showed the watchdog firing and the gap appearing where the sleep was.
- **A guard set to the same number as the thing it guards will hide it.** `nm.sh` wrapped an activation in `timeout 25`; GDBus's default method-reply timeout is also 25 seconds. Two timers racing, and when the guard won it killed nmcli and destroyed the only output worth reading — so an intermittent failure presented as "the test's timeout fired" rather than "the shim never answered". Moved off that number, the slow case says what it is: nmcli printed nothing but a version warning and the agent's log stops at `registered`, so `ActivateConnection` returned no reply at all and the agent was never asked for a secret ([0106](doc/decision/0106-two-twenty-five-second-timers-racing.md)). A stall, not slowness — raising a timeout cannot fix a reply that never comes.
- **The shim asks an agent for a secret from inside a D-Bus method handler**, which is the re-entrancy hazard its own job queue exists to avoid for registering objects and emitting signals. The secret bridge (0031) makes a third call of that shape without going through it, and an intermittent no-reply unwinding exactly at the default timeout is what that looks like from outside. Diagnosed, not yet fixed.
- **sysfs is not filtered by network namespace unless it is remounted, so `/sys/class/net` lies inside `unshare -rn`.** It still lists the *host's* interfaces, while netlink — which is namespaced — does not: `/sys/class/net/wlp0s20f3` exists and `ip link show wlp0s20f3` fails, in the same shell. `rfkill.sh` discovered its radio by walking `/sys/class/net/*/phy80211/name`, so inside a namespace it found a radio that is not there and then failed because netcfgd, observing through netlink, correctly reported no such interface. **Discovery that must agree with netcfgd has to ask what netcfgd asks.** The Makefile runs that script bare and says why; the failure only appears when somebody runs it under `unshare -rn` anyway, and reads as a broken feature rather than a wrong invocation.
- **A flaky test cannot be bisected one run at a time, and will happily produce a narrative.** Two single-run passes over `nm.sh`'s history produced a confident, detailed, wrong story — a named culprit commit and a "gradual erosion" across forty commits — and every number in it was real. Sampling five runs per commit gave a different answer: **one** commit, consistently seven failures, its parent consistently clean. The remedy is not care, it is sampling; the wrong version was produced while being careful.
- **A test double is a claim about the real component, and nothing enforces it stays true.** [0080](doc/decision/0080-a-socket-outlives-the-process-that-bound-it.md) correctly stopped treating a control socket as proof a supplicant is running — the proof is a pid file whose own path appears in the process's command line. `fake_supplicant.py` offered a socket and nothing else, so netcfgd rightly decided nothing was running and started a **real** `wpa_supplicant`, which bound the same socket and answered scans from a radio that does not exist. Seven wireless checks read blank for as long as 0080 has been in the tree ([0105](doc/decision/0105-a-fake-that-stopped-being-believable.md)).
- **`TERM` is unset in every container and most CI runners, and a pty test that inherits it fails fourteen ways for no reason of its own.** `tui.py` opens a pty it controls and decodes xterm's sequences by hand, then handed the child whatever `TERM` the caller happened to have. On a desk that is `xterm` and everything works; in a container ncurses cannot initialise at all. The terminal a test emulates is a property of the test — it sets `TERM=xterm` itself now. Found by running the full suite in a container for the first time, which is also the only way it could have been found.
- **A daemon watching the config directory reconciles alongside your explicit apply, and a test that then changes kernel state by hand is racing it.** `qdisc.sh` sets a foreign qdisc to prove netcfgd leaves it alone, while the daemon still had a reset pending from the previous config change — planned when netcfgd *did* own that qdisc, and correct when planned. Landing late, it wipes the foreign one and the check reports netcfgd resetting somebody else's queueing. Seen once in a full `make live`, not reproducible in twelve standalone runs across two machines. The setup establishes its precondition by retrying now, rather than assuming it; a sleep would only have made it likely.
- **A ratcheting gate only ratchets if somebody runs it, and `make size` had been red for about sixty commits.** The budget was 2,267,672 and the binary was 2,337,304 — 68 KB over, from four named features, each of which would have been an ordinary recorded step had the gate been run between them. The previous entry in `size-budget.txt` describes the *other* failure, drift accumulating four kilobytes at a time with nothing to point at; this one is not that. It is the gate not being run, which is worse, because the ratchet's whole purpose is to force the conversation at the moment the number moves. Attribution afterwards cost thirteen release builds in a worktree to do honestly. **The corollary for anyone finding a red gate: check whether it has been red since before your change**, and if it has, that is its own piece of work and its own commit — measuring, not raising.
- **A lost update against a merge that only *adds* does not drop a record, it brings one back.** The instinct about a read-modify-write race is that a change fails to stick, and that ownership under-claimed is the safe direction — which is what `read_owned`'s own doc comment says about an unreadable file, correctly. It does not hold for the race. `absorb` folds in what *this* apply did and nothing else, so a pass with no effects of its own writes back everything it read: a stale read **restores** the record the other process had just removed, and netcfgd goes on believing it owns an object it has given up. Ownership is what licenses every destructive thing in a plan. Two properties of one function pointing in opposite directions, and only one of them was written down ([0122](doc/decision/0122-ownership-is-changed-under-a-lock-because-two-processes-change-it.md)).
- **"Atomic" through a temporary and a rename is atomic against a *reader*, and says nothing about a second *writer* until the temporary has a name of its own.** Three functions here wrote files that way, none of them shared, and each named the temporary after the target: `<name>.tmp` for every `/run` file, `<stem>.netcfgd.tmp` for `resolv.conf` and the forwarder configs, `.<name>.<pid>` for `/etc` and the secrets. Only the third distinguished writers at all, and only between processes — threads in one share a pid. netcfgd applies from **two** processes, `ncfg apply` and the daemon, and both write `owned.json` and either may deliver DNS: on one shared temporary the second writer's bytes land under the first writer's rename and the loser is told `ENOENT` for a file it wrote perfectly well. All three carry the process and a counter now ([0121](doc/decision/0121-a-temporary-named-after-its-target-is-one-path-for-every-writer.md)). **The rule was already written down in this repository — for tests.** `netcfgd-testdir` exists because test directories collided and says "the process id alone is not enough … and a fixed name is worse still"; the production path did the worse of the two things its own test harness warns against. Each copy also read as correct, because all three comments give the reader argument for temp-and-rename and none of them mentions a second writer, so there was no sentence to disagree with.
- **A requirement quoted without its scope is a requirement invented.** Design §10.4 reads *"target < 4 MB RSS steady-state **for nano**"*, and [0021](doc/decision/0021-no-nano-tier.md) dropped the nano tier — a qualifier three words long, in the same sentence, which survived being copied into a Makefile comment, two decision records and this file in a single session. The measurement was correct every time; nobody checked what the number was *for*. `size-budget.txt` had carried exactly that distinction since M5 and the RSS gate had not.
- **RSS is mostly somebody else's text, and which C library you use moves it by a third.** netcfgd peaks at ~4.2 MB on glibc and **~2.9 MB on musl** — the platform the size posture targets and the one the apk ships — for the same work. `RssAnon`, what netcfgd actually allocated, is ~520 kB against ~205 kB: glibc's allocator arenas are most of that difference. Pss is little over half of VmHWM either way, because the rest is text shared with every process on the machine. A footprint gate that prints one number invites the reading that number cannot support, so `make rss` prints three and pins the pessimistic one ([0104](doc/decision/0104-the-four-megabytes-belonged-to-a-tier-that-was-dropped.md)).
- **A check can assert a fact about the machine while reading as a fact about the code.** `ppp.sh` demanded that pppd fail with a message naming `/dev/ppp` — true where the device is out of reach, which is an ordinary desk. Where it *is* present, real root or the privileged container this suite is meant to run in, pppd parses netcfgd's whole options file and **accepts it, exiting 0** — and the check called that a failure. Green on the machine in front of you, red wherever the thing under test is actually available: the third instance of that shape in one session, after `tunnel.sh` and `openvpn.sh`. The script now says which world it is in and asserts the stronger thing where it can ([0103](doc/decision/0103-a-check-that-asserted-the-machine-rather-than-the-code.md)).
- **"0 failed" is not "all checks passed", and `set -e` is how they diverge.** Capturing pppd's exit status meant dropping the `|| true` that had swallowed it — and `set -e` then killed the script at that very line, in exactly the branch being added. The run reported zero failures having run almost none of the checks. `|| status=$?` is the shape; the lesson is that a summary counting failures cannot distinguish a clean run from an aborted one, so it has to look for the pass line.
- **How a live script must be invoked is knowledge that lived only in the Makefile, and a uniform sweep gets three of them wrong.** Most scripts run under `unshare -rn`; `slaac.sh`, `dhcpcd.sh` and `pppoe-session.sh` are invoked bare because they make their own namespaces — `unshare -rn` writes `deny` to `/proc/self/setgroups`, and dnsmasq and dhcpcd then cannot drop privileges. Wrapped, `slaac.sh` reported *"the router did not start"* and was written up as a failing feature on two distributions. It passes. The two that care now **detect** the case and skip with the reason, so the next uniform sweep is told rather than misled. A script that only works when invoked a particular way should say so when it is not.
- **A test fixture can have a deprecation clock on it, and nothing in the repository ticks.** `tunnel.sh`'s `.ovpn` used a pre-shared static key because that brings a tunnel up with no peer at all — the cheapest route to the moment netcfgd cares about. openvpn 2.7 refuses to start on such a configuration and 2.8 removes the mode, so on Alpine, which already ships 2.7, the only test driving a *real* openvpn failed 18 of 22 checks. Nothing in netcfgd changed and nothing would have warned: a fixture the upstream tool has stopped accepting is a test on its way to covering nothing, and it gets there by itself ([0102](doc/decision/0102-a-test-fixture-with-a-deprecation-deadline.md)).
- **Both ends of a tunnel in one namespace makes the far endpoint a *local* address, and the kernel will not route via its own.** Giving the test's new far end the matching half of the point-to-point pair — which is what a real deployment looks like — produced `route.add ... via 10.8.0.2: Invalid argument (os error 22)` on six checks. The peer address was simultaneously on the far end's own interface. Nothing is sent through this tunnel, so the two ends are free to disagree about addressing, and putting the far end on a different subnet fixes it. **The control is what identified it**: those six looked like netcfgd defects until the original fixture was run on the same image and passed.
- **A fake on `PATH` fakes nothing if the code searches `sbin` first.** `openvpn.sh` exists so the daemon does not have to be installed: it copies a fake to `$work/bin/openvpn` and prepends it. netcfgd looks in `/usr/sbin`, `/sbin`, `/usr/local/sbin` and `/usr/bin` *before* `PATH` — correctly, since sbin is not on a non-root `PATH` — so on any machine with openvpn installed netcfgd ran the real daemon and **20 of the script's 45 checks failed**. Reproduced on Debian and Alpine alike; it was green here only because this machine lacks the package. The same disease as `tunnel.sh`'s, with the polarity reversed and therefore worse: `tunnel.sh` *skips* without the package, while this one never skips and simply reports the wrong thing. The other fakes are unaffected because they bind a control socket rather than replace a program ([0101](doc/decision/0101-a-fake-on-path-does-not-fake-what-netcfgd-finds-in-sbin.md)).
- **A gate can be passed on its tolerance for a year, four kilobytes at a time.** `make size` was at 2.41% of a 3% band with 13 KB left, and no single feature had overspent — the linker pads to 4 KB pages, so a change smaller than a page is invisible to it and several hide inside one until they cross together. Five separate pieces of work landed in **+0 bytes** measured. Re-baselining meant building the release binary at six points across twenty-eight commits, because attributing drift by guess is how a budget file becomes fiction.
- **`kill -0` calls a zombie alive, and a zombie is what every daemon a test stops becomes when pid 1 does not reap.** A container's pid 1 is whatever the image was told to run, and a shell never reaps — so `openvpn.sh` reported netcfgd leaving a daemon behind on Alpine while netcfgd was right: its own check reads `/proc/<pid>/cmdline`, which a zombie does not have, so it is correct by construction. Seven scripts used `kill -0` and `delegation.sh` had already reasoned this out for itself without anybody sweeping the rest. **The direction that was found is the harmless one**: four scripts assert a process is *gone*, where a zombie is a loud false failure. Three assert one is *alive* — including "netcfgd left somebody else's pppd alone" — and there a zombie is a silent false pass on exactly what the check exists to catch, on any machine, no container needed ([0100](doc/decision/0100-kill-0-calls-a-zombie-alive.md)).
- **A suite failing on a new platform reads like a port, and was a test bug.** netcfgd builds on musl and its 696 unit tests and 23 live scripts pass on Alpine under busybox `ash`. Not one line of the daemon changed. The way to tell the two apart was to run the same container with `docker run --init`: a reaping pid 1 turned five failures into five passes, which said the subject was never musl.
- **A redirection's failure is the shell's, and `2>/dev/null` on the command does not catch it.** `[ -n "$(tr -d '\0' < /proc/$pid/cmdline 2>/dev/null)" ]` prints `cannot open ...: No such file` from the shell itself when the process is gone — into the middle of a test's output. `cat "$f" 2>/dev/null | tr ...` does not. The working version already existed one file away and this copied the idea rather than the line.
- **A package that builds is not a package that works, and every metadata gate passes on one that installs to the wrong prefix.** Both the deb and the apk were installed and exercised in a clean container of their own distribution — binaries run, `ncfg plan` on an empty config says so rather than failing, the daemon starts and answers its socket, a real config produces a real plan, removal leaves the operator's configuration alone. The first Debian run failed usefully, on `libncursesw6` being absent: the *derived* `Depends` catching the exact trap this file already records for bare containers. It also exposed a defect in the test rather than the package — `dpkg -i ... | tail` hides the exit status, so the fallback never ran.
- **A footprint gate on a debug binary measures debug metadata, not the footprint.** `make rss` pinned `target/debug/netcfgd`, where an *unused* dependency edge added to a crate moved peak RSS by ~190 KB — while the release build stayed byte-for-byte the same size and its RSS did not move at all (4307 vs 4315 KB). A 51 MB debug binary's resident set is dominated by layout. It measures the release binary now, which `size` already builds. Two lessons and the second is bigger: an A/B run in two batches drifts by as much as the effect, so **interleave the measurements**; and the number the debug figure had been hiding is that the release daemon peaks at ~4.2 MB on glibc — which was then mis-cited against §10.4's nano target, see below.
- **A guard whose removal changes no output is not tested by the output.** The observation asks only a supplicant its record says is running; deleting that guard fails nothing, because the planner skips a stopped backend whatever the field holds. The cost is invisible and real — a round trip per pass to a process netcfgd believes is gone, which a socket outliving its process could even answer. The live check was named "is not asked, and not named" and verified the second half only. Where a guard exists to stop *work* rather than to change an answer, the gate has to look at the work: it counts the requests that reached the other process now.
- **A sentinel return value is a guard at every call site, and call sites do not all remember.** `push` returns `u32::MAX` for an action it declines to emit, under a comment saying nothing downstream can depend on it. Six of thirteen sites checked; seven fed the sentinel into one of five accumulators that all end up as somebody's `depends_on`, and two of those are reachable from a nine-line config — a guarded bridge member left the bridge's `link.up` and `addr.add` waiting on action **4294967295**. Downstream, `restrict` dropped both and said `needs action 4294967295, which belongs to another interface`, a sentence with two false claims in it. **Where the same check must happen at every call site, put it where the value is minted** — and treat a comment asserting a property as a claim to verify, not a statement of fact.
- **"Who reads this field?" is worth asking of anything the schema pins.** `depends_on` is in `plan.json`, in every client, and in 29 fixture assertions — and the *executor* does not read it: actions run in list order and stop at the first failure. One code path acts on it. A field can be pinned, documented, asserted on and structurally load-bearing in exactly one place nobody was looking at, which is where its defect will be. The question came out of a break that correctly passed, not out of a gate.
- **`ip link set dev down` flushes IPv6 and leaves IPv4 behind, so "the kernel cleans up" is true in one family and not the other.** netcfgd's whole plan for disabling an interface was `link.down`, which looks complete on a v6 machine and leaves a stale `10.x` address on a v4 one — an address netcfgd had installed and still recorded as its own, with nothing left to remove it. The asymmetry is real kernel behaviour and it was found by running the command and looking, while going to build something else entirely. **Where the kernel tidies up after you, check that it does so in every family**, or the daemon's idea of what it owns depends on which one the operator wrote.
- **An ordering assertion that reads positions in a list is not testing the dependency that produces them.** Actions execute in list order, so a fixture checking that `down` comes after `addr.del` passes on emission order alone — deleting the `depends_on` edge changes no position and no assertion can see it. The break that removed the edge came back **green** on a test written specifically for the ordering. §9 already says an unasserted edge is decoration; the lesson the break added is that a *positional* assertion looks exactly like an assertion on the edge and is not one. Assert the edge by name: this action's `depends_on` contains that action's id, and the phase before it does not.
- **Every interface that is up has a link-local, so "has an address" is true from the moment the link exists.** The portal check fires on an interface *becoming* addressed, and the first version asked whether it had any address at all -- which `fe80::` makes true immediately and permanently. The feature therefore fired once, at startup, and never again on any real machine, and it survived its first live run because the first probe is the one that works. **A transition test needs a condition that can actually go back**, and connectivity is not "has an address": it is having one that could reach something.
- **A config key can be compiled, carried, pinned in the witness, documented, and read by nothing.** `globals.confirm_default` was all five. `global { confirm = 90 }` produced a document field that no code path consulted, so an operator who wrote it believing every apply had a safety net had none -- silently, and with the key listed in project.md's own config surface as though it worked. 0061 closed four of these by reading the DSL against the code; this one was found by going to fix something else and asking where the number lived. **Being in the schema is not being read**, and the witness cannot tell the difference: it pins the shape of a field, not that anything consults it. **And the fix for it left the key inert for another month, which is the sharper half.** 0094 made the *planner* read the number, so `ncfg plan` printed `commit.arm globals.confirm_default: 90s` and the field was demonstrably consulted -- while the thing that reads it emits a marker op the executor deliberately no-ops, because the window belongs to the daemon. The action was recorded `Done` and counted in "applied N actions", and no window was ever written. **Being read is not being acted on**, and a field whose reader produces a marker for somebody else to honour has two places to fail; the visible one had been fixed, which is exactly what stopped anybody looking at the other. 0157 has the second half.
- **"Read what you know and ignore the rest" describes a record, not a stream, and the difference is a shift bug on a newer kernel.** `/dev/rfkill`'s header says the record may grow, which reads as an invitation to buffer bytes and cut them every eight. It is not: the kernel dequeues **one event per read** and copies as much of it as you asked for, so a generous buffer gets exactly one record and the surplus of a longer one belongs to that read. The stream reading would have kept the ninth byte and shifted every following event — visible only on kernels newer than the one it was written against. Opening the device and printing what came back settled it in a minute; the header could not have.
- **A probe that reads the first widget of a kind reads whichever was constructed first, which is rarely the one meant.** A headless check asked whether the devices table had caught up and read `findChildren<QTableWidget*>().first()` -- which is the *plan* pane's notes table, built earlier and empty on a converged machine. It reported "the window did not change" for a window that had changed correctly, and the obvious next move would have been to debug working code. Select a widget by something only it has: a header, an object name, a title.
- **"Not allowed" is the wrong guess when the answer is "could not tell".** A client asking an older daemon which control tiers it holds gets no answer, and the instinct is to grant nothing — which greys out every button against a daemon that would have permitted everything. The refusal path produces a sentence naming the tier that was needed and what to change; a disabled button produces silence. Where a permission check cannot be made, the failure that *explains itself* is the safer one, and that is not always the restrictive one.
- **A fake that refuses what the real thing accepts hides a defect in the fake, and the test that should catch it can pass by looking early.** `fake_supplicant.py` fails anything it does not model — deliberately, so an unmodelled command cannot look like success — and it did not model `ATTACH`. netcfgd attached, was refused, dropped the connection and reconnected on every pass, forever. The check counted one `ATTACH` and **passed**, because it looked before a second had happened. It asserts exactly one at the start *and* at the end now, which is the difference between "it attached" and "it attached and stayed". A count against a loop needs a second look later, or it is a check on timing.
- **A fixed sleep shorter than the thing it waits for is a test that reports on the load average, and it will pass every time you run it alone.** `confirm.sh` case 16 slept three seconds for a reconcile that, after `ncfg reload`, happens on the loop's five-second tick -- so it passed on every standalone run while it was being written and sabotaged, and failed the first time it ran inside the full suite on a busier machine. **The tell is the pair of results, not either one**: a case that is green alone and red in the suite is measuring the machine, and re-running it alone to "check" confirms the wrong thing more confidently each time. The remedy divides by what is being asserted -- waiting for an outcome that should happen wants a bounded poll on the outcome itself, and asserting that something should *not* happen genuinely wants a fixed sleep, because there is nothing to wait for and returning early only means not having looked long enough. Five more cases in the same file had the first shape and were converted; the negative ones were left alone deliberately.
- **A test that was already failing turns a break sweep into noise that reads like evidence.** One of three breaks looked like it caught two tests; the second had been red before any patch was applied, because a fixture helper's first argument is the SSID and the assertion wanted the id. Every break in the sweep then "caught" it. The real signal survived, but only by luck of the other failure being the right one — a sweep has to start from green, and each break should fail *one* test and be checked for which.
- **`make live` skips six of its thirty-eight scripts here, and four of them
  need not be skipped.** Three want a program that is not installed and three
  want real root, so `make live-container` runs the suite privileged with the
  packages present: `pppoe-session`, `ap`, `tunnel` and `wireguard` all pass
  there. The other two cannot be answered this way and it is worth writing down
  rather than rediscovering — `hwsim.sh` loads `mac80211_hwsim` and a container
  shares the host's kernel, so a module the host lacks cannot appear inside one;
  `delegation.sh` wants `odhcp6c`, which Debian does not package at all.

  **`qdisc.sh` fails inside the container and passes on the host. Still open,
  and the first diagnosis of it was wrong.** The settle guard reports a plan
  that still holds `qdisc.reset veth0  qdisc: <absent> (was noqueue)` after ten
  seconds.

  That was read as "the kernel reports no qdisc". It does not.
  `Reason::unwanted` renders the **desired** value first, so `<absent>` is the
  configuration asking for no qdisc and `noqueue` is what was observed — the
  kernel default, already in place. A guard was added for the misread case
  (`ours && current.is_some()`), and it is worth keeping on its own terms
  because nothing enforced the "every interface always has a qdisc" comment,
  but **it does not fire here and did not fix this.**

  A second hypothesis was also wrong: `delete_root` already treats `ENOENT` and
  `EINVAL` as success, so the executor is idempotent and a reset against an
  already-default qdisc does not error.

  What is actually known: the observed qdisc is `noqueue`, netcfgd's ownership
  record still says the qdisc is netcfgd's, and the plan therefore keeps
  proposing a reset the guard's `ncfg plan` loop can never see emptied —
  **the loop only plans, it never applies**, so nothing in it can correct a
  record that is wrong.

  **The mechanism to check first was a real finding, and it is closed**
  ([0122](doc/decision/0122-ownership-is-changed-under-a-lock-because-two-processes-change-it.md)).
  `state::write_owned` had no locking and two processes call it: `ncfg apply`
  from `netcfgd-cli`, the daemon from five places — and `qdisc.sh`'s own comment
  says the two run concurrently there, a daemon reconcile started by
  `write_config` alongside the explicit `apply`. **A lost update here is the
  unsafe direction, not the safe one**: `absorb` folds in only what *this* apply
  did, so a pass with nothing of its own writes back everything it read, and a
  stale read therefore **restores** a record the other process had just dropped.
  Ownership is what licenses every destructive thing netcfgd does. The six
  hand-written read-modify-writes are one `update_owned` now, holding a `flock`
  across the read and the write — demonstrated with a two-thread test that loses
  a record every time the lock line is removed.

  **Reading that path found a second defect underneath the first, and it is
  fixed** ([0121](doc/decision/0121-a-temporary-named-after-its-target-is-one-path-for-every-writer.md)).
  The lost update above is about the read-modify-write; this is about the write
  itself. `state::write_atomic` staged every `/run` file at `<name>.tmp` — one
  path, shared by every writer there will ever be — so two processes writing
  `owned.json` do not merely lose an update, they publish each other's bytes:
  the second `write` destroys the first's staged content, the first `rename`
  puts the *second's* bytes under the target, and the second `rename` gets
  `ENOENT` on a file it had written perfectly well. Five of the six call sites
  discard that error with `let _ =`. The same shape was in `netcfgd-dns`, which
  writes `/etc/resolv.conf` and the forwarder configs and is likewise reached
  from both processes. Both now stage under `.<name>.<pid>.<n>`, and the only
  copy that had ever distinguished writers — `config::write_atomically`, by pid
  — gained the counter, because two threads in one process share a pid.

  **It is not established that either was the qdisc failure**, and that is the
  sentence to keep. Both can land stale content in `owned.json`; neither has
  been caught doing it here; two fixes for this failure have already been
  committed with explanations that turned out to be wrong. What has changed is
  that the two structural routes to the symptom are gone, so **if it recurs, it
  is something else** — which is worth more than another sighting.

  **The experiment was run three times and did not reproduce.** Full
  instrumented suites in the container passed outright, which makes the count
  two failures and three passes across five container runs and none on the
  host. Intermittent is itself evidence: it argues for a race rather than a
  deterministic mistake, which is what the hypothesis below predicts.
  `qdisc.sh` now dumps the owned state on that failure path, so the next
  occurrence captures what would settle it instead of being another sighting —
  and it has still never fired.

  The hypothesis this section carried: if the daemon's pass holds state read
  *before* the CLI cleared `qdisc`, its write puts `veth0` back into the owned
  set while the kernel already has `noqueue`. Every later plan then proposes a
  reset that changes nothing, which is exactly the symptom, and it explains why
  the host passes — a different interleaving. **That interleaving is now
  demonstrated in a test and prevented**, which is not the same as having caught
  it happening in `qdisc.sh`. The experiment still stands, and its answer is now
  more informative than it was: dump `/run/netcfgd/`'s owned state at the moment
  the guard times out, and if `qdisc` still contains `veth0` the cause is
  somewhere nobody has looked.

  Two earlier explanations were wrong and are recorded above so they are not
  tried again: the observed qdisc was never absent, and `delete_root` already
  treats `ENOENT` and `EINVAL` as success.

  The guard behaving correctly is what surfaced it at all — it refused to
  assert against a half-converged daemon and said what was still in the plan,
  instead of failing somewhere unrelated. `ingress.sh`, which has no such
  guard, is the one that failed obscurely earlier in this session.

- ~~**netcfgd has never run on anything but x86_64.**~~ **It has now**, and
  determinism holds across architectures. `sh tests/determinism.sh`
  cross-builds `ncfg` for x86_64, aarch64 and s390x and runs each under
  qemu-user, compiling one deliberately awkward configuration — a list, a
  nested block, a non-ASCII SSID, two interface kinds. **All three produce the
  same 2014 bytes**, md5 `dccacd09181d5903e5eda91db2183207`.

  **s390x is the one that counts.** aarch64 and x86_64 are both little-endian,
  so their agreement says nothing about byte order; s390x is big-endian and is
  the only one that would catch a native-endian assumption in the compiler, the
  canonicaliser or the hash. It found none, which is what the code predicted —
  `hash.rs` uses explicit `to_be_bytes`, as SHA-256 specifies, and nothing in
  the document path uses native-endian conversions.

  **Emulated, and that limit is stated rather than buried.** This proves the
  *pure* path — text in, canonical document out — and nothing about drivers,
  netlink or timing on real hardware. It is the half that never needed the
  hardware, and §10.2's budget entry above is the half that still does.

  Writing it cost three failures worth keeping: `[ -n "$x" ] && ...` under
  `set -e` exits the script when the test is false, the host architecture needs
  ncurses too and had fallen through a per-cross-target install, and Debian's
  package `gcc-aarch64-linux-gnu` contains a binary named
  `aarch64-linux-gnu-gcc` — the same distinction the Makefile's `CROSS_GNU`
  table already existed to keep straight, rediscovered by ignoring it.

- **Backend IPC had no fuzz target, which is the third kind §6 names.** The
  DSL and netlink had one each; what `wpa_supplicant` and `hostapd` send back
  had none, so the parsers deciding whether a station is associated and whether
  a network exists were never fuzzed. That boundary is *lower* trust than
  netlink, not higher: the replies come from a separate process netcfgd starts
  but does not contain, and a supplicant upgraded underneath it, killed
  mid-reply, or simply a different implementation sends bytes these parsers
  have never seen. `backend_ipc` covers six whole-reply parsers and three
  per-line ones, since a control socket delivers one reply at a time.

  **2.35M runs, clean** — and that is evidence rather than silence because the
  target was checked by breaking what it drives: a deliberate panic behind one
  event-line value was found, so the parsers really are reached. A clean fuzz
  run and a target that reaches nothing look identical from outside.

- **A second fuzz run found a stack overflow in the config parser.** The DSL
  parser descends once per `{` and nothing bounded it, so 3679 bytes carrying
  1238 open braces exhausted the stack — a *crash*, in a daemon that re-reads
  its configuration directory whenever anything in it changes, where a
  diagnostic is what a malformed file is supposed to produce. Blocks now nest
  at most 32 deep, which is about ten times the language's real depth
  (`device` holds `qdisc` holds its keys, and that is three), and past it
  the message names the nesting and suggests the usual cause — an unclosed
  block earlier in the file. Removing the bound makes the test binary die with
  `fatal runtime error: stack overflow`, which is how it was checked.

  The crashing input is kept verbatim rather than tidied into a handwritten
  case, because the tidy version is the one somebody later simplifies into
  something that no longer reaches the recursion.

  **The first fix was incomplete, and only re-running the fuzzer said so.** It
  bounded blocks; the regression test passed; every existing test passed. Then
  the same target crashed again in under five minutes, on
  `parse_value` → `parse_list` → `parse_value` — a run of `[` recursing exactly
  as a run of `{` does, down a path a block counter cannot see. One counter now
  covers both, so a third nesting construct cannot arrive with its own private
  budget. The confirming run is 2.36M executions clean, *starting from the
  corpus that had found the crash in seconds*, which is what makes it evidence
  rather than a fresh search that happened not to look there.

  **A fix verified only against the input that found it is a fix verified
  against one input.** That is the lesson worth keeping from this: re-fuzz
  after fixing, from the corpus, before believing it.

- **The first `cargo fuzz` run found a real crash, in the parser its own
  comment calls the one that matters most.** `netlink_wire` says a bad netlink
  parser fails by hanging, and "a hang in a daemon holding CAP_NET_ADMIN is
  invisible" — so it is fuzzed hardest. What came out in a hundred seconds was
  not a hang: nine bytes, and `error_code` computing `-raw` on `i32::MIN`.
  Under overflow checks that panics; without them it wraps back to `i32::MIN`,
  so the same kernel message either killed the daemon or produced a nonsense
  errno depending on which profile was built. It is `checked_neg()` now, and
  `None` was already the right answer — both callers map it to `EPROTO`, which
  is what a payload carrying an impossible errno is.

  **These targets had never been run.** `cargo-fuzz` needs nightly, this
  machine's rustc is a distro build without it, and the §6 table claimed all
  four were "running in CI" while the workflow installs no nightly and mentions
  fuzzing nowhere. A container has a nightly, the same one that ran networkd
  and the cross build. Three targets came back clean over a hundred seconds
  each — `config_parse` at 1.36M runs, `document_json` at 4.73M,
  `socket_message` reaching 1485 corpus entries without a finding.

  Reproducing it needed care: the crash did not appear when the three iterator
  calls were driven on their own, because the failing call was one of the six
  scalar decoders beside them. Mirroring the *whole* target rather than the
  part that looked relevant is what turned an unsymbolized `deadly signal` into
  a file and a line number.

- **The packaging gate was checking maintainer scripts the package does not
  ship.** `packaging/debian/` is the pre-debhelper generation, superseded by
  `debian/` when the build moved to debhelper, and untouched since the commit
  that created it — while the gate `sh -n`'d it for as long as it existed. The
  two had already diverged: the reserved-group `postinst` from 0118 reached
  `debian/postinst` and not the copy being checked. So the scripts dpkg
  actually ships had never been parsed by anything, which is the vacuous pass
  in its packaging form. The gate points at `debian/` now, proved by breaking
  `debian/postinst` and watching it fail — it did not before. The dead
  directory is removed by name, `control.in` included: nothing substituted its
  tokens either.

- **`ingress.sh` failed its three teardown checks once, and has not since.** It
  is written down rather than left as folklore, because an undiagnosed flake
  that nobody recorded is one the next person rediscovers from scratch. What is
  known: the redirect, the ifb and the ingress hook all survived an apply that
  *reported success*, while every creation check in the same run passed. What
  is also known is that the machine had **eleven orphaned `netcfgd` processes
  on it at the time**, left by manual verification runs over the preceding
  hours — so the most likely cause is the state of the machine rather than the
  code. It has not reproduced since: standalone at that commit, six runs
  concurrently, and a full `make live` on a cleaned machine, all green.

  This is not a diagnosis and is deliberately not written as one, and the
  evidence has since got stronger rather than weaker: it has not reproduced
  standalone, under six concurrent runs, in a full `make live` on a cleaned
  machine, or in **three runs inside the container** — the same container whose
  different kernel exposed the qdisc bug. Four independent ways of looking, and
  the only run that ever failed is the one where eleven orphaned daemons were
  on the machine.

  If it returns, the first thing to try is the guard `qdisc.sh` carries (commit
  `2862623`): wait until `ncfg plan` says there is nothing to do before
  asserting the objects are gone, because an empty plan is the signal that the
  daemon's own pending pass has landed. `ingress.sh` asserts immediately after
  `apply` and has no such wait. That guard is still **not** added, and the
  reason has sharpened: `qdisc.sh`'s guard earned its place by exposing a real
  planner defect, not by hiding a timing one. Adding a wait to a test whose
  failure nobody can reproduce would make a symptom rarer without explaining
  it, which is how a real race gets buried.

  The orphans are the other lesson and the one that cost the time: every one of
  them was a daemon started by hand to check something, and
  `running-code.md` asks for a look at `ps --ppid 1` afterwards. Nobody looked
  until a test failed.

- **The probe that found the Apply-consent bug is now in the tree** (`gui/tests/apply_actionable`), which it was not: the fix was committed and the thing that caught it was thrown away, so nothing stopped it coming back. It is a predicate now rather than three conditions inline, which is what makes it statable without a daemon — four plans, and the two that matter carry *no actions at all*. Both directions are checked, because the opposite error is as easy to write: restoring the original bug fails exactly the two consent assertions, and making everything actionable fails the converged and warning-only ones. A warning is not consent and is not work.

- **"Is there anything to do?" cannot be read off the action list once a refusal can be consented to.** A guard refusal usually means the plan has *no* actions -- the guard stops the ones it covers -- so a plan whose only content is a refusal has an empty action list. The GUI read "nothing to do" off that and disabled Apply on exactly the plan consent exists for (0088). Found by a headless probe that ticks a box and clicks a button; the headless run that already existed proves the window opens, which is a different claim entirely. **When a screen gains a way to act on something, re-check every emptiness test near it.**
- **A break that does not compile is not a break, and a harness grepping for `FAILED` calls it a pass.** §9 already warns that a break which silently fails to *apply* reads like a gate that works. This is the same disease one step later: the patch applied, `cargo test` failed to build, no line said `FAILED`, and the sweep reported the gate holding. A break harness has to treat a build failure as "not a break" — and the same run found the gap the break was aimed at, which is that a refusal was tested by calling the function that makes it rather than the command that reaches it. **A refusal nobody reaches is not a refusal.**
- **A comment can be exactly wrong about the code it sits on, and the code can contradict a decision record.** `// Not an error, because plenty of real deployments pin nothing` sat above a `Diagnostic` in a compiler whose only severity is fatal — so an EAP network that pinned no CA did not compile, which 0017 had rejected in as many words and 0008's model contradicted with `ca_cert : string?`. Three places agreed and the code was the fourth. Nothing was red, because no gate reads prose and no gate compares code against decisions. When a comment states a *property* ("not an error", "this is only advisory"), check that the mechanism has that property at all.
- **A negative assertion against the wrong file passes whatever the code does.** Two live checks in this session were written against the *system* `/etc/resolv.conf`, where netcfgd writes `$NCFG_RUN_DIR`'s copy. The positive one failed honestly and was found in a minute; the negative one — "netcfgd does not write this nameserver" — passed, and would have passed for a netcfgd that wrote it enthusiastically to its own file. A check that something did **not** happen is only as good as its aim, and it gives no sign when the aim is wrong. Both now name netcfgd's file with a comment saying why.
- **A stated gap with a shape is still a gap.** 0072 ended with "which is now a stated gap with a shape (a fragment directory) rather than an accident", and that sentence is accurate and reads like closure. What it was describing is a machine on a v6-only network resolving nothing. The same tone problem 0078's note had, and worth the same treatment: when a record names the fix, the fix is a piece of work, not a footnote.
- **A question already being asked, whose answer is discarded, looks exactly like a question nobody asks.** Section 10 carried "a daemon that is alive and wedged still counts as running" as work needing a new check. There was no new check: netcfgd had been asking hostapd something on every observation since 0052, under a deadline, and the failure branch was a `continue` with a comment explaining — correctly — why saying nothing about the *list* is honest. It was silent about the *daemon*, and nothing distinguished the two. The whole change is two assignments. Before building a check, grep for the round trip that would already have the answer.
- **An explanation of why a line is load-bearing, above a line that is not, is a gate that cannot fail.** The drift record was written to `/run` *and* into the in-memory observation, with a comment saying the second was necessary because the next check comes before the next `reobserve`. Breaking it changed nothing — `reobserve` reads the record back and does run first. The comment was wrong and confident, and the only reason anybody found out is that every part of the change was broken on purpose, including the parts that looked obviously right. The line went rather than the comment.
- **A break that correctly passes is a finding, not a failed break.** Renaming an op on the wire left the TUI's plan-pane test green, and that is right: the pane draws what the daemon sends, so pane and test moved together. "One operation has one name" is a different question and it fails one layer down, in `netcfgd-plan`. A break that does not fire is worth understanding before it is worth fixing -- the answer is either a blind gate or a gate whose subject is somewhere else, and the two look identical until you say which.
- **A fixture written from a second reading of the type repeats the first reading's mistake.** The wifi pane read `entries` where the daemon sends `access_points`, and the test written to stop that happening again was itself written from `ScanReport` rather than from the witness. It could not have caught the bug it was named after. Where a test exists because a field name was got wrong, the fixture has to come from the wire, not from a fresh look at the struct.
- **Two witnesses can both be necessary and neither sufficient.** `socket.json` pins the `status` and `plan` envelopes with every list empty; `observed.json` and `plan.json` hold the content with no envelope. A test wanting a realistic answer has to compose them -- which is a guess about the protocol unless something checks it, so the composition is asserted against the pinned envelope member by member. Worth knowing before writing the fourth witness.
- **If one thing here is going to be re-learned, it is §9's.** Every corollary under "prove every new gate can fail" was paid for by a gate that was green while the thing it guarded was broken. The worst-shaped instance so far was a gate that did not exist at all, with a comment saying it did.
- **A column that renders two things the same way cannot tell them apart, and neither can a check reading it.** `nmcli`'s TYPE column prints a *generic* device's `TypeDescription`, and netcfgd's type description is the kernel's link kind — so "the tunnel shows as `wireguard`" passed with the device-type mapping deliberately broken, because a generic device whose description is the word `wireguard` renders identically to a real one. The repair is to assert a value only the real thing can produce: a listen port the document chose, and the type as a *number* rather than as a rendered column.
- **A script that skips on a missing package is a script whose failures nobody sees.** `tunnel.sh` had been red on every machine with openvpn installed since 0067 landed, and green everywhere else because it skips without the package -- so the suite said nothing. What it was asserting is that a pushed `dhcp-option DOMAIN` shows up as a *declined* comment in the report; 0067 made it a `search=` suffix, and neither the check nor the doc comment above the code followed. Both are the same disease in two media, and the second one is the reason to grep prose when behaviour changes. The bucket of scripts that skip on a package needs running *deliberately*, on a machine that has it, or it is a bucket of tests nobody is running.
- **A live script piped into `head` leaves its work directory behind.** `trap ... EXIT INT TERM` does not catch `SIGPIPE`, and a shell killed by one runs no EXIT trap — so `sh tests/live/hooks.sh | head -20`, which is how a person reads output, leaks the directory that a plain run cleans up. Found by counting `/tmp` after a session of doing exactly that. Not swept across the scripts: adding `PIPE` to each trap is a one-word change and a thirty-file diff, and the leak only bites an interactive reader. Worth knowing before blaming a script's trap for a directory you find.
- **A note in "what is still open" is worth measuring before it is believed.** 0078 ended with "restarting is unconditional… a backoff needs state that needs a home", which reads like a design task for later. Measuring it took ten minutes and turned it into a live defect: 181 starts in twelve seconds, introduced by the change that wrote the note. The note was accurate and its *tone* was wrong, which is the failure mode — an open question written calmly enough that the next reader files it rather than checking it.
- **A record of what you started is a memory, and it ages.** `running: true` came out of `/run` and was never checked against the machine, so every "is it still what the document says?" answer this project had built compared *configuration* — a file, a kernel object, a secret — and none of them asked whether the process was there at all. A `kill -9` on a tunnel left netcfgd reporting a converged network with nothing behind it. The check is two file reads; the reason it took four decisions to get to is that the record reads exactly like an observation at the call site.
- **"It has everything it needs" is a claim about the *other* side's interface, and only that side can settle it.** The shim's remaining device types were written down as ready because netcfgd observed the properties somebody had listed. Reading libnm's own accessors said four for a VLAN and thirteen for an IP tunnel, of which netcfgd answers eight — so one shipped and one is refused with the six missing names in a test. A capability list assembled from what you have, rather than from what the consumer asks for, is a list that will be wrong in the direction that flatters you.
- **`/sys` in an `unshare -rn` test is the host's, and the interface under test is not in it.** A hook reading `/sys/class/net/<iface>/carrier` got "No such file or directory" for a device that plainly existed — sysfs is a mount, the mount is the machine's, and only netlink is namespace-correct without `unshare -m`. Every live script here that asks about a link uses `ip`, which is why this had never come up.
- **A check that counts lines is not counting runs.** `grep -c '^pre_up '` said "the hook ran once" until the hook grew a second `echo`, and then said twice. Count one specific line — the transcript is a record of what happened, not of how often.
- **A cleanup whose pattern matches nothing is a cleanup nobody has.** `openvpn.sh`'s trap ran `pkill -f "$work/fake_openvpn"`, and the fake is installed at `$work/bin/openvpn` -- so it matched nothing on every run since the file was renamed, and the correct pattern was sitting five lines further down in the same file, used mid-script. Nine daemons were found alive on the machine, the oldest 21 hours old, each holding its `/tmp` directory open. Nothing was red: a leaked daemon is invisible to every gate here. Two things follow -- name the pattern once so the two uses cannot drift, and treat "did this `pkill` actually kill anything?" as a question worth asking, because `|| true` swallows the answer.
- **~~And one daemon in about every other `openvpn.sh` run is not stopped at all.~~ Closed** ([0074](doc/decision/0074-a-daemon-that-cannot-answer-is-still-running.md)), and it *was* a netcfgd defect: `--daemon` returns as soon as openvpn forks, the child binds its management socket a moment later, and a stop arriving in that window found nothing listening and called the tunnel stopped. It would not reproduce on an idle machine — ten runs clean — so the window was opened deliberately instead, and then `ncfg apply` printed `ok backend.stop vpn0` beside a daemon that was still running, followed by `nothing to do` forever. netcfgd now passes `--writepid` and falls back to that pid when the socket does not answer. **Do not read "unreproducible" as "not real": every reproduction was on a loaded machine, and the way to settle it was to make the timing explicit rather than to wait for it again.**
- **A test that cleans up by category misses what is not in the category.** `hwsim.sh` killed everything in its network namespace, which is netcfgd and both supplicants and is not everything it started: the subshell a background job forks stays in the initial namespace, holds the script's stdout, and keeps a reader of that pipe waiting after the script has exited. The test passed and left a root netcfgd running. Kill what you started by the handle you were given, and treat an enumeration as the second answer rather than the only one.
- **Ask the kernel what it will take, one attribute at a time.** Three link kinds, three answers: a bridge takes its settings on a live bridge; a bond takes `miimon` and refuses `mode` with `ENOTEMPTY` while it has members; a VLAN accepts an id and silently ignores it. The middle one also refuses the *whole* `RTM_NEWLINK`, so an attribute the kernel will not take stops its neighbours in the same message being set. A planner that assumes "observed differs, therefore set it" produces an apply that fails and a plan that repeats forever — or, in the VLAN case, one that reports a change nobody made.
- **A units conversion is invisible to a pure test.** The bridge fixtures build an observation in *model* units, so the divide between the kernel's hundredths of a second and the document's seconds is not on their path — removing it leaves all 139 of them green while every bridge differs from itself by a factor of a hundred. Only `links.sh` sees it, because there the observation comes from a real dump. Where a value crosses a unit boundary, the test that matters is the one on the far side of the boundary.
- **A fixture that does not exercise a field cannot see a comparison break on it.** Four times in one session, in four disguises. The live WireGuard test asserted "an unchanged device plans nothing" — the right check — with peers that had no endpoint, so it could not notice that the comparison replaced the peer list on every reconcile for any peer that had one. The nmcli check asserted the right column with a value two different devices render identically into. And a zero the kernel spells as absent had to be written *in a document* before anything noticed the document's side kept it. When a check is about a field, the input set has to contain that field with a value that is not the default.
- **A limit can be an artefact of the question rather than of the world.** 0054 wrote down that a rotated WireGuard key could not be noticed without curve25519, and project.md carried it as work needing "a plan for where that arithmetic lives". Both were true about *deriving a public key* and neither was true about the question anyone actually had, which is whether the secret moved. The rewrite cost a digest and no dependency. Worth asking of any limit stated in terms of a technique rather than in terms of an answer.
- **An op can be declared, frozen and pinned without anything emitting it.** `wg.set_device` and `wg.set_peers` were in the action taxonomy, in the `Op` enum and in `doc/schema/plan.json` from M4, and the executor answered both with "not implemented in this build" — because no planner path had ever produced one. A witness proves an op's *shape*; nothing in the repository was asking whether an op is reachable. Worth suspecting wherever a taxonomy was written before the code that fills it.
- **A comment is falsified by the commit after it, and nothing goes red.** Four places in one session said an access point's passphrase, SSID or channel was not compared — written true, left standing when the next commit compared them, and sitting directly above the code that does. Every gate stayed green because no gate reads prose. The habit that catches it is the one §10 already asks for: when a session closes a gap it earlier wrote down, grep for the sentence that wrote it down, not only for the code.
- **A record that defers something needs a forward pointer when the deferral is lifted.** 0050 has one to 0051 and it works; 0047 and 0048 deferred work the same session then did and had none, so a reader landing on 0047 from `doc/interface-report.md` — which links there — was told the rename had not happened. The body stays as written, because a decision is changed by superseding it; the `Status` line is where the pointer goes.
- **A witness built on an exhaustive match catches an addition by failing to compile, and the assertion beside it does something else.** Two of these witnesses claimed the assertion caught "an arm written with no sample added"; it does not, because neither the sample list nor the expected-name list would mention the new name and the two would agree. Tried it, then corrected the comments — and then, a session later, found the same false claim still standing in two *inline* comments in the file the correction was made in, because "all three" had counted the doc comments and stopped. What the assertion catches is a sample that went away or a name that moved, and nothing in Rust can enumerate a variant without a value of it — so the gap is stated where it is rather than assumed away. Overstating a gate is the same disease as not having one: both leave somebody trusting a check that is not running, and a correction is worth grepping for rather than counting.
- **A real daemon in a namespace is reachable more often than it looks.** OpenVPN's static-key point-to-point mode has no handshake, so a tunnel is up the moment the `tun` device opens — no server, no certificates, no second process. That is what made every claim about `--route-up`'s environment measurable rather than inferred, and `unshare -rn` plus `/dev/net/tun` is all it needs. The trick reached further than expected: a veth pair *is* an ethernet segment, so `pppoe-server` on one end and netcfgd's `pppd` on the other is a real PPPoE session, and the whole of DSL is testable without a DSL line. What that needs beyond the tunnel case is real root, which a privileged container supplies as well as `sudo` does. **Reach for this before writing another fake** — the session found an unimplemented hang-up on its first run, and no fake would have.
- **~~An interface that exists as the wrong kind is not recreated, and nothing says so.~~ Closed** ([0059](doc/decision/0059-an-interface-is-remade-when-the-kernel-will-not-change-it.md)), in the commit after the one that wrote it down. A document declaring `mixup` as a macvlan, against a `mixup` that already exists as a dummy, planned `link.up` and nothing else — netcfgd brought somebody else's device up and called the network configured. It shared its remedy with the VLAN id, which is why one session did both. What is worth keeping from it is the measurement habit that found it: the finding came from asking what *else* would fall into the safe direction of the new comparisons, not from a test.
- **A `depends_on` edge with no assertion on it is decoration.** Actions execute in list order, so a fixture checking that a hook comes *after* the addressing passes on emission order alone — deleting the dependency changed nothing any test could see. It asserts the edge now as well as the position. The live test was blind to the same thing for a different reason: it plugged the cable in on an interface that already had its address, so the ordering could not fail either way. Both found by breaking the code and watching nothing happen.
- **A doc edit that silently does not apply is a lie that survives review.** Two paragraph edits to project.md in this run asserted their anchor, failed, and wrote nothing — so the section claimed "four of the eleven phases fire" for two commits after it was six. `make check` does not read prose, and neither does a diff you did not look at. Verify a documentation edit the way a gate is verified: grep for the new sentence afterwards.
- **`all` on an empty list is true, and that is a warning nobody asked for.** The check for "this DNS delivery has no servers" fired on every document that manages no DNS at all, because the scope list was empty and `all` said yes. Two existing fixtures caught it — both of them asserting that a converged plan warns about nothing, which is a cheap assertion to have in a lot of tests.
- **A break that silently fails to apply reads exactly like a gate that works.** Two runs in this session proved nothing: one patch did not match the source and its script had no assertion, so it built the unmodified tree and reported "all checks passed"; another had its restore skipped by `set -e` and left the tree broken for the *next* break, which then failed for the wrong reason. A break script needs to assert that it changed something, and to restore whether or not the test passed — the same discipline as the gates it is checking.
- **A gate that has never seen its subject is not a gate.** The plan-idempotence check has run on every fixture for milestones, and not one of them had a hook in it — the single fixture that did called `plan` and `simulate` by hand. So the up hooks being emitted unconditionally, which made every converged plan non-empty, was invisible to the exact gate that exists to catch it. When a feature has one test, check whether that test goes through the harness the others do.
- **The hash on a hook can only fail where the compile and the run are separated in time.** `ncfg apply` materialises the script microseconds before running it, so it is checking a hash of a file it just wrote; the daemon re-materialises whenever the config changes. What is left is a plan built from a *kernel* change against a document compiled earlier — drift, which is what §2.2 said the hash was for. Nothing had ever tested it, and the first attempt could not, twice, for these two reasons.
- **A field that cannot disagree cannot be wrong.** The rfkill observation reports which switch the flags came from, and the first version filled that in from the phy name the *search started with* rather than from the entry it found — so a search that picked the wrong switch still reported the right name. Breaking the search on purpose left every test green. The fix is one line and the rule is general: a field whose job is to say where a value came from has to be read from there.
- **`read_dir` order is the filesystem's, and a test that depends on it proves nothing.** Deleting the "is this the phy's own switch?" check left the unit test passing, because the fixture's two switches came back in whichever order the directory happened to hold them. Sorting made the failure deterministic — and made the real read deterministic too, which is worth having on its own.
- **The config surface is a feature list nobody audits.** Four keys compiled and did nothing, and the way they were found was reading the DSL against the code rather than reading the roadmap — a question from outside ("what is missing for a laptop?") did what no gate does. Two of them were *silent*; the other two turned out to be compile errors, which is honest by accident and worth telling apart from the first kind. The `ethtool` block has named its own inert fields since it landed and has never confused anybody, which is the whole argument.
- **A doc comment can recommend a feature that does not exist.** `HookPhase::PreUp`'s documentation sent the reader to `Up` and `Carrier` for the things `pre_up` cannot do. Neither has ever been fired by anything. The same session found nine of eleven phases inert — parsed, materialised into `/run` with a hash, and never run, which is the most feature-shaped nothing in the tree.
- **The place to look for a defect is the half nobody asked about.** The parent was being read for the shim's sake and the question was whether the model may grow a field. Asking instead "what does netcfgd currently *do* with a parent" found that two kinds never sent one to the kernel, in a code path that had been green for years -- the `parent` in the document, the `parent` in the plan and the successful apply all agreed, and the kernel had no underlay. Constraint 6's discipline of finding a local reason before adding a field for an adapter is what pointed at it, which is an argument for the constraint beyond the one it was written for.
- **A break that hits two protections proves nothing about either.** Disabling the recreation pass's ownership check by replacing `if !link.ownership.may_remove() {` also disabled `teardown_links`', because the line is identical in both -- eight fixtures went red and none of them said which protection had gone. The re-run with a unique anchor failed exactly one. Section 9 already warns about a check that passes because of a *different* protection; this is the same disease in the break rather than in the check.
- **A fake that leaves a field blank makes a loop look like convergence.** The fixture harness's simulated `link.create` produced an empty link with the right name, so a remade VLAN came back with no id at all -- and the second plan found nothing to compare and called that agreement. Every comparison 0057 to 0059 added was invisible to the idempotence gate for the same reason. The fake now fills in what the kernel would report about the device it just made, with the fields the document does *not* state deliberately left absent, because that is also what the kernel does.
- **A reference tool can hide the kernel's behaviour by being helpful.** `ip link set tun0 type gre remote X` keeps the tunnel's key and local address, which looks like the kernel merging a partial update. It is not: `ip` reads the device and refills every field before it sends anything. Forty lines of python sending one raw attribute said the opposite, and the design turned on which answer was true. Section 9's advice is to prefer a reference tool over a fixture, and this is its limit — a reference tool answers "what does this command do", and sometimes the question is "what does the kernel do".
- **A guard whose condition is a comparison needs the case where both halves moved.** The geneve VNI is left out of a change nest because the kernel refuses a *changed* one — and restating the VNI it already has is accepted. So the first live test, which edited the remote alone, passed with the omission deliberately removed: the nest carried the VNI, at the value the kernel already had, and nothing failed. What made the gate real was editing the VNI *and* the remote in one go, which is also the only case an operator would notice. The neighbour of section 9's input-set rule: a check on a difference has to contain the difference.
- **`make live` is where defects are found**, not `make check`. Nearly every real bug in the last several milestones came from a real kernel or a real reference tool, and several came from a test that had been passing for the wrong reason.
- **`acl.sh` failed once, unreproduced, and the cause is a real property.** Two policy-change checks went red in one `make live` and have passed on every run since, including under deliberate load. They need netcfgd to have read a running access point's ACL, and that read has a one-second deadline *on purpose* -- a wedged hostapd must not stall the reconcile loop. A Python fake's first reply on a loaded machine can cost more than that, at which point netcfgd correctly converges nothing. The fix is a warm-up round trip before anything is measured, never a longer deadline: the deadline is the behaviour, and the same script measures it two checks later.
- **`switch.sh` has now failed twice, in two different ways, and neither reproduces.** The second was a five-second `settle_to` deadline expiring on `the wired uplink wins while it has carrier` during a full `make live`; seventeen standalone runs and a second full-suite run of the same binary passed. That is the shape `acl.sh`'s note already describes — a deadline that is generous on an idle machine and is not the behaviour under test — so the fix, if it returns, is a longer settle for the *test* and never a change to the daemon. The first was: the socket appearing does not mean the first apply has finished — the daemon binds before it converges — so the veth peers are not guaranteed to exist when a script that waited on the socket uses them. The window is real, smaller than a `fork`+`exec`, and has never been caught open. The wait added there is not claimed as the diagnosis; what it does is report the failure with the daemon log instead of a message about permissions.
- **Size and RSS both ratchet, and RSS is noisy.** See §6. Raising either is a deliberate, reviewable edit with a line saying what it bought.
- **An observation that asks another process needs its own deadline, and the deadline has to cover the connect.** Reading a running hostapd's ACL put a control-socket round trip in the reconcile loop, which runs on every netlink event. A hostapd that is *wedged* — alive, socket bound, not answering — held a single `ncfg plan` for 10.2 seconds; a one-second deadline brings it to 1.0. The first attempt shortened nothing, because `Client::connect` opens with a `PING` and a timeout set on the returned client never covers it. Measured both times rather than reasoned about, and `tests/live/acl.sh` now keeps it measured.
- **Reading the daemon you are integrating with beats reading its documentation, and `apt-get source` is how.** Three separate design errors in 0041 came from believing the wpa_ctrl documentation and `strings` output; all three were settled in twenty minutes by reading `hostapd/ctrl_iface.c`. This is the third feature in a row where the source answered a question the documentation got wrong.
- **Two lists of the same thing have already drifted.** The CLI parsed its arguments three times: `parse_options` knew which flags take a value, a `positional` helper had its *own* copy of that list, and `explain` used neither and took arguments up to the first `--`. The copy was missing `--factory-dir` and `--strand-credentials`, so `ncfg wifi --factory-dir /d scan` read the directory as a subcommand and `ncfg explain --json interface eth0` found no subject at all. Nothing was red, because no test passed a global option before a positional one. One walk returning both cannot disagree with itself — and where a second list is genuinely needed, the test to write is the one that iterates it and asserts the other half agrees.
- **A defensive check needs a break to be worth its lines.** `wifi add` compiles what it wrote and removes it if that fails, and no input reaches that path: every way an operator can make an invalid block is refused earlier, by name. Rendering the block without its closing brace is what proved the rollback works — the command quoted `unclosed block \`network\`` with the file and line, and left both directories empty. A check that cannot be reached by input can still be reached by a patch, and until it has been, it is a comment.
- **A prompt that echoes is invisible to every test that drives a pipe.** A pipe has no `ECHO` to clear, so a passphrase prompt reading standard input passes identically whether the code turns echo off or not. Only a pty can say, which is why the second python test in the tree exists — and turning echo off has a matching hazard the TUI already paid for once: a process killed between clearing and restoring hands back a shell with echo off.
- **A test that does not pin which implementation it drives tests whichever one the machine has.** `dhcp.sh` is about the busybox client and never said so: netcfgd prefers dhcpcd, so on any PATH containing sbin — a root shell, the privileged container — it drove dhcpcd instead, and under `unshare -rn` that meant the *entire script* failing at the first apply for a reason having nothing to do with what it tests. It passed for years because an ordinary user's PATH has no sbin. The daemon now gets the machine's PATH with every directory holding a dhcpcd removed, and the first attempt at that — a PATH with busybox alone on it — broke the generated script, which needs `ip`. Where a fallback chain exists, a test of one link has to make the others unreachable.
- **The address arriving is not the hook having run.** dhcpcd installs the address itself and calls its hook afterwards, so a test that waits for the address and then asserts on what the hook did is a race — this one lost one run in three, in the *counter-proof*, which is the half that fails visibly. The other half is where it would have been silent: the checks that netcfgd's hook did not set the hostname and did not touch `/etc/resolv.conf` are satisfied by a hook that has not run yet. Waiting until the hook has demonstrably done its one job — written the report — is what makes both of them mean something. Same family as `switch.sh`'s note that the socket appearing does not mean the first apply has finished.
- **A test that tidies up by hand is hiding whatever cannot tidy itself.** `delegation.sh` ended with `pkill -f odhcp6c` and `: > "$prefixes"`, then checked that netcfgd reacted correctly — to a world the test had arranged. Both of those lines were things netcfgd could not do, and one of them was a *failed apply*. The assertion after them was fine; the step before it was not netcfgd's. Where a teardown in a test is a command rather than a configuration change, ask what would happen if the operator did it the way the documentation says.
- **The break that proves a gate can fail can prove the opposite instead.** Taking `-p` off odhcp6c's arguments left three of the new checks green: no pid file means the test reads `pid=0`, `/proc/0/cmdline` does not exist, so "is it still running?" answers no and "the pid file is gone" is true because there never was one. A missing input makes a *negative* check pass, every time, and it is the break rather than the test that says so. Read what a break turns green as carefully as what it turns red.
- **`kill -0` is not "is it running".** A daemonised process is reparented to init, and an init that does not reap — a container whose pid 1 is `sleep infinity` — leaves a zombie that `kill -0` reports as alive. `/proc/<pid>/cmdline` is empty for a zombie, which makes it the honest question and the same one netcfgd's own ownership check asks.
- **`[ -n "$x" ] && kill` in a cleanup trap eats the rest of the trap.** Under `set -e` an AND-list whose last command fails takes the function with it, so a `kill` of something already stopped means the `rm -rf` below it never runs. `dhcpcd.sh` left five work directories in `/tmp` before anyone looked, and it only bit there because that script stops its own server before exiting where the others leave theirs running. Nothing was red: a leaked temporary directory is invisible to every gate, and the only reason to look is habit. Looking properly then found the bigger one — `cargo test --workspace` left five directories in `/tmp` on every run, and 1252 had accumulated. That one wanted a `Drop` rather than a tidy-up line, because a test that panics never reaches its last line — and every other test module had written the same tidy-up line, so a *failing* test leaked one too. There is one `netcfgd-testdir::TestDir` now, used in fourteen places, and the measurement is the gate: a passing run leaks nothing and a deliberately failed test leaks nothing, where before it left a directory every time.
- **The kernel does not solicit a router on an interface whose advertisements it would ignore.** So `accept_ra` has to be written *before* `link.up`, not after: written after, the interface waits for the router's own unsolicited timer, measured at 14.2 seconds against a dnsmasq told to advertise every five and running to minutes on a real network. Nothing else in a plan cares where a sysctl goes, which is why this one had to be looked at rather than copied from `forwarding` and `use_tempaddr` -- and the assertion is on the *order of the two lines*, because the address still arrives eventually and every other check passes.
- **`-B` is a promise about readiness in some daemons and not in others, and only the daemon can tell you which.** hostapd 2.10 and wpa_supplicant both finish setting up -- interface, control socket, everything -- before the parent exits, so "nothing is listening" really does mean "nothing is running". openvpn's `--daemon` returns at the fork and does the work afterwards, which is the window [0074](doc/decision/0074-a-daemon-that-cannot-answer-is-still-running.md) had to close with a pid file. All three measured with netcfgd's own invocations against the real binaries; the two safe call sites now say why they are safe, so nobody makes them symmetrical.
- **A daemon that drops privileges will not start in `unshare -rn`, and each one says so differently.** dhcpcd cannot become its own unprivileged user, because a single-uid namespace has nobody to become; dnsmasq cannot `setgroups`, because an unprivileged gid mapping writes `deny` to `/proc/self/setgroups`. Both exit before doing anything, and dnsmasq puts the reason in its log file and nowhere else — so it looks exactly like a router that is not advertising. `unshare --map-root-user --map-auto` fixes both, at the cost of `newuidmap` and a range in `/etc/subuid`; real root fixes both for free. Two daemons in two sessions, which is enough to expect a third.
- **A negative check with no event of its own needs a bound somebody measured.** "dhcpcd did not write that file" is satisfied by "has not written it yet", and there is nothing to wait for, because the whole assertion is that nothing happens. The answer that works is to wait twice as long as the counter-proof needed for the same exchange *in the same run on the same machine* — which scales with a loaded machine, where a sleep somebody guessed does not. That is also the only kind of wait this repository has that cannot be tuned into passing.
- **An exit status ignored for a good reason hides a defect of a different shape.** `dhcpcd -k` says "dhcpcd is not running" and exits 1, which is the ordinary answer on every machine whose client is udhcpc — so netcfgd could not check the status, and the *same* sentence appearing because the pid file's name was wrong was invisible. The two failures are indistinguishable from the outside, and only running the daemon showed which one was happening. Where a status is deliberately unchecked, the comment saying why is also the note saying what it can no longer catch.
- **Breaking a gate to prove it fails needs the artefact rebuilt.** Restoring a file from a copy can leave it with an *older* mtime than the broken build, and cargo then keeps the broken artefact — so the "restored" run silently tests the break. It looked like a new test failing for no reason. `touch` after restoring, or the whole break-it-and-watch-it-go-red method reports on a binary nobody has.
- **A floor of zero is not a floor, and the number that says so has to be measured.** The socket parser's randomised test asserts an acceptance rate the way `fuzzypickles` prints one -- so a mutation scheme that decayed into garbage cannot keep passing the does-not-panic half while testing nothing. Written with `accepted > 0`, and **that threshold passed a deliberately degenerate mutator**: replacing every seed with `?` bytes still scored 16.4%, because one mutation case builds its own frame and parses regardless of what it was given. Real seeding scores 33.4%. The floor is 25% because those two numbers were measured, not because 25 looked careful. The same run made a second weak assertion visible: checking that an over-long line is refused with `is_err()` passes when the bound is *deleted*, because `xxxx...` is not valid JSON either -- the refusal has to be asserted to name the limit, or the check is satisfied by the parser failing for an unrelated reason.
- **Writing the specification down found a defect that pointing at the witness could not.** The socket had a generated witness, a second implementation parsing it and a conformance gate diffing them, and all three were green — but nothing said in prose what the contract *was*, so nothing had ever asked whether the daemon rejects a request member nobody defined. It did not: `{"request":"status","bogus":1}` was **accepted**, while a payload struct carrying an unknown member was refused. The payloads are `deny_unknown_fields` and the `Request` enum cannot be, because serde does not support that attribute on an internally-tagged enum — the tag would be the first member it refused. So **the envelope did exactly what section 2 forbids for the document** — silent field-dropping — on the surface that reads untrusted bytes, while the strictness sat on the inside where the bytes are already trusted. **Fixed**: `read_request` refuses a member the variant does not define, `Request::members()` names them, and a test builds every variant fully populated to hold that table to what serde emits. The obvious cheaper fix is wrong and the specification is what showed it — refusing whatever a re-serialisation drops needs no table and would refuse `{"request":"apply","confirm":null}`, because that field is `skip_serializing_if` and item 5 of the same checklist entitles a client to send it. Found by measuring a sentence that was about to be written as fact, which is the whole argument for a specification: a witness pins what the daemon *does*, and only prose states what it *must*.
- **The conformance gate passed while comparing nothing, and the witness is why.** `make conformance` runs both client implementations over the same bytes and diffs what they extract — the first gate here that compares two *clients* rather than a client against the daemon. Its first version was **vacuous**, and the way that was found is the method: drifting the C renderer back to its old spelling did not turn it red. The witness carries **one** access point and it has a text name, so `hex:` and `(hidden)` — the two cases that had actually drifted — appear in `doc/schema/socket.json` nowhere at all. A comparison over data that does not contain the disagreement agrees perfectly. Fixed by asking both sides a fixed table of cases rather than only the witness's, after which the same break fails with `rust: display=hex:ff00ff` against `c: display=<ff00ff>`, and dropping the kind test from the C radio predicate fails with `rust: wireless=1` against `c: wireless=0`. **And the witness gap it exposed is closed**: `ScanEntry`'s `name` and `configured` and all four of `WifiState`'s optionals are `skip_serializing_if`, so a sample that filled every one of them pinned only the *present* form — the bytes the daemon actually sends for an unprintable SSID, an unconfigured network or a radio associated with nothing were pinned by nothing at all. The witness carries those shapes now, and the same break fails on a *witness* line rather than only on the table beside it. **No version bump: no type changed.** The bytes moved because the samples grew, which is the witness doing its job rather than the schema doing anything.
- **Three clients had three spellings for one fact, and one of them destroyed the fact.** An access point's name arrives three ways — text, present-and-empty for a hidden network, absent when the SSID is not UTF-8 — and each client had invented its own rendering. `ncfg wifi scan` said `hex:ff00ff` and drew a hidden network as a blank; the TUI said **`<not text>`**, naming the *condition* and throwing the network away, so two unprintable SSIDs became one row that no keystroke could tell apart; the GUI then added a fourth spelling. None of this was wrong enough to fail anything, because **no gate compares two clients** — the schema witness pins what the daemon *sends*, not what a screen makes of it. One renderer now, called by both Rust clients, with the C one holding the same words by comment until the socket has a specification ([0116](doc/decision/0116-a-client-that-needs-the-model-is-rust.md)). The test that matters is the one asserting two unprintable networks do not render alike: it fails on the old wording with `left: "<not text>", right: "<not text>"`, which is the defect stated as an assertion. **A vocabulary is a thing that drifts, and nothing in this tree was watching it.**
- **A convention adopted in one file has not been adopted.** The kernel commit format was taken into `code-style.md` §8 and nowhere else, so §9 of *this* file went on stating the superseded rule — 72 columns, capitalised, no subsystem prefix, no trailers at all — for the forty-five commits that followed, while `tool/hooks/commit-msg` was enforcing 75 and the log itself had already switched. Two documents in one repository, both current, flatly contradicting each other, and nothing red: **no gate reads prose**, which this section already knew about comments and is no different about rules. What settled it was neither document but `git log`, where the practice was visible and unanimous — the tell being that a document describing what people do can be checked against what they did. The reconciliation deletes the restatement rather than correcting it, because a rule stated in two places is a rule that will drift again.
- **A gate that bails early has not run the checks below the bail.** The verifier for the message rewrite checked commit count first and returned on mismatch, so running it against the *original* history to prove it could fail reported only "289 != 265" and never reached the message rules. That looked like the gate firing and was the gate not firing — the same vacuous pass as a check over an empty file list, wearing the costume of a real failure. Neutralising the grouping so the loop actually ran gave the number that means something: **244 subjects with no subsystem and 132 over-length body lines on the original, 0 of each after**. A break that proves a gate works has to reach the assertion you care about, not merely turn the process red.
- **A heuristic is worth what it reproduces on work somebody already judged.** Choosing a subsystem prefix for 244 old commits was a guess until it was checked against the forty-five whose prefixes had been written by hand: 42 of 45, and the three misses were one shape — a one-line crate fix under a large test diff, where ranking by churn named `tests/live` instead of the crate the defect was in. Tests and packaging rank below code now, which took it to 44 of 45, and the last disagreement was genuine judgement rather than a rule. **Existing hand-made decisions are a labelled training set, and a mechanical rule that cannot reproduce them is not ready to be trusted on the cases nobody checked.**
- **A copy of a check is not the check.** The same verifier re-implemented `commit-msg`'s tooling-attribution pattern from memory and left out its scrubbing of the two names `.claude` and `CLAUDE.md` — so it flagged two commits, one of which was *the commit that taught the hook that difference*. The rule the hook encodes is narrow on purpose: those two names are unavoidable when a message says where the shared tooling lives, and neither is a plausible spelling of attribution. Reading the flagged message rather than trusting the flag is what separated "the message is wrong" from "the check is wrong", and it was the check. Where a gate exists, run *it*; a paraphrase of a gate is a second implementation that will disagree with the first.
- **A note written to stand alone stops making sense where it is folded.** Squashing the small `project.md` folds into the change each describes is what the no-docs-only rule asks for, and it broke three of them: a fold that opened "Two of them are pppd's behaviour" was pointing at a findings list only a standalone commit had, and after the merge the pronoun had no antecedent at all. The other twenty-one read fine, because they opened with a statement rather than a reference. **Prose that survives being moved is prose that names its subject**, and the ones that did not were repaired by naming it — with the replacement asserted rather than assumed, since an edit that silently matches nothing is the failure recorded two entries above.


- **The `rss` budget passed with 244 KB of headroom, on a machine that was
  not idle.** Measured 2026-09-02 during a full `make check`: `rss: netcfgd
  peak 4620 KB of 4864 limit`, of which the gate attributes 512 KB to
  netcfgd itself and 2720 KB to the measuring process' share. That is a 5%
  margin, and peak RSS is not a property of the binary alone -- allocator
  behaviour and what the kernel is doing for everything else on the box both
  move it. The run happened while several other projects were building, with
  the load average above 100 on twelve cores.

  So two things follow, and only the second is a suggestion. **A pass here
  is a statement about this machine at that moment rather than a portable
  one** -- which the gate does not claim, but a reader seeing green may
  assume. And **the first red from this gate should be reproduced idle
  before it is read as a regression**, because a 5% margin is within what a
  loaded machine can move on its own. Reported from claude-guidelines, which
  was running the gate to check that some documentation commits had broken
  nothing; they had not, and this is the only thing the run turned up.
---

## 11. Reference

The control socket's contract is **[doc/socket-protocol.md](doc/socket-protocol.md)** — what a client sends, what the daemon answers, and the ten things an implementation has to get right. It is the prose half of `doc/schema/socket.json`, and 0116's prerequisite for anyone writing a third client.

Full rationale, principles, comparisons, security model, migration paths and the northbound-adapter discipline are in **`netcfgd-design.md`** (v0.7). Read §2 (principles), §4 (architecture and the compiler/reconciler seam), §9.2 (the one-way rule) and §10 (embedded tiers) before making structural decisions.

## Signal: this document's own claims of missing coverage, 2026-09-03

Raised from `claude-guidelines` while sweeping the seventeen trees for
missing tests. **The sweep does not find missing tests.** What it finds
is claims that have outlived their subject, and four trees that read
their lists produced seven of those and no gaps at all: qtty four,
bbq-predictor two, anti-avx one, situ none.

**Why that is worth acting on rather than filing.** A gap claim that
outlives its gap is not inert -- it sends the next reader at work
already done. bbq-predictor's document said twice that the window layer
could not be tested; the suite that tests it arrived in the very next
commit, nine minutes later, from the same session, and the claim stood
for a week. qtty's four were each closed quietly: a class named sixteen
times in a suite, a widget "never exercised at all" with eight uses
across three suites.

**Eleven candidates here**, filtered to present-tense claims because
these documents are logs and a past-tense "no test" is usually the
setup sentence of a fix:

    795   a guard clause no test can make fail is untested code
    1083  no test asserts it -- anybody adding graceful teardown
    3375  the step no test could perform was netcfgd starting a supplicant
    3807  nothing asks root to open a file chosen by somebody who is
    4139  suspend and resume have never been run
    4849  the dhcpcd script has never been run by dhcpcd
    4908  it has never run on the class of device it was designed for
    5032  what no test can reach is a modem that does not behave
    5243  there is no test, and no record says it was considered
    6023  a guard whose removal changes no output is not tested by the output
    6822  ## 10.14 Bluetooth is written and has never run

**`6822` first, because it is a heading.** A heading is a claim somebody
thought worth naming, and "written and has never run" names something
countable -- one grep of the tests settles it. anti-avx's single stale
claim was the same shape, a named quantity whose disproof was sitting in
a code comment the whole time: **when a document and the source
disagree, check the source first.**

**`795`, `6023` and `1083` are probably not gaps at all.** They read as
principles and as justifications for guards existing, which every
word-filter matches and which are what an honest document looks like.
`5032` and `4908` name what makes them untestable, which is a recorded
limit rather than an omission.

Two mechanical sweeps failed before this one and their numbers are worth
having: grepping a tree's tests for handler-function names from its
source called 93 of beerssh's 109 untested, in a tree whose suite drives
them constantly; and a concept sweep over project.md headings returned
document structure, its best hit a word appearing only in comments.

## 10.34 hooks: the fault 0096 closed for interfaces, and for networks since 2026-10-28

Swept on 2026-09-04. Two findings, and the first is the project's own recorded
fault living on in the block type nobody looked at.

**A hook on a `network` runs at no phase, and nothing said so.** The config
language accepts one, `canonicalize` validates its path, the compiler
materialises it into `/run/netcfgd/hooks/` and hashes it into the document,
and `ncfg profile save` renders it back. Every consumer of hooks in the tree
reads `desired.interfaces`: the three daemon sites for `drift`, `portal` and
`roam`, the planner's phase walks, and `warn_unfired_hooks` itself.

The comment on `FIRED_PHASES` describes exactly this state as the fault 0096
closed -- "nine of the eleven were parsed, materialised into
`/run/netcfgd/hooks/`, hashed into the document and never executed, which
reads exactly like a working feature: the file is there, the plan mentions
nothing, and the script never runs" -- and adds that the warning stays
"because a list that is complete today is not one that stays complete". It
was closed for one of the **two** block types that carry hooks, and the
warning that closed it walks the same one.

Warned rather than implemented: which phase a hook on a network should fire
at is a design question, and 0061's rule is that a key netcfgd recognises and
does not act on is named at plan time. The warning says so per network and
points at the interface that joins it. The test's control is a network with
no hooks, which must stay quiet.

**And a hook script was world-readable between being written and being
tightened.** `materialise` wrote the body with `fs::write` and chmodded to
0700 afterwards -- the third instance this week of the same shape, after
`write_ppp_options` and the two WireGuard key records, and the one with the
most at stake: the file is executed as root and its contents are whatever
shell the operator wrote, which may be anything. `RuntimeDirectoryMode=0755`
makes `/run/netcfgd` traversable, so the window is reachable. The mode goes
on the open now. The old comment's reason was already right and is kept: a
world-writable hook is a root shell for whoever finds it.

**Where the sweep looked and found nothing.** `run_as` and `timeout` are
`Option` fields the runner honours and the executor passes as `None`, which
looks like a live gap and is not: the hook syntax is an inline body with no
key for either, so nothing can set them. 0123 records that deliberately, and
re-measuring confirmed the config language still has no such key -- the only
drift is that 0123 says the runner "never reads" them, which stopped being
true when the runner learned to. The sha256 verification is real and not the
vacuous shape it could have been: `hook_hashes` carries the *compiler's*
hash from the document rather than a re-hash of the file, so a tampered
script fails the phase. That list is built from `document.interfaces`, which
is complete for as long as only interface hooks are ever run -- and is the
same list that would need to grow if network hooks ever do.

~~**Still open in the C port, re-read 2026-10-27.**~~ **Closed 2026-10-28,
below: every phase of a network's hooks runs.** No pass emitted a `hook.run`
for a network; `c/src/plan/wifi.c` warns instead, and the script mode goes on
the open in `c/src/host/hooks.c`. One reader had it wrong:
`c/src/daemon/patience.c` said a network's hooks "run when it is joined" and
adds their timeouts to an apply's deadline. The count is kept -- generous by
one timeout per network hook, and right the day they run -- and the comment
now says they do not run yet. The phase question is still the holder's.

**Answered 2026-10-28, and the event half built.** A network's hooks mean
"while this machine is on this network". Its `carrier` and `lease` hooks are
planned, and its `roam`, `portal` and `drift` hooks run, on the interface
associated to it -- one lookup, `ncfg_observed_joined_network`, serving the
planner and the daemon. **Its `pre_up` to `post_down` hooks still do not run**:
up and down would have to be mapped onto association and disassociation, and
the planner warns about exactly those now rather than about every hook. The
hook list answered over the socket carried interface hooks only; since the same
day it lists a network's too, each named by a `network` member with
`interface` empty -- the GUI's interface dialog matches rows to its interface
by name, so it never takes one for its own -- and an interface's entry is
written exactly as before.

**Up and down built the same day.** The daemon compares which network each
radio was on in the observation it replaces with the one it takes: a radio
that left a network runs that network's `pre_down`, `down` and `post_down`,
and one that joined runs `pre_up`, `up` and `post_up`, in order, with
`NCFG_NETWORK` naming it. The supplicant's own events carry only its numeric
id (netcfgd writes no `id_str`), so the observation is where the name is, and
nothing has to be persisted. A daemon starting on a radio already on a network
fires nothing, the roam hook's rule. So every phase of a network's hooks runs,
and the planner no longer calls any of them inert.

## 10.160 `make live` walked four scripts deep, and what the rest of it says

Asked to run it. It stopped at the seventh script, and each fix uncovered the
next -- so the first thing worth recording is the denominator, because "make
live fails" and "make live stops" are different claims and only the second was
true.

**Where it stands: 23 scripts pass before `roam.sh`; of the 49 after it, 42 pass
and 7 fail.** The suite halts at the first failure, so that tail was invisible
until each script was run with the Makefile's own invocation, extracted from the
recipe rather than retyped.

### Four fixed, and three of them were one product change nobody re-ran

**Two were 0178 arriving in tests that were not moved with it.** netcfgd now
refuses to start a DHCP client when its shipped hook is absent, which is right
-- a lease whose nameservers cannot be reported writes an empty resolver, and
10.68 is what that cost. In an uninstalled tree the refusal stops the apply at
action 0, so everything behind it is *not attempted*: `hooks.sh` lost five lease
checks and `exec_refused.sh` nine, every one of them reading back a message
about the hook instead of the one it was written for. `NCFG_DHCPCD_HOOK` exists
for exactly this and `dhcpcd.sh` was taught it when 0178 landed; these two were
not. `dhcp.sh` is the third and is still open.

**`switch_network.sh` needed a writable `/run`, and said "metric".** dhcpcd
creates `/run/dhcpcd` for its pidfile; inside `unshare -rn` the host's `/run`
belongs to a uid the process is not, so dhcpcd exited 1 with
`mkdir: /run/dhcpcd: Permission denied` and no lease ever arrived -- presenting
as three metric checks failing with no diagnosis anywhere. **The diagnosis was
absent because the test discarded it**: `ncfg apply >/dev/null 2>&1 || true`
throws away both the output and the status, and finding this needed that
redirect replaced by hand. It writes to a log now, and the script takes its own
mount namespace with a tmpfs over `/run` the way `dhcpcd.sh` has since 0178.

**And that fix leaked a directory until the ordering was right.** The re-exec
went in after `work=$(mktemp -d)`, and `exec` replaces the process and discards
its EXIT trap -- so every run abandoned one. Three runs, three directories,
caught by counting what the run left behind rather than by reading.

**`wifi_trouble.sh` asserted a rule 0224 had removed.** It planted
`netcfgd-1-9` and expected the reaper to spare it because pid 1 exists. That
proxy went precisely because low pids belong to kernel threads outliving the
boot, so a socket whose creator was long gone was kept for ever; what decides
now is whether anything has the address bound. Under the rule netcfgd has, that
socket is stale and sweeping it is correct -- **the test was wrong and not the
daemon**. The survivor is held open by a live process now, named after it, and
killing the holder before the sweep was watched turning the check red.

### Closed by 10.163: a supplicant restart netcfgd did not notice under load

**Fixed in 10.163**: an inode number reused under load hid the restart, and the
watcher now probes its connection, so a dead peer is re-attached; `roam.sh`
passes in the full suite. What follows is the state before that, kept as found.

`roam.sh`'s last two checks. Thirteen before them pass, including the event
burst; then the fake supplicant is restarted and **netcfgd never re-attaches**.
Deliberately not papered over, because it may be the product rather than the
test: 10.85's whole subject is netcfgd being deaf to a supplicant that was
talking.

What is known, and what is dead:

- It passes **three times out of three** run alone, and again run straight
  after `select.sh`, which is what precedes it. Only the full suite produces
  it.
- **It is not a tight bound.** The wait was 10 seconds, two reconcile ticks;
  widening it to 30 changed nothing, and zero attaches in 30 seconds is not
  marginal slowness.
- The restarted fake logs `ready` and no `ATTACH`, so it is listening and
  netcfgd did not arrive.
- netcfgd's last log lines are the previous check's event burst, each one a
  roam report. The burst check itself passes, so the count was drained -- what
  is not established is whether the watcher thread was still finishing work.
- The burst is followed by a **fixed `sleep 3`**, which is a timing assumption
  under load, and is the next thing to look at.

The test now dumps netcfgd's last thirty lines and the fake's log when the
attach count is zero, because a count was not enough to say why and the work
directory goes on exit. That is an instrument, not a fix.

### ~~Open, and not yet classified~~ -- passing, 2026-12-11

`wifi_journey.sh`, `dhcpcd_orphan.sh`, `tunnel.sh`, `wifi.sh`, `acl.sh` and
`dhcp.sh` were listed here as failing. Run again on 2026-12-11 (4f6373e2 and
later), each the way `make live` runs it: every one passes, `tunnel.sh` against
a real openvpn and `dhcp.sh` with all 25 of its checks. Nothing was changed for
them in this pass; what fixed each is in the entries since. `sandbox_writes.sh` is the one
that is not a defect: it drives the unit's real sandbox and needs systemd and
root, and under `NCFG_LIVE` it refuses to skip, which is the bargain that file
already records.

**None of the four fixes touched the daemon.** Every one was a test holding a
premise the product had changed under it, which is what a suite that halts on
the first failure will hide for as long as nobody runs it to the end.

## 10.1013 A rule may match a spoofed source: the reverse-path check {#reverse-path}

Status:  settled 2026-12-13
Decides: reverse-path

The first of what 10.895 lists as not built, taken because every router
firewall carries it: OpenWrt's fw4 writes it into prerouting, as the kernel's
`rp_filter` sysctl does without saying so in any ruleset. `spoofed = true`
matches a packet whose source this host would not route back out of the
interface it came in by -- nft's `fib saddr . iif oif missing`, measured with
`nft --debug=netlink`: a `fib` expression with the source, the input
interface and the existence flag into register 1, compared with zero. The
kernel takes it at prerouting, input and forward, and `rule_misfit` refuses
it elsewhere, a chain of the firewall's own reached from output included.
`spoofed = false` is refused, since it says what leaving the key out says.

Tests: lower_test; tests/live/firewall.sh (as nft writes it, converged, and
the same rule without the check planned back); tests/live/port_forward.sh (a
datagram from a lan address arriving at the wan interface counted by the
rule, and the same datagram from the wan host's own address not -- the
control that says the count is the check); firewall_load.

## 10.1014 Conntrack helpers load by name, never on demand {#helper-autoload}

Status:  settled 2026-12-13
Decides: helper-autoload

The holder, 2026-12-13: helpers have security faults, so keep them out of the
kernel until rules that need them are applied. A helper parses a protocol's
payload in the kernel (FTP's PORT, SIP's SDP, H.323's ASN.1), and the kernel
asks modprobe for one by alias -- `nfct-helper-ftp`, `ip_conntrack_ftp`,
`ip_nat_ftp` -- whenever a rule names it. nft lets an unprivileged user
namespace name one: measuring F22 for 10.895, `unshare -rn nft` loaded
`nf_conntrack_ftp` into ml350's own kernel.

So the package ships `/usr/lib/modprobe.d/netcfgd-helpers.conf`, which
blacklists every helper the kernel has, conntrack and NAT. modprobe never
loads a blacklisted module through an alias and still loads it by its own
name: measured with `modprobe -C DIR -n -v`, the file turns `nfct-helper-sip`
and `ip_nat_ftp` from an insmod into nothing, and leaves `nf_conntrack_sip`
and `nf_nat_sip` by name as they were. **What builds helpers (F22 in 10.895's
not-built list) loads the module by name before the rule that needs it**,
and nothing in netcfgd needs one today; nothing on ml350 did either (its
iptables names no helper, and the module's use count was 0).

Rejected: `install nf_conntrack_ftp /bin/false`, which refuses the load by
name too, so the rule that needs a helper could not get one; and
`kernel.modules_disabled`, which stops every later load, netcfgd's own nft
modules included. Under /usr/lib rather than /etc because it is the package's
to replace; an empty file of the same name in /etc/modprobe.d undoes it on
one machine.

## 10.1012 The window has a control for every key 10.895 listed {#window-gaps}

Status:  settled 2026-12-13
Decides: window-gaps

W1 of the run. Each key of the run's language work reached the window with
its own change (10.996 to 10.1011); what remained were the gaps 10.895
listed, and all but one has a control now:

- **The global tab** writes `locked` (10.550) and `connectivity` (0243) each
  into a drop-in of its own, `50-locked` and `50-connectivity`, and following
  the default removes the file rather than writing the default out -- the
  pattern hostname and drift set (10.902). The connectivity requirement's
  first entry is the default; the built-in ignore list is not in the document
  unless written, so the field is blank and says it follows the build.
- **`remote` stays read-only.** A control for it was written and taken out:
  the daemon refuses a change to `remote` from anybody but uid 0, not only the
  root tier, since it changes who may ask netcfgd for what -- so a tab
  control would fail for every window not run as root, which is the form
  that lies about what it can do (0120). The way through is the root helper
  `ncfg control` already is for `control` (0118), whose grammar is
  deliberately a verb and three principals; whether it grows the remote
  tiers is a widening of that helper, and the holder's to decide. Until
  then `remote` is written by hand, as root.
- **The DNS tab** writes the global routing `domains`, as the interface
  dialog writes an interface's; a block with `options` is still refused.
- **The device dialog** offers `radio`, by its `phy`, and `mesh_point`, by the
  radio it is on; the client named a radio unmodelled and refused it before.

Tests: global_load (each of the three written, read back through the daemon,
and back to the default by removing its file), dns_tab (domains loaded and
saved with the block; options refused), device_load (a radio's phy loads,
and a radio and a mesh point save as they were).

## 10.1011 Chains of the firewall's own, reached by `jump` and `goto` {#user-chains}

Status:  settled 2026-12-13
Decides: user-chains

The sixteenth of the holder's "complete, not cherrypicked" (10.996), and the
last chain-shaped gap in 10.895: no user chains, no `jump`. `chain "NAME" {
... }` inside `firewall` holds rules and nothing else -- no policy, since a
packet that reaches its end goes back to the rule that jumped, and no slot or
`notrack`, which belong to a hook. `jump "RULE" { ...; chain = "NAME" }` sends
what the rule matches through it and back; `goto` does not come back. Chains
are kept sorted by name; in the kernel each is a chain with no hook called
`chain-NAME`, so it can be none of netcfgd's others, and the write audit
admits that prefix.

**A chain's rules are checked against every hook that reaches it**, through
any number of jumps: the per-hook checks (reject not at pre/postrouting,
`out_interface` only in forward, an owner only in output, `set_class` only
after routing, and the rest) moved out of `lower_chain` into one function,
`rule_misfit`, asked as a base chain's rules are read and again for each base
chain a jump reaches a chain from. The kernel validates the same and would
refuse the transaction naming nothing. A jump to a chain nobody wrote, and
chains that reach themselves, are refused.

Order is what keeps the comparison a sequence: the builder creates every chain
of the firewall's own first (a rule may only jump to one that exists), then
the base chains and their rules, then the own chains' rules by name -- the
order the observer reads them in. The chain names are compared too, since an
empty chain has no rule to differ by. `ncfg status`, the plan's description
and the firewall tab list them; the rule dialog offers them as chains, takes a
new one by name, and has a "to chain" for a jump.

Measured with `nft --debug=netlink`: `immediate reg 0 jump -> NAME`, the
verdict code and the chain's name in the verdict data.

Tests: lower_test (a firewall with both, sorted, round trip; nine refusals,
among them a chain reached from input holding an `out_interface` rule, and
the same chain reached from forward accepted); nft_test's undo copy over
every key now carries a jump, a goto and a chain of the firewall's own, and
fails with the copy's jump removed; tests/live/firewall.sh (both verbs as nft
writes them, converged; over loopback, `guard` dropping one source and
passing another, where after `goto` the rule following never runs and after
`jump` it does and drops; another target under the same jump planned back;
an empty chain the kernel lost planned back, which fails with the chain
names left out of the comparison); firewall_load.

## 10.1010 Arriving traffic is policed by a limit in bytes {#ingress-police}

Status:  settled 2026-12-13
Decides: ingress-police

The fifteenth of the holder's "complete, not cherrypicked" (10.996), Q3 of
the run, and 0283's "ingress policing". Shaping what arrives needs a queue,
which is the ifb `ingress_bandwidth` builds; **policing** drops past a rate
with no queue at all, and the firewall already had the place for it. `limit`
and `limit_over` take bytes a second as `over` does since 10.1009 -- a value
without a slash, kept as `BBYTES/1s` -- so `prerouting { drop "police" {
interface = "wan0"; limit_over = "50mbit" } }` is a policer: nft's own
`limit rate over N bytes/second`, the burst a cap's eighth of a second. A
value that is neither form is refused naming the key and both forms.

Rejected: a tc `police` action on the ingress hook, beside the redirect
filter shaping uses. The two would fight for the one hook, and the firewall
already matches every packet a policer might want to single out.

Tests: lower_test; nft_test's undo copy over every key now carries a byte
limit, a per-destination byte `over` and a class handle, and fails with the
reader's byte branch removed; tests/live/zone_cap.sh (the policer as nft
writes it, converged; what the link takes in held near 5 Mbit/s while what
leaves by it ran at 7320); firewall_load.

## 10.1009 A rule's `over` may be bytes a second, per either address {#over-bytes}

Status:  settled 2026-12-13
Decides: over-bytes

The fourteenth of the holder's "complete, not cherrypicked" (10.996), Q2 of
the run: a rate per client. 10.928 already built the meter for zones -- a
limit of type bytes, keyed on the source or the destination, carried as
`BBYTES/1s[@dst]` -- and said a written rule could spell neither. Now it can:
`over = "5mbit"` (any string without a slash is read as a rate, in the
queue's grammar) is bytes a second per address, and `over_by = "destination"`
keys it on the address a packet goes to, which is what a client receives.
`over_by` beside a count of packets is refused: that meter is kept for
whoever sends. The renderer writes the rate back in the largest exact unit,
`ncfg_render_rate`, now shared with the queue's. The window shows it as the
rate and a "count per destination" box.

Rejected: a key of its own beside `over`, such as the zone's
`client_limit`, on a rule. A rule already says which packets; what it counts
them by is `over`'s business, and one key with two grammars -- a slash or not
-- reads as the one concept it is.

Tests: lower_test (both forms, three refusals), tests/live/zone_cap.sh (the
two rules as nft writes them, each keyed on its own end, converged; a client
held near 5 Mbit/s each way, against 5297 Mbit/s with no cap). With one
client and one server the throughput cannot tell a destination key from a
source one -- the server is the only source -- so the key is proved by the
listing, `ip daddr`, not by the measurement. firewall_load.

## 10.1008 Queuing has classes: an htb tree, chosen by the firewall {#htb-classes}

Status:  settled 2026-12-13
Decides: htb-classes

The thirteenth of the holder's "complete, not cherrypicked" (10.996), and the
first on the queuing side: 0283 brought "classes and filters as well as the
root qdisc" into scope (its question 4) and 10.895 lists "root qdisc only, no
class tree". `qdisc { kind = "htb" }` takes the link's rate as `bandwidth`
and shares it out to `class "NAME"` blocks: a `rate` each is promised, a
`ceil` it may borrow up to (its parent's, or the link's, where unwritten), a
`priority` 0 to 7 for spare capacity, a `parent` for a class under another,
and the `queue` under a class with nothing below it (fq_codel unwritten, fq
or pfifo_fast). `default` is the class traffic nothing chose goes to. The
compiler refuses a tree htb would run wrongly: no rate or no class, a parent
that is not a class or loops, a ceiling below the rate or above what is over
it, classes promised more than their parent, a default that is not a leaf.

**Classification is the firewall's, not a second filter language.** A rule's
`set_class = "DEVICE:CLASS"` sets `meta priority` to the class's handle, which
htb reads before any filter; any match the firewall has can choose a class,
`dscp` included, and `continue` goes on through the chain. Allowed in
`forward`, `output` and `postrouting` only: forwarding sets the kernel's
priority from the header's TOS, so one set before routing is gone by the
time the queue reads it. Only a leaf can be chosen, since htb sends a packet
aimed at an inner class to the default. Options rejected: tc `u32` or
`flower` filters, a second match language beside the firewall's for the same
packets; `fw` filters on a mark, a step between the mark and the class that
`meta priority` does not need.

**Handles.** Classes are kept sorted by name; a class's minor is 0x10 on by
its place, so the order the blocks are written in moves nothing. The root
class is 6e:1 at the link's rate, the root qdisc 6e: as 0137 has it, and the
queues under leaves take handles the kernel assigns. A tree is compared and
written whole, as one text (`ncfg_qdisc_tree_text`: the default, then per
class its minor, parent, rate, ceiling, priority and queue) that the observer
writes from a class dump and the planner from the document; a difference
clears the root and writes the root, the classes parents first, and the
queues. The link runs on the kernel's default for those round trips, only
when the tree changed. `ncfg status` shows the tree.

Measured first: `tc` writes the root class with parent `6e:`, children under
`6e:1`, burst 1600 bytes by default and `quantum` from `r2q` 10 with a
warning past 200000; netcfgd writes the larger of 1600 bytes and a
millisecond of the rate as burst, and a quantum clamped to what the kernel
takes without a warning. nft writes `meta priority set 6e:12` as an
immediate holding the handle in host order and a meta store.

**Found on the way: lower_test's numeric sweep, run over the example's new
tree, required the renderer to refuse a tree the lowering would refuse** --
a profile holds what no compile wrote. The checks are one function,
`ncfg_qdisc_tree_problem`, that both ask.

Tests: qdisc_test (the text read back, a class built read back past 32-bit
rates, refusals), lower_test (a tree and a rule's class resolved to 6e:11;
twelve refusals; the sweep), tests/live/qdisc.sh (the tree as `tc` prints
it, the default and a leaf's scheduler, the rule as nft writes it,
converged; another rate under a class and another class under the rule
each planned back, which fail with the tree's or the rule's comparison
removed; twenty packets to the port the rule names counted in its class
and twenty others in the default), device_load.

## 10.1007 NAT may translate to a fixed address {#snat-address}

Status:  settled 2026-12-13
Decides: snat-address

The twelfth of the holder's "complete, not cherrypicked" (10.996): 10.895
lists "masquerade only, no SNAT to an address". `nat_address = "A"` on an
interface turns its `oifname "X" masquerade` into `oifname "X" snat ip to A`
(or `ip6`): the address a server out there sees is the one named, not the
interface's first -- what a second public address, or a fixed one on a link
whose own address moves, wants. It is NAT by itself, and beside `nat = false`
it is refused. Only A's family is translated: a masquerade in netcfgd's
`inet` table covered both, and translating the other family to an address of
this one is not something nft can say.

The plan carries it in the uplink list as `NAME ADDRESS`: a space is in no
interface name, so one entry says both, and every list, comparison and undo
copy that carried names carries these unchanged. Measured with
`nft --debug=netlink`: the address loaded into register 1 by an immediate,
`nat snat` with that register as its lowest address; the kernel dumps it back
with the highest address as the same register and the map-IPs flag, which
the reader accepts and nothing else. Kept canonical at compile time, so an
IPv6 address written in capitals reads back equal.

**Found on the way: the port-forward renderer checked nothing the language
does.** lower_test's numeric sweep, which reads documents a profile could
hold and requires each to render back or be refused, had never met a port
forward, because the example had none until 10.1006 added one. It wrote
names with spaces and colons, `to` values that are not hosts and `to_port =
0`, and the next compile refused each. The renderer now asks the lowering's
questions (`forward_writable`), and a forward name is at most 32 characters
(`NCFG_PORT_FORWARD_NAME_MAX`), since it is carried in every kernel rule's
comment.

Tests: lower_test (kept canonical, NAT without `nat = true`, two refusals;
the sweep clean), tests/live/port_forward.sh (as nft writes it, converged; a
lan host's connection out arriving from the address named, where the same
connection under a masquerade arrives from the uplink's first; another
address under the uplink planned back, which fails with the reader's address
ignored), tests/live/nat.sh unchanged, interface_load.

## 10.1006 A port forward may carry a range, or go to this host {#forward-range-redirect}

Status:  settled 2026-12-13
Decides: forward-range-redirect

The eleventh of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
"`port_forward` is one port" and "no general `redirect`". `port = "6000-6010"`
forwards a range; the host's ports are the same, which is nftables' own
`dnat ip to A` with no port named, and a `to_port` beside a range is refused,
since one port cannot say where each of them goes. `to = "@self"` sends to
this host -- nft's `redirect to :PORT` -- so a forward on a LAN interface
turns a connection to any address into one to a local proxy; it has nothing
to reflect or carry back, so `hairpin` beside it is refused. A range
overlapping another forward's port on the interface is refused as two equal
ports were.

Measured first with `nft --debug=netlink`: a range is one `range` expression
over the destination port; the range's DNAT loads the address alone with
`addr_min` and `addr_max` both register 1 and the map-IPs flag; a redirect
loads the port into register 1 for `redir`. The reader takes each as written,
the kind of a redirect named `@redirect` in its identity. The planner's
warnings fit: a redirect needs no `forwarding` and no forward-chain accept,
and is warned about where the input chain drops its port.

Tests: lower_test (a range and `@self` kept, three refusals),
tests/live/port_forward.sh (a range in the kernel as nft writes it, converged,
a connection to a port inside it reaching the host on that port; another
range under the same identity planned back, which fails with the range's
comparison removed; a lan host's connection to an outside address reaching a
proxy on the router), interface_load (both through the window's save).

## 10.1005 A host list holds addresses, and a rule names them {#firewall-host-addresses}

Status:  settled 2026-12-13
Decides: firewall-host-addresses

The tenth of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
"no named address sets and nothing feeding one from a file". A `host_list`
already named a set of hosts by station; it now holds their addresses too,
`address = ["10.0.0.20", "2001:db8::/48"]`, in the kernel's spelling, and a
rule's `from`, `to`, `not_from` or `not_to` names them as
`"@host_list:NAME"`, beside addresses written there.

**One block rather than a second kind of list**: a host is known by its
station and its address both, and the merge, the renderer and the window's
host-list editor were already there. Resolved as an access point's station
lists are, once every block is read: the rule's list holds the addresses, and
what was written is kept beside it (`from_written` and the like) only where a
list is named, for the renderer, the client and so the window -- so a save
keeps the name rather than pinning today's addresses. A list nobody declares,
or one with no address, is refused naming the rule; an exclusion's families
are checked again once they are known.

Not done, and said: a list fed from a file or a URL. That is live membership,
which is what a slot is for (0340), written by `ncfg slot add`; a reader that
keeps a slot filled from a feed is a program of its own beside netcfgd.

Tests: lower_test (resolved in order, what was written kept, an exclusion
IPv4 first, three refusals; the old case that refused `address` "for now"
names a key that is still none), tests/live/firewall.sh (both families'
addresses in the kernel, converged, a list's address changed planned
again), host_list_load and firewall_load (a list's addresses through its
editor; a rule naming a list keeps the name through a save).

## 10.1004 Any IP protocol, by word or number {#firewall-protocol-number}

Status:  settled 2026-12-13
Decides: firewall-protocol-number

The ninth of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
protocols as `tcp udp icmp icmpv6 any`, since grown by 0335's tunnels, and
nothing else -- no OSPF for a router, no VRRP, no IGMP. `protocol` now takes
dccp, udplite, igmp, ospf, pim, vrrp and l2tp beside the earlier words, and any
other IP protocol by its number; a number is kept as its word where it has
one, so `protocol = 89` and `protocol = "ospf"` are one rule. A protocol with
no word is `number` in the document with `protocol_number` beside it, and is
written back as the number. `not_protocol` takes numbers too, the same way.
Ports are allowed on dccp and udplite, whose header has them where tcp's are.

**One table now names every protocol** -- its word, its enum and its IANA
number -- in nft.c, which the compiler, the renderer, the reader and the
undo copy all read: there were four hand-kept lists, and a fifth word would
have had to go into each. A kernel rule keeps excluded protocols as numbers,
so a number with no word reads back as itself.

Tests: lower_test (a number with a word and without, excluded numbers, two
refusals; the old "outside the set" case, which used `ospf`, now names a
word that is none), tests/live/firewall.sh (nft prints `meta l4proto ospf`,
`meta l4proto 253` and `!= udp != 253`; converged; another number under the
same identity planned back, which fails with the protocol's comparison
removed), firewall_load.

## 10.1003 Prerouting and postrouting chains, and what a rule sets {#firewall-mangle}

Status:  settled 2026-12-13
Decides: firewall-mangle

The eighth of the holder's "complete, not cherrypicked" (10.996), and the one
the queuing half waits on: 10.895 lists chains beyond the three filter hooks,
marks set or matched ("policy routing can match one nothing in the firewall
sets"), DSCP and notrack as absent. Recorded in
[0346](doc/decision/0346-prerouting-and-postrouting-chains-and-what-a-rule-sets.md).

`prerouting` and `postrouting` chains at the mangle priority, present only
where written; `set_mark`, `set_ct_mark`, `restore_mark`, `save_mark`,
`set_dscp`, `notrack`; matches `mark`, `ct_mark`, `dscp`; and the action
`continue`. What was measured on the way, every encoding taken from `nft
--debug=netlink` before a byte was written:

- **Two names were taken**: netcfgd's table already has `prerouting` (port
  forwards, a NAT chain) and `postrouting` (masquerade), so the kernel chains
  are `mangle-prerouting` and `mangle-postrouting`, and a `notrack` rule goes
  to `raw-prerouting` or `raw-output` at -300 -- tracking has already run by
  the mangle priority, and a notrack there does nothing.
- **An output chain that sets a mark has to be a `route` chain**, or the
  packet is not routed again and policy routing by mark never sees it. The
  observer skipped every chain that was not `filter`, so the first live run
  read netcfgd's own output chain as absent and planned it again forever; it
  now takes netcfgd's `route` output chain.
- **The rule action set had three words for a four-valued enum**: `continue`
  is the action slots already had as `none`, and writing a rule's JSON failed
  outright ("a member name where its value belongs") until the word was there
  -- which `lower_test`'s round trip caught and could not name.
- A DSCP is its family's header, so a rule naming no address and touching one
  splits by family, as an excluded address does (0345). The packet mark's
  reserved top bit (0338) is refused in every mark, and the reader tells the
  reserved bit's own shape -- a mask keeping every bit but that one -- from a
  rule's masked mark, which never keeps the top bit clear.
- A preset may carry the two chains; its rules open one where the host has
  none, at `accept`.
- **An optional struct field needs its `element_size`**, or the reader
  allocates nothing and writes past it: the plan carries its firewall as a
  JSON copy, and the first copy of a firewall with `prerouting` corrupted the
  heap -- the window's firewall_load saw the daemon die on a save, and
  nft_test now copies the every-key firewall and holds the copy to matching
  (it segfaulted before the fix). Every other optional struct and list field
  in the tree was checked for the same omission; none had it.

Tests: lower_test (every key, both chains present only where written, seven
refusals; the old case refusing `prerouting` as unowned now names `ingress`),
the undo-copy test (both chains back, `continue`, what each rule sets),
tests/live/firewall.sh (every line as nft prints it -- route output chain, a
masked mark, a saved mark, DSCP in each family, raw chains -- converged,
saved and reloaded by nft and converged again, another DSCP under the same
identity planned back, which fails with the DSCP's comparison removed;
`ncfg status` names the raw chains as before connection tracking),
firewall_load (both chains and their rules through a save).

## 10.1002 A rule in output may match who sent the packet {#firewall-owner}

Status:  settled 2026-12-12
Decides: firewall-owner

The seventh of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
the owner match as absent. `user` and `group` match the socket's owner --
nftables' `meta skuid` and `skgid`, iptables' `-m owner` -- and `not_user`
and `not_group` the ones it must not be. Only in `output`, where a packet has
a socket: one arriving or passing through has no owner, and a rule matching
one there is refused.

**A name is kept as written and looked up when the rule is built**, so the
document says `postfix` and the kernel holds that account's id on this host.
The digest is taken over the id, not the name: the kernel holds only the id,
and the undo copy rebuilt from it must digest as the rule that was written.
A name this host has no account for refuses the build, naming the rule.

Tests: lower_test (names and numbers in one list, three refusals), the
undo-copy test (an owner kept as its id), tests/live/firewall.sh (`meta skuid
0 meta skgid != 65534` from `user = "root"`, converged, another owner under
the same identity planned back -- which fails with the owner's comparison
removed), firewall_load.

## 10.1001 A rule may count a source's open connections {#firewall-connections}

Status:  settled 2026-12-12
Decides: firewall-connections

The sixth of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
connection counts (`ct count`) as absent. `connections_over = N` makes a
`drop` or `reject` match a source address while it has more than N
connections open -- iptables' `connlimit`, nftables' `add @SET { ip saddr ct
count over N }`. Measured from nft itself before writing a byte: a set with
`flags dynamic` and no timeout (an entry stays while its source has
connections), the `dynset` op `add` rather than `over`'s `update`, a
`connlimit` with the inverted flag.

It keys a set on the source as `over` does, so it follows `over`'s rules:
one set per family where no address picked one, refused on an `accept` and
in `output`, and not beside `over` in one rule -- two meters are two rules.
The sets are named `conn-` and the digest's first twelve, and the write
guard that lets netcfgd make only its own sets now names them too.

Tests: lower_test (kept, three refusals), the undo-copy test (a count on a
rule of both families), tests/live/firewall.sh (a set and a rule per family
as nft prints them, converged, another count under the same identity planned
back -- which fails with the count's comparison removed), firewall_load.

## 10.1000 A rule may have a rate of its own, every source together {#firewall-limit}

Status:  settled 2026-12-12
Decides: firewall-limit

The fifth of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
"a global `limit`" as absent -- `over` counts per source, and nothing could
say "ten pings a second, whoever sends them". `limit` matches while the rule
is within a rate and `limit_over` past it, nftables' `limit rate` and `limit
rate over`; a count and a duration as `over` takes them, kept in seconds, the
count also the burst as `over`'s is. At most one of the two.

**A log's rate is a `limit` expression too**, so a logged rule with one of
its own has two in its log's kernel row. The reader holds a `limit` until it
sees what follows: `log` makes it the log's, anything else -- a second
`limit`, the counter, the verdict -- the rule's. The undo-copy test puts one
on a logged reject whose rate is the log's own ten a minute, with a burst of
its own, and reads both rows back.

Tests: lower_test (seconds kept, two refusals naming the key),
tests/live/firewall.sh (nft prints `limit rate 10/second burst 10 packets`
and `limit rate over 100/minute burst 100 packets` beside a log, converged,
another rate under the same identity planned back -- which fails with the
rate's comparison removed), the undo-copy test, firewall_load.

## 10.999 A rule may match TCP flags {#firewall-tcp-flags}

Status:  settled 2026-12-12
Decides: firewall-tcp-flags

The fourth of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
TCP flags as absent. `tcp_flags` names the flags that must be set and
`not_tcp_flags` those that must be clear, on a tcp rule; the rest are not
looked at. That is nftables' one test, `tcp flags & (named) == (set)`, so the
two lists are one mask and one value, and any test nftables writes on the
flags byte can be said: `not_tcp_flags = "syn"` beside `state = "new"` is a
new connection that is no SYN (nft prints `tcp flags ! syn`), and `tcp_flags
= ["fin", "psh", "urg"]; not_tcp_flags = "syn"` the Christmas-tree probe. Words
as nft spells them, kept in the header's order. Refused: a flag in both
lists, a word that is none, a rule that is not tcp's.

The `not_` form follows 0345's naming, though here it is part of one mask
rather than a list of `!=` tests: what the operator writes is the same
either way -- the flags the packet must not have.

Tests: lower_test (order kept, three refusals), the undo-copy test with flags
on a logged reject, tests/live/firewall.sh (both rules as nft prints them,
converged, other flags under the same identity planned back -- which fails
with the flags' comparison removed), firewall_load.

## 10.998 A reject may name its answer, and the undo copy keeps what it read {#firewall-reject-with}

Status:  settled 2026-12-12
Decides: firewall-reject-with

The third of the holder's "complete, not cherrypicked" (10.996). 0332 gave a tcp
reject its reset and rejected "a general `with`" because nobody had asked;
the holder has now asked for all of it. `reject_with` takes the codes
nftables' `icmpx` has, which are the ones that mean the same in both
families: `host-unreachable`, `no-route`, `admin-prohibited`, and
`port-unreachable`, the default, which is no key at all. Refused on anything
but a `reject`, and beside `reset`. Family-only codes (`net-prohibited` and
the like) would need a rule per family and an answer an operator cannot tell
from these; refused by name.

**The undo copy had never been tested, and was wrong.** What an nftables op's
inverse restores is the installed firewall put back together
(`ncfg_plan_firewall_installed`). A logged rule's first kernel row is its
log, which carries no answer, and the copy took `reset` from that row: a
failed apply over a logged `reject ... reset = true` would have put it back
answering with ICMP. nft_test now builds a firewall using every key, reads
it back, observes it, rebuilds it and holds the copy to matching the
observation as the planner would; it fails with the old copy and passes
with the answer taken from the verdict's row.

Tests: lower_test (compiles, the default dropped, three refusals), the
undo-copy test, tests/live/firewall.sh (`reject with icmpx admin-prohibited`,
converged, another answer under the same identity planned back), and the
window's firewall_load, which now carries every key 0332 to 10.998 added
through a save -- reset and ICMP types had never been in it.

## 10.997 A rule may match the source port {#firewall-source-port}

Status:  settled 2026-12-12
Decides: firewall-source-port

The second of the holder's "complete, not cherrypicked" (10.996): 10.895 lists
"no source port". `source_port` takes what `port` takes -- numbers and
"LOW-HIGH" ranges -- for tcp, udp or sctp, one kernel rule per entry as a
destination port is, and `not_source_port` the ones excluded, as 0345's other
lists. Kept as text in the document, as `not_port` is, since numbers and
ranges share one list. The transport header's first two bytes, where an ICMP
type is its first byte: the reader tells them apart by length.

Tests: lower_test (compiles and renders back; refused with no protocol),
nft_test (a kernel rule per entry, the exclusions beside, no destination port
read into them), tests/live/firewall.sh (nft prints `udp sport 53 udp sport
!= 1900` and the range; converged; a port swapped under the same identity is
planned back, which fails with the source port's comparison removed). The
window has both fields, the client both lists.

## 10.996 A rule may say what a packet must not be, and match `eth*` {#firewall-exclusions}

Status:  settled 2026-12-12
Decides: firewall-exclusions

The holder, 2026-12-12, after the NAS's and ml350's iptables rules were held
against the language: "Add these features, netcfgd needs to be complete. Not
cherrypicked." This is the first of them, the one the NAS's own rules needed:
`-d 127.0.0.0/8 ! -i lo -j DROP` had no translation. Recorded in
[0345](doc/decision/0345-a-rule-may-say-what-a-packet-must-not-be.md).

**`not_from`, `not_to`, `not_port`, `not_interface`, `not_out_interface`,
`not_mac`, `not_icmp_type` and `not_protocol`**, each a list whose every entry is
an nftables `!=`; and `*` at the end of any interface. What was measured on
the way:

- **An excluded address is its family's.** nftables' `ip saddr !=` matches
  IPv4 packets only, so a rule naming no address and excluding some is a
  kernel rule per family, each with its own family's tests -- otherwise
  `not_from = "10.0.0.5"` would have dropped every IPv6 packet out of the
  rule. The undo copy rebuilds the list from the per-family rows, which is
  why the compiler keeps excluded addresses IPv4 first.
- **nft pads an interface name to IFNAMSIZ** when it compiles one from text,
  where netcfgd writes its length and a terminator. The reader now takes both;
  the first version of this change refused nft's, and a ruleset saved and
  loaded with `nft -f` stopped converging -- caught by `tests/live/firewall.sh`,
  which reloads it.
- **The swap check is the one that can fail.** With the comparison of
  exclusions removed, the live test's "an exclusion removed under the same
  identity is planned back" fails, and passes with it -- measured after a
  first control that rebuilt only the examples and so proved nothing.

Tests: lower_test (every key, eight refusals, the cap of 16), nft_test (seven
checks of a round trip, the split by family among them), tests/live/firewall.sh
(the kernel holds each as nft prints it, an excluded slot as an inverted
lookup, converged, reloaded by nft and still converged, the swap planned
back). The window's rule dialog has a field per list, the client reads each,
and the table summarises them.

## 10.995 Watched through the switch on wifi, under NetworkManager and under networkd {#dhcp-client-identity}

Status:  settled 2026-12-12
Decides: dhcp-client-identity

10.993's watch, taken to the rigs that stand for the other machines: the holder's
laptops lost their connection again and again under netcfgd, on wifi and DNS.

**On wifi, daily use holds.** `make hull-wifi-takeover`, after the switch to
netcfgd: three minutes of one TCP connection held to the access point's side, a
name every second, a scan every 15 s as the tray asks, and a 2-minute lease
renewed through it. Nothing stalled over 2 s and no lookup failed. (The rig's
images gain netcat for it.) Its passage for a user without rights is rewritten
for 10.994, which had broken it: outside the group they are told to join it, and
in it they are let in with nothing set.

**Under systemd, the switch itself cost something on both boxes** of `make
hull-systemd-takeover`, watched five times a second for the address, the
gateway and a name:

- **systemd-networkd drops what DHCP gave it as it stops** -- `KeepConfiguration=`
  defaults to no -- so the server had no address for 36 s, until netcfgd's client
  had a lease. The switcher now ends networkd by SIGKILL, its socket stopped first
  so it does not start it again, by the runtime drop-in 10.993 made for ConnMan
  (`stop_keeping_links`), and the links stay for netcfgd to take over.
- **The address changes where the server keeps leases by client identifier**,
  on both boxes. The gateway's lease file: NetworkManager named itself
  `01:<mac>`, the hardware address; networkd and netcfgd's dhcpcd a DUID
  (`ff:...`), dhcpcd because Debian's `/etc/dhcpcd.conf` says `duid`. dhclient
  sends none, and a server keys it on the hardware address. A switch from either
  of those meets the server as a client it has not seen, and is offered another
  address: every connection open then is cut. ml350 kept 10.0.0.3 only because
  its router reserves by hardware address (10.882 left exactly this unchecked).

**Settled by the holder, 2026-12-12: netcfgd's DHCPv4 client names itself by
its hardware address** -- option (a) of three. netcfgd's dhcpcd is started with
`-I ''`, which dhcpcd sends as `01:<mac>`: NetworkManager's identifier, and the
address a server keys dhclient's lease on, so a takeover from either keeps its
address on every server measured. A machine networkd ran changes address once,
at the switch, since networkd named itself by a DUID. dhcpcd applies its
command line after its file and `-I` clears the DUID (read in dhcpcd 10.5.3's
`if-options.c` and `dhcp.c`), so this wins over the file's `duid`, and over an
operator's `clientid` too: 10.908's "dhcpcd runs on the operator's
`dhcpcd.conf`" holds for every other option. DHCPv6 keeps its DUID, which that
protocol requires; busybox udhcpc, the fallback, sends `01:<mac>` already.
Rejected: (b) a `client_id` key written by `ncfg draft` from what the old
client used, which 10.908 removed and which would carry the old client's
choice into every later machine; (c) leaving the DUID, which cost every
takeover from NetworkManager or dhclient its address. A dhcpcd netcfgd adopted
keeps the identity it was started with until it is next started.
`make hull-systemd-takeover` now checks that the NetworkManager box keeps its
address through the switch, and says whether networkd's did.

## 10.994 A new installation lets the netcfgd group use the window

Status:  settled 2026-12-12
Decides: default-control-policy

The holder, 2026-12-12, after netcfgd went onto ml350 (10.993): *everything
needs to be doable from a user in the netcfgd group*, *this cannot occur on new
installations*, and *the default was the wifi one*. It could not be done: every
tier defaulted to root, so the socket was root-only, and the window and the tray
started at login reached nothing until somebody ran `ncfg control set` -- which
the postinst printed and nobody had. 0327 said "the shipped policy opens `view`
to the `netcfgd` group"; nothing had shipped one since the postinst stopped
writing it.

**Where nothing says otherwise, `view` and `laptop` are the `netcfgd` group's,
and `root` is root's.** The group is what the package makes and leaves empty, so
the grant is the act of joining it, and `laptop` -- the old `wifi` tier -- is
what a person at their own machine needs: see the network, scan, join, add and
forget, a radio or a VPN on and off. `root` stays the tier 0327 named for what
it is; a member reaches it through the window's administrator mode (0118),
which asks for an administrator's password.

It is netcfgd's default, not a file the package writes. A `control` block in a
shipped drop-in would collide with the first `ncfg control set` -- two files
setting one sub-block of `global` is a compile error (0147) -- and a written
value would pin what nobody chose. So a document's tiers start there and a
written key replaces one, `root = "root"` included; `ncfg show` and a snapshot
leave the default out. A machine with no `netcfgd` group grants nobody by it, as
a principal naming a group that does not exist grants nothing; and a daemon with
no document at all keeps its zeroed, root-only policy. An existing install
changes the same way on upgrade unless its configuration says otherwise.

`make hull-home` checks it right after the package goes on, on all three boxes
and both rc systems, with no other step: a member of the group reads, is not
refused `ncfg wifi scan`, and is refused `ncfg reload` as root's; somebody
outside the group reaches nothing.

`cli_control_test` holds the default and that a tier closed to `root` stays
root; six of its checks fail with the default taken out. The socket witness
moved by one value, an empty document's `view` and `laptop`, and by no shape, so
neither schema number moves. A document read from JSON starts at the default
too, and reading `"root"` over it drops the group's name, which would otherwise
have made two equal principals compare different.

**Three suites had been reading the network of the machine they ran on**, and
the day netcfgd ran this one they failed: an empty configuration planned to
delete 10.1.0.5, the storage bridge's address, now netcfgd's. `cli_apply_test`
failed seven checks so at a51e4e40, before this change, and `node_fleet.sh`'s
node A asked to remove it -- refused only because the suite runs without root;
as root it would have taken the NAS mount's link. `cli_test` met the machine's
own configuration and run directory. The first two now re-run themselves in a
network namespace of their own with `lo` up, as `node_ram_host.sh` and
`node_remote.sh` already did, and say so where none is to be had; the third
gives `ncfg` directories of its own.

## 10.993 Taking ml350 over cut its network for 6 s and its names for 11

The holder, 2026-12-12, before netcfgd goes on ml350g6-01, the machine every
session here runs on: *do not break NFS, nor take down the internet
connection*, and a timeout with a revert for each step -- the laptop had lost
its connection again and again under netcfgd, on wifi and DNS. `make
hull-home`'s checks had all passed on ml350's shape, and every one of them
looks at the end state: the address, the NAS's file, a name, each read once
the switch was over.

So the rig now watches ml350 through the install's takeover and five minutes
after it, at a 2-minute lease so that renewals fall inside
(`tests/hull/home/continuity.sh`): one TCP connection to "the internet"
carrying a line a second, the NAS's file read every half second, a name
looked up every second. It failed at once. The router lost ml350 for 6 s,
10:19:38 to :44, and no name resolved for 11 s from the same moment. The NAS
and the backup box, taken over the same way without ConnMan, lost nothing.

**ConnMan takes its links down as it exits.** Its ethernet plugin sets each
device down when the daemon stops, and on ml350 it holds eth0 beside
ifupdown's dhclient: netcfgd's first line after the switch was `link.up
enabled: true (was false)`. And /etc/resolv.conf was a link to ConnMan's
file naming its own proxy on 127.0.0.1, which died with it; nothing answered
until netcfgd's client had a lease and wrote the file.

Where the switch keeps the interfaces as they stand (`--keep-up`, which
installing does and a mounted NAS forces), `netcfgd_select.sh` now moves the
names first -- a ConnMan resolv.conf becomes a file naming the servers ConnMan
was forwarding to, from `connmanctl` -- and ends ConnMan by SIGKILL, which it
cannot act on, so every link, address and route stays for netcfgd to claim.
Under systemd its unit restarts on failure, so a runtime drop-in makes SIGKILL
the stop signal and the restart none for that one stop. `back` puts the link
back. `tests/live/select.sh` runs a stand-in connmand that writes down a
SIGTERM, a `connmanctl` that answers as ml350's does, and a resolv.conf of its
own (`NCFG_RESOLV_CONF`, the daemon's variable): three of its four new checks
fail without the call. Its namespace gets a process table of its own, since
on a desktop with ConnMan and a mounted NAS the host's connmand was the one a
test would have found.

**The second run kept the link and still lost the names, for 8 s.** A record
twice a second on the rig's ml350 showed the switcher's file in place at
11:21:34.76 and ConnMan's symlink back at :35.56: Debian's connman init script
runs `ln -sf /run/connman/resolv.conf /etc/` at its top level, whatever it is
asked -- `stop` and `zap` too -- under a guard that compares a literal string
and is always true. The switcher's own `rc-service connman zap`, then `stop`,
undid what it had written a moment before. So the servers are read from
`connmanctl` while ConnMan runs, and the file is written once the managers are
down (`connman_names_after`). `select.sh`'s `rc-service` relinks as Debian's
script does, and the check fails with the file written in the old place.

The fourth run kept the held connection whole -- 314 lines, never more than
2 s apart -- and the NAS, and lost one lookup, at 11:45:45: between ConnMan's
end and that write the script still runs, and each run points /etc/resolv.conf
back at ConnMan's file, which named the proxy just gone. So ConnMan's own file
is written with its servers too, before it is ended and again at once after;
whatever the link points at then answers. Written only after, as first tried,
the fifth run lost one lookup still: a record ten times a second showed 0.7 s
of them failing while the switcher waited for the process to be reaped. Before
and after, the same record went 417 lookups through the install without a
failure. `select.sh`'s stand-in script records what that file names each time
it runs, and that check fails without the write; the timing is the rig's.

**ConnMan's ordinary stop also cleaned up after itself, and SIGKILL does not.**
On the rig's ml350 the spare port eth1 has a link and no DHCP, and ConnMan gave
it a link-local address and a default route ahead of eth0's -- so "the
internet" was unreachable before anything was installed, which is why the held
connection never carried a line in either run, and after the switch that route
stayed ("the old client's route is gone" failed). A service on a port
netcfgd's configuration does not name is now disconnected first, which gives
back what ConnMan holds there as its own stop did. The real ml350's eth1 has no
cable and ConnMan configures nothing on it, so the rig's setup turns ConnMan's
addressing off on that port, and every box checks that the internet answers.

**On ml350g6-01, 2026-12-12.** The last rig runs passed whole (`make
hull-home`, 251 checks), the second on the exact package to be installed
(`NCFG_DEB_AS_BUILT=1` makes `tests/hull/package.sh` take the build as it is,
nothing of the tree's laid over it). Then 0.80-001 went on by `dpkg -i` --
apt and emerge both refused over an unrelated pair of situ's packages -- under
a watch of the session's own, root and detached, that would have run `back`
unless confirmed within 15 minutes, or at once after 20 s with the gateway, a
name, the internet's 443 or a statfs of the NAS failing. It never saw the
machine unhealthy. eth0 kept 10.0.0.3 under netcfgd's dhcpcd, br-storage and
the NAS mount were untouched, the firewall and mounts were as before, and
`ncfg plan` had nothing to do. `global { confirm = 60 }` went in next, then
`ncfg pair open`, whose daemon restart a record five times a second crossed
with no failed lookup, gateway, NAS or address in 206 samples; the holder's
user joined, and `ncfg status --at ml350g6-01` answers through the estate. The
other machines join later; they reach it on UDP 48090, which ml350's own
iptables rules do not yet let in.

**A timeout with a revert off OpenWrt too.** `--confirm=N` held a switch only
under procd, where one manager is enabled at a time and stays so until
`confirm`. On sysvinit, OpenRC and systemd what a switch to netcfgd replaces is
a set -- ml350's is ifupdown, ConnMan and a dhcpcd service -- which `back`
already restores from its record. So there the switch is made whole and a
detached watcher runs `back` unless `netcfgd_select.sh confirm` comes within N
seconds; a reboot inside the window comes up on netcfgd, which is the
difference from OpenWrt's. `select.sh`: unconfirmed, ifupdown is started again;
confirmed, it is not. Each fails with its half taken out.

## 10.992 The dialogs fit a phone

**Clear of the bars (10.991), the first dialog opened on the hull phone ran off
its right edge**, its last buttons out of reach. Measured offscreen with the
mobile fit, eight dialogs opened with no daemon: the linkset dialog 486 wide,
the apply dialog 490, and the scrolled contents of the interface, device, access
point and saved network dialogs 377 to 574, against a phone's 411.

Two causes. The rows: the addressing editor's (a choice, two fields and four
buttons), the routes', the linkset's and the apply dialog's confirm window flow
now, as the window's did in 10.990, the fields as wide as their placeholder
(`ncfg_wide_enough`, moved out of the global page to be shared). And the check
boxes: a check box cannot wrap its sentence, and "Arm a confirm window; the
change is undone unless confirmed" was a dialog's minimum width, so on the
mobile layout a check box's sentence longer than 260 pixels is broken between
words onto lines of its own. After: every dialog at most 360, nothing in one
wider than 380.

**The apply dialog names the host too, and cut its key at the phone's edge**:
"About to change netcfgd at host 28fb...", the last twelve characters gone, on
the dialog that is the last moment to say whose network changes. It is the
window's wrapping line now (`ncfg_wrapping_label`, moved into `layout`), and on
the phone the whole key shows, on two lines. The linkset and apply dialogs were
opened on the hull phone after: both inside the screen, every button in reach.

On a desktop the addressing editor's row is now a row and a half: its fields no
longer stretch, so its last three buttons take a second line in a 900-pixel
dialog. Ten more GUI test projects take qtkit's `.pri` or `layout.cpp`, found by
reading which sources each compiles rather than by name. `make -C gui test`, all
44, passes, and the sixteen `make live` GUI projects build.

**`gui/tests/phone_fit` holds both of these**, since no desktop shows a row that
has grown too wide: the window, its host line given a whole key, and eighteen
dialogs, each opened with no daemon under the mobile fit, none and nothing in
one wider than 380. With the linkset's row and the table views' buttons put
back in a `QHBoxLayout` it fails, at 486 and 763.

## 10.991 The window's top was under Android's bars

**On the hull phone the toolbar -- which machine, Refresh, Apply -- was out of
reach, under Android's title bar**, and so was the first line naming the host.
Android 15 gives an app that targets it the whole screen and draws its bars
over the app; Android 16 no longer lets the app decline. Measured with `dumpsys`
on the paired phone (10.989): the window `EDGE_TO_EDGE_ENFORCED`, Qt's views at
0 to 1920, and Android's title bar over the first 210 pixels of them (status bar
63, title 147), the gesture bar over the last 63. Who is in it: everybody with
a phone on Android 15 or later, where the app has no other way to Apply.

`ClearOfBars.java` measures how far the bars lie over the view Qt draws in, on
Android's thread as they are laid out, and the mobile fit spends that as the
contents margins of the main window and of every dialog, which fill the screen;
a message box and a drop-down do not. Measured as an overlap rather than taken
from the insets, since an older Android insets the window itself and then
nothing lies over it. Qt's safe area could not help: it is the display cutout
alone, as fuzzypickles found on a Fold (its project.md sec 26), which arrived at
the same shape. Padding Android's view instead moved Qt's window without making
it smaller, and cut off its bottom.

On the phone after: the toolbar just under the title bar, the status line just
above the gesture bar, a drop-down opening over its box, a dialog clear of both
bars and closed by Back. `PHONE_HOLD` keeps `back.sh`'s paired phone up to look
at, which is how it was measured.

## 10.990 The window fits a phone

**Paired at last (10.989), the window on a hull phone ran off the right of the
screen**: the second row of tabs ended at "blueto", the table's columns and the
status sentence were cut, at 1080 pixels and density 420, which is 411 wide.
Measured offscreen with the mobile fit: the window's minimum was 788. A tab
widget is as wide as its widest page, shown or not, and six pages were wider
than a phone: global 762, firewall 737, wifi 599, access 539, dns 498 and
devices 442.

Four causes, each fixed where it lives:

- **A row of controls in a `QHBoxLayout` is as wide as all of them.** The table
  views' buttons (eight on the firewall's) and ten rows in the global, wifi,
  firewall, access and dns pages are qtkit's flow layout now, which takes a
  second line where one does not fit. A label and its field stay one piece
  (`ncfg_labelled`): left to the flow, "output" ended one line and its box
  began the next.
- **A combo box is as wide as its longest choice**: on the mobile layout every
  one is ten characters wide.
- **A sentence that does not wrap is as wide as itself**: on the mobile layout
  every label wraps.
- **A form puts its labels beside its fields**: on the mobile layout the window's
  forms put them over, as the dialogs' have since 10.728.

The fit walks the whole window when it is shown, and each widget as it is
polished: the pages behind the tabs are not polished until they are shown, yet
their width is the window's.

**One sentence cannot wrap: the line naming the host**, whose 64-character key
has nowhere to break, and which must show the whole key. Spaces, zero-width or
soft, would spoil the key for whoever copied it. So that line draws its text
breaking between words where it can and anywhere where it cannot, and copies it
whole by a Copy action, in place of selecting it with the mouse. With all of it
the window's minimum is 297, and on the hull phone it fits: the key on two
lines, the tabs scrolling, the status sentence wrapped.

On a desktop with room nothing moves but one thing: a flow gives a field the
width it asks for, not the window's spare room, so the global page's four
fields are as wide as their placeholder text (up to 300), which the first try
cut to "SE -- blank to foll...". The 23 GUI test projects that compile these
views take qtkit's `.pri`, and four `layout.cpp`. Ten of them were run and pass
(`about_menu`, `fleet_tab`, `node_menu`, `join_host`, `phone_pair`,
`firewall_counts`, `global_load`, `dns_tab`, `access_frame`, `table_selection`),
and all sixteen of `make live`'s GUI projects build.

## 10.989 Back while the window starts froze the phone app, and 10.980 cures it

**A Back, or a Back swipe, in the first second or so after the app opens froze
it for good**, until Android offered to close it. Reproduced on a hull phone
(android:36, x86_64) paired with a netcfgd, which 10.980 could not do: 15 of 24
cold starts froze with Back sent at a random moment 0.5 to 4 seconds in, on a
build from before 10.980, and 0 of 24 on one after. Who is in it: anybody who
opens the app and changes their mind.

It is 10.980's deadlock with another trigger. Android's trace of the frozen app:
its main thread in `QtInputDelegate.onKeyDown`, waiting in Qt's synchronous
`handleKeyEvent`; Qt's thread in `main`, showing the window, waiting in
`QOpenGLContext::makeCurrent` for the surface only Android's main thread can
give. bbq-predictor's trigger, Back while a drop-down opens, was not seen here:
no freeze in about forty tries on the build from before 10.980, with Back
from 17 ms into the tap to 250 ms after it, by `input` and by `sendevent`.

`make hull-phone-back` (`tests/hull/phone/back.sh`) is the check, and needs
nothing of the holder's: a throwaway hull phone, a netcfgd serving a fuzznet
node in a network namespace of its own, `relay.py` carrying the phone's
datagrams from 10.0.2.2 into that namespace, the invite typed on the phone, and
Back sent through the phone's own keyboard device at a random moment of each
cold start. Any freeze fails it. On the build from before 10.980 it failed, 5
of 24, every Back sent 0.77 to 1.16 seconds in; on the build after, 0 of
40, eleven of them in that second. The APK is built by hand first, as before.

`make shell` reads the hull rigs' scripts now, 75 of them that no gate had
parsed, each by the shell its first line names: `home/from_one.sh` is bash.

## 10.988 netcfgd raises the loopback

**After the switch from ifupdown, nothing brought `lo` up at boot** -- found by
~/claude taking the holder's laptop (Devuan, OpenRC under sysvinit) from wicd
and ifupdown to netcfgd 0.10, in a VM of its own disk. ifupdown's `networking`
service read `auto lo`; `netcfgd_select.sh` turns that service off, and
Debian's OpenRC has no `loopback` service of its own. So after a reboot `lo`
was down, 127.0.0.1 was routed out of `eth0`, and dnsmasq, the local resolver
on it, answered nothing: every lookup failed while the uplink and its lease
were fine. systemd raises `lo` as pid 1, which is why no systemd machine met
it, and `tests/hull/takeover/nas.sh` never rebooted after the switch.

Now the planner brings `lo` up wherever it is down and the document does not
name it (`ncfg_plan_loopback`), before anything else is raised, since what is
about to start may listen on it. Only the link: the kernel gives it 127.0.0.1/8,
and ::1 where IPv6 is on, as it comes up. A document naming `lo` decides for
itself, and `interface lo { enabled = false }` keeps it down.

Two other answers were offered and not taken. `netcfgd_select.sh` refusing to
turn `networking` off while it is all that raises `lo` would keep ifupdown
half in charge, and it would not cover Alpine or a machine that never had
ifupdown. Asking the operator to write `interface lo` would put a line into
every document for something no machine is without.

`tests/live/loopback.sh` starts in a fresh namespace, where `lo` is down as it
is at boot: the daemon raises it, 127.0.0.1 is on it and routed through it, and
a document naming it keeps it down. Without the pass the first three fail.

## 10.987 wifi_trouble.sh tested a scan the CLI no longer gives up on

`wifi_trouble.sh` failed two checks, from 10.972 on: a scan the fake answers
with nothing was to come back labelled as the previous scan's results, and came
back fresh. Traced with the daemon's ask path instrumented: the silent scan did
time out and its stale answer reached the client whole -- and then `ncfg wifi
scan` asked again, as 10.972 made it (twice at most, to join a 6 GHz sweep still
under way), and the second scan, not silent, answered. The product was doing what
10.972 meant; the test held the premise from before it.

So the test makes all three asks silent, and the stale label is checked where it
now belongs, after the last; and a new check takes the half 10.972 is for -- one
silent scan, asked again and shown fresh. Nothing changed in netcfgd.

## 10.986 Two more places that recorded a fallback nothing had reached

The lens 10.985 gives -- a record written on a condition that also holds when
nothing happened -- over the other writers of the last-good:

- **`ncfg apply` with no window** recorded the document whatever the apply did
  (`settle_without_a_window`). An apply that stopped part-way left a machine in
  no configuration anybody wrote, and the next window's revert pointed at it --
  the shape `a_startup_apply_that_failed_records_no_last_good` keeps out of the
  start. It records now only what went in whole.
- **The pass's own apply of a new configuration** recorded it once the
  *restricted* plan succeeded, though what a policy held back -- an interface
  that only reports -- is not on the machine. It records now only where the
  restricted plan is the whole plan.

The startup apply and arming were already right. `reconcile_test` has a request
the executor refuses and an edit reaching one reconciling and one reporting
interface; each leaves the last-good alone, and each fails with its condition
taken back out.

## 10.985 A window armed after an edit fell back to the edit itself

`make -k live` after 10.984 stopped at `confirm.sh`, three checks failing: an
unconfirmed MTU was not put back, a change the daemon applied for itself armed
no window, and an unconfirmed one did not revert. The same three fail at
980c8e9f, built in a worktree, so not this session's; they came with a7c0222d
(0343), the night before.

The revert ran -- "undid 2 of 2 applied action(s)" -- and then re-planned onto
the last-good document and **set the MTU to 1400 again**: the last-good was the
edit. 0343 records a configuration as the one to fall back to when it stands
without a window, and counted a pass whose restricted plan was empty as standing.
Under `on_drift = "report"` it is empty because the drift was reported rather
than applied, so the edited file, read on reload and never applied, became the
last-good; `ncfg apply --confirm-within` then armed against the very change it
existed to undo, and the commit-confirm safety net put the refused change back.

**A change stands without an apply only where the full plan is empty too** --
the machine already matches it. Every other reason the restricted plan can be
empty (a policy that reports, a member set aside) is a change that has not gone
in. `confirm.sh` passes whole again; 0343's own case, a change applied under no
window, still stands, by the other caller, after its apply succeeds.
`reconcile_test`'s `a_reported_edit_is_not_what_a_window_falls_back_to` reloads
an edit under `report` and finds the last-good untouched; with the old condition
it fails.

## 10.984 An uplink probe that hangs no longer holds the daemon

The same lens a third time: an uplink probe (0119, opt-in) ran its program and
waited for it, up to its timeout -- five seconds by default, every interval of
every probed interface. A probe exists for the uplink that is dead, which is
exactly when it waits out its timeout, so a router whose uplink failed spent a
sixth of its time not answering. Measured with `sleep 30` under a four-second
timeout every second: ten `ncfg status` calls in twenty took more than two
seconds.

**The daemon starts a probe on one tick and reads it on a later one**
(`ncfg_probes_wait(probes, 0)`; `probe.c` split into `start`, `collect` and
`account`). A run in progress lives in its tally and blocks a second; it is
ended and reaped when its answer is read, at its deadline, or when its tally
goes. The verdict arithmetic is unchanged and runs when the answer arrives. Every
other caller still waits, the default, so the probe suite's other cases
kept their meaning untouched; two new ones run with no wait -- a slow probe read
on a later tick, and a hanging one killed at its timeout with no tick waiting
and nothing it started outliving it -- and both fail with `collect` made to wait.

`tests/live/portal_hang.sh` runs the hanging probe beside the hanging portal
check: twenty of twenty answered within two seconds, with the probe's program
seen running; with the daemon waiting for probes again, ten were slow.

## 10.983 A captive-portal check that hangs no longer holds the daemon

The lens of 10.981 -- something in the daemon's loop that waits on the network --
found one more: the captive-portal check (`portal_check`, opt-in) ran its helper
in a child, which is right, and then **waited for it**, up to seven seconds an
attempt and six attempts a join. On a network whose nameserver or gateway is
dead, met at the moment somebody joins it, that held the loop some forty seconds
in seven-second pieces: measured with the URL behind a dummy link that drops
everything, three `ncfg status` calls in twenty took more than two seconds and
the worst ran into its ten-second limit.

**The daemon starts the probe on one tick and reads it on a later one**
(`ncfg_portal_start`, `ncfg_portal_collect`; `ncfg_portal_probe` is the two with
a wait, for a caller that can). A pending probe answers `pending`, which counts
no attempt and records nothing; one pending a URL, eight at most; and the pass
calls the seam once more at its end, so a probe no device asked about is killed
and reaped then rather than left for whenever one asks again. The helper's own
alarm and the parent's deadline are unchanged.

Measured again: twenty of twenty answered, the worst in 149 ms, and the network
still said to be unreachable. `tests/live/portal_hang.sh` is that measurement;
with the blocking probe put back in the seam it fails (seven slow, the worst at
its three-second limit). `portal.sh` waited a fixed three seconds for "could not
be checked", which its own comment already called marginal on a busy machine;
the line now comes a tick later, so it waits for it, up to fifteen.

**And a daemon that stops ends them** (`ncfg_reconcile_portal_end`): a probe
pending between ticks is held only by the daemon, and on its way out nothing
else would end it -- the helper was left to its own six-second alarm,
reparented to init. `portal_hang.sh` stops the daemon and finds neither the
portal helper nor the probe's program behind it, by a port and a sleep unique to
the run; without the call, the helper was still there.

## 10.982 A failure the daemon retries is said once, not once a tick

The daemon retries an apply that left something unmet, and every retry said so
at `ERROR`, with a `WARNING` summary beside it. Measured with 10.981's laptop
offline: five failure lines in twenty seconds, one a tick, some 17,000 a day,
plus the summary each time -- a journal nobody can read the first one in.

**The same failure in the same words is said at `VERBOSE` for ten minutes, then
at `ERROR` again** (`ncfg_apply_failure_repeated`): keyed on the op, the
interface and the words, so a failure that changes -- from "being looked up" to
the resolver's own reason -- is said at once, and so is another interface's. The
pass summary (`reconcile left N action(s) unmet`, `reconcile stopped at`) takes
the same rule. The journal and `plan.last.json` still record every one; only the
log is quieter. Thirty-two failures are remembered, the oldest forgotten first,
which is more than a machine fails at once in any way that is not already loud.

Measured again over the same twenty seconds: the two failures said once each in
their two forms, the summary twice (2 done, then 0), and nothing after.
`apply_test` checks the rule, and `ncfg_apply_failures_forget` keeps a case from
inheriting an earlier one's memory -- which is how the rule was first seen to
work: `a_failure_is_on_the_log_as_one` failed, its failure said a moment before
by another case.

## 10.981 A laptop with a VPN and no network kept the daemon from answering

Measured after 10.979, in a namespace with a WireGuard peer named by a host and
the only nameserver behind a dummy link that drops what it is sent: **every
`ncfg status` from the tenth second on went unanswered** (six of six timed out at
ten seconds). The daemon retries a failed apply on its own, and each retry of
`wg.set_peers` looked the name up in the loop and waited out the resolver -- so
a laptop that started without a network, with a VPN configured by name, had a
tray, a window and an `ncfg` that all hung for as long as it stayed offline.

**The daemon's apply now never waits for a name** (`ncfg_wg_endpoints_resolve`,
the lookups of 10.979 shared): a literal is its own answer; a name answers from
what it last said, asked again behind that once it is thirty seconds old; and a
name with no answer yet starts a lookup in a child, waits for it **two seconds**
and no longer, and otherwise fails the op saying it is being looked up -- the
retry that hung before collects the answer later. The two seconds are for the
nameserver that works, which answers in milliseconds: without them every new
peer's first apply failed and `ncfg apply` had to be run twice. A name not
answered is asked again every ten seconds, so a laptop joining a network has its
VPN within seconds of a nameserver. Failing the op rather than configuring the
peer without an endpoint keeps 10.974's rule: a tunnel's routes wait for its
peer, so a full tunnel's lookup never goes into the tunnel it is for. `ncfg
apply --oneshot`, with no daemon behind it, still waits for the resolver.

Measured again: fifteen of fifteen answered, in 130 to 280 ms.
`tests/live/wg_endpoint.sh` adds a peer while the nameserver is silent: the apply
comes back within five seconds saying the name is being looked up, the daemon
answers meanwhile, and once the hosts file names it the peer is configured with
nobody applying again. With the executor given no lookups, all four fail -- the
apply took the whole twenty seconds its client allowed.

While a name stayed unanswered its failure was logged as often as the daemon
retried, until 10.982.

## 10.980 Back is taken from Qt on the phone

**Back pressed while a drop-down opens freezes a Qt Widgets program on Android
for good** -- bbq-predictor's finding (2026-12-11, API 36, Qt 6.12): Qt delivers
Back from Android's main thread and waits there for its own, which may be
waiting for Android's to give the drop-down just opened its surface. Its cure
is taken whole: `enableOnBackInvokedCallback="false"`, so that a swipe is a key
too; a proxy round the window's callback that takes Back from Qt
(`gui/android/src/se/vibes/netcfgd/BackKey.java`); and the key queued for Qt's
thread rather than waited for (`ncfg_one_back::take_from_android`). With the key
taken, Qt no longer sends the program to the background for a Back nothing took,
so `one_back` does, by `moveTaskToBack`. Where the Java class cannot be had, Qt
keeps Back as before.

Measured on a hull phone (android:36, x86_64): Back from the pairing screen and
a Back swipe both leave; with Android's camera permission dialog open, Back
closes the dialog only; with the keyboard up for the code, Back closes the
keyboard and the next leaves. `gui/tests/phone_back` passes. The freeze was
reproduced afterwards with a paired host, at the window's start rather than on a
drop-down, and this cures it: 10.989.

## 10.979 A peer named by a host is looked up again when it goes quiet

A WireGuard endpoint written as a name was looked up once, when its peer was
configured. A home server on an address its provider moves, or a provider that
renumbers, then left the tunnel sending to the old address for as long as the
daemon ran, and nothing would ever correct it: the planner leaves the endpoint
out of its comparison on purpose, because the kernel moves it whenever the peer
roams (plan/wireguard.c). The endpoint is where to look first, not desired
state, and this is the other half of that decision.

**On the tick, a peer is looked up again when it is quiet**: its last handshake
older than 135 seconds, or none at all. A session is renewed every two minutes
while traffic flows, so a peer that is talking handshakes well inside that. It
is the rule `reresolve-dns.sh` in wireguard-tools uses. **A peer that answers is
never looked up**: wherever it is, the kernel knows, and a nameserver could only
send it somewhere worse. Each peer is looked at no more than every thirty
seconds, and a tunnel switched off (`enabled = false`, a `switch`) not at all,
so a VPN somebody turned off does not keep asking its nameserver.

**The loop never waits for the answer**: a child is started on one tick and its
answer collected on a later one, and killed after 25 seconds. The nameserver may
be behind the very tunnel that went quiet, and glibc asks nameservers in turn,
five seconds each and twice over -- so a deadline short enough to wait out in the
loop (five seconds was the first) kills exactly the lookup whose first nameserver
is the dead tunnel's, and one long enough stops the daemon answering anybody
meanwhile. Whether the peer is still quiet is asked again when the answer comes.
What is sent is the endpoint alone, with `WGPEER_F_UPDATE_ONLY` -- not the port, mark, keys or allowed IPs,
which are the planner's -- so a peer removed meanwhile is not made again.

The last handshake is read in `sys/wg.c` and not carried into the observation,
whose fields are the frozen schema's; `apply/wg_endpoint.c` asks the kernel
itself, and only for tunnels with a peer named by a host.

`tests/live/wg_endpoint.sh` moves two names in a hosts file bind-mounted over
`/etc/hosts`: the peer nobody answers for follows its name within one look, the
one handshaking with a second device in the namespace stays where it is, and the
plan is empty afterwards. With the daemon's call taken out, the first two checks
fail and the rest pass.

The first lookup, at apply, ran in the loop with the resolver's own timeouts
until 10.981.

## 10.978 A VPN from the tray

Those who know no networking have the tray, and a VPN was a row in the window's table
of devices. The tray's menu has *VPN* with a tick for each, under the wifi, where the
configuration has one, and its first line says which are on. It asks what *bring up*
and *take down* ask, at the same `laptop` right.

On Android a new wallpaper ended the program: Qt's manifest leaves out six of the
changes Android now tells an activity of, and for one not listed it makes the activity
again. All that the SDK names are listed.

## 10.977 An interface held down has nothing on it

10.974 found that `enabled = false` was read for the link and for two kinds of
session, and by nothing else. A DHCP client, a supplicant, an access point or a server
that ran there ran on, and the first two raise the link again, so the interface was
not down; with none running, one was started at every pass, and the `post_up` hook ran
for an address put on a link that was off. Held down, nothing is planned for it but
going down, and what runs on it is stopped.

Trying it found that a DHCP server could not serve an interface whose name is hex
digits alone, `d0` or `cafe`: dnsmasq takes the bare word for an address and refuses
the file. The tag is written `set:NAME`.

## 10.976 What was applied is what is found

10.974 and 10.975 had one shape: the kernel says a thing its own way, the planner
compares it as written, and it is taken down and put up again on every pass.
`tests/live/settled.sh` asks it of everything at once. Each route, rule, address and
kind of device is applied to a real kernel and planned again, which must be empty; so
is a port moved into a bond or a bridge and back, and an edit to each. It found:

- **A port in use could not be put into a bond.** The kernel takes none that is up,
  and says EPERM, which netcfgd explained as a missing privilege. It goes down first.
- **A route with several ways out was not seen at all.** The kernel makes one of two
  IPv6 routes that differ only in those, so with two uplinks, or on the way from a
  bridge back to the port, netcfgd added its default again on every pass, was refused,
  and skipped the rest. Each way out is a route now.
- **A rule with a `fwmark` of 0 could not be removed**, and the failure skipped the
  rest of every later apply. A rule for one host, or for `0.0.0.0/0`, and a route with
  `metric = 0` were put in anew on every pass.

Open: an edited `table` of a VRF, and a veth's renamed `peer`, change nothing and
nothing says so, where a VXLAN's `id` or a bond's `mode` is said. The table is not
observed, and a peer that has gone to another namespace must not be taken for one.

## 10.975 A provider's WireGuard file

What a person with a VPN has is a `wg-quick` file, and netcfgd had nothing that took
one, nor an example of a WireGuard block outside the test scripts. 10.974's block
needs a mark, a table and two rules for each family, which nobody should work out
from such a file. `ncfg tunnel add FILE [NAME]` takes it, `remove` takes it out with
its keys, and the window has *add a VPN...*; `client/ncfg_wgquick.c` is the reader of
both.

- **Added off.** A tunnel that takes everything would cut the one who adds it from
  afar. `enabled = false` is in what it writes, and `up` overrides that (0329).
- **Mark, table and priorities come from the tunnel's name**, so that several, as
  from a provider with one file for each city, do not meet. Two that do are refused
  by the compiler.
- **Its commands are named and left out**: a hook is root's to write, and the file
  came from somewhere else. `client/fuzz/wgquick.c` holds that what comes out is the
  blocks this reader writes, whatever the file says.
- Rejected: netcfgd reading the file in place, as it does an `.ovpn`. Its keys would
  stay in a file netcfgd does not own, and the window could not show or change it.

With both families in it, an IPv6 default route was added again on every pass: the
kernel reports `default` for either family and it was compared as text, so one
family's could also stand for the other's. An observed route says `family` where it
is an IPv6 default.

## 10.974 A VPN on a laptop that changes networks

WireGuard taking everything, as a provider's file asks for, on 10.972's laptop:
a `fwmark`, a default route in a table of its own and the two rules that send all
but the marked packets there. It worked at the first try and not after it:

- **The rule was removed and put back on every pass**, and what was sent meanwhile
  went out beside the tunnel. The kernel reports a mask of all ones for a mark
  written without one, and the two were compared as written.
- **At boot it could wait for itself.** A provider's endpoint is a host name, which
  nothing can look up before there is a network; by then the tunnel had its route
  and its nameserver in place, so the question went into the tunnel it was for. It
  came right only where the network's own nameserver is on its own subnet. Routes
  wait for the peers, and the nameserver is not used before the kernel has them.
- **Switched off, it left its nameserver first in the file**, five seconds for every
  name, and its route failed on every pass. An interface held down (0329) has no
  route planned and gives no nameserver.
- **A cable's nameserver came before the VPN's**, in the order of the names `eth0`
  and `wg0`. A tunnel's come first, as NetworkManager has it, and those of one with
  a default route are the only ones, as `wg-quick` has it: musl asks every
  nameserver in the file at once, and the others are beside the tunnel. Not for an
  OpenVPN whose default route only its server names: its block has to say `default`.

An endpoint whose address changes while the tunnel is up is looked up again once
its peer goes quiet: 10.979.

## 10.973 Changing networks, and netcfgd killed its own DHCP clients

On 10.972's laptop, after some moves between two wifi networks: *terminated dhcpcd
(pid 1381): it took /etc/resolv.conf back 3 times running and netcfgd owns that
file*, nine times over, and both interfaces without a lease until the next pass
started the clients again. Two faults, and either was enough:

- **Every delivery of name servers in a row counted as a reclaim**, though a laptop
  that joins another network delivers other servers each time. Only the same
  delivery again is a file put back, and a different one starts the count.
- **The sweep knew netcfgd's dhcpcd by the service it runs in, which only systemd
  has.** Under sysvinit and OpenRC, the holder's desktop among them, it was a
  stranger. It is known by netcfgd's mark on the interface its title names, as
  10.971's liveness is, and its helpers by their parent.

`make hull-wifi-takeover-devuan` goes between the two networks three times, and the
client at the end is the one at the start.

## 10.972 An ordinary user joins a second wifi network

`make hull-wifi-takeover` stopped at the owner's own network. Somebody in group
`netcfgd`, with the window and with `ncfg`, then met these in turn:

- **A right given did nothing until netcfgd was started again, and one taken away
  was still had**, by a local user and by another host of the estate. The policy was
  copied at the start. It follows the configuration in force, and a request that
  waits is judged again by it. A configuration that does not compile changes none.
- **Refused, they were told of a missing socket.** They are told that they may not
  look, and the commands that let them.
- **A scan with the network not in it yet** said so once and stopped. `ncfg` and
  the window ask again, twice at most.
- **A mistyped passphrase could not be put right** but by forgetting the network:
  storing a credential by name needs the `root` right. Adding the same network
  again, word for word, with another passphrase replaces the passphrase and needs
  what adding did. With any setting changed, or a block written by hand, it is
  refused as before. The window's *view / change* does the same.
- In the window the cursor began in *call it*, where a passphrase typed at once
  would have been the network's name; and `COMPLETED on Cafe` is *connected to*.

## 10.971 A DHCP client that dies is missed

**A dhcpcd that died was `running` to netcfgd for ever.** `ncfg plan` had nothing
to do, and the machine went off the network when its lease ran out. The liveness
pass said it could not tell, since dhcpcd leaves no pid file of netcfgd's and
overwrites its command line. What it overwrites it with names the interface and
the family, so with netcfgd's mark there and no dhcpcd so named, the client has
gone; where the process table cannot be read it is left alone as before. Killed on
a virtual laptop, another had the lease a second later. A PPPoE session's pppd had
the same answer, from a comment that netcfgd starts none, and is found by the
options file in its arguments.

Found by `make hull-wifi-takeover-devuan`, 10.970's laptop under sysvinit, where
`/run/netcfgd` outlives the daemon: after a wrong passphrase the switcher had
stopped the client, and the next netcfgd took the record's word that it ran. On
systemd the record goes with the daemon, which hid it.

## 10.970 A laptop on wifi, given the package

The servers of 10.966 are cabled. `make hull-wifi-takeover`, and `-devuan` under
sysvinit, is the next kind of
machine in line: a laptop on a WPA2 network by NetworkManager, with a port for a
cable, whose owner installs the package and does what it prints. It was safe, the
laptop staying on its network, and what followed was not:

- **After the switch no name resolved, with a plan of nothing to do.** 0342 has
  what is written now. A `dns` block that no `global` mode carries out is warned of.
- **`netcfgd_select.sh back` left the wifi dead.** It started NetworkManager again
  and left `wpa_supplicant` masked, having noted only what was enabled, where
  Debian starts it by D-Bus. Every mask is noted and undone. So did a wrong
  passphrase, whose switch goes back by itself.
- **With a cable in, a good switch went back**: `no lease in 30s`. NetworkManager
  gives a cable the metric 100, as the draft does, so netcfgd's route was the old
  one word for word and was taken for it. The client's own report decides.
- The plan's advice about another manager, under systemd, was to copy a drop-in,
  which has no way back. It is the switcher on every machine.

## 10.969 An upgrade in place, on machines like the holder's

*Updatable without tearing down what runs underneath* (holder, 2026-08-25) had
been tried for a daemon restart and never for the package on sysvinit or OpenRC.
`make hull-home` now installs a later build over the running one on all three, in
use from each other. The NAS and the backup box kept their DHCP client, addresses
and route, and the router lost no ping to either.

**On the desktop the old netcfgd ran on.** The postinst asks `invoke-rc.d`, which
allows a restart only of what has a link in the runlevel's `rc2.d`; where OpenRC
runs, services are in `/etc/runlevels` instead, so it did nothing and answered 0.
A fix reached the disk and not the process. OpenRC is asked itself there, and
by `netcfgd-nm`'s package too. OpenWrt's packages restarted nothing on an upgrade;
they restart a netcfgd that runs, which `make hull-openwrt` holds under procd.

## 10.968 Three machines configured from one

The holder, 2026-12-11: *installing on all three and then configuring them all
from one machine. interfaces, firewall etc.*, in virtual machines, and from the
window also. 10.966 had taken each over by itself and never asked one about
another. On `make hull-home`'s machines, a user on the desktop with no rights on
it joined the estate and did the rest from there, by `ncfg --at` and by the
window: an interface, the storage net and the firewall on the NAS and the backup
box, each also done wrong.

- **A wrong address for the port a host is reached by cut it off for good.** A
  change from another host now stands once that host is heard again, and is undone
  otherwise, files and all; a firewall that would shut the estate out is refused
  ([0343](doc/decision/0343-a-change-from-another-host-stands-once-that-host-is-heard-again.md)).
  The window shows the wait and stays alive in it.
- **A change asked for through the daemon never got a `confirm` window**, set or
  not: the request re-reads the configuration before it answers, so the pass after
  it took the change for drift. And only a start recorded what a window falls back
  to, so a revert went past every change made since.
- **A machine that joined with `ncfg pair join` was reached by nobody but the
  estate's root.** Hosts learn each other's address from a setting that only
  `ncfg pair` wrote, on the machine that shows the code. The daemon writes its own
  now where its estate may reach it, moves it when the machine's address moves,
  and leaves one set by hand, a router's outside address.
- **`ncfg join` to a second machine's code printed the first one's key and exit
  0.** A person is in one estate, and a second machine is brought into it; it says
  so before it asks. `ncfg pair` says which of the two commands its code is for.
- **Nothing could be looked at before it was changed**: `plan` and `explain`
  take `--at`, and `ncfg config list` and `get` show the files in force.
- **An address changed within its subnet was away for a second.** The new one was
  added and the old one deleted, and the kernel took both: the later addresses of a
  subnet go with the first. systemd turns that off for the machines it boots, so it
  showed only under sysvinit. netcfgd turns it off for the interface first.
- **A switch to a good configuration went back after a bad one was tried.** The
  switcher waited for a lease on a port only the earlier configuration had a
  client on, since a client's mark in /run outlives it, and ConnMan had left a
  link-local default route there. Seen on one run in three.
- **In the window**: hosts were 64 digits until somebody opened the fleet tab; no
  dialog said which machine's `eth0` it changed; `fuzznet answered denied` was all
  a user without rights was told; and what came of a save was replaced by a count
  at once, so a refused one looked like a button that does nothing.

**A host is not moved to a new address from afar** by the address it is reached
at: it is not found there within the minute, and the change is undone (0343).

## 10.967 Where systemd runs, the package could not start

`make hull-systemd-takeover` is 10.966's path on the Debian most people have: a
desktop on NetworkManager and a server on systemd-networkd, the package installed
and nothing else, back, through a configuration that loses the network, and the
package removed. The switcher's systemd half had only ever met a stub.

- **netcfgd.service failed on every machine where no fuzznet had run**, with
  226/NAMESPACE, started again every two seconds for ever. It binds root's fuzznet
  store into its sandbox and made that store in an `ExecStartPre=+mkdir`, and the
  bind is set up for that too, the `+` notwithstanding. The vm tier's
  `sandbox_writes.sh` makes the directory itself. A tmpfiles.d entry, the postinst
  and netcfgd_select.sh make it now, before the unit runs. On the server the new
  fallback had already put networkd back by itself.
- **NetworkManager leaves its address and default route when it stops**, so a
  netcfgd.conf that configured nothing read as a success, until that lease ran
  out. A switch to netcfgd counts a default route only by a device its
  configuration names, waits for the route its own DHCP client brings, and takes
  the old one away.

**The window on a machine taken over**, looked at as somebody new: it could change
nothing, since the package had written one file the clients take for handwriting
(0342 has what it writes now). Saving a bridge, a port and an interface from it
leaves the compiled document as it was. An interface's `dns` said *none --
netcfgd writes nothing* where it means the opposite, this network's nameservers
delivered the global way. A stopped daemon was to be started with `systemctl` on
machines that have none. The README had `preference` the wrong way round: the
lower number wins.

## 10.966 The holder's machines, taken over as somebody new would

The focus the holder gave (2026-12-10): simulate the setup, and *pretend you are
a normal user to see any problems*. `make hull-home` is it: a router leasing the
reserved addresses by hardware address, the desktop (ml350: OpenRC under
sysvinit, ConnMan's DNS proxy, Docker's dropping FORWARD, the NAS mounted), the
NAS and the backup box (sysv-rc), and the bridged storage net between them, each
from the box's own files of that day. The only thing done to them is `apt install
./netcfgd.deb`. Then back to ifupdown, through a configuration that loses the
network, netcfgd again, and a cold start of all three. 10.884's rigs were handed
a finished document and installed by hand, so none of this was in their sight.

What a newcomer met, each fixed here:

- **Installing took the machine off the network.** No configuration came with the
  takeover, and nothing printed led back: it advised NetworkManager, on a machine
  without one, and a guide the package did not carry. Now `ncfg draft` writes the
  first configuration from what runs, `netcfgd_select.sh back` is what ran before,
  and a switch that loses the network goes back by itself
  ([0342](doc/decision/0342-a-first-configuration-is-drafted-from-the-running-machine.md)).
- **With a NAS mounted, ifupdown cannot be stopped** -- Debian's `networking`
  refuses, and exits 0 -- so it kept its claim, netcfgd stood aside, and the
  desktop had no manager. The interfaces are taken over as they stand now: the
  NAS and the backup box lost no ping, and the desktop's LAN was away 6 to 9 s, which
  is ConnMan taking its interface down as it ends. The storage net stayed up.
- **apt configures netcfgd before `dhcpcd-base`**, a package it only recommends,
  so the takeover ran a DHCP client with no `dhcpcd.conf`: a lease and no
  nameserver. The takeover is a trigger now, at the end of the run, and netcfgd
  asks for the options it reads whatever that file says.
- **A bridge port's `device { mtu }` was ignored without a word**, MTU and MAC
  being planned for interfaces only. The storage net came back from a cold start
  with a 9000-byte bridge over 1500-byte ports: pings answered and every full
  frame was lost. Any `device` block is planned now, and a bridge larger than its
  port is warned of.
- **56 Gb/s could be written down and not set.** A ConnectX-3 offers it only when
  told, by `autoneg on` *with* a speed, and netcfgd compared a speed only with
  autonegotiation off. It reads what the port advertises now. The same card calls
  autonegotiation off while no cable is in, which would have been a set on every
  pass for ever. Read from ml350's own ports; the set itself is not tried on one.
- **A made-up address passed for a network**: dhcpcd and ConnMan both put a
  default route beside a 169.254 address, which the switch took for success.

- **A window over no change counted as work**: with `confirm` set, as the guide
  advises, `ncfg plan` never again said *nothing to do*, and warned that its own
  timer could not be undone.
- **An address taken over was nobody's to remove**, so one changed in the file kept
  the old one beside it. The takeover marks the fixed addresses it was told of.
- **Joining the machines failed in silence** behind iptables, at both ends. `ncfg
  pair` names the firewall that drops and the line to add, `ncfg join` says after
  ten seconds what to look at, and `ncfg plan` warns where it is netcfgd's own
  firewall. `--at` takes the name a host calls itself, or the start of its key.

**On the desktop itself, read only:** `ncfg draft` there gives the lease, the bridge
with its chosen address, both ports at 9000 and 56 Gb/s, and leaves Docker's
bridge alone; planned against the machine, it leaves one thing to do, the DHCP
client. Its `/etc/resolv.conf` is ConnMan's own proxy, so November's document,
which had no `dns`, would have left it without names.

**What only the real network can show:** that the gateway gives the reserved
address to a client naming itself by DUID (it does where it reserves by hardware
address, as simulated); 56 Gb/s after a cold start; and the boot of a machine with
dozens of services more than these have.

**The firewall is not part of it.** iptables-persistent goes on loading its rules
beside netcfgd, so nothing changes there on the day, IPv6 being open included.
Moving those rules into a `firewall` block is a second step, whenever wanted.

## 10.965 A login reaches the second host that may check it

10.963 advises naming a second authority, and with the first of the two switched
off a login was refused all the same. fuzznet gives a host 3 s and then asks the
next; `ncfg` gave fuzznet 2.5 s and said nothing was decided. Every half minute,
since fuzznet skips a silent host for 30 s, whoever logged in next paid for it.
A verdict has 9 s in all now, for hosts that are gone and busy ones alike.

`c/tests/login_relay.sh` has the estate no test had: netcfgd's host no
authority, the root's node the one it asks, and then a second. Each is stopped in
turn. Also there: with nobody to ask a password lets nobody in and a certificate
still does, the password may be proved by MSCHAPv2 from over there, and netcfgd's host
decides by itself once it is named.

**A host just named does not refuse for want of the passwords.** It did, 96 s in
one run, and a refusal ends the question. Since fuzznet's *ask past an authority
that was not sealed a password yet* the asker goes on to the next, and the list
says `waiting`. `login_relay.sh` asks with a right password from the moment the
second is named until it decides by itself, and every one is admitted.

## 10.964 The phone's window builds again, and one Back is one

The window had not built for Android since 2026-11-21 (3e209e76): a secret's
copy in the client library was wiped with `explicit_bzero`, which Android's
libc does not have, where the login requests beside it had their own for that
reason. Both use `ncfg_fuzznet_wipe` now. Nothing builds it but by hand, so
nothing said.

**One Back with a dialog open left the program.** On Android 16 with Qt 6.12 a
Back button's press arrives as press, press, release, release, 10 ms apart,
measured on an emulator with this window; a gesture's comes once. The dialog
took the first and the rest found the window behind it. `gui/src/phone/one_back.*`
closes what is open, a menu or a dialog, and swallows the rest of that press;
with nothing open it drops the copy alone, by the rule fuzzypickles found (its
2611fff1). **How it is dropped matters**: Qt leaves a window at a release neither
it nor the last press of which was accepted, and an event merely dropped counts
as accepted, so the first form of this made Back do nothing. Measured on the
emulator, button and gesture: with a dialog open only the dialog goes, and from
the first screen the program is left. `gui/tests/phone_back` replays it.

## 10.963 Who may check a password, and what an access point does without them

fuzznet keeps what checks a password sealed to the hosts that may say whether
one is right, on the holder's word (*"always encrypted to the authorities"*):
a root's, and those it names. An access point that is none of them asks one. So
with the estate's root a laptop that is off, every password is refused at every
access point, which to whoever is at the door looks like a wrong one.

- `ncfg login authority list` says which hosts there are and whether each can be
  asked from here, and warns when none can or there is only one.
- `ncfg login authority add HOST` names another, on the estate's root. The `root`
  tier is not enough: fuzznet keeps that verb to the node's own user.
- The daemon of a host with a `login` access point says it in its log when it
  comes to be so and when it passes; the window's logins say it in place of
  their note.

Certificates are decided anywhere and are not touched by it. fuzznet cannot yet
take an authority's word back short of removing the host.

## 10.962 PEAP: a password proved, and never sent

Windows, and most phones, try PEAP first, and inside it MSCHAPv2: the station
answers a challenge with what it makes of its password, and whoever checks that
needs the password's NT hash, which is worth the password. The holder: it
*"needs to work"*, the hash kept *sealed and never shown*, and fuzznet holding
*"only generic features, nothing purely wifi/ap related"*.

**So the hash never leaves fuzznet.** FreeRADIUS's `mschap` can have a program
check the answer (`ntlm_auth`, made for asking a Windows domain). It is `ncfg
login radius challenge`, which asks `ask login network challenge PRINCIPAL
mschap CHALLENGE ANSWER`: an admit carries 16 more bytes, MD4 of the hash, by
which FreeRADIUS proves the server to the station. They open nothing later.
Measured in a vm before any of it was built: FreeRADIUS 3.2.7 needs no more than
those, and a wrong 16 has the station refuse the server.

- **PEAP is offered first**, TTLS and certificates when a station asks. Inside
  the tunnel is an `eap` of its own with MSCHAPv2 alone, so no tunnel opens in
  a tunnel. TTLS takes it too, bare or in EAP, and a password as it is.
- **Two calls, as for a certificate**: `ntlm_auth` can say only the key, so the
  name and VLAN wait beside FreeRADIUS's configuration under the station's
  address and `radius challenged` says them once at the end.
- **netcfgd turns it on**: fuzznet keeps the hash only for somebody with a login
  where the method is taken, and makes it as the password is set. So adding a
  login sets `auth/method/network` to `mschap` first, and the daemon does with a
  `login` access point. An estate that says otherwise is left alone. Whoever has
  the `root` tier and is not root may add logins but not set that, so for them
  it is the access point that has to come first.
- **A password set before that has to be set again once.** The hash cannot be
  made from what was kept.

**Other distributions take the same file**, `radiusd -C` there, 2026-12-10:
Alpine 3.24's package, and OpenWrt 25.12's, where each module is a package of
its own: `freeradius3-mod-exec`, `-eap`, `-eap-ttls`, `-eap-tls`, `-eap-peap`,
`-eap-mschapv2` and `-mschap`. OpenWrt keeps them in `/usr/lib/freeradius3` and
finds them although `libdir` says otherwise, so nothing looks for them here.

`hull-login` logs alice in by PEAP and by both kinds of TTLS, into her VLAN, and
refuses PEAP with the wrong password.

## 10.961 What cannot work is not offered

6 GHz had been offered by the window, taken by the compiler and refused by the
apply (10.959), so the rest of the choices were read for the same shape. Two:
`odhcpd` for router advertisements, which OpenWrt configures through its own
files, and `iwd` for a radio (0014). Neither warned in a plan, and the first
planned an action that had to fail, which stops the rest of an apply. Both are
said by the plan now and no action is planned for `odhcpd`; the window offers
neither, nor 6 GHz for a mesh, and shows one already written as it stands.

The language still takes both words: refusing them would fail a whole
configuration over one line, where the rest of it works.

## 10.960 A flood of logins stays with the access point it comes from

Whoever stands by an access point may try as many logins as they like, and the
holder asked what keeps that from stopping the estate, since *"calls can get
concentrated in central points of the network"*. fuzznet's answer is its
cf9a6407; what it means here:

- **`ok busy SECONDS DECIDER` is no verdict.** A host that decides spends at
  most 0.4 s of each second on logins, shared by the hosts that ask, so a
  flooded access point uses up its own share and no other's. `ncfg login radius`
  waits as long as it is told, 9 s in all, inside the 10 s FreeRADIUS gives a
  program, and asks again. Measured in `login.sh`: forty made-up names are soon
  told to wait, and the right password asked in the middle of it is admitted.
- **FreeRADIUS has 32 threads rather than 4**, since one that waits is held.
- **No name is refused early.** It was proposed here, and the holder saw that it
  *"will tell the attacker what accounts exist"*. It already did: a made-up name
  was refused in 0.14 ms and a real one in 85. All take the same now.
- **Wrong passwords are counted per person and asking host**, and one deciding
  host alone locks somebody out for 15 minutes after 200 in an hour.
  Certificates still work, and a new password lifts it.

Also here: a device in by certificate and then by password was remembered as in
by certificate, since the inner request does not carry the station's address.
Taking the certificate away would have put it off. The address is an argument
now, from the outer request, and `hull-login` has the case.

## 10.959 An access point on 6 GHz

`band = "6"` compiled and the window offered it, and `ncfg apply` then
refused: hostapd needs an operating class there and this build had no width
to make one from. Widths have been read since 10.597, so it is built.

**Each line is what hostapd 2.10 ran in a vm** (hwsim, Canada):

- `op_class` 131 to 134 is the band and the width, 20 to 160 MHz. Without it
  the channel number is taken for a 5 GHz one.
- 40 MHz with no `he_oper_centr_freq_seg0_idx` runs at 20 and says nothing, so
  the centre is written from 40 up. It is one sum: the blocks run unbroken
  from channel 1. 229 has no 80 MHz block and 233 no 40, and fall back.
- **`channel=0` chooses a 5 GHz channel**, so one without a `channel` is on 5.
- No `ieee80211n` or `ac`, which the band has not. The planner compared the
  first with the radio's answer and restarted the access point on every pass;
  found by the rig's second plan.
- **No open network and no WPA2.** A `psk` is WPA3 there whatever `proto` the
  other bands share with it, by hash-to-element alone (`sae_pwe=1`), and a file
  offering WPA2 beside it is refused by hostapd. Enterprise is
  `WPA-EAP-SHA256` with protected management frames required: a station logged
  in there by 10.954's `login`, at 80 MHz, into her VLAN.

80 MHz by default as on 5 GHz; 160 when asked, with no radar to wait for.
`hundred_sixty_mhz_6` is the radio's own answer, 802.11ac having none here.
The plan says what will stop it: a radio or a hostapd without 802.11ax on the
band, no country, and the US (doc/journal.md 10.585 measured why). A mesh on
6 GHz is refused when it compiles.

**Not built: naming it in the beacons of the host's 2.4 and 5 GHz access
points**, by which phones are said to find most 6 GHz ones. hostapd 2.10 leaves
out a neighbour of the same network (measured, `rnr=1` and `SET_NEIGHBOR`), and
would take the element through `SET vendor_elements`. But a Linux station found
the access point on channel 9 with it and without it alike, so nothing here can
show that it helps; it wants a phone.

`make hull-six`: a station joins at 80, 160 and 40 MHz by SAE and at 20 by
OWE, as Wi-Fi 6, each with nothing to do after.

## 10.958 Somebody whose login went is put off at once

hostapd asks a station again once an hour, so a removed login, or a lost
phone's certificate, left the station on for up to that long. The daemon now
looks every five seconds at who is on its `login` access points and who may
log in (`c/src/main/daemon_logins.c`), and sends hostapd `DEAUTHENTICATE` for
whoever may not. It asks fuzznet only where somebody who logged in is on.

- **By what is listed, not by an event**, so a login removed while the daemon
  was down, or carried here late, is seen like any other. No answer from
  fuzznet puts nobody off.
- **Somebody this host never saw listed is left on for five minutes.** A host
  that decides may have a new login before the access point's host does, and
  that person would be put off for arriving early.
- **Only `login:` principals.** A fuzznet identity admitted by a chain, or an
  outside directory's, has no row here and is not missing one.
- **Which device, by what it gave.** `ncfg login radius certified` leaves the
  certificate's SHA-256 in `handshake/admitted-ADDRESS`, and a login by
  password removes it, so a phone goes alone.
- **A changed password is not seen**: fuzznet says who has a login and nothing
  of their password. It waits for the hour.

Measured in `hull-login`: off in 6 s and, for the phone, 5 s, neither back;
another person's login removed meanwhile left the station on, with no drop.

## 10.957 Logins begun and left there no longer shut an access point

FreeRADIUS keeps a place for each login under way, 64 of them, each for 60 s
after the station's last word. Whoever stood by the access point could begin
64, finish none, and nobody else got in: measured in a vm, at about one new
one a second everybody stayed out for as long as it went on.

A place costs FreeRADIUS 340 kB, so the table cannot just be made large. It is
as many as a sixteenth of the host's memory holds, 64 to 1024
(`ncfg_login_sessions`), and a place is given up after 15 s. With 1 GB that is
some 160 places, so keeping it full takes ten a second rather than one. **This
raises the cost and does not remove the fault**: FreeRADIUS gives up no place
for a newcomer. Somebody that near can also jam the radio; what it must not do
is reach past that one access point, which is fuzznet's part.

`hull-login` begins a hundred at once, and a station logs in beside them; then
four hundred, which fills it, and one logs in 17 s later. With the old numbers
the first of these failed.

## 10.956 A device logs in by a certificate of its own

EAP-TLS, beside 10.954's passwords: `client_ca = "@secret:NAME"` in an access
point's `login` names the CA that signs the devices' certificates, and
without it none is accepted. Nothing to type, and one lost phone is refused
without touching the person's other devices.

**Two questions, each asked of whoever can answer.** FreeRADIUS ends the TLS,
so it checks who signed a certificate and until when. Whose it is, and
whether it still is, fuzznet says (its a88d0441, sec 1737 stage 4), by the
SHA-256 of the certificate's bytes: `ncfg login certificate add NAME FILE
[DEVICE]`, `list`, `remove SHA256`. So the CA's word alone lets nobody in,
and taking one away needs no CRL. netcfgd decodes the PEM and hashes it, and
reads no X.509 (0016).

**Two calls, because FreeRADIUS has no one place for it.** Its `verify`
command gets the certificate, inside the handshake, where a refusal ends it;
but its output is dropped, and the station has not yet proved it holds the
key. The eap-tls `virtual_server` runs after that proof and can answer with a
name and a VLAN; but it is not given the certificate, nor a digest of it. So
`radius certificate FILE` asks and leaves the verdict beside FILE under the
station's address, and `radius certified DIRECTORY` says it once and removes
it. Not a hole between them: hostapd runs one login at a time for an address,
every handshake passes `verify` first, and that begins by removing what was
there.

`client_ca` is a stored secret though nothing in it is secret: a path would be
a file opened as root on a document's word, with the rules that needs, for
nothing gained. The TLS setup is apart from TTLS's, which asks for none.
Changed, added or taken out of the document, it restarts the access point.

**Removing a person's last login removes their password and certificates**,
which fuzznet keeps apart from the login. Left behind they would come back
into force for the next person given the name. fuzznet does it, since
4c783a74: netcfgd did at first, and so took the password of somebody who
still logged in to something other than the network.

**A list in pages is continued after the last row's name.** Found here by a
test that lost one login of sixty: pages were asked for by position, so one
added or removed between two of them shifted the rest, and a row was skipped.
fuzznet 4c783a74 takes `after NAME`, which nothing moves.

**A login is gone when `ok` says so**, since fuzznet c922f6e6 (its sec 1747).
Before it, fuzznet held a setting written more than four times in a row, or
past 64 in a second, and a login's removal with it: whoever was removed was
admitted for seconds more. No older fuzznet is to be pinned, as netcfgd no
longer removes the password itself.

Measured in `hull-login`: a known phone in, as its person, in her VLAN; one
the same CA signed that is nobody's, one recorded but signed by another CA,
and one taken away, all refused. Also a login with no VLAN, which no rig had
tried. The window has the CA's field, and *logins*, *devices...* adds a
person's certificates from a file and takes one away. A file may be PEM or the
bare DER Windows saves, here and in `ncfg login certificate add`. A login may
be added there with no password now, since a certificate is enough.

## 10.955 An access point is stopped when its socket is gone

`systemctl stop netcfgd` takes `/run/netcfgd` away and leaves what netcfgd
started running (`KillMode=process`, 0134), so at the next start hostapd is
on the air with its control socket, pid file and configuration gone. It is
adopted by the path in its command line (0142), which keeps the stations on.

**After that, netcfgd could not touch it, and said it had.** Stopping an
access point asked its socket; with no socket it did nothing and answered
`ok`. The start that followed found the same hostapd and adopted it, `ok`
again. So the `ncfg apply --restart-wedged RADIO` that the plan tells the
operator to run restarted nothing, and an `access_point` block taken out of
the document left the network broadcasting. Measured in `hull-login` by the
pid, which did not change.

Now no socket means looking for the process, by the pid file or else the
command line, in this network namespace, and telling it to stop: hostapd
deauthenticates its stations and leaves on TERM. It is waited for as before,
and one that stays is a failure that names its pid. `service_test` holds it.

What was not changed: an adopted hostapd is still not restarted by itself
when the document and it may differ. Its generated file is gone, so there is
nothing to compare, and restarting a working access point on a guess is what
`currency.c` declines to do. The plan goes on saying it is silent, with the
command -- which works.

A `login`'s FreeRADIUS had the same hole twice over. Its pid file gone, the
next one met it on its port; and its `radiusd.conf` gone, nothing said one
belonged beside that hostapd, so its death went unseen. It is found by its
`-d` directory, and expected because the document says so. `hull-login` now
stops and starts the service three times around these, and runs netcfgd with
the capabilities `packaging/systemd/netcfgd.service` leaves it, which no rig
had: FreeRADIUS starts and serves under them.

## 10.954 A Wi-Fi login decided by fuzznet

Status:  settled 2026-12-08
Decides: wifi-login-checker

10.947's item 3, now that fuzznet has built the subsystem the holder placed
there (fuzznet 9b3d1ecc, its sec 1737) and answered the two questions left to
it (its inbox reply of 2026-12-08):

- **Property 7, where the TLS ends: on the access point's own host.** One
  question and one verdict cross fuzznet, never EAP message by message: ten
  relayed round trips would sit inside hostapd's RADIUS timeout, and a
  partition between access point and decider would fail the login outright.
  The cost is a server certificate on each such host; fuzznet's keys signing
  them is its stage 4.
- **Property 5, the capability:** `fuzznet.auth/network` may answer for this
  audience and `fuzznet.login/network` may log in to it; neither grants
  anything on a host.

**What ends the TLS is FreeRADIUS, not netcfgd and not hostapd.** 0016 keeps
EAP and a TLS stack out of netcfgd for good, so the server has to be a
distribution's. hostapd's own EAP server (the one 10.947's rig runs with
`driver=none`) checks an inner password only against its `eap_user_file` or
an sqlite table of the same rows -- the password itself, which fuzznet never
keeps (it holds an Argon2id verifier). FreeRADIUS's `exec` module hands the
inner name and password to a program and reads the verdict from its exit, so
the check can be fuzznet's. Options rejected: relaying EAP to a decider
(fuzznet's own rejection, above); a TLS stack in netcfgd (0016); hostapd's
EAP server with a file netcfgd writes (needs the cleartext).

**`ncfg login`** is fuzznet's verbs for the one audience, `network`, on the
daemon's node -- whose user is the only one fuzznet answers, so root:

    ncfg login add NAME [vlan=N]     set login network login:NAME vlan=N
    ncfg login password NAME         set login-password login:NAME ...
    ncfg login remove NAME           remove login, then login-password
    ncfg login list                  list login network FROM, every page
    ncfg login check NAME            ask login network password ... (a try)
    ncfg login radius                the same, for FreeRADIUS's exec

`NAME` without a colon is `login:NAME`, with one the principal as fuzznet
spells it. `vlan=N` is the one attribute netcfgd gives a meaning, and
`radius` turns it into RFC 3580's three tunnel attributes, which hostapd's
`dynamic_vlan` reads (10.950). `radius` reads the name and password from
the environment `exec` builds -- never argv, which every user can read --
strips the quotes `shell_escape` adds, and exits 0, 1 or 2: `exec`'s ok,
reject and fail. FreeRADIUS has to run as the node's user to reach it.

**Measured in `hull-login`** (tests/hull/login): a station logging in by
EAP-TTLS/PAP through netcfgd's access point, hostapd asking FreeRADIUS on
loopback with a configuration the rig writes by hand. The wrong password
is refused (two EAP failures) -- the control; the right one completes as
WPA2-EAP-SHA256; `ncfg wifi clients` names `alice`, the inner name, carried
out of the tunnel in the Access-Accept's User-Name; the login's `vlan=10`
puts the station in VLAN 10 and `wlan0.10` in `br-staff`; and once `ncfg
login remove` has run, the same password is refused. `c/tests/login.sh`
holds the verbs and `radius`'s exits without a radio, in `make test`.

**netcfgd runs that FreeRADIUS from the document**, as it runs hostapd:

    access_point "Office" {
    	device = "wlan0"
    	wifi {
    		login {
    			certificate = "@secret:office-cert"
    			vlan "10" { bridge = "br-staff" }
    		}
    	}
    }

`login` is a security kind of its own, beside `radius`, so a document says
which it means and the window can tell them apart; it shares `radius`'s
VLAN blocks and struct (`certificate` is its alone), and is host-private
for the same reason, its certificate being this host's. The certificate is
one stored PEM, the private key and the chain, so it is a secret leaf.

- **Its lifetime is the access point's.** Started just before its hostapd
  (`ncfg_login_start`), stopped just after (`stop_access_point`), so the
  planner has no new object: every restart of the access point restarts
  both. Its files are `<run>/hostapd/<radio>.login/`, 0700, and its pid
  `<radio>.login.pid` beside hostapd's: the leftovers check reads pid files
  one directory down, and reported a healthy FreeRADIUS as a stray.
- **The port is the radio's name**, FNV-1a into 18200 to 19199
  (`ncfg_login_port`), so the document, a running hostapd and the plan agree
  on it with no file between them; two radios meeting on one port are
  refused by the compiler and the renderer, naming both.
- **The shared secret is netcfgd's own**, 32 random bytes kept in
  `<radio>.login-secret` (0600) across restarts, so a running hostapd's file
  can be compared with it; it never enters the secret store.
- **A rotated certificate is a restart.** The observation compares the PEM
  FreeRADIUS was started with to the store's, and the plan names
  `access_point.wifi.login.certificate`. The same arm named every kind's
  secret `access_point.wifi.psk`; a RADIUS one is now
  `access_point.wifi.radius.secret`.
- **FreeRADIUS's exit is the verdict on its start**: it forks once its port
  is bound and its certificate read, so a bad PEM is a failed apply with
  FreeRADIUS's words, not a silent child.
- **A FreeRADIUS that dies under a live hostapd is the access point down.**
  Every station would be refused while hostapd answered, so the observation
  asks for both wherever the document says `login`. The plan then starts the
  access point, and the start brings FreeRADIUS back alone, with the secret
  hostapd already has -- ahead of the adopt step, which would otherwise find
  the live hostapd and call the start done. Where that secret is gone too,
  hostapd is stopped and both begin again (10.955).

`hull-login` now runs from the document alone: `ncfg apply` starts
FreeRADIUS on 18467 and hostapd asking it, every result above holds, a
second plan has nothing to do, a rotated certificate plans the restart, and
a FreeRADIUS killed under it is planned, started again and logged in
through.

**A removed login stops working, and that was not true at first.** hostapd
keeps the key of a station's last login for twelve hours (PMKSA caching) and
lets the station back by it, asking nobody. Measured in `hull-login` with the
supplicant that had been in: login removed, station reconnected, COMPLETED,
no login made. The rig had only ever tried the removed login from a fresh
supplicant, which holds no such key. So a `login` access point says
`disable_pmksa_caching=1`: each join is a login, which costs little with the
server on the same host. A station still connected is asked again at
`eap_reauth_period=3600` and put off there -- hostapd's default, written out
because it is property 4's stated number where nothing else says it: a
changed password, say. A removal no longer waits for it (10.958). A `radius` access point keeps the
cache: how long a login lasts is that server's to say, by its
Session-Timeout.

**The window offers it**: the access point dialog's *each person logs in --
with this estate's logins*, the certificate row taking `@secret:NAME` only
-- a PEM with a private key is stored with `ncfg secret set`, not typed into
a line -- and the VLAN row shared with `radius`. A `login` access point
loads, saves unchanged and compiles back to itself through the daemon.

**Who may manage them is the `root` tier** (0327), not only root. fuzznet
answers its login verbs to the node's own user and to whoever its
`local/permit/login` names, so netcfgd mirrors the tier there at start as it
does its procedures' (10.688), `=rw` rather than `=x`
(`ncfg_main_node_permit_login`). The permit reaches every audience's logins,
which is no more than the tier already is: 0327 calls it root on the
machine. `root = "any"` gives nobody the verbs, since fuzznet opens none of
them to everyone, and a name no grant can carry clears the permit rather
than leaving the last one -- the other permits are left alone in that case,
but they admit to a gate of netcfgd's and this one is the gate. **It needs
fuzznet 0a1ff5eb**, written for this: before it, the same permit also
let its holder `grant login`, a capability under the estate's root, and
reached no `login-password`. Measured with real users in
`c/tests/node_second_user.sh`: the tier's holder adds, sets a password and
checks; another user is refused; neither mints a capability.

**The window manages them**, in *configuration*, *logins*: add, change,
remove. The requests are `client/ncfg_fuzznet.c`'s, shared with `ncfg
login`, so the two cannot come to disagree about a VLAN or an escape. Not
fuzznet's own `logins_view`, which was the first thing looked at: it takes
the attributes as text, where a mistyped `vlan=` is a login on the wrong
network, and it brings fuzznet's whole typed client. Changing a VLAN keeps
whatever another consumer wrote beside it. A window opened on another host
refuses, naming why: the logins are the estate's, so this machine's are the
same ones.

**PEAP**, and MSCHAPv2 inside TTLS, are 10.962.

**What an authority may do alone**, the holder, 2026-12-10: *"for now an
authority is an authority for the tasks it is assigned like wifi-auth"* --
cut off from the others or not, with no limit on how long -- and it may lock
somebody out by itself after many wrong passwords. Policy comes later, *"just
like peer command authentication and permissions"*.

## 10.953 Every hull rig conf boots hull's kernel with its own modules

hull c5362d1 built its vm kernel with `CONFIG_MAC80211_MESH`,
`CONFIG_BRIDGE_VLAN_FILTERING` and an unsigned regulatory database, the three
10.949 found missing. Rerun on that kernel, `hull-mesh` and `hull-width` pass
as they were; `hull-steer` passed its first case and its `weak` case said
*hwsim gave no third radio*.

`steer/weak.conf` still laid the host's `/lib/modules` over the guest's --
the volume 4ec23466 dropped from every rig, but only from files named
`hull.conf`. On hull's 6.12.118 kernel the guest then holds only the host's
6.12.107 modules, and `modprobe mac80211_hwsim` finds nothing. The six
`regdom/wire*.conf` carried the same line, so on hull's kernel they could
not load hwsim either; whether they failed that way between 4ec23466 and
now was not measured. Seven files, the line gone; the
one conf that keeps it is `takeover/openrc.conf`, which boots the host's
kernel on purpose (`profile full`) and so needs the host's modules.

Measured against hull c5362d1's build, `HULL=~/src/hull/build/gv3/hull`:
`hull-mesh`, `hull-steer` (both cases), `hull-width`, `hull-regdom` (ten
machines) and `hull-regdom-heard` (two) give VERDICT ok. `weak` is the
control: it failed with the volume and passes without it.

## 10.952 The window edits a RADIUS access point

The goal gap's M8 half of today's work: the access point dialog named a
RADIUS server as something it had no field for, so a RADIUS access point
could be neither made nor edited from the window -- not even its channel.
Now `security` offers *each person logs in -- a RADIUS server checks
them*, with the server's address, its port (0 is the default, 1812), the
secret in the passphrase's field relabelled *RADIUS secret*, and the VLANs
as `10=br-staff 20=br-guest`. A typed secret is stored as a passphrase is,
under `radius-NAME`, and the block gets the reference. The dialog refuses
what the compiler would -- no address, no secret, a VLAN that is not
`1..4094=BRIDGE` -- where it can be fixed.

The client reads `server`, `port`, `vlans` and the secret's reference out
of the document (`client_test`); `access_point_block` holds the block the
dialog writes; and `access_point_load` takes a RADIUS access point with a
VLAN through the real daemon, loads it into the dialog, saves it unchanged,
and compiles back to the access point it was.

## 10.951 A radio moved to another bridge restarts its access point

The lens 10.947's restart fix left: *a setting hostapd reads once that the
planner does not compare*. hostapd's `bridge=` is one -- it adds the radio
to that bridge at start, and `plan/link.c` leaves an access point's radio
to it on purpose (the kernel will not bridge a station, `hull-wds`). So a
document moving the radio from `br0` to `br1` planned nothing at all,
measured in `plan_access_point_test`: the plan was empty, and the radio
stayed in `br0` with every later plan saying the same.

The restart arm now compares the radio's `master` in the document with the
bridge the observation finds it in (`access_point.bridge`), and restarts on
a different bridge, or on one where the document wants none. A radio in no
bridge is left alone: hostapd failing to bridge it is not something
starting it again would fix, and a restart on every pass would be the
loop. hostapd takes a radio out of a bridge it finds it in (its *Removing
interface %s from bridge %s*, in the installed binary). Measured in a vm,
2026-12-10: moved from `br-a` to `br-b`, the radio was in `br-b` after one
apply, its station came back and `br-b` learned it there, and the plan after
had nothing to do.

## 10.950 A zone from the RADIUS server's answer

10.947's item 2, designed from 10.948's measurement: hostapd reports a
server's VLAN only where it also moves the station onto `RADIO.ID` in a
bridge, so a zone from RADIUS is a segment. The access point maps each VLAN
the server may send to a bridge the document declares:

    device br-staff { bridge { } }
    interface br-staff { config = "192.168.10.1/24"  zone = "staff" }
    access_point "Office" {
        device = "wlan0"
        wifi { radius { server = "192.0.2.5"; secret = "@secret:r"
                        vlan "10" { bridge = "br-staff" } } }
    }

and the zone, addressing and firewall are the bridge's -- no new concept,
which is what keeps the holder's narrow scope narrow: the server chooses
among segments the document defines, and defines none.

- **hostapd** gets `dynamic_vlan=1` (optional: a station the server gives
  no VLAN stays on the radio) and `vlan_file`, one `ID RADIO.ID BRIDGE`
  line each -- the documented bridge column, now measured. The text is
  `ncfg_access_point_vlans_text`, in the model, because the planner
  compares a running access point's file against the same text.
- **Compile**: the label is the VLAN's number, 1 to 4094; each bridge must
  be a `bridge` device of the document (hostapd makes one it does not find,
  and nothing would address it), checked once every block is read; and
  `RADIO.ID` must fit the kernel's 15 bytes. The renderer refuses the same
  of a document read from json, plus order and duplicates.
- **Plan**: hostapd starts after the bridges are made, and a VLANs file
  that differs from the document's restarts it (`access_point.wifi.radius.
  vlan`), read out of the running file as the server is. Both rules fail
  their test without them.
- **`hull-radius`** now has the server put alice in VLAN 10: hostapd
  reports `vlan_id=10`, `wlan0.10` is in `br-staff`, the bridge netcfgd
  made and addressed, and a second plan has nothing to do -- netcfgd leaves
  hostapd's port in a bridge it manages alone. Getting there found 10.949,
  and a fault in the rig: it started the second station before the first
  had exited, so the status it read could be the wrong password's -- which
  is what the "timing" failure in 10.948's second run most likely was.

## 10.949 A bridge on a kernel without bridge VLAN filtering

Found by `hull-radius` making its first bridge: `link.create br-staff`
failed with EOPNOTSUPP, and the plan stopped there. Measured in the guest
(hull's own 6.12.118 kernel since 2026-11-09, 10.936): `ip link add b type
bridge` works, `ip link add b type bridge vlan_filtering 0` is EOPNOTSUPP --
a kernel built without `CONFIG_BRIDGE_VLAN_FILTERING` refuses the attribute
whatever its value. netcfgd sent `IFLA_BR_VLAN_FILTERING` with every
bridge's settings, so **no bridge could be made on such a kernel at all**,
filtering wanted or not. Small router kernels are where that option is most
likely left out.

`hull-wds` had been broken by it since the guest kernel changed -- its last
`ok` verdict is dated 2026-11-10 -- and nothing said so, since the hull
rigs are run by hand. Measured both ways: with the attribute always sent,
`ncfg apply` fails and nothing crosses either half; with the fix, `VERDICT
ok`.

Now the attribute goes out only where filtering is wanted, or where the
bridge filters now and must stop. The executor has no observation, so "now"
is read from `/sys/class/net/BRIDGE/bridge/vlan_filtering`, which exists
only on a kernel with the option: absent is "it does not and cannot", and
a file that cannot be read as 0 is "it does", which sends the attribute as
every earlier build did. `apply_kernel_test` holds the three cases.

**The other wifi rigs, run the same day for the same reason** -- a rig run
by hand can be broken for weeks with nothing saying so. `hull-roam`,
`hull-roam-sae` and `hull-ap-lease` pass. Three fail on hull's kernel, not
on netcfgd, each measured with a probe in the same guest and sent to hull's
inbox:

- `hull-mesh`: the radio's interface modes list no mesh point, and `iw ...
  type mp` is EOPNOTSUPP -- the kernel has no `CONFIG_MAC80211_MESH`.
- `hull-steer` and `hull-width`: their 5 GHz access point never starts. The
  kernel says *loaded regulatory.db is malformed or signature is
  missing/invalid* at boot, so it keeps country 00, where every 5 GHz
  channel is no-IR, and hostapd's `AP-DISABLED` follows. Its compiled-in
  certificates do not include the key Debian's `regulatory.db` is signed
  with.

hull c5362d1 gave its kernel both, and all three pass now (10.953) --
`hull-steer` only once its second conf stopped laying the host's modules
over the guest's.

## 10.948 A station says who logged in

The first of 10.947's *not built yet*. hostapd prints, in each station's
802.1X block, `dot1xAuthSessionUserName=` -- measured in the installed
`/usr/sbin/hostapd`, as is its log line *old identity '%s' updated with
User-Name from Access-Accept '%s'*. So the name is the identity the station
gave until the RADIUS server's Access-Accept names somebody, and then the
server's: an anonymous outer identity (`anonymous@example.org` under PEAP
or TTLS) is replaced by the user the server accepted, where the server
sends `User-Name`. Where it does not, the outer identity is all anyone has,
and it is what is shown.

- **Read** into `ncfg_hostapd_station_t.user` only when printable ASCII and
  whole: it goes into a table and a json reply, and half a name is somebody
  else's.
- **Reported only for an authorized station.** Until the server accepts
  it, the name is what the station claims: `hull-radius`'s second run
  showed `alice@example.org` beside a station that was still part way
  through EAP, and a station with the wrong password claims the right
  user's name. So the daemon leaves `user` out until hostapd says
  `[AUTHORIZED]`; the fake gives its unauthorized station a name, and
  `daemon_wifi_test` fails without the rule.
- **Carried** as `user` in the `ap_stations` reply, absent where nobody
  logged in -- a field added, so a minor change to the socket schema;
  `socket.json` re-blessed, and the one line that moved differs only by it.
- **Shown** by `ncfg wifi clients` as a USER column only where somebody
  logged in, as the lease columns appear only where netcfgd leased; by the
  TUI in place of the station's name; by `ncfg wifi clients --json`; and
  by the window's stations tab as a `user` column.
- The fake hostapd gives `aa:bb:cc:dd:ee:ff` an 802.1X block in hostapd's
  own field order, so the daemon, the witness and the client are held to
  one reply.

**Measured: `make hull-radius`.** One vm, two hwsim radios, and a second
hostapd with no radio (`driver=none`) as the RADIUS server -- hostapd's own
built-in server, one user, EAP-pwd, which needs no certificate, so the
regdom rig's image serves unchanged. netcfgd renders and starts the access
point from `radius { server = "127.0.0.1"; port = 18120; secret = ... }`,
and real hostapd takes the file. The control: a station with the wrong
password gets EAP failures and never completes, and is not named. The
reading: with the right one it completes as `WPA2-EAP-SHA256` -- the
WPA3-Enterprise key management, which management frame protection made
available -- and `ncfg wifi clients` shows it as `alice@example.org`. A
second plan has nothing to do. The first verdict was `bad` on the rig's own
spelling check (wpa_supplicant says `WPA2-EAP-SHA256`, not `802.1X`); the
second was `bad` on time, the right station still in EAP after 15 s at a
host load of 30, so each station now has 30 s; the third was `ok`.

**The zone from the server's answer (10.947 item 2), measured before
designing** -- and built in 10.950. The same two radios, hand-written hostapd files, and a server
whose user carries `radius_accept_attr` for Tunnel-Type VLAN,
Tunnel-Medium-Type 802 and Tunnel-Private-Group-ID `10`:

- `dynamic_vlan=0`: the station is admitted and the VLAN ignored; its STA
  reply has no `vlan_id`.
- `dynamic_vlan=1`: the reply carries `vlan_id=10`, and hostapd creates an
  AP_VLAN interface `wlan0.10` and a bridge `brvlan10` and **moves the
  station onto them** -- its traffic no longer arrives on `wlan0`.

So the cheap reading -- take the VLAN as a label and put the station's
address in a zone's set, as 10.935's per-password zones do -- is not on
offer: hostapd reports the VLAN only where it also moves the station, and
the filtering that zones do on `wlan0` would then never see it. A zone
from RADIUS is therefore a segment, and netcfgd already has the pieces:
hostapd's example configuration says each `vlan_file` line is `VLAN-ID
IFNAME`, optionally followed by a bridge to put the interface in. So the
access point's `radius` block would map a VLAN to a bridge netcfgd already
manages -- `br-staff`, with its own `interface` block, addressing and zone
-- and hostapd adds `wlan0.10` to it, as it adds a radio and a four-address
station's interface to theirs today (10.587 item 4). The zone is then the
bridge's, with no new concept. That is the next piece; the bridge column
is documented and not yet measured, and the planner has to leave a port
hostapd added alone, as it does a WDS station's.

## 10.947 An access point asks a RADIUS server

Status:  settled 2026-12-08
Decides: access-point-authenticator

**The holder's answer to 10.937, 2026-12-08**: RADIUS first, and narrow --
whatever vouches for a login vouches for network access (which zone, which
VLAN) and nothing more; it grants no control of any machine. RESTCONF waits
for a site. And, in their words: *netcfgd is a distributed system, so even
auth needs to be distributed (or distributable, all controlled by the conf
of each node) (unless it is passed on from a RADIUS/LDAP/kerberos
solution). Maybe this auth source should be part of a user/auth subsystem
that should be part of core fuzznet?* -- with the request to collect the
exact properties netcfgd needs from one, below, so that it can converge
with the other projects' needs.

**The first piece is the RADIUS client**, which every shape of the design
needs, whether the access point asks a site's server or a netcfgd beside it:

    access_point "Office" {
        device = "wlan0"
        wifi {
            radius {
                server = "192.0.2.5"              # an address; hostapd takes no name
                secret = "@secret:office-radius"  # the store, as a psk is
                port   = 1812                     # the default
            }
        }
    }

- **Model.** A fifth security kind, `radius`, an access point's only:
  `server` in the kernel's spelling (so a running one compares equal),
  `port` absent for 1812, `secret` a reference. A station's 802.1X stays
  `eap`, the other end of the exchange, and a `radius` block on a `network`
  is refused by name; so are a hostname, a prefix, a missing or literal
  secret, port 0, a second block, a `psk` beside it, and fast roaming
  (FT-EAP needs key holders shared between access points, not built). The
  supplicant refuses a station handed `radius` some other way rather than
  let its `default` arm make it OWE.
- **hostapd** is the authenticator only: `ieee8021x=1`, `wpa=2`,
  `wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256` with `ieee80211w=1`, so WPA2 and
  WPA3 stations both join, and `auth_server_addr`, `_port` and
  `_shared_secret`, the last marked sensitive so the printed file hides it.
  `eap_server` stays off: the users and the certificate are the server's.
- **The secret is read once at start, like a passphrase**: resolved before
  anything runs, and `currency.c` compares the running file's
  `auth_server_shared_secret` with the store, so a rotated secret restarts
  the access point. Its buffer grew from 64 to 256 bytes on the way, since
  neither a RADIUS secret nor an `sae_password` has the 63-byte limit, and
  one that did not fit was never compared.
- **A moved server is a restart.** hostapd reads `auth_server_addr` and
  `_port` once, and the planner restarts an access point only for what it
  compares field by field -- which at first left out the server, so editing
  it would have left hostapd asking the old one with nothing to say so. The
  observation now reads both out of the running file and the planner
  compares `ADDRESS port PORT`, the default port spelled on both sides;
  `plan_access_point_test` fails without the arm, and `hull-radius` edits
  the port and reads the restart in the plan. `auth_server_addr` joined the
  hostapd keywords probed, so a hostapd built without RADIUS is warned
  about rather than refusing the file at start.
- **Scope: host-private** (`scope.c`, `wifi.radius`). The network is the
  estate's; where each machine offering it asks is that machine's own, which
  is the holder's *controlled by the conf of each node*. A node sent the
  network with no `radius` of its own names no security and is refused,
  rather than offering it open.
- **The window** names `a RADIUS server` as something its dialog cannot
  carry, so Save refuses instead of writing the block back without it.

- **The renderer refuses by name** what the compiler would: a document read
  back from json takes any string as `server` and any port, and
  `lower_test`'s numeric sweep found `server = "a/b=c"` rendered into a
  profile its own compiler then refused. A server not in the kernel's
  spelling, port 0, and `radius` anywhere but an access point are refused
  before anything is written.

Verified: `lower_test`, `hostapd_test`, `render_test` (text and json round
trips), `document_test` against a witness that now carries a RADIUS access
point, `client_test`; the full `make c-test` passed but for the sweep's
finding, which the refusal above fixed and `lower_test` then passed.

### Not built yet, in order

1. **The station's identity**, reported per station as `keyid` is (10.935),
   so `ncfg wifi clients` says who logged in, not only which device --
   built in 10.948.
2. **The zone from the server's answer**: hostapd's `dynamic_vlan` takes a
   VLAN from the Access-Accept, which netcfgd would map to a zone -- the
   narrow authority the holder set, exercised. Built in 10.950.
3. **A RADIUS server on the access point's own host, asking fuzznet**, so
   that RADIUS's MD5 never crosses a network (Blast-RADIUS, 2024) and no
   access point holds a user list. Built in 10.954 -- FreeRADIUS ends the
   TLS there, `ncfg login radius` asks the node, and netcfgd runs that
   FreeRADIUS from the access point's `login` block.

### What netcfgd needs from an authentication subsystem

Stated as properties rather than as a design, so that fuzznet -- or
whichever project hosts it -- can set them beside the needs of the others.
**The holder settled where it lives, 2026-12-08: authentication belongs in
fuzznet.** So item 3 above is built against fuzznet's subsystem once
fuzznet has designed it, and not as a decider of netcfgd's own; which of
property 7's two shapes it takes is fuzznet's to choose and say.

1. **Principals, not only keys.** A subject is a person, who has many
   devices (fuzznet's sec 1550), or an outside account named by where it
   lives: a Kerberos principal, an LDAP entry, a RADIUS user. The name is
   namespaced by its source, so `alice` from two realms are two people.
2. **A verdict with opaque attributes.** The answer is admit or refuse, the
   principal's stable name for reporting, and attributes the consumer gives
   meaning to -- for netcfgd a zone or a VLAN and a session limit -- as
   fuzznet already carries capabilities without knowing what they permit.
3. **Distributable by each node's own configuration.** Any node may decide
   from what it holds, forward to a named node of its estate, or pass the
   question to an outside system (RADIUS, LDAP, Kerberos); each node's
   document says which, and nothing requires a central node.
4. **Deciding through a partition.** A node that decides locally keeps
   deciding when the estate cannot be reached: grants held locally,
   revocation carried on contact, as fuzznet's grants already behave. How
   late a revocation may arrive is a stated number, not an accident.
5. **Narrow authority, enforced by the chain.** The power to admit to a
   network is a capability of its own, which grants no `admin`, `wifi` or
   `observe` on any machine (the holder's narrow scope). A node that may
   vouch for logins cannot use that to command hosts.
6. **The credentials foreign devices can present.** Phones and laptops
   speak EAP-TLS, PEAP and TTLS only. A fuzznet identity needs a
   certificate bound to its key to be presented over EAP-TLS; a password
   needs a backend that can check it in the inner method used (MSCHAPv2
   needs an NT hash or a directory that holds one, PAP needs the password
   itself to reach the checker). Which backend serves which method is part
   of the contract.
7. **Where the TLS ends, and what that costs.** EAP-TLS and PEAP are about
   ten round trips. Relayed message by message to a central node, each
   costs a fuzznet hop, inside hostapd's RADIUS timeout; ended on the access
   point's own node, only the verdict travels, but every such node needs a
   server certificate -- a PKI, which fuzznet's keys could root. The
   subsystem has to support one of the two, and say which.
8. **Nothing weak on the wire.** Between nodes only fuzznet's encrypted,
   authenticated channel; RADIUS only on loopback, or to an outside server
   a node's document names explicitly.
9. **An account of every decision**: which node decided, from which source,
   for which station and principal -- what netcfgd reports per station and
   what an operator reads when a login fails.
10. **Consumer-neutral.** The same principal and verdict serve a person
    logging in to fuzzypickles or an operator of raidcfgd; netcfgd's zone is
    one attribute among others, given meaning by netcfgd alone (fuzznet's
    sec 9: the library decides authentication, the consumer meaning).

## 10.946 A fuzznet answer that fails says how

`ncfg_fuzznet_ask` reported four different failures as one sentence, *gave
no answer that fits*: no line within the wait, the daemon hanging up, a
line past the 4 KiB buffer, and one longer than the caller keeps. 10.937's
open failure was read as a deadline because nothing could say otherwise.
Each now has its own: *no answer within N ms*, *closed the connection
without answering*, *answered with a line longer than N bytes*, and a
failed `poll` with its errno. Messages only; nothing retries differently.

Writing the checks found the test's *never answers* server hanging up after
one `recv`: that case had tested a close, not a silence, and passed on its
timing alone. It now waits for the client to leave.

## 10.945 cppcheck's first pass, and the scratch directories the C tests left

The first `cppcheck` run on this tree (`--enable=warning,portability`
over `c/src` and the client, 2026-12-08): 660 lines, 198 of them its own
branch-limit notice. Of the eleven findings, one was a defect:

- **`ncfg_host_write_atomically` searched its path before refusing a NULL
  one**, so the guard meant to answer *a file was asked for with no name*
  could only ever be reached after a crash. `state_test` now asks, and
  segfaulted on the old code.
- The rest are not: four uninitialised reads that are each written before
  the only read (`rescue_main.c` `taken`, `reconcile_pass.c` `now`,
  `reported.c` `canonical`, `nft.c` `network`); a pointer formed one past
  an inner array before the bound is tested (`daemon_service.c`); a read
  of a NUL-terminated name before its length bound (`multicall.c`); two it
  could not parse. Recorded so the next pass does not triage them again.

**The C tests had left about 970 directories in `/tmp`**, found by
counting while cleaning up after the crash above: `netcfgd-c-seen`,
`-liveness` and `-confirm`, one or two per run. `testdir.h` kept one
global path, and `liveness_test` and `confirm_test` each call
`testdir_make` a second time for one case -- so the final
`testdir_remove` refused the first directory as not the one this test
made, and nothing failed. `seen_test` never removed its own. Now a second
call makes a subdirectory of the first, `testdir_make` registers an exit
handler that removes the directory if the test did not, and **a directory
still there at exit fails the binary** -- only in the process that made
it, so a forked case leaving through `exit` cannot remove it under its
parent.

## 10.944 A bridged radio with no `interface` block is raised, and told only what is true

The next instance of 10.943's shape: an access point on `wlan0` with no
`interface` block, and a station radio the same, were told *nothing brings
the radio up* -- false where the radio is a bridge's port, which is how
every router here holds its radios, since `ncfg_plan_device_up` raises a
port. What is true is the other half: hostapd and the supplicant start from
an `interface` block alone. Both sentences now say the radio is raised as
the bridge's port and the daemon is not started; an unbridged radio keeps
the old one. `plan_access_point_test` holds the bridged case to it.

## 10.943 A link with only a `device` block is not "unmanaged", nor "planned nothing"

Found by looking at 10.942's picture: the LAN bridge's two ports read
`configured: no`, under the same plan that had just enslaved and raised
them. Following that found two sentences that were false the same way --
a link with no `interface` block treated as one netcfgd leaves alone:

- **The planner's warning contradicted the plan.** `device br1 { bridge {
  ... } }` with no `interface` block plans `link.create br1` and its ports'
  `link.up`, and the warning under it said *nothing is planned for it* and
  offered `config = "dhcp"` -- a DHCP client for a bridge meant to carry no
  address. What is true is that it is created and never raised; the
  sentence says that now and names `config = "null"`, which raises it with
  no address (checked in a namespace: `link.up br1` appears). A physical
  card's bare block keeps 0186's sentence. Whether netcfgd should raise
  such a bridge by itself is 0186's rule -- links are raised where an
  `interface` block asks -- and is left as it is.
- **`ncfg explain interface eth1`**, and the window's "why" button, said
  *not mentioned in the configuration; netcfgd does not manage it* of a
  bridge's port. It now says what the planner does with the block: a port
  of br1, joined and raised; created and left down; `managed = false`; or a
  card's bare block, which plans nothing. Unnamed links keep the old line.

**The window says `port of br0`, by a field of its own.** Making ports and
created devices `configured` was written and tested first, then reverted
before commit: three consumers read that flag with `subject =
"interface"` as *has an `interface` block* -- the NM shim makes a
connection profile from it (`settings.c`), the hooks dialog lists such
links as having a block, and the links view's read-only check asks it. A
port would have become an NM profile. So `configured` keeps its meaning,
and an inventory row carries `master`, optional and omitted when empty:
the bridge or bond the document makes the link a port of, where netcfgd
may touch it. The links table's cell reads `yes`, `no` or `port of br0`
(`ncfg_configured_word`). A device-only bridge not yet created still has
no row; that wants a subject of its own, and nothing has asked for it.

## 10.942 The README shows the plan and the window: `make screenshots`

From claude-guidelines' *Show it* rule (inbox 20261126T2151Z, 2026-11-26).
Two pictures under `doc/screenshot/`, made by `tool/screenshot.py` from the
current build: `ncfg plan` under a pty as SVG text, and the Qt window as PNG
after `ncfg apply` has carried that plan out.

**A machine of its own, so nothing of this one is in either.** The script
runs itself again under `unshare -rnmu` -- no root -- and builds a demo
router there: hostname `router`, three dummy links with fixed MACs, a
documentation-range configuration, a tmpfs over `/run` so the window names
`/run/netcfgd/netcfgd.sock` as a real machine would, and `HOME`, the
desktop theme (`NETCFGD_GUI_THEME=light`) and the supplicant directory all
the run's own. **sysfs is mounted again inside**: `/sys/class/net`
describes the network namespace that mounted it, so without that the
daemon would have read this machine's links.

The window grabs itself: `NETCFGD_GUI_SCREENSHOT=FILE` in `gui/src/main.cpp`
sizes it to 1000x620, grabs it 1.5 s after it is shown and exits. An
environment variable rather than an option, so `--help` does not offer it.

**The fallback tunnels are in the picture on purpose.** `gre0`, `gretap0`,
`erspan0` and `sit0` exist in every new namespace once their module is
loaded here, and nothing marks them (the fault list's *fallback tunnel
devices* entry), so hiding them would take a rule this tree has declined.
They show what an ordinary Linux machine's links table looks like.

## 10.941 A second `make deb` compiles nothing, and the package carries Debian's flags

From claude-guidelines' debian-packaging rule (inbox 20261125T1430Z,
2026-11-26). Measured at HEAD first, in a scratch clone: `make`, `make deb`,
`make deb`, `make` compiled 239, 0, 239 objects -- the `.build-flags`
records in `c/` and `client/` already rebuilt on a change of flags and kept
two package builds in a row at nothing. What the rule found here was the
flags themselves:

- **No `_FORTIFY_SOURCE` anywhere.** No compile line in `c/`, `client/` or
  the shim read `$(CPPFLAGS)`, where dpkg puts it: netcfgd and netcfgd-nm
  shipped with 0 `_chk` imports. Every compile line reads it now, and the
  records include it and `LDFLAGS`.
- **The daemon went out at `-O2`.** `CFLAGS ?= -Os` gives way to dpkg's
  `CFLAGS` whole, as abuild's did for `-std` (the comment above it). `-Os`
  comes back by `DEB_CFLAGS_MAINT_APPEND` in `debian/rules`, the last `-O`
  winning: netcfgd 3,199,616 -> 2,978,496 bytes.
- **fuzznet had none of Debian's hardening**: `FUZZNET_CFLAGS` is built
  from nothing. It now adds the environment's `CFLAGS`, `-O` filtered out,
  captured as `ENV_CFLAGS` before this Makefile's `+=` changes them.
- **The shim's recursion into `client/` would have added its flags twice.**
  A variable from the environment is exported to sub-makes with its
  modified value, so `client/` built from the shim saw the shim's `-I` and
  warnings on top of dpkg's, and from the GUI saw dpkg's alone -- two
  records, a rebuild per caller. The shim passes `ENV_CFLAGS`/`ENV_LDFLAGS`
  as they arrived. And its program depended on a phony `client`, so every
  `make` relinked netcfgd-nm; it depends on the archive now, recursed with
  FORCE, and a second `make` writes no file.
- **The window had none of them**, qmake reading no flags: `gui/Makefile`
  hands them to qmake as `QMAKE_*FLAGS+=` with `-O` filtered, in a record
  that cleans the objects on a change.

`make deb` passes `-nc` after removing `debian/debhelper-build-stamp` and
`debian/.debhelper`. The GUI and TDE builds have trees of their own,
`gui/build-deb` and `adapter/netcfgd-tde/build-deb` (`DEB_BUILD_DIR`),
removed by `make clean` and by a bare `dpkg-buildpackage`'s clean;
qtty is pinned to `BUILD_DIR=build` so the package build's does not move
the library `gui.pro` links.

**The C directories stay shared with the plain build, and a switch
rebuilds them.** Moving them would mean rewriting the in-place pattern
rules of three Makefiles (234 sources in `c/` alone) and 53 gate
references to `c/netcfgd`; keeping them costs a rebuild of 574 objects,
fuzznet's included, each time `make` and `make deb` alternate -- about 40
seconds at `-j8` here. That is ossacli's shape, which the skill allows
where outputs do not move cheaply; whether this tree should pay for the
move instead is the holder's call. Measured after, in a scratch clone:
`make`, `make`, `make deb`, `make deb`, `make` = 574, 0, 574, 0, 574;
the GUI profile's own tree 103 then 0, and the plain GUI 0 after it; the
install step compiles nothing; a bare `dpkg-buildpackage` removed only
`gui/build-deb` and left the plain GUI's 103 objects. `_chk` imports
netcfgd 17, netcfgd-nm 9, netcfgd-gui 9, all with the stack protector and
relro, one debug file each named by its build-id. lintian's tags are the
ones the packages built before this already carried. The TDE profile was
checked by reading: TDE's CMake modules are not installed here.

## 10.940 An apply no longer empties a slot whose members it could not read

Found by the lens 10.934 left: a failed read taken as "nothing there". When
an apply replaces the table it carries each slot's members into the new one,
read from the kernel -- and `gather_from_kernel` dropped the read's result,
so a dump that failed started that slot empty. For a `drop` slot -- a
quarantine list -- that lets every member back in on an ordinary apply: a
firewall failing open. A failing dump is not hypothetical here: the zone
sync's neighbour dump timed out at a load of 16 the same night.

Now a slot whose dump fails is carried from its record -- the file a boot
starts from (0340), members written through netcfgd -- after taking back
whatever the failed dump half-appended, with a warning naming the slot.
**What the record cannot hold is still lost**: a member written with `nft`
directly, behind netcfgd's back, has no record; that is the record's
definition, not this fix's gap.

Proved by sabotage, the dump forced to fail for one run, never committed: a
`drop` slot holding 192.0.2.7 in the kernel and its record, a rule changed,
the apply run -- the old code left the slot empty (`kept: 0`), the fix kept
the member (`kept: 1`), the rule change landing either way.
`tests/live/firewall.sh` passes unsabotaged.

## 10.939 Microcontroller nodes reading a subset of the document -- open, the holder's

hal9001, the MCU hardware abstraction layer, plans a network stack configured
by netcfgd's desired-state document restricted to what a microcontroller can
serve: devices (name, mac, mtu, match by mac; physical and VLAN), interface
addressing (static, DHCPv4, DHCPv6 other-config, SLAAC, link-local), default
and static routes, DNS servers and search, later wifi networks (ssid, hidden,
open, PSK) -- no bridges, bonds, hooks, drift policy or router side
(hal9001's project.md, "A network stack, toward netcfgd's model", its
e13fd1b; inbox 20261124T2217Z, information and not a request).

**What it touches here, measured:** readers of the document refuse a member
they do not know, by name (`c/src/model/field.c`), so a node could not take
a whole document; one would have to be produced for its subset -- the
compiler with a target profile that refuses what the node cannot serve, or
another way. **And this C implementation has no CBOR encoding**: the document
is JSON (the CBOR the message names belonged to the retired Rust), which
hal9001 is told.

**Whose it is.** No concept arrives from outside -- the subset is netcfgd's
own model -- so constraint 6 and 0271 do not forbid it; but whether netcfgd
counts microcontroller nodes among its consumers is a new user group beside
the three section 0 names, so **the holder's**. Best guess: yes, as a compile
target (`ncfg show --target mcu`, refusing what is out of the subset, so the
node never sees a field it cannot serve), with JSON as the encoding until a
node's size says otherwise.

## 10.938 On the desktop's menu as se.vibes.netcfgd

Three messages from the claude-guidelines session (inbox 20261124T2059Z,
2111Z and 2112Z), from the holder's request that every program a person
starts from a desktop be on its menu alike, and the id question it settled
the same day: reverse-DNS, `se.vibes.<name>` (desktop-entry skill).

**Renamed, once.** The GUI's entry was `netcfgd-gui.desktop` and its icon
`netcfgd`; both are now `se.vibes.netcfgd` -- the project's name, since the
menu already called the program netcfgd and the GUI and the TDE front end
share the icon. `make install` takes the old entry and icon files out as it
puts the new ones in, and `uninstall` removes both names, so the menu never
lists netcfgd twice. **A launcher pinned to a panel under the old name has
to be pinned again**, once. The binary keeps its name and
`StartupWMClass=netcfgd-gui`, which is what Qt puts in WM_CLASS; the GUI
calls `setDesktopFileName("se.vibes.netcfgd")`, which it never did, so a
Wayland compositor and a taskbar can match its window to the entry. The TDE
front end's three entries name the same icon id.

**Kept: the tray's autostart file, `netcfgd-gui-tray.desktop`.** A desktop
records "turned off" in the user's own copy under that name; a new name
would have switched the tray on again for whoever had turned it off.

**Added: a menu entry for the terminal frontend**, `se.vibes.netcfgd-tui`,
`Terminal=true` and `ConsoleOnly`: `netcfgd-tui` is used as a session, which
the rule gives an entry. The sources moved from `gui/packaging/` to
`packaging/`, the checklist's place; the TDE adapter's stay under
`adapter/`, which its own build installs.

**The gates moved with it.** `tool/icon_gate.py` checks every `Icon=`
against `ICON_ID` and the rendered sources against `NAME`, which keep their
file names; `tool/uninstall_gate.py` gained `RETIRED`, paths an earlier
version installed that `uninstall` may still remove, each with its date and
reason -- the gate otherwise refuses removing what no install writes, which
is right for a stranger's file and wrong for the name this tree used
yesterday. All three entries pass `desktop-file-validate`, and `make
install-gui` into a scratch DESTDIR places exactly the two menu entries,
the autostart file under its old name, eight `se.vibes.netcfgd.png` from
16 to 256, and the binary under both its names.

**Not done, and why:** the tray's icon on TDE (2111Z). Qt's icon theme there
is hicolor, so `QIcon::fromTheme` resolves none of the `network-*` names and
`gui/src/tray.cpp` always falls back to its painted icon. The fix is the
icon-theme piece qtkit is to hold; taken when it lands, as the message asks.

## 10.937 The window edits an access point's keys

10.935 left the access point dialog without a field for keys and named them
`unmodelled`, so an access point with keys could not be saved from the
window at all. The dialog now has a keys table -- name, the passphrase's
`@secret:` reference, zone -- with add and remove beside it, as the
neighbour table has, and writes each as `key "NAME" { passphrase = "...";
zone = "..." }`. The client reads `keys` from the document, the passphrase
as the reference written (provider and all), so `unmodelled` no longer
names them. The passphrase itself never reaches the window, as the
network's own does not.

`access_point_load`: a WPA2 access point with a key and its zone read by the
window as `kids|@secret:kids-wifi|kids`, saved unchanged through the dialog,
and compiled back to the access point it was, its key whole.

**Open: `dns_record_load` failed once under load.** In this change's full
check, at a load average of 14 to 16 from other work on the machine, all
four of its saves failed with "fuzznet at .../fuzznet.sock gave no answer
that fits"; run alone three times straight after, at 9 to 11, it passed each
time. Nothing here touches DNS records, and the reading is a reply deadline
missed under load -- **a candidate, not a conclusion**: the experiment that
would settle it is the test under a load of 16 made on purpose (`stress -c`
beside it), run until it fails or twenty times clean.

**Run on 2026-12-08, twenty times clean** at a load of 15.5 to 15.8 (the
machine's own, no `stress` needed), and two whole `make -C gui test` runs
the same night passed it. That weakens the deadline reading without
closing anything -- the full check had other daemons starting beside it,
which twenty solo runs do not. What it did show is that the sentence could
not tell a deadline from a hang-up from a line too long: 10.946 makes it
say which, so the next failure answers this instead of reopening it.

**What is left of 0284's yardstick.** Identity by authentication proper --
an access point that is an 802.1X authenticator, a device known by the user
it logged in as. **Settled by the holder on 2026-12-08: RADIUS first**, and
built from 10.947 on.

**M9, RESTCONF, waits for a site to want it** (the holder, 2026-12-08). It
is the one roadmap milestone with no code, and it stays that way until one
asks.

## 10.936 The hull vm tiers boot hull's kernel, so they take its modules

Every vm tier here mounted the host's `/lib/modules` at `/usr/lib/modules`.
Since 2026-11-09 a hull vm boots hull's own kernel (6.12.118 when this was
found) wherever hull's `make kernel` has built it, and hull shares that
kernel's modules read-only for its agent; the volume laid the host's trees
(6.1.x, 6.12.107, 6.12.111) over them, so modprobe found no veth and no
mac80211_hwsim and every tier needing a module failed at its first step --
`ip link add ... type veth` answering "Unknown device type", at 43d18968 as
much as with any change. Measured by hull's session on netcfgd/hwsim and sent
back to this inbox (20261124T1930Z): with the volume, no 6.12.118 modules;
without it, `ip link add a type veth peer name b` works. hull will say so at
plan in a later change.

So the volume is gone from all 19 vm confs (22 machines). A test that wants
the host's kernel asks for `(tuning (vm (profile full)))`, which boots it and
shares its modules the same way. After the change `hull-dhcp-server` and
`hull-hwsim` pass.

## 10.935 A zone by which password a station used

The rest of 0284's "a device identified by authentication". The access point
has no 802.1X authenticator -- it offers PSK and SAE (render.c's key
management arms) -- but per-station passwords need none: hostapd's
`wpa_psk_file` takes `keyid=NAME` per passphrase, and its STA reply says
which one a station used.

    access_point "home" {
        device = "wlan0"
        wifi { psk = "@secret:home"; proto = "wpa2" }
        key "kids" { passphrase = "@secret:kids-wifi"; zone = "kids" }
    }

**Model and compile.** `key "NAME" { passphrase; zone }` in an access point,
sorted by name; the name a slot's alphabet, since it goes into hostapd's file
and back out of its replies; the passphrase a reference, as `psk` is (a
secret leaf for the walk); estate-scoped, as `roaming_key` is, so every
access point of the network offers the same keys. **WPA2 only**: a key on a
network offering WPA3 is refused, because a station offered SAE beside the
keys tries SAE first with the network's one password and fails with its own.
A key naming an undeclared zone is refused; a zone a key names gets its own
slot as 10.934's zone of clients does. The renderer refuses what the compiler
would -- a key name hostapd cannot carry, keys off WPA2, a nameless secret, a
zone nobody declares -- each of which the mutation suite found as "renders
and will not recompile" before the refusal was there.

**hostapd.** The configuration names `CTRL_DIR/DEV.psk` as `wpa_psk_file`;
`ncfg_hostapd_write_keys` writes it first, `keyid=NAME 00:00:00:00:00:00
PASSPHRASE` a line, 0600, wiped from memory, a passphrase outside 8 to 63
characters or holding a line break refused without being quoted. hostapd
reads it once, at its start, so currency compares the file with what the
store says now and a changed, added or removed key is a restart, as a changed
passphrase is. The apply's precheck resolves each key before anything runs.

**Into the zone.** The station walk keeps `keyid=` (only a name netcfgd
could have written), observation keeps `ADDRESS KEYID` per keyed station,
and each pass's zone sync (10.934) takes as the zone's clients the MACs it
names plus every station that joined one of this host's access points with
a key naming it -- from there to addresses through the leases and the
neighbour table, as before. The window has no field for keys yet; an access
point with keys is named `unmodelled`, so the dialog will not write it back
without them.

Measured: `keyid=%s` is a string in /usr/sbin/hostapd 2.10, and in the hull
vm (`hull-ap-lease`) hostapd's `all_sta` carried `keyid=kids` for the
station that used it. `hostapd_test`: the file's lines and mode, the
configuration naming it, a short secret and a missing one refused naming the
key and not the secret; the `keyid` parse, a name netcfgd could not have
written dropped. `lower_test`: keys sorted with their zones, the zone's slot,
rendered back as references, WPA3 / undeclared zone / two of one name / an
inline passphrase refused. `hull-ap-lease`: a station rejoining with the
kids' key associates, takes a lease, and its address is in the kids zone's
slot at the first look; the other station, on the network's own passphrase,
is not (its re-association after the restart is not itself asserted).

Found on the way: the tier's first daemon is stopped before its isolation
step on purpose, so a step needing a pass starts its own -- three runs went
to a sync that had no daemon to run in.

## 10.934 A zone's clients by MAC, found through leases and the neighbour table

0284's yardstick names "policy whose subject is a client -- a device
identified by MAC, by lease". `zone "kids" { clients = ["02:aa:bb:cc:dd:01"] }`
is that: the zone holds its clients in a slot named after it, opened as
10.933 opens one, and the daemon keeps the slot to exactly the addresses
those MACs hold -- what they lease from this host's DHCP servers, and what
the kernel's neighbour table answers for them, both families. Layer 4 as
0284 drew it --
a subsystem writing membership in real time into a set the rules name,
the rules untouched.

**The neighbour table as well as the leases.** A lease file names only
DHCPv4 leases, so a client with a static address, and every IPv6 address a
client takes by SLAAC, would never be in its zone. The kernel's neighbour
table maps both: an `RTM_GETNEIGH` dump, entries reachable, stale, being
probed or permanent, link-local IPv6 left out since nothing forwards it.

**Each pass, not each lease.** The pass dumps the slot, puts in a client's
address it lacks, and takes out anything else -- a lease ended, an entry
aged out, or an address now held by a MAC that is not a client.
**Never removing on a pass that could not read**: the first version took a
neighbour dump that failed as "no clients" and emptied the slot, which
uncapped a capped client -- a firewall failing open. A lease file that is
there and unreadable, or a dump that fails, now marks the pass partial, and
a partial pass only adds. (The dump failed because the request went out
without `NLM_F_REQUEST`, which the kernel ignores; `ncfg_dump_flags()` is
what the tree's other dumps use.) Ticks are 5 s
(`NCFG_MAIN_TICK_MS`), so a new lease is in the zone within a tick.
Considered and not taken: dnsmasq's `dhcp-script` calling the daemon per
lease, which is immediate but a second path into the kernel for the same
state, run as dnsmasq's user and lost when the script fails; and element
timeouts set to the lease's remaining life, which leave a gap at every
renewal, since adding an element that exists does not refresh it.
Membership stays nobody's desired state (0340), so the planner never sees
it and `ncfg plan` stays converged. **The zone's slot is the zone's**: a
member written into it by hand is taken out at the next pass, which the
example says.

Clients are kept lowercase, as dnsmasq's lease file and a device's `mac`
are, and compared without case. The zone keeps its hosts as written: the
compile alone sees `@slot:ZONE` among them, so a render writes `clients`
back and no slot. A zone named so that it cannot name a slot is refused
where it has clients. The window carries the field through the zone
dialog, so saving a zone there keeps its clients.

`netlink_test`: a stale IPv4 and a reachable IPv6 neighbour read, a
link-local, a failed, an unresolved and a short entry not.
`dhcp_server_test`: clients matched without case, a non-leasing client and
a lease with no MAC adding nothing. `lower_test`: the slot opened, the rules
naming it, clients lowercased, rendered back with no slot, a bad MAC
refused. `zone_load`: a zone of clients saved from the dialog and read back.
`tests/live/zone_cap.sh`: a client with a static address and no DHCP
server, named by its MAC; the slot emptied first and checked empty -- the
first run passed on an element the step before had written, carried into
the new table, while the dump had never answered -- then in within one
tick (5 s) from the neighbour table, and held at 5 Mbit/s each way.
`hull-dhcp-server`: a real dhcpcd client's lease from dnsmasq under netcfgd,
in the zone's slot after the daemon's pass, and out once the zone names
another MAC: the lease 192.168.7.130 in within 5 s, out at the first look
after the change, the whole tier's verdict ok. (Its first runs failed before
any step: the vm could not make a veth, at 43d18968 too -- the tier confs'
host /lib/modules volume hid hull's own kernel's modules; fixed by the next
commit.)

## 10.933 A slot that only counts, and a zone of a slot's members

A zone's hosts are written into the document, so a device joining "kids" took
an apply. Naming a slot's members, `hosts = ["@slot:kids"]`, makes membership
live -- `ncfg slot add kids 192.168.1.40` and the device is in the zone at
once -- but every slot had a head rule with a verdict, so a slot used as
membership would also accept or drop its members ahead of everything,
around the zone's reach.

So a slot takes `action = "none"`: its head rule keeps the lookup and the
counter and has no verdict, and the packet goes on to the rules naming it.
Considered and not taken: a set with no rule at all. Slots are observed and
converged from their head rules (`ncfg_nft_rule_slot`); a bare set would
read as absent and be planned again on every pass, and making it visible
means dumping sets and carrying the slot's description in their userdata --
a second observer for what one rule with no verdict already gives, counters
and `ncfg status` included. `none` is a slot's word only: rules keep the
three-word set, so `none "x" { ... }` stays refused.

**The zone opens the slot it names** where the host's firewall does not --
`none`, from, in forward -- marked as the zone's so the renderer leaves it
out, as it leaves the zone's `>` rules. Considered first and dropped:
refusing a host whose firewall opens no such slot. A zone reaches every
host of the estate (0284's controller layer), so that refusal would make
the operator declare the slot on every host by hand, or have the zone fail
on each one that had not. A slot the host declares itself is used as
written -- a `drop` slot named by a zone still drops its members first.
10.932's check still refuses a written rule naming a slot nobody opens.

The zone's rules carry `@slot:NAME` as 10.932's do, one lookup per family,
its `client_limit` included. `lower_test`: the `hosts>LINK` rule naming
the slot, the slot opened counting-only and left out of a render,
`@slot:` naming nothing refused, `none` compiled for a slot and refused as
a rule. `tests/live/firewall.sh`: head rules with no verdict, converged,
status saying the slot counts. `tests/live/zone_cap.sh`, through a router
namespace: a client outside the slot at about 10 Gbit/s, the same client
written into `slot-kids-4` with no apply held at 5 Mbit/s up and 5 down,
and the plan still converged after the write.

## 10.932 A rule may name a slot's members

A slot (0340) is a set written live, matched by its own rule at the head of
its chain. A rule could not name one: `to = ["@slot:printers"]` now matches
an address looked up in the slot's set, per family -- `ip daddr
@slot-printers-4` and `ip6 daddr @slot-printers-6` -- so a member written with
`ncfg slot add` is matched by the rule at once, with no apply. Refused at
compile time where the firewall opens no such slot: the kernel would refuse a
lookup in a set nobody made, at apply.

In the encoder, a `@slot:NAME` entry is expanded to one per family before the
rule is split into kernel rules -- a set has one key length -- and matched by
a lookup by name, which the kernel resolves among the sets the same
transaction creates (measured: the apply takes it). The digest is the written
rule's, slots unexpanded, so both family rules carry one. The reader takes a
lookup on a `slot-` set back to `@slot:NAME`, so a second plan has nothing to
do. `nft_test`: the two kernel rules and their one digest, read back.
`lower_test`: compiles where the slot is opened, refused where not.
`tests/live/firewall.sh`: both lookups in the kernel, and converged.

A zone whose hosts are a slot's members is 10.933, which needed one more
piece first.

## 10.931 A zone of hosts is capped too

10.930 left a cap on a zone of hosts unbuilt: `client_limit` keyed on links
only. Now a zone's hosts are capped as its links are -- `Z>limit:up:hosts`
from its addresses, `Z>limit:down:hosts` to them, the same per-address meter,
first in the forward chain. A rule naming addresses is one kernel rule per
address sharing the meter keyed per address, so each host is held on its own.
`tests/live/zone_cap.sh` gains the measurement: the same guest client, capped
by its address in a zone of hosts rather than by its link, **5 Mbit/s up and
5 down**; `lower_test` holds the two rules, their addresses sorted.

## 10.930 A zone may name hosts by address

10.927's zones are of links. 0284 also has a zone that names hosts -- a
printer, a server in another site, wherever it sits -- and that waited.
`zone "printers" { reach = []; hosts = ["192.0.2.10", "10.0.5.0/28"] }`, each
an address or prefix refused at compile time rather than by the kernel at
apply (`ncfg_address_parse`), kind `0x00090003`.

**The compile**, beside the links': where zone Z reaches R, from Z's hosts out
by each of R's links here (`Z>R:hosts>LINK`); in by each of Z's links to R's
hosts (`Z>R:LINK>hosts`); and from Z's hosts to R's (`Z>R:hosts>hosts`) -- each
with its reply, established and related only, and the addresses sorted, so a
profile written back compiles the same rules. The zones tab (10.929) carries
`hosts` too, so its Save keeps them. **A host with neither a firewall
nor a link in a zone is left alone**: a laptop the estate's drop-in reached
has nothing to enforce it with, and refusing it would break every such host
the moment the estate named a printer. A host with a firewall compiles all of
them; one with links in zones and no firewall is still refused, as before.

Not built: a zone whose hosts change, which is slots' work (0340) -- `hosts =
["@slot:NAME"]` would make membership live without a recompile. A cap on a
zone of hosts followed, 10.931.

`lower_test`: a staff link reaching two printers by address, the reply rule,
the round trip, a host that is no address refused, and a laptop with no
firewall left alone. `tests/live/firewall.sh`: the two accepts and two replies
in the kernel, and a second plan with nothing to do.

## 10.929 The window edits zones

Zones (10.927) and their caps (10.928) had no place in the window: a router
or desktop owner could put a link in a zone from the interface dialog, and
could not see or write the zone itself. A `zones` tab beside the firewall
lists each with what it reaches and each client's cap, and opens it in an
editor on the host lists' pattern -- name fixed once saved, since links name
it; reach and the cap checked as the compiler would; saved as
`conf.d/zone-NAME.conf`. The dialog says that a zone is the estate's and
that the same drop-in belongs on every host (`ncfg config put --at estate`),
rather than sending it there: a change to every machine is the operator's to
send. `zone_load` against a running daemon: the zones read, one saves
unchanged and compiles back the same, a new one saves and sorts among them, a
cap that is no rate is refused, and a zone a link is still in cannot be
deleted -- the daemon refuses a configuration that would not compile.

## 10.928 A zone caps each client: `client_limit`

10.911 left a per-client cap unbuilt, a guest held to 5 Mbit/s each, waiting
for its "who"; zones (10.927) are that. `zone "guest" { client_limit = "5mbit" }`
-- the queue's rate grammar, `ncfg_lower_rate_bits`, one spelling for one
concept -- compiles, for each of this host's links in the zone, to two drop
rules: `guest>limit:up:LINK`, in by the link, a meter keyed on the client's
source address; and `guest>limit:down:LINK`, out by it, keyed on the
destination. Each meters bytes a second, per address, over the rate.

**They lead the forward chain, ahead of the written rules**, as decided in
10.927's register entry, and measured to matter: with the caps placed after a
written `accept established` -- the rule real forward chains open with -- a
guest transfer ran unthrottled both ways, 12.6 and 12.2 Gbit/s, since after the
handshake every packet is established. A cap grants nothing; 0339's order is
about which layer's permission decides.

**In the kernel it is `over`'s meter (10.885) with two things more**, carried
in the one string every path already takes -- digest, observation, reader,
plan comparison: `BBYTES/SECONDSs`, a limit of type bytes, and `@dst`, the key
loaded from the destination (offset 16, or 24 in IPv6). A written rule cannot
spell either, and the renderer never writes a `>` rule. The reader decodes both
back exactly, so a second plan has nothing to do. **The burst is an eighth of a
second's bytes**, never under two frames: a whole second's worth let a
three-second transfer average 8 Mbit/s under 5.

**Measured** by `tests/live/zone_cap.sh`, new: a router namespace, a guest
client and an upstream server on veths, iperf3 for six seconds each way --
**5 Mbit/s up and 5 down** -- and the control, the cap taken out, about 13
Gbit/s on the same rig. `nft_test`: each cap form encoded and read back.
`lower_test`: the order, the round trip, a rate that is not one refused.
`tests/live/firewall.sh`: both meters in the kernel, ahead of `ssh`.

A policer, as decided in 10.911: TCP meets drops rather than a queue, which is
what OpenWrt's `nft-qos` does for the same job; cake shapes the uplink as a
whole beside it.

## 10.927 Zones: the estate's purposes, compiled on each host (0284's layer three)

0284 settled what a zone is -- the distributed, purpose-driven layer, "guest",
"iot", "trusted" with reachability stated between them, not a `fw4` or
firewalld per-interface zone -- and 0339 its place: after the written rules,
before the presets, written by no controller. It waited as a question for the
holder, who asked why it was not being built; the register entry is rewritten.

**The grammar.** `zone "guest" { reach = ["internet"] }` at the top level,
`reach` naming other zones (itself included: a zone reaching itself lets its
own links forward between them); `interface lan1 { zone = "guest" }`. A zone is
estate-scoped (`NCFG_SCOPE_ESTATE`; `zone.reach` is kind `0x00090001`,
`interface.zone` `0x00020032`): declared once, it reaches every host as
configuration does -- `ncfg config put --at estate` carries a drop-in to the
whole estate today -- and stays on each host's disk, so a host cut off keeps
enforcing (0284: never fail open). Which of a host's links are in a zone is
that host's.

**The compile.** For each zone Z, each zone R it reaches, and each pair of this
host's links a in Z and b in R: an accept from a out of b named `Z>R:a>b`, and
the reply's way back, `Z>R:b<a`, established and related only. In name order,
zone then reach, not file order: the document keeps zones as a set by name, so
a profile written back lists them sorted, and file-order rules would come back
reordered. `>` is the zone's mark, as `/` is a preset's, refused in a written
rule's name; the renderer writes the zones and leaves their rules out. Refused
by name: a reach or an interface naming an undeclared zone, and links in zones
on a host with no `firewall` block -- a zone that compiled into nothing would
be a guest network reaching everything. Zones declared on a host none of whose
links are in them add nothing.

**What it took beyond the compiler**, each found by a gate: the window's
interface dialog carries `zone` (`form_coverage_gate`: Save would have deleted
it), `ncfg profile save` names a base's zones as overrides
(`override_coverage_gate`), the registry gate knows zones are lowered beside
the firewall, `zone` and `reach` are ordinary for privilege, and the example
shows a zone. The undo copy rebuilt from the kernel carries the `>` rules as
plain rules, so a revert reinstalls the same ruleset.

**Measured.** `lower_test`: the order (written, zone pair and reply, preset),
the interfaces and states, the round trip, zones declared backwards compiling
the same, and each refusal. `tests/live/firewall.sh` in a namespace: the rules
in the kernel in that order, the guest link out by the uplink and only replies
back, the guest link into the LAN with replies only, and a second plan with
nothing to do.

**Next, not built:** a zone naming hosts by address (on slots). The
per-client cap whose "who" a zone now is (10.911) is built, 10.928. **The cap's design,
decided 2026-11-24:** `zone "guest" { client_limit = "5mbit" }`, compiled to
two drop rules per link of the zone -- out by it, a meter keyed on the
client's source address; in by it, on its destination -- each counting bytes
per second over the rate (`over`'s meter, 10.885, with a bytes limit and a
destination key). **They lead the forward chain, ahead of the written rules**:
a forward chain almost always opens with `accept established`, which would
let every download past a cap placed among the zone's rules, and a cap grants
nothing -- it is a property of the zone's traffic, as a qdisc is, holding
whatever accepts later. 0339's order is about which layer's permission
decides; a limit is not a permission. A zone shows where the
document does -- `ncfg show` -- and its compiled rules by name in `ncfg
status`'s firewall section.

## 10.926 netcfgd passes the host's fuzznet product

The holder settled it here (the register, 2026-11-24): consumers on one host
share fuzznet's stores, one estate and one pairing, and no device is refused
for having been paired under another consumer's product. netcfgd's daemon and
its user host now pass `FZN_PRODUCT_HOST` (6) where they passed
`FZN_PRODUCT_NETCFGD` (3): `NCFG_FUZZNET_PRODUCT` in `client/ncfg_fuzznet.h`,
which the phone app and its pairing test take too, and the static assert in
`node.c` holds it to fuzznet's number. raidcfgd passes 6 already, so a machine
running both is one pairing again. **A device paired under 3 pairs again**:
the capability a device is paired with is the serving daemon's.

**Not built yet, and why: showing devices by the services they carry.** The
fleet view lists every member of the estate and asks each for netcfgd's
status, so a member without netcfgd -- a raidcfgd-only host, a relay -- reads
as `no answer`, where the holder wants it understood as a relay and retention.
`list peer` carries no services, and how a consumer learns a peer's services
is part of what fuzznet was asked to state (inbox 20261124T1233Z); netcfgd
builds on that statement rather than on the wording of an error.

## 10.925 `ncfg status` shows the DNS delivered and the routing rules

The same lens as 10.921 and 10.924, over the whole observation: the DNS
netcfgd delivered per scope and the policy routing rules were observed --
the planner compares both every pass -- and printed nowhere. "Which resolver
am I using" is the first question asked of a network tool. Status now ends
with a `DNS delivered` section, a line per scope -- `eth0: resolved, servers
192.0.2.53 192.0.2.54, search corp.example` -- and a `routing rules` section,
each rule with whose it is as a route is shown, `1000 from 10.9.0.0/16 table
100 [Ours]`. **The kernel's three default rules are left out** (local, main
and default, at 0, 32766 and 32767 with no selector): every machine has them,
and a section that always opened with them would hide the rule somebody is
looking for. `cli_test` holds the formats and the omission;
`tests/live/rules.sh` holds an owned rule and a foreign one against a real
kernel. Not shown, being bookkeeping rather than state an operator acts on:
the lists of what netcfgd applied (forwarding, privacy, accept_ra, ingress),
hook state and backend restart counts.

## 10.924 `ncfg status` says whose port a link is, and whether it is isolated

10.912 made a bridge port isolable and observed it (`port_isolated`), and no
front end showed it -- nor which bridge or bond a link belongs to at all,
though the observation has carried `master` for as long as there have been
bridges. `isolated = true` on a guest port is a promise about who reaches
whom, and an operator had only `ip -d link` to see that it took. A port now
says `port of br0`, and `port of br0, isolated`. `cli_test` holds both forms;
`tests/live/links.sh` holds the isolated one against a real bridge in a
namespace. The lens was 10.921's: a thing observed and shown nowhere.

## 10.923 One copy of each dependency, at this tree's root

The holder's rule (harmonization.md, *The leaf decides*): the program at the
end of a chain vendors each dependency once, at its root, and a library takes
each dependency's directory from its consumer. fuzznet does since its
`24071d77` (its sec 1427); netcfgd is step 5 of 8, handed on by fuzzypickles
(its `fa865b02`; inbox 20261124T0446Z), and hands on to raidcfgd.

Measured from `c/`'s dependency files: netcfgd compiled fuzznet's nested
**monocypher** and **flog**; the Android build compiled its nested **quirc**;
**qtty** it already held at the root, and **ThorVG** it never compiles. So
monocypher, flog and quirc are submodules at the root now, at the commits
fuzznet pins, by their https addresses; fuzznet moves to `69c29f83` (seven
commits, the one fuzzypickles took). `c/Makefile` hands fuzznet's build all
five directories as `FUZZNET_VENDOR` -- `THORVG_DIR` naming a directory this
tree does not have, which turns ThorVG off rather than reaching into
fuzznet's -- and fetches `fuzznet monocypher flog` without `--recursive`; the
Android node's sub-make gets the same five; `gui.pro` takes the root's quirc;
the hull and ipsec payloads copy the root's copies into their guests and
leave out fuzznet's; `fmake.toml` keeps fmake off all three.

**Proved in a worktree whose fuzznet was fetched without `--recursive`**, its
nested directories empty: `c/` built, every dependency file names only the
root's copies, a second `make` compiled nothing, and `make hull-malta` built
the MIPS program inside its guest from the copied root copies and passed
whole.

**10.923 missed the window's own fetch.** Its proof built `c/` alone, so a
fresh clone's `make -C gui test` stopped at `quirc.h`: nothing in `gui/`
fetched the root's quirc, monocypher or flog, which used to arrive inside
fuzznet's recursive fetch, and `phone_pair.pro` still named fuzznet's nested
quirc through a `$$FUZZNET` variable the search for the literal path missed.
Fixed by `8296e9f6`, a `vendored` rule beside qtkit's. That commit's `Fixes:`
trailer names `463ddda4c7f2`, a hash written from memory; the commit it fixes
is **`463ddda4bff3`**.

## 10.922 The window shows a link's negotiated speed

A desktop network tool shows how fast the cable came up -- nm-applet's
connection information does, and it is what a person checks first when a
download is slow -- and this window showed nothing of it: the observation has
carried `speed` and `duplex` since 10.877, and the client library read only
the document's ethtool settings. The client's link gains `speed` (Mb/s, 0
where unknown) and `duplex`, and the links tab's state cell reads `up, 1000
Mb/s`, or `up, 100 Mb/s half`: full duplex unsaid, being what every link a
person meets is, half said, being the mismatch worth seeing. In the state cell
rather than a column, because a column is what once truncated the MAC; and
only on an up link, a speed on one with no cable being the driver's last guess.
`client_test` holds the reading, `link_filter` the cell. The TUI's devices
pane says the same after the MTU, `100 Mb/s half`, held by `tui_test`.

## 10.921 `ncfg status` shows what the driver says

The plan's warnings and the apply's refusals for the ethtool block send an
operator to `ncfg status` -- a ring size "past the maximum `ncfg status`
shows", wake-on-LAN modes "the ones it does" -- and status showed none of
them: the link modes, rings and wake-on-LAN were observed (10.877, 10.881,
10.917) and read only by the planner. Each link now says, where its driver
reports it, `link 1000 Mb/s full duplex, negotiated`, `rings rx 256 of 4096,
tx 256 of 4096`, and `wake-on-LAN g, can pumbg`; a link reporting none, every
virtual one, gains no line. `cli_test` holds the three lines and their
absence on a dummy.

## 10.920 The router rigs carried netcfgd's program in RAM for nothing

`make hull-armsr` with fuzznet at `1640ff38` (10.919) died in its guest: the
OOM killer at sysupgrade's `tar` into `/tmp`, then rpcd, uhttpd, netifd and
dnsmasq, then a panic -- 128 MB, with the root an initramfs in that same RAM.
**The same rig at the old pin passed, and its console held one OOM kill at
the same step** (tar, rpcd, survived): the rig sat at its edge either way, and
the new pin's few hundred kilobytes went over it. Measured in a scratch
worktree at the old pin, so the comparison is the pin and nothing else.

What the rig had in that RAM that a router does not: **the stripped program
itself, copied into the overlay's `/payload` only so the host could pack the
`.apk` from it**, and read by nothing in the guest -- about 2.7 MB beside the
package and the installed copy, three copies of a program every growth of
which this guest pays for three times. armsr's and malta's payloads now strip
and pack from `/work`, outside the overlay; the guest has the package and what
it installs. **armsr then passed whole at the new pin with no OOM kill at
all**, and malta whole beside it.

## 10.919 `ncfg` follows the face fuzznet names beside the socket

10.913 recorded, not built, a non-root `ncfg` on a machine where raidcfgd is
the fuzznet face: it read `store=` and then `<store>/face`, under /root and
unreadable to it, so it fell back to netcfgd's own socket -- a follower's,
served by fuzznet to its own user alone. fuzznet built the readable half at
its `a1793cc2` (its section 1424): every daemon writes `<its socket>.face`,
0644, naming the face's socket and kept current within a second.

The vendored fuzznet moves from `c20c1a66` to `1640ff38`, 96 commits, so
that netcfgd's own daemon writes the file -- as a follower it names
raidcfgd's socket, as the face its own. Most of the range is situ's
generated wire code taking over fuzznet's hand-written encoders; nothing
netcfgd builds against changed shape, and the build and the malta rig took it
unchanged. **The size gate did not**: the same netcfgd built against each pin
is 158,528 bytes larger installed, text +97,631 in code symbols, spread over
the generated checks and packers with no symbol over 3 KB. The budget is
raised with that reason, and fuzznet was told with the numbers (its inbox,
20261124T0236Z). Resident memory moved less: `rss-node` peaks at 6,820 KB
against 6,640 KB at the old pin, measured the same hour. `ncfg_fuzznet_daemon_socket` reads
`<run>/fuzznet.sock.face` first, then the store's `face`, then the run
directory's socket. `fuzznet_line_test` holds the order;
`tests/live/config_arrives.sh` holds the daemon writing its own path there
when it is alone.

Not done here, and fuzznet's to say: the guidelines now have the leaf vendor
each dependency once, at its root, and netcfgd carries `qtty` both at its
root and inside `fuzznet/`. That pass reaches netcfgd after fuzznet, snurra
and situ, in that order, and moves when it is handed here.

## 10.918 resolved's globals go to a drop-in it reads, never to `lo`

The globals scope in `mode = "resolved"` was sent to `lo` as a link's
settings. **resolved never took that**: it answers a loopback link as busy, and
resolvectl then asks networkd, so without networkd every document stating
global servers failed its `dns.apply` -- 10.916's tier measured it, `Unit
dbus-org.freedesktop.network1.service not found`. resolved's own globals live
in `resolved.conf`.

Measured in the resolved image, systemd 257, before writing anything:

- A drop-in under `/run/systemd/resolved.conf.d/` and `systemctl reload
  systemd-resolved`: the servers, domains, DNS over TLS and DNSSEC all show as
  `Global:`.
- **A drop-in's `DNS=` and `Domains=` append** to the admin's own
  `resolved.conf`: theirs and ours together.
- Taking it back: the file removed and a reload clears the servers and
  **leaves the domains**; removed and a restart gives back exactly the
  admin's; and a link's per-link settings survive the restart. A drop-in of
  empty assignments also clears -- and clears the admin's lists with ours, so
  it is not the way.

So netcfgd writes `NCFG_RESOLVED_DROP_IN`, `/run/systemd/resolved.conf.d/
netcfgd.conf` -- under `/run`, re-applied each boot like everything else it
delivers, and no edit to the admin's files -- only when its text changes,
and reloads; with no globals scope left it removes the file and restarts
resolved. Rejected: writing under `/etc` (a persistent edit of the admin's
directory for state netcfgd re-derives anyway), and D-Bus's `SetDNS` on the
manager, which does not exist -- resolved takes global servers only from its
configuration.

`make hull-resolved` gains eight checks, nineteen in all: the globals shown as
resolved's own beside a link's server, a second plan with nothing to do, then
dropped -- servers and domains gone, the file removed, the link's server
through the restart. **Sabotage**: clearing by reload instead of restart, and
the domains check fails, as the measurement said. `dns_test` holds the file,
the single reload, none on an unchanged second pass, and the restart, against
stand-ins.

## 10.917 Wake-on-LAN is applied, against an emulated card that keeps it

`wol` was the last field of the `ethtool` block applied by nothing, parked for
want of a physical NIC. **A virtual one turned out to do**, once measured card
by card in the Debian guest with an independent reader -- the old
`SIOCETHTOOL` ioctl from Python, so netcfgd's netlink cannot agree with itself:

- virtio-net: `EOPNOTSUPP`, as before.
- e1000: reports unicast, multicast, broadcast and magic as supported and
  refuses every set, `EOPNOTSUPP`: `e1000_set_wol` needs `device_can_wakeup`,
  and qemu's 82540EM has no PCI power-management capability.
- e1000e and igb: no modes at all. Their drivers take wake-on-LAN from an
  EEPROM bit qemu does not set.
- **rtl8139, under `8139cp`**: supported 47 (phy, unicast, multicast,
  broadcast, magic), a set read back, cleared again. The driver writes the
  chip's Config registers and qemu keeps them.

So `tool/vm/run.sh` takes `VM_WIRE_NIC` for the wire card's model, and `make
vm-wol` runs the Debian guest on an RTL8139C+. Five checks: `wol = "g"` set
and read back as 32; a second apply with nothing to do; `pg` as 33; `a`, which
the card cannot, warned about by the plan and nothing changed; `off` back to 0.
**Sabotage**: the encoder's on and off swapped, four of the five fail.

What was built, on the rings' shape: `WOL_GET` into the observed link (`wol`,
`wol_supported`, as `WAKE_*` bits; absent where a device supports none, so the
plan tells "cannot" from "is not"), and `link.set_wol`, the fifty-sixth op --
not disruptive, since it says what wakes a sleeping machine and touches the
awake link not at all, and optional, as a ring size is. The set is a **mask
bitset naming the six managed modes**: `magicsecure` and `filter` need a
password or a filter table the language has no word for, so they are left as
they are rather than cleared, and are refused as letters at compile time
(`s`, `f`). The letters are ethtool(8)'s, which the example already used, plus
`off`; the renderer refuses a `wol` the language would refuse, which the
example sweep's extreme strings found. A mode the device does not support is
warned about and not asked for; `off` on a device that cannot wake is already
true and says nothing.

`warn_unapplied` is gone with it: the block has no field left that nothing
applies. `tests/live/c_warnings.sh` still expected the `speed` sentence that
10.877 retired; its case is now the device's own warning, `wol` on `lo` -- a device that
exists before the plan, since one the plan is about to create has no link yet
to say what it supports.

## 10.916 What netcfgd leaves in systemd-resolved, measured

10.908 left resolved's revert gap open for want of a machine running it.
`make hull-resolved` is that machine: Debian trixie under its own systemd 257
with systemd-resolved, in a hull vm on the host's kernel, driving `ncfg apply`
against a dummy link and reading `resolvectl` back. Measuring the gap found
three more beside it, all in `hand_to_resolved`:

- **The gap itself.** A scope that stopped stating `transport` or `dnssec` left
  resolved's per-link value. Measured: `resolvectl dnsovertls LINK ""` and
  `dnssec LINK ""` exit 0 and hand the link back to the global setting, and
  touch nothing else -- the servers stay. So each is now said on every
  delivery, `""` where the scope is silent. `revert` also clears them, and the
  servers with them, which is the moment without servers 10.908 feared.
- **A cleared list was a question.** `resolvectl dns LINK` with no value prints
  the link and changes nothing, so a scope that dropped all its servers kept
  them, and the printout (`Link 1 (lo):`) reached `ncfg apply`'s output.
  `domain` was skipped outright when empty, so dropped domains stayed too. An
  empty list is now one `""`, which clears.
- **An empty globals scope stopped the apply.** The globals scope goes to `lo`,
  and resolved refuses any per-link setting there (`Unit
  dbus-org.freedesktop.network1.service not found`, exit 1) where networkd is
  not running; with the clearing above, a document whose globals said only
  `mode = "resolved"` failed before any link's scope. A globals scope stating
  nothing is now skipped. One that does state servers failed the same way
  without networkd, which 10.918 settles.
- **A link whose scope left the document was never reverted.** The loop walks
  desired scopes only, and the record under `<run>/dns/` was never removed, so
  the planner found it departed on every run. Each recorded link without a
  scope is now `resolvectl revert`ed and its record removed.

`dns_test` holds the command lines against a stand-in `resolvectl`; the hull
tier holds what resolved does with them, eleven checks, and its first run
before the fix failed exactly the gap's.

## 10.915 On a router, slot records go to flash, and only when they change

0340 records each slot's members so a reboot does not leave a quarantine open,
under `/var/lib/netcfgd/slot`. **On OpenWrt that is RAM**: base-files links
`/var` to `tmp` unless the image is built with
`CONFIG_TARGET_ROOTFS_PERSIST_VAR=y` (read from `package/base-files/Makefile`,
2026-11-24) -- and OpenWrt routers are the next hardware this tree expects
(section 10's pick-up list), through the M5 path. The procd script now sets
`NCFG_SLOT_DIR=/etc/netcfgd/slot`, on the writable overlay. That `/tmp` is a
tmpfs and `/etc` the flash overlay is OpenWrt's ordinary layout, not read from
a source here.

**Flash wants fewer writes**, and every apply rewrote every slot's record. A
record is now written only when its members change: the same addresses, each
expiry within two seconds (an expiry is worked out again from what is left of
a member's life, so it moves by a rounding), and the members sorted first,
since a hash set lists the same members in a different order from one dump to
the next -- the first version compared in the kernel's order and
`tests/live/firewall.sh` caught it rewriting an unchanged record. The live
test checks an unrelated apply leaves the record untouched, and failed with
the skip turned off.

**The one other thing under `/var/lib`, read for the same reason:** a block
list's `file` (0305). It is the configuration's choice, and the GUI and the
example suggest `/var/lib/netcfgd/block` (`NCFG_BLOCK_LIST_DIR`, which the
privilege rules treat as ordinary). On OpenWrt a list kept there is gone after
a reboot until the next `ncfg block fetch`, and the server starts without its
names, as it does for any list not fetched yet -- ads unblocked, not a LAN
without DNS. Not changed: a router's configuration can name a `file` under
`/etc`, and moving the ordinary directory per platform is a change to the
privilege rule (10.760), not to this.

**Measured on OpenWrt itself** (`make hull-malta`, `tests/hull/malta/slot.sh`):
procd hands the daemon `NCFG_SLOT_DIR=/etc/netcfgd/slot`; `ncfg slot add`
puts the member in the kernel's set and records it in `/etc`, with nothing
under `/var/lib`; `/etc/init.d/firewall restart` -- fw4's flush, which takes
netcfgd's table with the rest -- and the next apply has the member back from
the record; `ncfg slot remove` empties the set and removes the record. The
first run of it found the rig's own faults instead: `slot.sh` was never copied
into the guest, and seven nft expectations still read rules without the
counter every rule has carried since 10.901. Every check in the malta rig now
says its file and line when it misses, where `VERDICT bad` used to be all it
said.

## 10.914 The window writes a slot's members

A slot's members could be written only with `ncfg slot`; the firewall tab
showed the slot and refused to touch it. Now the slot's row says what the
set holds and what its rules matched (from the status, summed over both
families, under `chain/slot:NAME` so no rule's name collides), and *add to
slot...* and *remove from slot...* write a member live -- an address, and for
an addition an optional lifetime after it -- through the client's new
`ncfg_client_slot_set`. And the tab edits the slots and the presets list
themselves: *new slot...* and *view / change* on a slot's row open a dialog of
its four keys (a slot of the same name anywhere is replaced, since the name is
the firewall's), *delete slot* removes one, and a presets field sets the list.
The preset blocks stay in the files tab, as a library does.
`firewall_counts` checks both ways: unprivileged, a slot the kernel does not
hold says so and a write is refused with the daemon's sentence; in its
namespace variant a member written from the tab shows in the row within a
pass and goes when removed.

## 10.913 Under systemd the daemon could not reach its fuzznet store

**Reported by raidcfgd 2026-11-23** (its inbox message, which shares the
store): `packaging/systemd/netcfgd.service` had `ProtectHome=yes`, which makes
/root inaccessible, and the node's default store is
`/root/.local/share/fuzznet` -- so under systemd, and only there, the node
could not open and the daemon ran with no estate and no fuzznet socket.
**Measured** in the vm tier under systemd 257: `tests/live/sandbox_writes.sh`
now imposes the unit's own `ProtectHome=` and `BindPaths=` and writes into the
store, with a control that `ProtectHome=yes` alone is denied; it failed against
the old unit and passes with `ProtectHome=tmpfs`,
`BindPaths=/root/.local/share/fuzznet` and an `ExecStartPre=+/bin/mkdir -p -m
0700` of the store, which is raidcfgd's own pairing. The packaging gate's
installed-path check names `/bin/mkdir` as the system's and now strips
systemd's `+` prefix as it did `-`. The earlier HOME check (10.677) asked where
the store is, never whether the sandbox lets the daemon reach it.

**Recorded, not built: the face for a client that is not root.**
raidcfgd's second observation: a client at the desk reads `store=` from
`/run/netcfgd/node` and then `<store>/face`, which is under /root and
unreadable to it, so it falls back to netcfgd's own socket -- and where
raidcfgd is the face, that socket is a follower's, served by fuzznet to its own
user alone. raidcfgd writes the face it read as `face=` in its node file.
Copying that here conflicts with this tree's rule for the node file,
`node_test`'s "no role that would go stale": the face moves when the daemons
restart, and an old face's socket can still exist as a follower's. A sound fix
publishes the face where it stays current -- the daemon rewriting it when it
changes, or fuzznet keeping a readable copy under /run -- and the second is
fuzznet's to decide. Who is in it: a non-root `ncfg` on a machine running both
daemons with raidcfgd started first, which is a RAID server's operator.
**fuzznet has built the second, at its `a1793cc2` (its section 1424; inbox
20261124T0104Z):** every fuzznet daemon writes `<its socket>.face` beside its
socket, 0644, naming the face's socket -- its own as the face, the face's as a
follower, rewritten within a second when the face moves and removed when the
daemon stops -- and `fzn_client_face_of(path, out, cap)` in `local/client.h`
reads it. So `ncfg` at the desk reads `/run/netcfgd/fuzznet.sock.face` and
connects to whichever daemon is the face. **Taken by 10.919.**

**Recorded, not built: 16 GUI tests do not compile under `fmake --eject` /
`fmake test`** (fmake's sweep, 2026-11-23): each `.pro` supplies
`NETCFGD_BINARY` as an absolute path into the tree, and `fmake.toml` does not; a
17th, `phone_pair`, wants `fuzznet/qr/qr.h`, which the `fuzznet` exclude keeps
off the path. A plain `fmake` is unaffected (tests are not built by default)
and `make -C gui test` builds and runs them all. fmake's `@define` lives in the
source and has no way, read here, to say a path relative to the tree's root;
that is a question for fmake rather than sixteen fallbacks here.

## 10.912 A bridge port may be isolated

0284's client isolation inside a segment had its radio half --
`isolate_stations`, hostapd's `ap_isolate` -- and not the rest: two radios,
or a guest wall socket, bridged into one guest segment still reached each
other. `device eth3 { isolated = true }` sets the kernel's
`IFLA_BRPORT_ISOLATED` on a bridge's port, so isolated ports reach the bridge
and its unisolated ports (the uplink, the router) and not each other. It is the
new op `link.set_isolated`, an `RTM_NEWLINK` carrying only the bridge slave
data, planned after the enslave (in the same apply as a port it creates) and
read back from the link dump's slave data as `port_isolated`. **Enforced
either way on a port whose master the document names**, so taking the key out
undoes it; refused on anything but a bridge's port. Not disruptive: it changes
which ports reach each other, not this machine's own connection. The device
dialog has a checkbox for it in its port group. `tests/live/links.sh` checks `ip -d link` in a
namespace; the plan witness gained the op (the vocabulary is fifty-five).

Found doing it: the client's address and route readers still carried the
`unmodelled` parameter for DHCP and route fields 0339 removed, unused, and
`client_test` still fed a DHCPv6 `mode` the daemon now refuses -- the client
suite had not been run since 0339's removal. Both are put right. And a run
of every `make check` gate found more the earlier commits of this run and
0339's had left: `slot_set` missing from the protocol document's tier table,
twelve keys the privilege gate had never classified (four from 0330-0334, the
rest from 0339, 0340 and this one; all ordinary), the flat `dns_` spellings
unwaived in the key coverage list, and three field waivers naming fields 0339
removed. The lesson is the obvious one: run `make check`'s gates, not the
ones remembered, before calling a model or protocol change done.

## 10.911 cake is fair between clients behind the masquerade

0284 names per-client fairness and smart queues among what a router must
offer. cake is fair between hosts by default, but on an uplink netcfgd
masquerades out of every LAN host is the one translated address by the time
cake sees it, so on exactly the link that matters its fairness between
clients was gone. The planner now sets cake's `nat` (`TCA_CAKE_NAT`, a
conntrack lookup per flow) on a cake device whose interface has `nat = true`,
and on the `ifb` shaping such a device's ingress, which is what shares a
download. Derived rather than a key, the way the masquerade itself is (0022):
nobody wants per-host fairness off on a NAT uplink, and on any other link it
does nothing. Read back as `qdisc_nat` for drift, written into the plan and the
observation only when set, shown by `ncfg status` as `per host behind NAT`;
`qdisc.c` refuses it under any scheduler but cake, whose options number their
attributes differently. `tests/live/qdisc.sh` checks tc's own listing.

**Built since, 10.928:** a per-client *cap* (a guest held to 5 Mbit/s each).
cake has none. **The mechanism is settled** (2026-11-24): a per-source meter
in the firewall, as `over` is -- 0284's own argument that the queuing half
goes with the firewall, because a client's limit and its filter name one
subject; the meter needs no list of clients, which a guest network never has;
and it is what OpenWrt's `nft-qos` does for its per-IP limits. Rejected: an
HTB class per host, which shapes more smoothly than a policer's TCP sawtooth
but needs a class per client known in advance. **What waits** is who a client
is -- the zone, the holder's question in the register -- so no syntax is
written ahead of it.

## 10.910 Presets: the firewall's library layer (0341)

0284's layer two, which 0339 put last, is built as
[0341](doc/decision/0341-a-preset-is-a-named-set-of-rules-a-firewall-uses.md) says:
`preset "web" { input { accept "http" { ... } } }` is an ordinary top-level
block, so the factory layer can ship one and a drop-in add or `override` one,
and `firewall { presets = ["web"] }` uses it. Its rules are appended after
the written ones in the order named, each called `PRESET/RULE`; a written
rule may not have a `/`. A preset holds rules only -- a policy or a slot in
one is refused -- and every preset is checked, used or not. The document
keeps the expanded rules and the `presets` list; the renderer writes the
preset blocks back from the prefixed rules (an empty one too), the window
writes the list and leaves a preset's rules to the preset, and the undo copy
recovers the list from the rule names. `tests/live/firewall.sh` checks the
kernel's order and a converged plan.

**The firewall tab shows a preset's rules and does not edit them**: asked to
edit or move one, it says which preset the rule is from and that the change
belongs in that block, and writes nothing.

**Host-private for now.** A preset is a library, which is what a group
shares, but its keys are nested chain and rule keys with no kind numbers in
the registry (`scope.c`). Making presets travel needs those numbers designed;
until then a preset reaches another host the way any host-private block does.

## 10.909 Slots: the firewall's live layer (0340)

0339 put live updates first and left how a node opens a slot, who writes into
one and how long a member lives. [0340](doc/decision/0340-a-slot-is-a-named-set-a-chain-opens-for-live-updates.md)
answers the three, and it is built:

- **The grammar** is `slot "NAME" { action = "drop"; match = "from"; timeout =
  "1h" }` inside a chain, the name the firewall's own. The model holds the slot
  and never its members.
- **In the kernel** a slot is `slot-NAME-4` and `slot-NAME-6`, sets with
  per-member timeouts, and a rule for each at the head of its chain, ahead of
  every written rule. The rule's comment carries the slot
  (`slot=NAME match=from timeout=N`), so `ncfg_nft_rule_slot` reads it back for
  drift and for the undo copy, and the reader of written rules never sees it as
  a hand edit. Members are never drift.
- **Written live** with `ncfg slot add SLOT ADDRESS [LIFETIME]` and `ncfg slot
  remove SLOT ADDRESS`, the `slot_set` request at the `root` tier, straight to
  the kernel as one audited transaction. A name the document does not open is
  refused as a static value. `--at` carries it, to one host or many.
- **Carried across an apply**: the replacement dumps each declared slot's sets
  first and writes the members into the new ones in the same transaction. What
  is left of a member's lifetime becomes its timeout, rather than the original
  timeout plus the kernel's `expires`: a kernel refusing `expires` on an added
  element would refuse the whole table.
- **The window** carries a chain's slots through a Save (`slot_list` in the
  client and the GUI, since `slots` is a Qt macro); it has no editor for one.

`tests/live/firewall.sh` proves each against a kernel in a namespace: the sets
and rules as nft lists them, the order in the chain, a converged plan with a
member present, a member and a timed member carried across a replacement, a
slot no longer declared gone with its members, and the daemon's live write,
removal, the static-value refusal and a network refused.

- **Across a reboot**: each slot's members are recorded in
  `/var/lib/netcfgd/slot/NAME` (`NCFG_SLOT_DIR` moves it) after every live
  write and replacement, and the first apply with no table writes them back,
  less what lapsed meanwhile. A quarantine is not open from boot.

**Open:** the narrower tier, "this slot
and nothing else", waits for a writer that is not an operator; zones (layer
three) are not built -- what a zone is waits on the holder (the register) --
and presets (layer two) are, in 10.910. `ncfg status` lists each slot's
members under its rule, by address: what is left of a member's lifetime would
change the observation every second, so it is not shown.

## 10.908 The fields nothing read leave the model, and DNS's five are reached (0339)

The holder's answer of 2026-11-23: what the language cannot reach goes, unless
it has behaviour and an obvious need. Done in groups, each with the witnesses
re-blessed (pre-release, so a minor change under 0038):

- **A DHCP lease's settings.** `dhcp4` carries no fields now -- its
  `hostname_mode`, `client_id`, `metric`, `request_options` and `backend` are
  gone, and so are `dhcp6`'s `mode` and `rapid_commit`. dhcpcd runs on the
  operator's `dhcpcd.conf`, and the client's metric comes from the interface.
- **A route's `scope` and `proto`, and a prefix reference's `index`.** `proto`
  stays in `ncfg_route_t` as the planner's: a route it removes carries the
  protocol the kernel reported. A reference names its source's first prefix.

- **A hook's `run_as` and `timeout`.** A hook runs as root and is stopped at
  60 seconds; the GUI's hooks table lost its two always-default columns.
  `ncfg_hook_run_within` takes the bound explicitly so the group-kill test
  still runs in one second.
- **The DNS `exec` mode and the RA `exec` backend**, with the script hand-off
  and `ncfg_dns_scopes_json` that existed only for it. The RA one was never
  implemented; the DNS one ran a script as root with the whole policy.
- **A device's `match`** (`mac`, `path`, `driver`, `name_glob`), which nothing
  read: a device is named. Renaming by property would be a feature of its own.

A document that still carries one is refused by name ("carries `index`, which
this build does not know"), which is the reader's rule for every unknown
member. Nothing outside the tests and the fuzz seeds wrote them.

**And the five with behaviour and an obvious need are reached.** A DNS scope
takes `options` (resolv.conf's line), `transport` (`plain` or `tls`) and
`dnssec` (`no`, `allow`, `yes`), each also as a `dns_`-prefixed top-level key
with wire numbers of their own (`scope.c`); a server takes resolved's spelling,
`address:port#name` or `[v6]:port#name`. Each mode delivers what it can --
resolved gets `address:port#name`, `dnsovertls` and `dnssec` per link; unbound
`address@port#name` and `forward-tls-upstream`; dnsmasq `address#port`; the
resolv.conf modes the options -- and the document refuses the rest by name,
so a TLS upstream is never written into a plain resolv.conf and a port is
never silently 53. `https` stays in the model and is refused: nothing netcfgd
drives speaks it. The renderer writes all of it back, and the mutation sweep
made validation share the language's name check (`ncfg_dns_sni_valid`) and
port range, since a document holding `#a/b=c` rendered text that would not
compile.

**Closed by 10.916, and kept for its reasoning:** resolved was told `dnsovertls` and `dnssec` only where a scope
states them, as it is told `domain` -- so a scope that stops stating one leaves
resolved's last per-link value until `resolvectl revert`. A revert before each
delivery would close it at the cost of a moment with no servers on the link;
not done without measuring that on a machine running resolved, which this one
is not. **A cheaper close, read from systemd's source 2026-11-23 and not yet
measured:** the D-Bus link setters `SetDNSOverTLS` and `SetDNSSEC` take `""`
as unset (stored as the invalid sentinel, logged as "default"), so telling
resolved `""` where a scope states nothing would hand the link back to the
global setting with no moment lacking servers. Current `resolvectl` turns `""`
into NULL and calls the Varlink `io.systemd.Resolve.Link` methods instead
(NEWS, 263), whose handling of NULL, and the versions where either path
exists, were not read. So it waits on a machine with resolved, still. **Closed by 10.916**, measured
under systemd 257: `""` hands each back, and the delivery says it every time.

## 10.907 The fuzzer reaches the firewall's readers

`c/fuzz/kernel_bytes.c` read nft tables and chains and nothing else, so the
largest parser in `nft.c` -- `ncfg_nft_firewall_rule_read`, which takes
whatever is in netcfgd's table, a hand edit included -- had never been
fuzzed, and neither had the forward, MSS, offload, flowtable and generation
readers. All six are in the harness now, with ten seeds written from one full
replacement (a logged guard's two marked rows, a range with a reset, an ICMP
type with a station prefix, a schedule, a forward-chain rule, a port forward,
the clamp, offload and its flowtable), each kept only where its reader took
it, so every seed is known to reach its parser. Five minutes of libFuzzer,
5.9 million inputs, found nothing.

**The same lens over every parser**: of the readers of outside bytes the
headers declare, rtnetlink's link, address, route and bridge-VLAN dumps, tc's
qdisc and redirect readers and the `tcmsg` decoder, and nl80211's wiphy
description were reached by no target either -- the observation reads the
first four on every pass. They are in `kernel_bytes` too, each record freed on
either answer as its header allows, with nineteen `seed-rtnl-*` replies
captured from a namespace holding a VLAN-filtering bridge, a veth with both
families' addresses and routes, a VLAN, a VRF, fq_codel, cake and an ingress
redirect to an ifb -- each kept only where its parser accepted it. No radio
in a namespace, so wiphy has no seed of its own. Five more minutes, 4 million
inputs, 2460 edges: nothing.

## 10.906 An IPsec tunnel's device leaked its names on every free

`make c-san` on 2026-11-22 found five leak reports, two causes. The
interface-kind release freed every arm but `xfrm`, so the three strings an
xfrm device carries -- `report_writer`, `connection`, `child` -- leaked on
every document freed since 0323 made the kind: in the daemon that is every
reload and every plan of a machine with an IPsec tunnel. And a kind block the
compiler refused kept whatever it had read before refusing; the mutation
sweep in `lower_test` reached it with an xfrm block missing its `if_id`. The
release now frees `xfrm`, and the device lowering releases a refused kind for
every kind rather than trusting each lowerer to clean up. The sanitized
suite, 129 groups, is clean after; the same tests leaked before.

**`gcc -fanalyzer` over all of `src/` the same day**: 60 warnings, two real
-- a dhcp6 address source and an `advertise` block each leaked what they had
built when the next allocation failed, fixed -- and 58 false positives,
mostly ownership handed to a struct or an out-parameter, `dup2` onto the
standard descriptors before exec, and counts the analyser cannot tie to their
arrays (`cli/secret.c`'s ten, `config_load.c`, `canonical.c`). Re-running it
is worth it only for new code; the list of what it says and why it is wrong
is in this entry's commit.

**The shape**: a release that lists arms by hand beside a `kind_arm` switch
that lists them again, and the arm added later reached one list. Nothing
checks that the two agree except a sanitizer run, which is not in `check`.

## 10.905 An icmp guard counts in its protocol's family only

An `over` rule with no address is one meter and one rule per family
(10.885), and that held for `protocol = "icmp"` too: an IPv6 meter beside
`meta l4proto icmp`, a rule no packet can match. nft prints it as `icmp type
echo-request update @over-...-6 { ip6 saddr ... }` and refuses to load that
back ("conflicting network layer protocols specified: ip vs. ip6"), so a
ruleset saved from a machine with an icmp guard would not restore. Found by
the sabotage run for 10.904. Now `icmp` counts in IPv4's meter alone and
`icmpv6` in IPv6's, and an icmp guard whose addresses are all the other
family's is refused at plan time, naming the protocol. A machine carrying the
old pair gets one table replacement after the upgrade, as any rule shape
change does. `tests/live/firewall.sh` saves and reloads a ruleset holding one.

## 10.904 A guard may log: the mark's top bit is netcfgd's

The holder answered the marks question on 2026-11-22: reserve `0x80000000`.
[0338](doc/decision/0338-the-top-mark-bit-is-netcfgds.md) has the shape. A
logged `over` rule's log clears the bit, counts the meter, sets the bit and
logs; its verdict's rule matches the bit where the meter was and clears it.
The reader takes those two shapes and no other, both rows observe as
`marked`, and a routing rule's `fwmark`/`fwmask` or a WireGuard `fwmark` on
the bit is refused at compile time.

**The live proof is behaviour, not a listing**: five pings through a logged
guard of two a minute get two replies, and the meter written in both rules
(the shape 0330 refused) gets one. nft's own encoding of the three mark
statements was measured with `nft --debug=netlink` before writing them.

The reader also stopped ignoring a `bitwise`'s XOR: before, a hand edit
flipping bits in a mask read back as the plain mask. Only the mark is ever
written with one.

## 10.903 The device dialog edits an IPsec tunnel's device

An `xfrm` device was the last kind 10.895 found the window refusing whole, its
block holding fields no form had: the dialog named it unmodelled rather than
save it emptied. It has the four now -- the interface id its connection's
`if_id_in` and `if_id_out` carry, the account the updown runs as, and
strongSwan's connection and child for `ncfg tunnel up` -- read by
`ncfg_client_device_config` and written only where given, so an absent one
stays strongSwan's or root's. An id of 0, which the kernel refuses, is refused
in the form. The four waivers in `tool/form-unread-keys.txt` are gone, which
`form_coverage_gate` asked for once the reader mentioned them.

`gui/tests/device_load.cpp` saves one with its id, connection and child and
one with its id alone, both compiling back unchanged, and one with
`report_writer`, which the daemon refuses from a caller that is not uid 0 --
naming the key, which a form that dropped it could not provoke. A form that
stops writing `child` fails the first. `radio` stays refused, its phy having
no field in the form.

## 10.902 The global tab sets the hostname, the confirm window and the drift policy

Three of the window's gaps 10.895 listed as shown read-only, each in its own
drop-in (`50-hostname`, `50-confirm`, `50-drift`) that leaving the field at its
default removes, the shape `50-regdom` and `50-offload` already have.
`gui/tests/global_load.cpp` writes each through a real daemon, has a hostname
the compiler refuses left unwritten, and removes all three. `locked`,
`connectivity` and `remote` stay text-only: `remote` decides who on the estate
may change this machine, which is a change to make in the file on purpose.

## 10.901 Every firewall rule counts, and the window says what each matched

The inventory (10.895) put counters next after logging and parked them on the
reading back that would make a count worth having. Built:
[0337](doc/decision/0337-every-verdict-rule-counts.md). Every verdict rule
carries a `counter` before its verdict, as nft 1.1.3 writes one; the reader
takes the count and the planner compares only that a rule carries one, so a
count is never a difference and a rule an older build wrote, with none, is
replaced by the first plan after an upgrade (`nft_test`). `ncfg status` ends
each rule's line with `: 3 packets, 252 bytes`, and the window's firewall tab
has a `matched` column, a written rule's kernel rules summed by
`ncfg_client_firewall_counts`. Counts start again whenever netcfgd replaces the
table, which it does whole on any firewall change; the status comment and the
tab's note say so.

`tests/live/firewall.sh` reads every listing with the counts taken out, since
the namespace's own traffic sets them, pings loopback three times and finds
three packets on the `ping` rule and none on `nd`, then plans nothing. A
reader that drops the count fails that check. Every expected `nft` line in the
file gained `counter`; no other live script or hull rig expects a verdict's
text. `gui/tests/firewall_counts.cpp` drives the tab against a real daemon: as
a user, where nothing is installed, each rule reads `not counted yet`; as root
in a namespace, which `make live` runs it as, three pings read `3 packets` on
the rule they matched and `0 packets` on the other -- the daemon's status, the
client's sum and the view end to end. A view keying the counts wrongly fails
four of its checks.

**armsr passed whole on 2026-11-22** with 10.897's packaging change: the
package built by OpenWrt's arm64 toolchain installs, runs the router test and
survives sysupgrade, as before b2a594ab.

## 10.900 Flow offload's chain and flowtable were named with an nft keyword

Found finishing 10.899's lens on the whole of the malta document with NAT and
flow offload: the saved ruleset **did not load at all**. 0319 named the chain at
the forward hook and its flowtable `offload`, which nft's grammar takes as a
keyword, so `nft -f` stopped at `chain offload {` -- and it loads a file whole or
not at all, so a machine restoring its ruleset at boot with flow offload on
would have come up with no tables, anybody's. Measured against nft 1.1.3's
grammar: `offload` and `flowtable` are refused as a chain's name and `offload`
as a flowtable's; every other name netcfgd's table uses, `mss` and the `over-`
meters included, loads.

Both are `fastpath` now (`NCFG_NFT_CHAIN_OFFLOAD`, `NCFG_NFT_FLOWTABLE`). A
table an earlier build wrote reads as not netcfgd's, so the first plan after an
upgrade replaces it -- measured: two `offload` objects, one replace, then two
`fastpath` ones and nothing to do. `tests/live/firewall.sh` saves a ruleset with
flow offload in it, flushes, loads it back and plans; with the old name it fails
both checks. 0319's text still says `offload`; this entry is what supersedes the
name, and nothing else of 0319 changes.

## 10.899 A ruleset loaded back with `nft -f` was not netcfgd's any more

Found checking 10.898's lens -- what else does nft not take back as netcfgd wrote
it -- with the malta rig's document on x86: `nft list ruleset`, `nft flush
ruleset`, `nft -f` of what was saved. The load succeeded, and afterwards the
port forward, its reflection and its return path read as `a comparison netcfgd
does not write`, and the next plan replaced them. nft compiles a prefix from text
as a load of its **leading bytes** -- `198.51.100.0/24` as three bytes at the
source address, with a mask only where the prefix is not byte-aligned -- where
netcfgd writes the whole address masked. One match, two encodings, and the
readers took only netcfgd's. A machine restoring its ruleset at boot the
ordinary way would have had netcfgd rewrite its table every boot. Both readers,
the firewall's and the forward's, take either now, and report the same CIDR text,
so the planner compares them equal. `tests/live/firewall.sh` and
`tests/live/port_forward.sh` save, flush and load the ruleset back and plan;
narrowed back to the whole address, each fails that check.

**And the warning it raised printed a stray byte**: `ncfg_nft_rule_uplink`
refused a rule at two places without writing a reason, and the observer logged
its uninitialised buffer. Both refusals say what they refused, and the observer's
reason buffers start empty.

## 10.898 A per-source meter printed as `8/error`, and a saved ruleset would not load

Found by 10.897's listing, on MIPS and then on x86 alike: `over = "8/15m"` was
written as `limit rate over 8` per a 900-second unit. The kernel takes any unit,
but nft has words for a second, a minute, an hour, a day and a week only, so
`nft list ruleset` printed `limit rate over 8/error`, and a ruleset saved with it
failed to load with `nft -f` -- the SSH guard 10.885 exists for broke anybody
saving their firewall the ordinary way.

**The same bucket is now written in a unit nft has a word for**: 8 in 15 minutes
is 32 an hour with a burst of 8, the burst unchanged and the time one packet
costs (unit / rate, 112.5 s) unchanged, which is all `nft_limit` computes from.
The reader takes the count from the burst and the window from unit x burst /
rate, so the document's `8/900s` is what it reads either way; a window no unit
divides keeps its own seconds as before. **It accepts only the encoding this
build writes**, so a meter an earlier build installed reads as not netcfgd's
and the first plan after an upgrade writes it again -- measured: an old build's
two meters printed `8/error`, this build planned one replace, and after its apply
both read `32/hour` and the next plan had nothing to do.
`tests/live/firewall.sh` saves the ruleset, flushes it and loads it back with
`nft -f`; the old encoding fails four of its checks.

## 10.897 Layer one's new encodings on a big-endian kernel, and two rigs that made no package

`make hull-malta` -- OpenWrt's malta-be kernel in qemu-system-mips, netcfgd built
with OpenWrt's musl toolchain -- had last passed on 2026-11-13, before state sets
reached its document and before 0329 to 0336 existed at all. nft keeps some values
in host byte order, so an encoding copied from what nft writes on x86 can be right
there and wrong on big-endian, and only a big-endian kernel says which. Its
`wider.conf` now carries every one of them: a state set, a port range, ICMP and
ICMPv6 types, a per-source meter, a tcp reset with a rated log, a GRE rule from an
address, an sctp port, a forward limited to a source and the MSS clamp; `guest.sh`
asks `nft` for each. **All eleven are there as nft writes them on the MIPS kernel,
and the second plan has nothing to do** (2026-11-22): the reader agrees with the
kernel in that byte order too. The same document passes on x86 in a namespace.

**The rig had made no package since 2026-11-18.** `tool/openwrt_apk.sh` gained
`packaging/netcfgd_select.sh`, the ipsec hook and the example config in b2a594ab,
and the malta and armsr payloads copied only the procd script beside it, so the
package step failed and the guest had no netcfgd to install. Neither rig is in
`make hull`, which is why nothing said so. Both copy the whole of `packaging/` and
the example now, so the tool can grow without the rigs falling behind it; malta
passed whole with the change. armsr has the same change and passed whole with it
too (10.901).

## 10.896 A stopping user host missed one ask in a loaded run -- OPEN

`c/tests/host_user.sh`'s last check asks `status --at` forty times while the
user host stops and starts under it. On 2026-11-21 one run of `make -C c test`
failed it, *1 of 40 were not answered*, while GUI test builds were loading the
machine; three reruns alone answered 120 of 120. Nothing the run was testing
(`secret_get`, 3e209e76) touches the host or fuzznet. **Not explained**: the
window the check exists for -- a client meeting the stop and waiting for the
lock, or a host begun again that the far side takes for nobody's copy
(fuzznet's sec 910) -- is the candidate, and a candidate is not a cause. The
script threw the failing ask's error away; it now prints it, so the next miss
says which.

**Not reproduced under load either** (2026-11-22): eight runs of the script
with a busy loop on each of the 24 CPUs answered 320 asks of 320. CPU contention
alone is not the condition; the 2026-11-21 load was compiles, which also
contend for disk and memory. It stays open until a miss prints its error.

## 10.895 What the firewall language and the window cannot say, inventoried

Asked by the holder on 2026-11-21: the SSH guard had no translation until
`over` (10.885), so how far is the firewall from what operators write in
iptables and nftables, and what does the window not expose? Read from
`lower_firewall.c`, `nft.c` and the dialogs, with two claims spot-checked
(`invert` is lowered and no dialog writes it; port ranges are refused). The
rule keys are `protocol port from to interface out_interface state translated
mac hours days over`, on `accept`, `drop` and `reject`, in `input`, `forward`
and `output` -- the vocabulary [0294](doc/decision/0294-layer-one-is-named-rules-in-netcfgds-own-table.md)
called whole for a first version, which left out rate limits, marks, logging,
sets and raw text on purpose. `over` has since taken the first.

**As it stands after the run of 2026-12-12/13** (10.996 to 10.1011; the
inventory as first taken is in git, `git log -S"no ranges, no source port"`):

- **Matches.** Conntrack state; time of day; MAC and OUI with `host_list:`;
  a spoofed source, the reverse-path check (10.1013);
  interfaces by exact name or `eth*` pattern; addresses, ports and ranges,
  source ports, protocols by word or number, ICMP types, TCP flags, packet and
  conntrack marks, DSCP, the sending user and group -- and the negation of each
  (0345, 0331, 10.997, 10.1004, 0333, 10.999, 0346, 10.1002). Address lists by
  `@host_list:NAME` (10.1005) and live sets by `@slot:NAME` (0340).
- **Rates and counts.** Per source or per destination, in packets or bytes
  (`over`, 10.885, 10.1009); for the whole rule, the same (`limit`,
  `limit_over`, 10.1000, 10.1010 -- which is ingress policing); connections
  per source (10.1001); a counter on every verdict (0337).
- **Actions.** accept, drop, reject with a TCP reset or an ICMP type
  (0332, 10.998), `continue` with marks, DSCP or `notrack` set (0346), an
  htb class chosen (10.1008), `log` (0330), and `jump`/`goto` into chains of
  the firewall's own (10.1011).
- **Chains.** input, forward, output; prerouting and postrouting at mangle
  priority, and the raw hooks for `notrack` (0346); the firewall's own
  (10.1011); zones over them (10.927).
- **Translation.** Masquerade, or source NAT to a fixed address (10.1007);
  port forwards of one port or a range, to a host or to this host's own port
  (`@self`, a redirect), from a source (0336, 10.1006); MSS clamping (0334);
  flow offload (0319).
- **Queuing.** A root qdisc; cake shaping both ways through an ifb; an htb
  tree with classes chosen by the firewall (10.1008); per-client caps (10.928,
  10.1009); policing (10.1010).

**Not built**, and nothing in the tree asks for them yet: interface groups
(`iifgroup`); address sets fed from a file or a URL; conntrack helpers,
zones and expectations (loaded by name when built: 10.1014); `quota`, `numgen`,
`queue` to userspace, `dup`, `fwd`, `tproxy`, `synproxy`, `osf`, `socket`;
NAT64; tc filters other than the firewall's priority. Each would be a key
on 0294's vocabulary, as every item above was.

**The window**, against the language, as it stands after 10.1012: every item
this inventory listed as having no structured control has one -- a bridge's
timers and a routing rule's `invert` (below), `xfrm` (10.903), hostname,
`on_drift` and `confirm` (10.902), flow offload and the global DNS servers and
search (below), and `radio`, `mesh_point`, `locked`, `connectivity` and the
global DNS `domains` (10.1012). `remote` stays read-only, for the reason
10.1012 gives. What the window still cannot write back it refuses to save
over, naming it: a global DNS server's port or SNI, resolv.conf's `options`,
DNSSEC and the transport. The files tab edits any of it as text.

**What follows, in order of what a router needs first:** logging and
counters (a firewall that drops in silence cannot be debugged), port ranges
and ICMP types, MSS clamping, `reject with tcp reset`, then the window's
missing keys. Each firewall item is a key on 0294's vocabulary rather than a
new layer, the way `over` was.

**Logging is built**, the same day:
[0330](doc/decision/0330-a-firewall-rule-may-log-at-ten-a-minute.md), `log = true`,
a kernel rule of its own ahead of the verdict's, rated at ten a minute, and
beside `over` since 10.904: the meter is counted once, in the log's rule, and
handed to the verdict's in the mark's reserved top bit
([0338](doc/decision/0338-the-top-mark-bit-is-netcfgds.md)). Counters are built too,
on every verdict rule and read back into `ncfg status` and the firewall tab:
[0337](doc/decision/0337-every-verdict-rule-counts.md), 10.901.

**Two of the window's gaps were data loss, not gaps, and are fixed.** The rule
dialog and the device dialog save a block whole, and their readers never read a
rule's `invert` or a bridge's `forward_delay`, `hello_time`, `max_age`,
`ageing_time` and `priority` -- so a Save turned an inverted rule inside out and
took a bridge's spanning-tree timing away. Both are fields now. An `xfrm` or
`radio` device is refused by the dialog rather than saved without its block.
`tool/form_coverage_gate.py` had not looked at routing rules or at any device
kind's own table, which is how all of it got past; it holds both now.

**Port ranges are built**:
[0331](doc/decision/0331-a-port-range-is-a-string-in-the-port-list.md), `port =
[27015, "6000-6010"]`, one kernel rule per range as per port, read back as
`port_range`. ICMP types are built too:
[0333](doc/decision/0333-an-icmp-rule-may-name-its-types.md). MSS clamping and
counters followed (below), and marks (0346), source ports and the rest of the
list in the run summarised above.

**The window sets the global DNS servers and search domains** beside the mode,
in the DNS tab's own `50-dns`, and flow offload in the global tab's `50-offload`.
The DNS tab had been listing blanks for the servers it showed: the client read
each server as a string, and the document holds `{"addr": ...}`. A global block
holding what the tab cannot write back -- a server's port or SNI, `domains` --
is refused rather than saved without it.

**MSS clamping is built**:
[0334](doc/decision/0334-an-uplink-may-clamp-the-tcp-mss.md), `clamp_mss = true` on
an interface, a chain of its own in netcfgd's table, measured against what nft
1.1.3 writes. It was first parked here as large and unused; the router aim
(M4, M5, the OpenWrt routers next) is reason enough, which is what the run's
goal-gap walk said.

**The tunnel protocols are built**:
[0335](doc/decision/0335-a-rule-may-match-the-tunnels-netcfgd-builds.md), `protocol` takes
`gre`, `esp`, `ah`, `sctp`, `ipip` and `sit`, so a drop-policy input chain can let
in the GRE, IPIP, SIT and IPsec tunnels netcfgd itself builds without `any` from
the peer. The undo copy's protocol reader had a table of its own that would have
turned each of them back into `any`; it is the inverse of the reader's word now.

**A port forward may be limited to a source**:
[0336](doc/decision/0336-a-port-forward-may-be-limited-to-a-source.md), `from =
"198.51.100.0/24"`, matched in the forward and its reflections and nowhere else.
`tests/live/port_forward.sh` connects through it from the source named and is
refused from another network.

**Settled by the holder 2026-11-22: netcfgd reserves the top bit,
`0x80000000`** ([0338](doc/decision/0338-the-top-mark-bit-is-netcfgds.md), 10.904). Logging
beside `over` (0330 refused the pair) needed the log's rule to evaluate the
meter once and tell the verdict's rule the answer, and a mark is how one rule
tells the next: `meta mark set mark | BIT` in the log's rule, `mark & BIT` in
the verdict's, the bit cleared first so a packet arriving with it set matches
nothing. The cost is that bit, which policy routing (`rule { fwmark }`, a
WireGuard `fwmark`) also reads; the compiler now refuses either naming it.
`log` on an `over` rule, the SSH guard's own case, is built. `reject` answers tcp with a reset
where asked: [0332](doc/decision/0332-a-reject-may-answer-tcp-with-a-reset.md).

## 10.894 A pin move left fuzznet's old objects in the link

`make bridge-test` failed on 2026-11-21 with `multiple definition of
'fzn_status_write'` while nothing in the bridge had changed. fuzznet renamed
`wire/status.c` to `wire/status_message.c` between the two pins this tree
moved across (10.893), and the bridge links **every** object under
`fuzznet/build` (`FUZZNET_OBJS`, asked of `nm` for `main` and nothing else),
so the old `status.o` from 02:53 sat beside the new one. `c/Makefile` has the
same shape behind an archive, where it is worse: `ar` keeps both members and
the linker takes the first that defines a symbol, so a stale copy could be
the one linked without a word. It cleared its objects only when the compiler
or flags changed (10.715).

Both now clear fuzznet's objects when the fuzznet commit changes: the bridge
keeps `.built-from` beside them, and `c/Makefile` adds the commit to the
`.built-with` it already compared. Measured: the first bridge build after the
change said "fuzznet is at c20c1a66... its objects from before go" and the
three bridge tests passed.

**And older than this:** a second `make -C bridge` relinked
`netcfgd-remote`, because its rule listed the phony `fuzznet` and `client` as
prerequisites, breaking *a second make writes no file*. It names files now:
the client's archive, behind a `FORCE` rule that runs the client's own build
(which rewrites the archive only when something changed), and a stamp,
`.fuzznet-built`, touched only when a fuzznet object is newer than it. The
link line is unchanged -- the objects, not an archive, since an archive would
drop members nothing references. Measured: a second `make` wrote nothing; a
touched fuzznet object and a touched client archive each relinked; the three
bridge tests passed.

## 10.893 fuzznet c20c1a66: the idle memory back, and 240 KB of text more

fuzznet answered 10.892's signal within the hour: the +736 KB was zeroes
written over calloc'd memory, not a table -- its 1024-row value-rate table
cleared after calloc, and each persist cache memsetting a 128 KB bucket
table, which made them resident (fuzznet project.md section 1343). Taken
at c20c1a66, 274 commits past 23e4f46. `make rss-node` reads 6,472-6,652 KB
with the daemon's own anonymous memory at 2,760 KB, below the 2,948 of
before b54490a; the limit comes down by its rule to 6,980.

The same pin adds 281,832 bytes installed (text 2,276,451 to 2,517,217),
all fuzznet's: its node, search, contacts and members work. Taken on the
11-07 and 11-13 precedent, with the attribution in `size-budget.txt`, and
the figure sent to fuzznet, since a tenth more flash is what a router
pays; fuzznet holds it open as its project.md section 1345, asking which of
it an embedded node can never reach so its embedded profile (its section
922) can leave it out. The whole C suite passes on the pin, and so do the budget, bss,
ledger, module-order and linkage gates.

## 10.892 `make check` whole: four gates red, three of them for days

Run whole after the 10.885 and 10.889 misses (gates skipped after a
commit), it found, besides what 10.889's note covers:

- **module-order** (red since 4e64e931, 2026-11-10): `compile/lower_device.c`
  and `model/canonical.c` included `ncfg/ops.h`, sys's, for
  `ncfg_ops_parse_mac` -- a text parser. Moved, byte for byte with its helper
  renamed (checked by script), to `model/value.c`, declared in `value.h`,
  which `ops.h` already includes; the name stays, its fourteen callers being
  mostly in sys and apply.
- **ledger** (red since 10.877): `socket-protocol.md` 6.3 had no rows for
  `link.set_link_modes` and `link.set_rings`; both cut traffic, as `action.c`
  says -- a PHY retrains, a ring resize resets the NIC.
- **size**: 1,520 bytes over the 3% tolerance on 2,600,016, crossed by
  10.891; raised to 2,679,536 with the 98 commits since 11-13 named in
  `size-budget.txt`.
- **rss-node** (red since fuzznet b54490a, 2026-11-13): measured either side
  of that pin in worktrees, 6,524-6,540 KB before and 7,304-7,312 after,
  RssAnon 2,948 to 3,684 -- all of it the pin, level since (this morning's
  a0587972 reads the same as now). Limit raised by its own rule (peak +
  328, now 7,704) and the measurement sent to fuzznet's inbox, since 736 KB
  idle matters on the routers.

**Measuring an old commit in a worktree rewrote the main fuzznet
submodule's `core.worktree`** to the scratch worktree: the older
Makefile's submodule step ran there. `git status` in the main tree then
failed in the submodule. Restored to `../../../fuzznet`, its checkout clean
at its pin; the nested submodules were untouched. Next time, look at
`.git/modules/fuzznet/config` after such a measurement.

## 10.891 Docker on a ring box drops the failover; the plan says so

ml350 runs Docker (read on the box: `dockerd` up, `br_netfilter` loaded,
`/proc/sys/net/bridge/bridge-nf-call-iptables` 1). With that switch on, a
frame crossing a bridge from one port to another passes every table's IP
forward chain, and Docker leaves `ip filter/FORWARD` dropping by policy.
With -01 as the ring's root (10.889), ml350 is the box the path between
-01 and -03 goes through once their cable is cut, so the failover would be
dropped there -- on the one day it is needed, and silently.

Measured in `make hull-storage-ring`, with ml350 given br_netfilter, the
switch and a dropping `ip filter/FORWARD` (the hwsim image gains
`nftables` for it): before the cut every box reached the others; after it,
-01 and -03 did not reach each other or ml350 for the 281-291 s the rig
waited. Nothing of netcfgd's can fix that from its own table -- the
strictest verdict across tables wins (0294) -- and the per-bridge
`nf_call_iptables` only adds to the global switch, it cannot exempt one
bridge from it.

So the plan says it. The observation keeps, beside the neighbouring filter
chains, the forward chains whose policy drops (`forward_droppers`, as
`family table/chain`) and br_netfilter's two switches (absent where the
module is not loaded); and every bridge with two ports or more, when a
dropping chain of a family whose switch is on exists -- or the document's
own `forward` drops -- gets a warning naming the chain and the remedy:
`iptables -I DOCKER-USER -i BRIDGE -o BRIDGE -j ACCEPT`, or the switch set
to 0. The rig now checks ml350's plan says it, inserts that remedy in
nft's words, and the ring heals in 13-14 s as before. `plan_input_test`
holds the four cases (warned; not with the switch off; not for the other
family's chain; not with nothing dropping).

For the holder's boxes: ml350 needs that DOCKER-USER rule (or the switch
off) before the ring is relied on, and any other box that comes to run
Docker the same. Whether Docker's own containers need the switch on is
Docker's question; the rule is the narrower change.

Once, in the run without the remedy, ml350's first jumbo ping to -01 was
lost before any cut -- not forwarded traffic -- and reached after it; it
did not recur with the remedy. Unexplained, seen once.

## 10.890 Taken over from ifupdown, a Devuan box mounted no network filesystem at boot

The takeover rigs (10.884, 10.886) switch within one boot and never boot
again, so they never saw where netcfgd lands in the boot. Read from the
images after the switch: `networking` gone from rcS (`K09`), `mountnfs.sh`
at `S09` in rcS, and netcfgd at `S01` in **rc2** -- its script said
`Default-Start: 2 3 4 5` and `Required-Start: $remote_fs`. rcS runs whole
before rc2, so everything in it that wants the network ran before netcfgd
existed, and `$remote_fs` *is* the network filesystems, which cannot wait
for the thing they need.

**Worse, nothing mounted them at all.** With `ASYNCMOUNTNFS` at its
default, Devuan's `mountnfs.sh` only waits for NFS under /usr and /var; the
mounting is `/etc/network/if-up.d/mountnfs`, which ifupdown runs as each
interface comes up, once the last `auto` one is up. netcfgd runs no
if-up.d hook. So a box switched from ifupdown would boot with every NFS
and `_netdev` line in its fstab unmounted. ml350's one such line today (-03's
home) is `noauto`, mounted on demand and untouched by this; any line without
it -- the NAS mount made automatic -- is what it would have hit. ml350's
other if-up.d hooks (resolvconf, ethtool, openvpn, bridge, wpasupplicant)
act on `interfaces` stanzas, which the translated documents carry instead.

Two ways to fill the facility were measured and refused. `$network` is
`+networking +ifupdown` in /etc/insserv.conf, and a second definition in
/etc/insserv.conf.d is not merged: Devuan's OpenRC reads LSB headers
through `lsb2rcconf`, which reads the same files, and run on a header
with `$network +netcfgd` in insserv.conf.d it still expanded `$network`
to `networking ifupdown` alone. Providing the name `networking` would
make netcfgd and ifupdown's script two providers of one name, which
insserv refuses while both are installed.

So netcfgd takes `networking`'s slot by its own name. Its script starts in
rcS (`Default-Start: S`, `Required-Start: $local_fs`, `Should-Start: udev`,
`X-Start-Before: mountnfs`; dbus dropped, being rc2's and only
netcfgd-nm's), and a new `netcfgd-wait-online` -- the systemd unit's
counterpart -- runs after it and before mountnfs: `ncfg wait-online 30`,
then what the if-up.d hook's `do_start` does (rpcbind and nfs-common where
an NFS line needs locking, `mount -a` of the network types and of
`_netdev`, between `pre_mountall` and `post_mountall`). It never fails the
boot. Under OpenRC the switcher now puts a script whose header says
`Default-Start: S` in `boot`, where Devuan's OpenRC had `networking`,
rather than `default`, which runs after everything in `boot`; and it
enables netcfgd-wait-online without starting it, as it does the systemd
unit.

Held by both rigs: after the switch netcfgd, then netcfgd-wait-online,
then mountnfs in rcS (sysv-rc), or both in `boot` (OpenRC), and running
netcfgd-wait-online mounts a `_netdev` tmpfs line in fstab, standing in for
NFS. `tests/live/select.sh` checks the runlevel and the enable-not-start.
A real boot is not in either rig: hull machines run their payload as the
boot, so what is checked is the order insserv and OpenRC computed and the
script doing its part, not a cold boot end to end.

## 10.889 The storage ring heals around a cut cable; a bridge takes `max_age`

The holder chose the bridged storage net (2026-11-21: "bridged, possibly
with STP"), settling 10.887's open question. Spanning tree is not optional
in it: three boxes with two ports each, cabled box to box, close a ring,
and with `stp = false` the rig's boxes lose each other (10.887). So each
box bridges its two ConnectX-3 ports with STP on.

A ring is cabled for its redundancy, so `make hull-storage-ring` now cuts a
cable -- both ends of a forwarding segment down, as a pulled cable drops
carrier at both -- and every box must reach the other two again. **The cut
measured is the hard one**: the segment the box holding the blocked port is
not on. That box loses no link of its own, so classic spanning tree (the
kernel's; RSTP needs mstpd) unblocks its port only once the root's
information there has aged out, then listens and learns. At the kernel's
`max_age` of 20 s that took 28 to 30 s; a cut beside the blocked port took
8 to 9. Half a minute is an NFS stall the holder would notice.

**So a bridge takes `max_age`**, in seconds like its other timers, through
every layer `hello_time` goes (document, observed record, plan comparison,
apply, renderer, witnesses -- a minor bump), refused outside the kernel's
6 to 40 at compile time. 802.1D wants `2 x (forward_delay - 1) >= max_age
>= 2 x (hello_time + 1)`; at `forward_delay = 4` and the default hello of
2 that is exactly 6, and the ring heals in 13 to 16 s, which the rig now
holds to 20. -01, the NAS, takes `priority = 4096` so it is the root: both
its links forward and the port that blocks is on the ml350 -- -03 cable,
which carries neither box's NAS traffic; the rig checks that too.

Each box's storage section is then

    device eth2 { mtu = 9000 }
    device eth3 { mtu = 9000 }
    device br-storage {
    	mtu = 9000
    	bridge {
    		members       = ["eth2", "eth3"]
    		stp           = true
    		forward_delay = 4
    		max_age       = 6
    		priority      = 4096	# on dl180g6-01 only
    	}
    }
    interface eth2 { config = "null" }
    interface eth3 { config = "null" }
    interface br-storage { config = "10.1.0.X/24" }

with the port names whatever mlx4_en gives the ConnectX-3 once its ports are
in Ethernet mode, which is the boxes' setup and not netcfgd's.

During the suite run for this change `node_store_trouble.sh` failed its
recovery check once ("when it has room the line goes") and passed three of
three alone: it waits 60 s for a pressure that comes down a step per 30 s,
which is tight under the suite's load. Nothing here touches it; noted as
intermittent, not explained.

**`make packaging` had been red since 10.885, and I had not run it.** Its
privilege gate named `over` and `max_age` as keys nobody had classified
(both ordinary: one narrows what a drop matches, the other is a timer like
`hello_time`), and its form gate named `over` as a member the GUI's
firewall dialog neither read nor declared -- so saving any rule in the
firewall tab rewrote the document without the SSH guard, leaving its
drop to match every new connection. The client reads `over`, the dialog
shows it as "only over" and writes it back, and `firewall_load` loads a
guard, saves unchanged and compares; it fails with the dialog's write
line removed.

## 10.888 The plan offers the whole-machine remedy that works on this machine

On the Devuan rig (10.884) `ncfg plan`'s warning that ifupdown also holds
the interfaces led with a systemd drop-in -- `mkdir -p
/etc/systemd/system/netcfgd.service.d` and a `systemctl daemon-reload` --
on a machine systemd does not run, with `netcfgd_select.sh` in the last
sentence. And for ifupdown it was wrong under systemd too: the drop-in
conflicts with NetworkManager, systemd-networkd, connman, wpa_supplicant
and ModemManager, never with ifupdown's `networking`.

The message offers one whole-machine remedy now: the drop-in where systemd
runs and the contender is one it conflicts with, the switcher otherwise.
`ncfg_contender_describe_on` takes whether systemd runs, so
`contention_test` asks both ways: NetworkManager under systemd names the
drop-in, without systemd the switcher and not the drop-in, and ifupdown the
switcher even under systemd.

## 10.887 The coming storage net, bridged in a ring, simulated

The holder's boxes are to get ConnectX-3s in Ethernet mode, two ports each,
cabled box to box with no switch (system-notes, 2026-11-20); whether each
box bridges its two ports or routes a subnet per link was the holder's, and
was settled bridged on 2026-11-21 (10.889). Both shapes are things netcfgd already expresses -- a `bridge` with
`stp`, or addresses and `routes` per port -- so this measures the one that
can go wrong: the bridged ring, ml350 to -01 to -03 and back, where spanning
tree must block one port or every broadcast circles for ever.

`make hull-storage-ring`: three vms, two segments each forming the ring,
each running `ncfg apply` with its two ports in `br-storage`, STP on,
`forward_delay = 4`, MTU 9000 on the ports and the bridge, and its 10.1.0.x
address. Every box reaches the other two with an 8972-byte ping that may
not fragment, a second plan has nothing to do, and across the ring exactly
one port blocks. With `stp = false` the boxes fail their check and nothing
blocks. virtio-net stands in for mlx4, and the machines run the host's
kernel: hull's microvm kernel has no bridge module, which was the first
run's failure.

The document each box needs, for the holder's choice of a bridge (10.889
adds `max_age` and the NAS's priority to it):

    device eth2 { mtu = 9000 }
    device eth3 { mtu = 9000 }
    device br-storage {
    	mtu = 9000
    	bridge { members = ["eth2", "eth3"]; stp = true; forward_delay = 4 }
    }
    interface eth2 { config = "null" }
    interface eth3 { config = "null" }
    interface br-storage { config = "10.1.0.X/24" }

with the firewall's NFS rules naming `br-storage` where they name `ib0`
today.

## 10.886 Taking over ml350's shape: OpenRC under sysvinit

10.884's rig on the desktop's shape: `make hull-takeover-openrc` boots the
same payloads on a Devuan excalibur image with OpenRC as the rc system under
sysvinit, as ml350 runs (10.845), so the boot and the switch go through
`/etc/runlevels`. `nas.sh` tells the two apart by `/run/openrc` and checks
OpenRC's runlevels there rather than `/etc/rc?.d`, which nothing reads.

**It found the switcher leaving ifupdown enabled.** Under OpenRC
`netcfgd_select.sh` stood a script down with `rc-update del SCRIPT
default`, but Debian's `networking` says `Default-Start: S`, so OpenRC has
it in `boot`: the delete failed quietly, the script stayed enabled, and at
the next boot ifupdown would have configured ml350's interfaces beside
netcfgd. It deletes the script from every runlevel `rc-update show -v`
lists it in now. `tests/live/select.sh`'s stand-in `rc-update` answers
`show -v` as such a machine does, and its check -- `networking` out of
`boot` -- fails with the old line and passes with the new. Both rigs pass,
sysv-rc and OpenRC.

## 10.885 A firewall rule can count per source: `over`

The one rule of the servers' `rules.v4` with no translation (10.884): an
SSH chain whose iptables `recent` match dropped an address's ninth new
connection within 900 s. `over = "8/15m"` on a `drop` or `reject` makes it
match a source address's packets only past that rate, counted per source;
kept in the model as `"8/900s"`, written back as that, and part of the
rule's digest only where set, so no earlier digest moves.

**In the kernel it is nftables' meter**: a set per family in netcfgd's
table (`over-<digest>-4` and `-6`, flags `timeout` and `eval`, keyed on the
source address), and per family a rule loading the source address and
updating the set with a `dynset` that carries a `limit` -- packets, rate
COUNT per window, burst COUNT, inverted so it matches over the rate. The
bucket holds COUNT and refills COUNT per window, so the COUNT+1st of a
burst is the first dropped and a persistent source gets one try per
window/COUNT after; an entry idle for a window expires. That is near
enough to `recent --hitcount 9 --seconds 900` to guard the same door,
and is said in the example as what it is.

**Two things it needed beyond the rule.** The transaction's audit admits a
`NEWSET` now, only in netcfgd's table and only named `over-`. And the
reader decodes the `dynset` back into the rate, because the planner
compares the installed table with the document by decoding both: a rule it
could not read was "somebody's hand edit" on every pass.

Only in `input` and `forward`, and only on `drop` or `reject`: in `output`
the source is this host, and an `accept` past a rate lets in what the rate
is for. A rule naming addresses counts in the families they name; one
naming none counts in both.

Verified: `nft_test` (two meters and two rules, each read back as
`8/900s`, the transaction passing the audit; an IPv4 source making it one
of each; the rate in the digest), red with the reader answering one more
than written; `lower_test` (kept as `8/900s`, refused on an accept, in
output and when unreadable; the renderer refusing a rate it cannot write,
which its extreme-value sweep found); `render_test` round trip; in a
namespace, `over = "3/1m"` on port 22 opening three connections and
dropping the next three, with `ncfg plan` converged after; and `make
hull-takeover`, the guard dropping the same burst after netcfgd took over
as iptables did before.

## 10.884 Taking over dl180g6-01: simulated, and what it needs

The holder asked (2026-11-20) whether netcfgd can go onto the servers now
and take over from what configures them. Their state was captured by the
system-notes tree that day (its `~/claude`): every box Devuan, sysvinit as
pid 1 -- sysv-rc on the DL180s, OpenRC on ml350 -- classic `ethN` names
pinned by udev, `eth0` by DHCP from ifupdown's `isc-dhcp-client` against a
router reservation on a /16, the storage link `ib0` (QLE7340, IPoIB,
10.1.0.x/24; connected mode and MTU 65520 set by hand and not yet kept), and
iptables-persistent loading a `rules.v4` from `rcS.d`: INPUT DROP,
established, `lo`, ping, NFS only on `ib0`, an SSH chain with a `recent`
brute guard (9 new in 900 s, ml350 exempt), and `rules.v6` accepting
everything. **Live takeover waits**: a 16 TB copy -03 -> -01 runs over
`ib0` on runtime-only state, and -01 gets a fresh install afterwards, the
natural point for netcfgd (system-notes, 2026-11-20).

**Simulated in `make hull-takeover`**: a Devuan excalibur vm booting real
sysvinit with sysv-rc, configured from -01's own `interfaces` and
`rules.v4` (`ib0` written as `eth1`: a vm has no InfiniBand), beside a
router leasing the reserved address and probing from the LAN, from the
admin desktop's address and from the storage net. Phase A is the box as it
is; phase B installs netcfgd as the package does, gives it the translated
document (`tests/hull/takeover/netcfgd.conf`), retires iptables-persistent
by hand and runs `netcfgd_select.sh netcfgd`. **76 checks pass**: the
lease moves to netcfgd's DHCP client with no `dhclient` left, the storage
address stays, iptables holds nothing, the start links are netcfgd's alone,
and from outside the same matrix holds -- ping, ssh on both nets, NFS and
mountd on the storage net only -- with UniFi open for the NAS role and,
because netcfgd's table is `inet`, IPv6 filtered where `rules.v6` left it
open (ICMPv6 accepted, or neighbour discovery breaks).

Found on the way, and fixed or open:

- **Under sysvinit the daemon's log went nowhere**: `start-stop-daemon
  --background` with no output. The first run took no lease and nothing
  said why. The script writes `/var/log/netcfgd.log` now with `--output`,
  asked for only where `start-stop-daemon --help` names it, since beowulf's
  dpkg (still on -01's current install) has no such option and would
  refuse to start netcfgd. OpenRC's script and procd already kept it.
- **A hand install without `/usr/libexec/netcfgd/dhcpcd-hook` takes no
  lease**, and the log says exactly that. The package and `make install`
  place it; the rig had missed it.
- **The firewall handover is by hand**: netcfgd leaves another program's
  table alone, so `netfilter-persistent flush` and `update-rc.d
  netfilter-persistent disable` are steps of the takeover, and
  `netcfgd_select.sh` does not do them. What makes a forgotten step
  visible is `ncfg plan`, which names iptables-nft's tables filtering beside
  netcfgd's -- and named them `filter/INPUT` twice, IPv4's and IPv6's, since
  the chain record carried no family. It names `ip filter/INPUT` and `ip6
  filter/INPUT` now, as `nft list` does; the rig checks both.
- **The switcher named the `dhclient` it ended as left by "networkmanager"**
  when ifupdown had started it: the sweep walks NetworkManager first and
  both start dhclient. It credits a manager now only where its init script
  or unit is installed, and says "whichever manager started it" otherwise;
  what it sweeps is unchanged. The rig checks the sentence.
- **The SSH guard had no translation**: the firewall language had no
  per-source rate limit. **Settled by 10.885**, `over`; the rig checks the
  guard in phase B as in phase A.
- **IPoIB's connected mode is not modelled**, and nothing here has
  InfiniBand to test a native setting on, so the translation is a `pre_up`
  hook writing `connected` to `/sys/class/net/ib0/mode` and setting the MTU
  with `ip`. **Not `device ib0 { mtu = 65520 }`**: a plan sets a device's
  MTU before `pre_up` runs (measured, `ncfg plan` on a dummy `ib0`), IPoIB
  refuses 65520 in datagram mode, and a failed `link.set_mtu` stops the rest
  of the plan -- so `ib0` would never come up. Unverified on the card; the
  first live install is its test.
- **The translated documents for -01, -03 and ml350**, each compiling,
  went to the system-notes tree's inbox (`~/claude`, 20261120T2017Z) with
  the steps for -01's fresh install: a DHCP client netcfgd drives
  (`dhcpcd-base`), iptables-persistent retired, `netcfgd_select.sh`, from
  the BMC's serial console. **One check only the real network can make**:
  netcfgd's dhcpcd sends a DUID client identifier where `dhclient` sent
  none, so a router keying a reservation on client-id rather than MAC would
  lease -01 another address.
- hull's microvm kernel has no `nf_tables`, so the rig's machines run
  `(tuning (vm (profile full)))`, the host's kernel and modules.

## 10.883 The GUI follows a dark desktop, and has Help and About

M8's desktop half, against the list the holder set 2026-11-20 of what a
new GUI in this workspace carries without being asked. Three of it were
missing here:

- **A dark palette on a dark desktop.** Qt hands a TDE or LXQt session its
  light palette, so the window glared white there. `main.cpp` calls
  `qtkit_follow_desktop` once the application exists, except in the TUI;
  `NETCFGD_GUI_THEME=dark` or `light` overrides a desktop that says
  neither. Without QtDBus, so the freedesktop portal is not asked -- the
  desktop's own files and Qt's colour scheme are.
- **Help, holding About**, as hydra, beerssh and fuzzypickles have it: the
  version and the copyright line, the address escaped so
  `QMessageBox::about`'s rich text keeps it.
- **An accessible name on the one control with no visible text**, the
  machine box on the toolbar. The GUI has no icon-only button; its
  controls are in form rows, which name them by their labels.

~~**qtkit is a pinned copy, not a submodule**~~ -- **a submodule at the root
since 2026-11-23**, `qtkit/` at `e6325af`, which differs from the copy it
replaced only in qtkit's own documents and test build; `gui/Makefile` fetches
it at the pinned commit and stops the build where it cannot, since unlike
qtty the window needs it. Verified: the window and the
GUI suite build against `../qtkit` (`theme.cpp` and `flow_layout.cpp` compile
from it), the rule fails naming the path where the file is absent after a
fetch, and a second `make` writes no file. What follows is the entry as it stood: `gui/vendor/qtkit`, qtkit
`ed18c25`, six files -- because qtkit has no remote: a submodule nobody
else could clone would be a broken checkout. ~~**Open, and the holder's:
publishing qtkit**~~ -- **published** (inbox, claude-guidelines,
2026-11-23T12:26Z): qtkit's remote is `funklord/qtkit`, and vendored
siblings sit at the tree's root under their own name (harmonization.md's
inventory, holder 2026-11-23), as `qtty/` and `fuzznet/` already do. **Done
2026-11-23 (676de18d):** `qtkit/` as a submodule at the root, `include(../qtkit/qtkit.pri)`
from `gui/gui.pro`, and `gui/vendor/qtkit` retired.

**The submodules are named by https** (inbox, claude-guidelines,
2026-11-23T13:31Z; harmonization.md settled it that day from snurra's
finding): `fuzznet` and `qtty` are public, and a `git@github.com:` address
needs a GitHub account and a key, so a reader or a CI runner could not clone
this public tree whole. qtkit's submodule, when it lands, is named the same
way.

Verified: the GUI builds with it; `gui/tests/about_menu` (offscreen) finds
Help and About, reads the box's text with the address escaped, and the
machine box's accessible name. qtkit's own suite is what holds its theme;
nothing here drives a dark desktop through the GUI.

## 10.882 netrescue: a gateway that drops pings is still a gateway

Reachable meant a default gateway answering an echo, so under a router
that drops pings netrescue climbed for ever on a network that worked --
listening, forcing, rebinding -- and the listening rung would have put a
second address, picked from what it heard, beside the port's own lease in
the same pool. Two changes. **After an unanswered echo, a completed ARP
entry for the gateway counts** (`ncfg_rescue_arp_resolved` over
`/proc/net/arp`, flags `ATF_COM` and a hardware address not zero): a
router has to answer ARP to route at all, and the echo just sent made the
kernel ask. The report says "(by ARP; it drops pings)". **And a port with
an IPv4 address other than the fallback is not listened on**: its network
has already said what it is.

Verified: `rescue_test`'s ARP cases (complete, incomplete, zero hardware
address, absent); `tests/live/rescue.sh`'s phase 1b, a gateway **in a
namespace of its own** leasing an address and ignoring echoes
(`icmp_echo_ignore_all`), reached at rung 1 by ARP; then with its ARP off
and the neighbour table flushed, the ladder climbs and says it is not
listening on the port with a lease, which keeps only its lease. With
both changes disabled the phase goes red on all three. 35 checks.

## 10.881 `ethtool`'s ring sizes are applied, on virtio-net over PCI

The next fields of 10.877's shape, parsed and applied by nothing:
`rx_ring` and `tx_ring`. Built the same way -- `RINGS_GET` and `RINGS_SET`
in `c/src/sys/ethtool.c`, the observed link's `rx_ring`, `tx_ring` and
their maxima, `link.set_rings` (the fifty-fourth op, disruptive since most
physical drivers reset the NIC to resize, optional since a refusal leaves
the ring as it was) planned by `ncfg_plan_rings`. A ring already the size
asked is left out of the set; a size past the device's maximum is warned
about and not asked for, since the driver would refuse it every pass.
`wol` is now the one field of the block applied by nothing.

**virtio-net resizes a ring only with queue reset, which a microvm does not
have.** The first rig run had `ethtool -G` itself answer `ENOENT`, the same
as netcfgd, on a NIC whose device sat on `LNRO0005`, virtio-mmio: hull's
default vm is a microvm on its own kernel. `(tuning (vm (profile full)))`
makes it q35 on the host's kernel, virtio-net on PCI, where QEMU 10 offers
queue reset; the rig now runs that way, and the link modes pass there too.

Verified: `link_modes_test`'s ring cases (the set leaving an unasked ring
out rather than sending zero, the reply with its maxima, a grown ring with
its inverse, a size past the maximum warned, a ring already right left, a
link with no rings warned); `make hull-link-modes`, now 15 checks, the
rings shrunk to 128 each and read back by `ethtool -g` in the guest -- the
hwsim image carries `ethtool` for that, a reader that is not netcfgd's --
and a second plan with nothing to size: VERDICT ok, and red with the
encoder sending twice the receive size. A diagnostic that called
`ethtool -G` in the rig was taken out once it had answered: it set the
rings itself, and hid the second-plan check in the sabotaged run. Both
witnesses moved, a minor bump.

## 10.880 netrescue answers to NAME.local

The proposal's "always reachable on a direct cable: IPv6 link-local kept on
every port, plus an mDNS announcement". The link-local half was already so
(10.876 checks the kernel's address stays); this is the name. netrescue
answers A and AAAA questions for `--name`.local (`rescue` by default) on
every port, over IPv4 and IPv6, between its two-second looks at the machine
rather than in a thread. **IPv6 is the family that always works on a direct
cable**: a link-local address is on every port the moment it is up, where
an IPv4 one is only on the port the fallback is on. A question is answered
on the port it arrived on, with that port's own addresses, since another
port's are unreachable from where the asker is. One from a port other than
5353 is a legacy resolver's and is answered to it with its ID (RFC 6762
6.7); the rest go to the group, with the cache-flush bit and a two-minute
TTL, as RFC 6762 says of host records. It answers and does not announce or
probe for its name: a rescue box is one host, and two on one cable would
both answer, which is a nuisance and not a hazard.

`ncfg_rescue_mdns_answer` is the only code reading those bytes, as root,
from anybody on the link, so it is pure, tested, and the fifteenth fuzz
target (`fuzz/mdns_query`): names with compression pointers are followed
only backwards and at most eight times. Two minutes, 9.2 million runs,
clean.

Verified: `rescue_test` (A, AAAA without case, ANY with the second record
by pointer; another name, a response, a cut question, a self-pointing
name and an answer too large for its buffer all refused);
`tests/live/rescue.sh`'s fourth phase, a neighbour **in a namespace of its
own** asking from a random port over both families and from 5353 as a
responder would: 10.0.0.250, the port's link-local address, and the group
answer. A neighbour in netrescue's own namespace was the first try, and
its IPv4 question was never answered: the kernel drops a packet arriving
on a port from an address the namespace holds, as a martian, and IPv6 does
not -- a test artifact, recorded so nobody reads it as a responder fault.
Not answering the legacy resolver turns the phase red.

## 10.879 netrescue rebinds a NIC's driver, and says what the kernel said

The proposal's "reload NIC drivers and log firmware errors", built as
**rung 5**, the last: for every port still without a carrier,
`ncfg_rescue_rebind` follows `PORT/device` and its `driver` link and writes
the device's own name -- a PCI address, `virtio11` -- to the driver's
`unbind` and then its `bind`. That is a module reload for one device,
without touching the others the module drives or needing `modprobe`. The
two writes have nothing between them, since a device left unbound is a port
gone until reboot. Then three seconds of `/dev/kmsg`, read from where it
stood before the first rebind, are searched by `ncfg_rescue_kmsg_complaint`
for records naming the driver or the device and saying something went wrong
-- firmware, fail, error, timeout, reset -- and up to ten are reported; or
that the kernel said nothing troubled; or that the log could not be read.
The document at rung 5 is rung 4's: the rebind is netrescue's own act.

Verified: `rescue_test` against a sysfs tree of real links (unbind then
bind with the device's name; a device with no driver and a port with no
device refused with a sentence) and the log matcher; `make hull-rescue`, a
vm whose segment NIC netrescue is told has no carrier while its `device`
link is the real one, so the ladder climbs through the forcing rungs on
virtio-net to rung 5 and rebinds `virtio11` through the real sysfs:
VERDICT ok, the device bound to `virtio_net` again and `eth1` back **with a
new ifindex**, which is the evidence the device really went and came back
-- "bound again" alone would also be true of a rebind that did nothing.

**Open now**: PPP on a serial console, the proposal's last rung (the
name is 10.880); and the stick itself, which is the consumer's.

## 10.878 netrescue listens: an unknown network learned from its ARP

The proposal's rung 4, built as **rung 2**: on a port with a carrier and no
lease, netrescue listens to ARP for `--listen` seconds (15 by default), and
`ncfg_rescue_learn` reads the traffic -- the /24 most of it is in, and its
busiest address as the gateway, since every host asks for its gateway and
the gateway asks for every host. It takes the highest address in
.200-.250 nobody was heard using or probing for (DHCP pools usually start
low), confirms it with an RFC 5227 probe (`ncfg_rescue_address_free`:
sender 0.0.0.0, so no cache learns an address that is not yet taken; an
answer, or another host's probe for the same address, means taken, and the
next is tried), and the next document carries it with a default route
through the gateway. **Before the forcing rungs**, which are now 3 and 4,
because it disturbs nothing and serves the ports they do not: the ones with
a carrier. What was learned is written at every rung after, and forgotten
when its port loses its carrier.

**Listening time does not count against the rung's wait**: found by the
live test, which reached the gateway one rung late because the four
seconds spent listening had already used rung 2's four-second wait.

A /24 is a guess -- right on almost every network a rescue meets and never
wider than the truth; DHCP traffic would say the real mask and is not read
yet, nor is IPv6's router advertisement, which the kernel acts on itself.

Verified: `rescue_test` (learning from a LAN's traffic with link-local
noise and a probe in it, a taken address passed over, too little traffic
saying nothing; the learned address and route compiling at a later rung);
`tests/live/rescue.sh`'s third phase, a far end at 10.46.0.1 asking for its
neighbours and holding .250 without being heard using it: netrescue names
the gateway by its traffic, finds .250 taken by its probe, takes .249, and
reaches the gateway at rung 2. A probe that never finds anything taken
turns that phase red.

## 10.877 `ethtool`'s autoneg, speed and duplex are applied

**They parsed, compiled and were applied by nothing** -- the plan said so
in `warn_unapplied` -- because the encoder for `ETHTOOL_MSG_LINKMODES_SET`
was held back until it could meet a driver: a veth refuses every link-modes
set, and every netlink defect this project has shipped was found by a real
kernel rather than by a careful encoder (`ethtool.h`). netrescue's forcing
rungs (10.876) were the first consumer to need them. **virtio-net is the
driver**: it takes speed and duplex with autonegotiation off, and a hull vm
has one, so no hardware was needed.

Built: `ncfg_ethtool_link_modes_get_request`, `_set_request` and `_merge`
in `c/src/sys/ethtool.c`; the observed link carries `autoneg`, `speed` and
`duplex`, asked of every link beside its offloads and absent where it will
not say; `link.set_link_modes`, the fifty-third op, planned by
`ncfg_plan_link_modes` in `c/src/plan/offload.c`, disruptive (the PHY
retrains) and optional (a driver that will not force leaves the link
negotiating, and the rest of the plan goes on). `wol` and the ring sizes
are still warned about as applied by nothing.

**What is compared depends on what is wanted.** With autonegotiation off,
speed and duplex are the setting and are compared. With it on, the speed
the kernel reports is what the two ends agreed, so only `autoneg` is
compared -- comparing the rest planned a carrier-dropping set on every pass,
and the unit test's sabotage of exactly that goes red.

**A forced NIC with no carrier cannot say its speed** (a physical one
reports `SPEED_UNKNOWN`; virtio does not), which would have left the
planner a choice between never converging and never changing it -- the
second stopping netrescue's 1000-to-100 rung on precisely the ports it is
for. The executor writes `<run>/link_modes/<iface>` after a forced set,
WireGuard's record precedent, and `ncfg_observe_link_modes_recorded` uses
it only where the kernel said autoneg off and gave no speed; a kernel
answer always wins. Measured only in the unit test: no NIC here reports
`SPEED_UNKNOWN` while forced, so the record's live half waits for a real
one.

**And a wrong name in every generic netlink refusal through the executor.**
`ncfg_netlink_send_batch` named a refused request by its message type read
as rtnetlink, which on a generic netlink socket is the family's runtime id:
ethtool's was 22 here, so a refused link-modes set read "RTM_GETADDR
failed". `ncfg_netlink_request_from` already corrected this and the batch
path did not; it does now, for ethtool, WireGuard and nl80211 sets alike.

Verified: `c/tests/link_modes_test.c` (the messages, the merge, the record,
six plans; sabotaging the autoneg-on rule and the kernel-wins rule each
goes red); `make hull-link-modes`, a vm forcing its segment NIC to 100/full
and 1000/full read back through sysfs rather than netcfgd's own netlink,
converging, writing the record, and refusing "negotiate" without stopping
the address -- VERDICT ok, and red with the encoder sending ten times the
speed. Both witnesses moved, a minor bump: `observed.json` gained the
three fields, `plan.json` the op.

## 10.876 netrescue: a ladder of documents, for a box nobody configured

**Asked for by the holder** (2026-11-20, building a USB rescue stick for the
HP G6 servers: "netrescue sounds like something we should have in netcfgd
instead and include that when it's finished"), and proposed through the
inbox by the system-notes tree, whose stick is the first consumer
(`~/claude/rescue/build-rescue-usb.sh`, Devuan, sysvinit). The proposal's
seven rungs and its rejected alternative -- a local language model -- are
recorded in [0326](doc/decision/0326-netrescue-is-a-ladder-of-documents.md),
which is the design: **a fourth name of the multi-call program that writes
one netcfgd document per rung and runs its own netcfgd on it**, climbing
when no default gateway answers an echo by the rung's deadline.

**Built, step one**: `c/src/rescue/rescue.c` (which links are ports, the
document for a rung, the gateways from `/proc/net/route`, the echo) and
`c/src/main/rescue_main.c` (the loop, the child daemon, the report on
standard output, `DIR/netrescue.log` and with `--console` on
`/dev/console`). Rung 1 is DHCP on every port and 10.0.0.250/16 on the
first with a carrier, kept there while it has one; rung 2 listens on ports
with a carrier and no lease (10.878); rungs 3 and 4 force the ports with
no carrier to 1000/full and 100/full; after rung 4 it starts again, asking
the forced ports to negotiate. Ports are taken again every
two seconds, so a USB adapter or a tethered phone plugged in later is a
port at the next tick. `--for` bounds a run from inside, which is what the
test uses.

Verified: `c/tests/rescue_test.c` compiles every rung's document with the
compiler the daemon runs (a quoted speed and a radio taken for a port both
turn it red); `tests/live/rescue.sh` gets a lease through netrescue's own
netcfgd from busybox udhcpd across a veth, reads the default route, has
the gateway answer at rung 1 with the fallback and the kernel's IPv6
link-local address both on the port, then with no server climbs every
rung, keeps the fallback, and goes round. The ports there come from a
sysfs directory the test writes, because a veth has no `device` and is
rightly not a port.

**The forcing rungs are applied since 10.877**, which built what they write:
until then `ethtool`'s `autoneg`, `speed` and `duplex` parsed and were
applied by nothing.

**Open, and the stick's builder's to answer: PPP on a serial console.**
The proposal's last resort turns a BMC's serial-over-LAN into a slow IP
link, and to do it netrescue would have to take a tty from whatever owns it
-- the stick's getty on `ttyS0` and `ttyS1`, and the kernel's console
output, either of which corrupts PPP's frames. So it is a choice between a
serial login and a serial network, made per machine, with a timing
question beside it: after how many rounds of the ladder. **Best guess,
unbuilt:** opt-in, `--serial-ppp TTY`, started only after a full round
with no gateway, the stick's inittab leaving that tty without a getty.
Testing it needs `pppd` in a vm image, which the hwsim image lacks. The
driver rebind is 10.879 and the name 10.880. **The stick needs a DHCP client netcfgd drives** --
dhcpcd or busybox's udhcpc; its isc-dhcp-client is not one -- and should
not also run ifupdown on the same ports. **Ready to try on the stick**
(2026-11-20, after 10.880): the consumer was told so, with what it needs,
in its inbox (`~/claude`, 20261120T1752Z). What an HP G6's own NICs do
under it is that run's to find.

Two findings from building the stick, recorded as the proposal gave them:
ifupdown's `allow-hotplug /eth*=eth` pattern stanza does not answer the
boot script's or udev's `ifup eth0` ("ifup: unknown interface eth0",
measured under a hull pc boot 2026-11-20), where explicit per-name stanzas
do; and on a box with no COM2 an inittab getty on `ttyS1` respawns too
fast and prints on the console every five minutes, so the stick gates each
serial getty on `/proc/tty/driver/serial` showing a UART.

## 10.875 A report directory another account owns is read as untrusted

`report_writer` (10.863) gives a tunnel's report directory to the account a
daemon such as charon drops to -- Alpine's `ipsec` -- and root netcfgd reads
what is in it on every observation. It read with a plain `open`, so two things
that account could place there reached root:

- **a FIFO blocked the reader for good**: reproduced, `ncfg plan` over a run
  directory holding one in `reported.d/ipsec0/` was still waiting when a
  five-second timeout killed it, and the daemon reads the same files. The
  account a network-facing IKE daemon runs as could stop netcfgd.
- **a link was followed**, pointing root's read at any file on the machine;
  what the reader then keeps is only `address=`, `dns=` and the other
  report keys, but the read itself is the boundary crossed.

Report files are read with `ncfg_host_read_regular` now: `O_NOFOLLOW` and
`O_NONBLOCK` on the open, so neither a link nor a FIFO's missing writer is
waited on, then `fstat`, and nothing but a regular file is read; anything else
is skipped like an unreadable file. `ncfg_host_read_file` is unchanged for the
files root's own directories hold, where a link -- a `conf.d` file linked in
-- is ordinary. `c/tests/state_test.c` places a FIFO and a link beside a real
fragment under an alarm: only the fragment is read; with the plain open back,
the test dies on its alarm.

**And what the account writes inside a file is fuzzed now**:
`fuzz/interface_report`, the fourteenth target, asserts every kept value is a
string with no newline and no blank at either end, and every route has a
destination. Its first two minutes found the reader inconsistent with itself:
`trim` treats `\r` as a blank and `parse_route` split only on space and tab,
so a `\r` between a route's words stayed inside the destination -- a route the
planner would then refuse, so nothing worse, but a CRLF report losing routes
for it. Routes split on `\r` too; the input is in the corpus as
`regress-route-cr.txt`, and the next two minutes, 1.9 million runs, were clean.

The other two places netcfgd hands something to another account were read for
the same shape and already hold: a caller's document is created `O_EXCL |
O_NOFOLLOW` in a directory checked to be the caller's alone, and the control
socket gets only its group.

## 10.874 A router hands its network to netcfgd, held until confirmed

The aim is to take over cleanly from the manager a machine has, on procd as
on the other three, and on a router the switcher could not: it knew no
netifd and no procd, the OpenWrt packages did not ship it, and it undoes
nothing when the new manager brings up no network -- "nothing here has been
undone" -- which on a machine with a console is a message and on a router
with none is a lockout. 10.746 rejected taking netifd down on install for
that reason, and left which manager a router keeps to its operator.

So on procd, `netcfgd_select.sh netcfgd` is held, as commit-confirm holds an
apply (0163): netifd is stopped and left enabled, netcfgd started and not
enabled, and the switch recorded in `/var/run/netcfgd-select.pending`, on
tmpfs. `netcfgd_select.sh confirm` disables netifd and enables netcfgd;
without it, a watcher started with the switch -- HUP ignored, the terminal let
go, so the session a switch cuts does not take it along -- switches back when
the window ends, 120 s by default, `--confirm=N` to change, `--confirm=0`
for a switch made at once. A reboot inside the window comes up on netifd,
since nothing was disabled. **A new switch supersedes one that waits**: it
stops the watcher, drops the record and goes on. The first version refused it,
and the holder pointed out what that breaks: the switch back is the commonest
thing to want inside the window, and a script that runs `netcfgd_select.sh
netifd` -- or `none`, on removal -- would have failed for two minutes. Back to
netifd it is made at once, since netifd is still enabled; the same switch
again starts its window afresh. Each watcher acts only on a record carrying
its own token, so one a supersede failed to stop cannot wake and undo a newer
switch. **And it cannot fall back to the unconfirmed state it superseded**,
which the holder asked next: a held switch disables nothing, so until
`confirm` the last confirmed manager is the only one enabled, and every
switch computes its fallback afresh as that one. The same switch again, or a
switch to a third manager, falls back to netifd, never to the unconfirmed
netcfgd; only `confirm` or `--confirm=0` makes an unconfirmed manager stick.
The other rc systems are unchanged: their machines have a console.

`netifd` is a manager the switcher knows, as `/etc/init.d/network`, stood
down ahead of ifupdown, whose sweep takes every udhcpc not netcfgd's and on a
router would take netifd's own while netifd still ran. **procd's `stop`
returns before the process has gone**, measured: netifd still ran when the
switcher went on to start netcfgd, which reads a live netifd as holding its
interfaces. So on procd it waits, up to ten seconds, for procd to list the
service as not running.

`make hull-openwrt-select`, on the 128 MB OpenWrt 25.12 vm with stock netifd:
the held switch, a switch back inside the window made at once and left alone
by the first window's watcher, the same switch again, the window ending unconfirmed with
netifd back and netcfgd gone and nothing disabled, a confirmed switch that
outlasts its window, and the switch back. `tests/live/select.sh` (the
systemd paths, 50 checks) and the select gate pass unchanged. With the
watcher's switch-back made a no-op, the unconfirmed window goes red.

**Open: one failure not explained.** In the first run with the supersede, the
last step -- `netcfgd_select.sh netifd --confirm=0`, with nothing pending --
was reported failed, and the console line carrying it was torn, so its exit
status is not known. Its verdict, which holds the switcher's own output on a
failure, was overwritten by the next run before it was read. Five runs since,
27 of 27 each. Reading that path under `set -eu` found nothing that fails
transiently (`run` swallows a failed `kill`). Non-reproduction is not a
verdict on it; the next failure's `select:` lines are what to read.

## 10.873 `ncfg` waits for a daemon that is starting

Asked in the seconds after the daemon starts, before its node is open
(10.872), `ncfg` said "cannot reach the daemon at .../netcfgd.sock" -- a
socket a daemon with a node never binds (10.738) -- and that the daemon "has
to be running", while it was. A button script (`ncfg pair request`, 0320) or
a hotplug hook at boot is in exactly that window.

Now, where nothing answered and nothing ran but the run directory's
`netcfgd.lock` is held, `ncfg` waits up to ten seconds for the fuzznet face
or the control socket to appear and asks again; if neither does, it says the
daemon is running and has opened neither. A run directory nobody holds fails
at once, as before, and a request that may have run is never sent twice.

**Only a request that would otherwise fail waits.** `ncfg status` and `plan`
do the work themselves where no daemon answers, and they fall back at once as
they always did. The first version waited for them too, and
`c/tests/node_ram_host.sh` caught it: its daemon's fuzznet face is a socket
named elsewhere, never in the run directory, so `ncfg status` there had always
fallen back -- and now spent ten seconds first, past the test's own timeout.

**Whether the lock is held is read from `/proc/locks`, not by taking it.**
A shared lock taken to find out, however briefly, is one a daemon starting at
that moment meets with its non-blocking exclusive lock, and it would refuse to
start ("another netcfgd is running"). An unprivileged caller can read
`/proc/locks` and stat the 0600 file, so the answer does not depend on who
asks. `c/tests/ncfg_waits.sh` holds the lock with `flock(1)`: alone, `ncfg
reload` fails at once; held with nothing opening, it fails after ten seconds
naming the running daemon; held and then taken over by a real daemon, the
question asked during the hold gets the daemon's answer.

## 10.872 An IPsec tunnel runs on OpenWrt 25.12 under procd

`make hull-openwrt-ipsec`: the router is the guest's root namespace on
`hull-openwrt`'s image, with netcfgd's package and OpenWrt's own strongSwan
6.0.7, each under procd, and the far end a second charon in a network
namespace. The connection is an operator's `conf.d` file naming the hook the
package ships, with no `report_writer`. All twelve checks hold: OpenWrt's
`swanctl` service loads the file, its charon is uid 0, netcfgd makes ipsec0
with the if_id, `ncfg tunnel up` brings the child up, the hook writes the
report and the daemon puts `10.98.0.1/32` and `10.99.0.0/24` on ipsec0 by
itself, a ping is answered and counted leaving by ipsec0, and `ncfg tunnel
down` takes the address away.

What getting there found, each worth knowing on a router:

- **The OpenWrt packages did not carry the hook** (`59b0dd35`): they are
  built by `tool/openwrt_apk.sh` and `tool/ipk.sh`, not `make install`, so a
  router following doc/first-run.md section 11 named a command that was not
  there. Nor the example configuration (`3969461a`).
- **`strongswan-minimal` is not enough on 25.12.** charon needs its SHA-1
  hasher to start at all, and IKE fails `KDF_PRF with PRF_HMAC_SHA2_256 not
  supported` -- key derivation failed -- without `strongswan-mod-kdf`, which
  strongSwan 6 made a plugin and minimal does not pull in. An operator
  installs `strongswan-minimal strongswan-swanctl strongswan-mod-kdf` (the
  rig's list is minimal's, less `stroke`, plus vici and kdf).
- **The daemon answers `ncfg` a few seconds after procd starts it** on a
  machine this small, while its node opens; asked earlier, `ncfg` reported
  it missing. `ncfg` waits for it now (10.873); the rig still waits for
  `ncfg status` first, so its checks do not depend on that.

What the rig is not: strongSwan's files are unpacked with `apk extract`,
because OpenWrt's `strongswan` package depends on kmod packages for a kernel
the vm does not run -- the host's IPsec modules go in instead, as
`hull-openwrt`'s dummy does. The tunnel is split, so the vm's own uplink is
never routed into it; the full tunnel and the peer pin are
`tests/ipsec/e2e.sh`'s, in Alpine. 256 MB, not 128, for the far end's charon.

The control: the package built with an empty script for the hook leaves the
report unwritten, and the address, the route, the ping and the count on
ipsec0 go red -- four of twelve; "the virtual IP goes" passes there only
because it never came.

## 10.871 The window brings an IPsec tunnel up

`ncfg tunnel up|down` (10.864) had no control in the GUI, so a person who
uses the window and not a terminal could configure a tunnel and never connect
it. The devices tab now has `bring up` and `take down`, enabled on a row
whose document kind is `xfrm` and on nothing else -- by the document's kind,
which is what the daemon judges as well, since a tunnel the document does not
describe names no connection to ask for. They send `tunnel_set` through a new
`ncfg_client_tunnel_set`, which shares `radio_set`'s request builder: the two
requests carry the same two members. What the window says is what it asked,
not that the tunnel is up; the tunnel's addresses in `links` say that.
The TUI has them too, being these widgets (gui/project.md section 7a).

**The same for OpenVPN and WireGuard: built, by
[0329](doc/decision/0329-a-vpn-is-switched-by-a-block-of-its-own.md)** (the
holder chose option (a), 2026-11-21). The tier was 0327's: `laptop`. The
mechanism needed a language construct, because a drop-in cannot change one key
of an `interface` (a second block must say `override`, which replaces it
wholesale). So `switch NAME { up = BOOL }` is a top-level block that sets the
interface's `enabled`, and `ncfg tunnel down wg0` on a `wireguard` or `openvpn`
device writes it into `conf.d/tunnel-wg0.conf` and applies the interface before
answering; `up` removes the file, or writes `up = true` where the operator's own
block disables the tunnel. An interface held down now stops its OpenVPN or PPPoE
daemon too, which `enabled = false` alone did not. Rejected: (b) an `amend
interface` key-level form, (c) a `global { held_down }` list. The devices tab's
two buttons answer all three kinds; `tests/live/vpn_switch.sh` drives a real
WireGuard link and the fake openvpn through the daemon.

On the devices tab rather than a tab of its own: the row is the tunnel's,
and a VPN tab with one kind in it would be the first of several kinds nobody
has asked to be gathered. `gui/tests/tunnel_buttons` drives it against a real
daemon and a recording swanctl; with the kind check removed and the up button
emptied, three of its nine checks fail.

## 10.870 Debian's strongSwan loads `conf.d` too, under systemd only, as root

0325 left open whether Debian's and OpenWrt's packages load
`/etc/swanctl/conf.d` as Alpine's does. Debian 13 (strongSwan 6.0.1),
measured in a `debian:trixie-slim` container from the packages themselves:
`charon-systemd` ships `strongswan.service`, which runs
`swanctl --load-all --noprompt` after start and on reload, and
`strongswan-swanctl`'s `swanctl.conf` ends `include conf.d/*.conf` -- the
same shape. The unit orders itself after `network-online.target`, which
`netcfgd-wait-online.service` provides.

Two differences matter to an operator:

- **There is no sysvinit or OpenRC script** in any of the four packages. On a
  Debian without systemd -- this host is one -- nothing starts a
  swanctl-loading charon, and the IPsec tunnel needs a service script of the
  operator's until Debian ships one. Not netcfgd's to fill: 0324 keeps
  running charon the init system's.
- **charon stays root.** Started in the container, `/usr/lib/ipsec/charon` ran
  as uid 0 with only `CAP_NET_ADMIN` effective, where Alpine's switches to the
  `ipsec` account. Its updown writes into root-owned `/run/netcfgd` as the
  owner, so `report_writer` is left out on Debian -- the case
  `doc/first-run.md` section 11 already names.

**OpenWrt 25.12.6 loads `conf.d` too, beside a file it writes from UCI.**
From its x86_64 packages (strongSwan 6.0.7), fetched and unpacked with the
tree's apk 3: `swanctl` is built with `/etc/swanctl` as its directory, and
`/etc/swanctl/swanctl.conf` ends with `include conf.d/*.conf` and
`include /var/swanctl/swanctl.conf`. The second is what the procd service
`swanctl` writes from UCI (`/etc/config/ipsec`), whose options include
`if_id` and `updown`; `--load-all` reads both, so an operator's `conf.d` file
works as 0325 says, and UCI is a second way to write the same three lines.
**Its charon stays root**, seen running since (10.872): uid 0 under procd.
The binaries had said so first -- the literal `ipsec` that Alpine's charon
carries for the account it switches to is in neither OpenWrt's `charon` nor
its `libcharon`.

## 10.869 `loop_test`'s roam check waits ten rounds, not two

The C suite failed one check once, "three joins are one roam", while
`make live-alpine` was building in a container beside it; alone,
`loop_test` passed thirteen runs of thirteen. The check gave the loop two
rounds, each bounded by its tick, for datagrams a fake supplicant sends from
another thread, so a loaded machine could end both before they arrived. What
it checks is that the joins come out as one roam, not how quickly another
thread is scheduled: ten rounds now, still stopping at the first that reports
one. Not reproduced under load on purpose -- the reading is from the code and
the one failure, which is recorded as such.

## 10.868 A report writer named for an existing tunnel takes effect at once

10.863 made the report directory with the device, so naming a `report_writer`
for a tunnel already up waited for the device's next remake while its updown
went on writing nothing. `ncfg_apply_report_dirs` prepares the directory for
every existing XFRM device that names one, and runs where the daemon adopts a
document and where a one-shot apply begins; a failure is said and does not
stop the document. Measured both ways in a namespace: a device made without
the key, the key added, and a one-shot apply with nothing to plan made the
directory; a daemon started on an existing device made it at start.
`tests/live/ipsec_report.sh` holds the one-shot case.

## 10.867 An IPsec tunnel authenticated as a commercial VPN is, measured

`tests/ipsec/eap.sh`: `fulltunnel.sh`'s full tunnel with the server proven by
an RSA certificate from a CA made with strongSwan's `pki`, and the client by
EAP-MSCHAPv2 against `eap_id = probe-user` and a password in strongSwan's
secrets, trusting the CA -- the shape of the holder's PrivadoVPN profile. In
Alpine 3.21 with strongSwan 5.9.14: the server's certificate verified, "EAP
method EAP_MSCHAPV2 succeeded", the child came up, the shipped `ipsec-updown`
reported the virtual IP, the default route and the peer, and pings through
`ipsec0` were answered before and after an IKE and a CHILD rekey. So the
authentication a provider hands out changes nothing on netcfgd's side, as 0325
expected; the guide says so now rather than that it was not run. Its first
attempt made ed25519 keys and `pki --pub` would not read them; RSA is what the
probe uses.

## 10.866 `ncfg tunnel up|down`: strongSwan asked from netcfgd

10.864's design, built. The `xfrm` block gains `connection` and `child`, and a
request `tunnel_set` (`interface`, `activate`, `radio_set`'s two members) asks
the daemon to run `swanctl --initiate --child <child> --ike <connection>` or
`--terminate --ike <connection>`. In the `wifi` tier, beside joining a
network: a device name and up or down, no configuration text (0117). **Started
detached and not waited for**: an initiate waits for IKE, and every request is
answered on the loop's thread (0111), so the answer is the protocol's `ok` and
what comes of it arrives as the tunnel's report. Refused by name for a device
that is not an `xfrm` one, for a block naming no connection (or, for up, no
child), and where `swanctl` is not installed; `NCFG_SWANCTL` names another
program, as `NCFG_OPENVPN` does. `ncfg tunnel up|down IFACE` is the client.

`tests/live/ipsec_report.sh` runs the daemon with a `swanctl` that records what
it is asked: up asks for the child of the connection, down terminates the
connection, and a device that is not a tunnel is refused naming it; with
`--child` dropped from the up command, the check fails. The socket witness
gains the request's line (69 now), the document witness the two keys -- an
addition each, minor under 0020; both keys classified ordinary; `proto_test`,
`authorize_test` and `idempotence_test` carry the kind. The guide's section 11
says how. The first version answered with a sentence where the protocol wants
JSON, and the client said "a number with no digits at byte 0" -- the live test
is what caught it.

## 10.865 The container tiers unpack the sources rather than copy the tree

`make live-alpine` and `make live-container` ran `cp -a /src /work` inside the
container, and the tree is 3.2 GB with its build output -- hull's images, the
GUI's Android builds, `.git` -- while a container's writable layer is the
host's `/`, at 94% on ml350g6-01 (10.862's probe met it first and was killed).
Now the recipe makes `dist/live-src.tar` of what git knows -- tracked files,
every submodule's, and untracked ones nothing ignores, 58 MB -- with
`--no-recursion` so a submodule's directory entry cannot bring its build output
back, mounts it, unpacks it, and removes it after the run whatever the result.

Measured on `live-alpine`: unpacked, built, 85 scripts run, the tar removed.
Two failed, and neither was the copy. `select.sh` failed eighteen checks
because the Alpine image has no `/etc/init.d` for its sysvinit and OpenRC passes
(10.842, 10.845) to mount a tmpfs over, so their namespace died and every
count read zero; those passes now run only where `/etc/init.d` exists, saying
so where it does not. `c_supplicant_settings.sh` failed because Alpine 3.21's
wpa_supplicant refuses the `SAE` and `FT-` key managements -- that image's
build, recorded and not changed here.

## 10.864 Bringing a tunnel up from ncfg: what it needs to know, measured

0325 left `ncfg` unable to bring a tunnel up or down. Before the design:
does `swanctl --initiate --ike <connection>` bring the connection's children up
with it? Measured on `tests/ipsec/fulltunnel.sh`'s setup in Alpine 3.21:
**no** -- "initiate completed successfully" and no CHILD_SA; and
`--terminate --ike <connection>` took everything down. So bringing a tunnel
up needs the child's name, and taking it down only the connection's.

The design that follows, not built: the `xfrm` block gains `connection` and
`child` -- what `swanctl --initiate --child <child> --ike <connection>` and
`--terminate --ike <connection>` take -- and a typed request (0117's shape: no
configuration text, a device name and up or down) runs those two as root, in
the `wifi` tier beside joining a network, since connecting the VPN is the same
kind of act for a person at their own machine. A new request kind is an
addition to the frozen socket protocol, a minor bump (0020), with its witness
line and ledger row. Waits on nothing but the work.

## 10.863 netcfgd gives a tunnel's report directory to charon's account

10.862's open step. `device ipsec0 { xfrm { if_id = 7; report_writer = "ipsec" } }`:
when netcfgd makes the device it makes `reported.d/ipsec0/` and gives it to
that account (`chown`, mode 0755), so a charon that runs its updown as
`ipsec` -- Alpine's, measured -- can write that interface's addressing and
nothing else. Named rather than guessed, because the account is the
distribution's build choice. Resolved from `/etc/passwd` as a file, as
`tun { owner }` is, and refused by name where there is no such account rather
than falling back to root. Privileged, as `tun { owner }` is
(`NCFG_PRIV_PRINCIPAL`): it hands a device's state to a principal.

`tests/ipsec/e2e.sh` with the key and no hand-made directory, in Alpine 3.21
with netcfgd built for musl: the directory is `ipsec`'s, the updown writes the
report, netcfgd applies the virtual IP, the tunnel's default and the peer's
pin, two packets leave by `ipsec0` and are answered before and after both
rekeys, a second plan is empty, and the teardown restores the uplink's routes.
Without the key the same run wrote no report (10.862). In a namespace, an
account with no entry fails the create naming it.

A `report_writer` added to a device that already exists is prepared when the
document is taken up rather than at the device's next remake (10.868).

## 10.862 netcfgd and strongSwan in one run, and the account charon's updown runs as

`tests/ipsec/e2e.sh` builds netcfgd for musl inside Alpine 3.21 and runs the
full tunnel of `fulltunnel.sh` with netcfgd doing its part: it makes the XFRM
interface, the shipped `ipsec-updown` writes the report, and `ncfg apply` takes
the virtual IP, the tunnel's default route and the peer's pin from it. Then:
the internet host routes by `ipsec0` and two packets are counted out of it,
pings are answered before and after an IKE and a CHILD rekey, a second plan
has nothing to do, and terminating the tunnel empties the report and the next
apply puts the routes back as they were -- `default via 198.51.100.1 dev c0`
and nothing else.

**Only with the report directory handed to charon's account by hand**, and
that is the finding. On Alpine charon runs the updown as `ipsec` (uid 100)
with no capabilities, measured by a trace in front of the hook -- so in
netcfgd's root-owned run directory `mkdir -p reported.d/ipsec0` fails, and
the hook, which exits 0 whatever happens so as never to disturb charon, wrote
nothing. The earlier probes passed only because their run directory did not
exist yet and `/tmp` let anyone create it. Before that was understood, two
runs reported success they had not earned: the pings were answered OUTSIDE
the tunnel, because the server answers there too -- the script counts packets
on `ipsec0` and names the device now.

**Settled since, by 10.863** (`report_writer`), and hardened by 10.875; what
follows is what this entry said while it was open. The account is
the distribution's choice (Alpine builds charon to drop to `ipsec`; whether
OpenWrt's and Debian's run it as root is unmeasured), so it is named rather
than guessed -- an `xfrm` key such as `report_writer = "ipsec"`, privileged,
with netcfgd making `reported.d/<interface>/` that account's when it makes
the device, so the account can write that interface's addressing and nothing
else. The alternative is netcfgd reading charon's SAs as root
(`swanctl --list-sas`), which needs no account and polls; 0324 set it aside.
Also: the first run of this copied the whole 3.2 GB tree into the container,
whose writable layer is the host's `/` at 94%, and was killed short of filling
it; it copies the C build's 81 MB of sources now.

## 10.861 strongSwan's service loads the connection; netcfgd owns the device (0325)

10.857 planned for netcfgd to load the operator's file with `swanctl`. Measured
first, in Alpine 3.21 with `openrc`: the `charon` service runs `swanctl
--load-all` after starting charon, and `swanctl.conf` includes `conf.d/*.conf`;
it needs `net`, which netcfgd's OpenRC script provides. So
[0325](doc/decision/0325-strongswans-own-service-loads-the-connection-and-netcfgd-owns-the-tunnel-device.md):
the connection and its secrets live in `/etc/swanctl/conf.d/`, strongSwan's
service loads them, and netcfgd loads nothing into charon -- a second loader of
one directory would be a second owner of one charon. netcfgd's part is the
device, its addressing and the peer's pin, and the file binds itself to it with
three lines: `if_id_in`, `if_id_out`, `updown`. The EAP secret is strongSwan's,
not an `@secret:`. OpenWrt's and Debian's services are not measured.

**What is open for IPsec now**: bringing a tunnel up and down from `ncfg` (a
typed request running `swanctl --initiate`/`--terminate`, for the wifi tier);
netcfgd and strongSwan in one run, which wants a hull guest with `swanctl`;
and `install_virtual_ip = no` in charon's settings, which is the operator's to
set and which the guide will have to say.

## 10.860 netcfgd pins a full tunnel's peer to the uplink

10.859 measured that a full tunnel carries nothing unless its peer has a host
route by the uplink. Now the report says who the peer is -- `peer=`, written by
`ipsec-updown` from `PLUTO_PEER`, the contract's "unknown keys are ignored"
letting the writer add it before any reader -- and netcfgd pins it.

**On the uplink, in the uplink's own route list.** When `ncfg_plan_routes_for`
builds an interface's routes it also appends, for every report it acts on that
takes the default route and names a peer, a host route to that peer by the
best-metric default route of the peer's family that is not itself such a
tunnel's -- read from the kernel, since an uplink's default is very often a
DHCP client's and not the document's -- where that route is on this interface.
One list for the forward pass and the teardown (the function's own rule), so
when the tunnel goes down and its report stops taking the default, the pin is
no longer in the list and is withdrawn like any route the document dropped.

`tests/live/ipsec_report.sh` against the kernel: with `default via 192.0.2.1
dev up0 metric 100` installed as a DHCP client would, a full-tunnel child's
report puts `default dev ipsec0` in and `198.51.100.1 via 192.0.2.1 dev up0`
beside it; `ip route get` sends the peer by `up0` and everything else by
`ipsec0`; a second plan has nothing to do; down, the pin goes and the uplink's
own default stays. With the pin switched off, the live check fails.
`plan_reported_test` holds it without a kernel, and a report with no peer
pins nothing. The observed witness carries `peers`: a field added, minor.

Not covered: an uplink netcfgd does not manage -- the pin is planned in the
uplink's own list, so an interface outside the document gets none, and the
tunnel then carries nothing as before. The netcfgd binary here is glibc and
the strongSwan probe's container is musl, so the two have met through the
report and the measured route shape rather than in one run; hull's Alpine or
OpenWrt guests are where they meet.

## 10.859 A full tunnel needs its peer pinned to the uplink, measured

10.858's open question, answered by `tests/ipsec/fulltunnel.sh` in Alpine 3.21
with strongSwan 5.9.14: all of IPv4 into the XFRM interface, the peer reached
only by a default route (host addresses and `onlink` routes, since a
container's `/proc/sys` is read-only and nothing in it forwards), the shipped
`ipsec-updown` writing the report, and what netcfgd does with it done by hand --
the virtual IP on `ipsec0` and `default dev ipsec0` at metric 50, under the
uplink's 100.

- **Without a route to the peer, IKE works and the tunnel carries nothing.**
  The peer resolves to `dev ipsec0`; both an IKE and a CHILD rekey completed
  with no retransmits -- charon's own packets get out -- while pings through
  the tunnel went unanswered: the ESP packets to the peer route back into
  `ipsec0`.
- **With `198.51.100.1/32` by the uplink, added first, it all works**: pings
  answered before and after both rekeys.

So a tunnel whose report carries a default route needs a host route to its
peer by whatever reached the peer before -- which netcfgd, not charon, has to
install, since netcfgd puts the default route there. The updown command knows
the peer (`PLUTO_PEER`). Next: the report gains `peer=`, which the contract's
"unknown keys are ignored" lets the writer add first, and netcfgd pins it.

Also found: **charon runs the updown command with an environment of its own
making**, so `NCFG_RUN_DIR` set where charon started never arrives -- the probe's
report went under charon's own `/run`. The command now takes a run directory
after the interface; the default is right on a real machine.

## 10.858 IPsec, step three begins: the updown command writes the report (0324)

`packaging/hooks/ipsec-updown`, installed as `libexec/netcfgd/ipsec-updown`.
A child of the operator's `swanctl.conf` names it with the interface --
`updown = /usr/libexec/netcfgd/ipsec-updown ipsec0`, beside `if_id_in` and
`if_id_out` -- and charon runs it on the child's way up and down. On
`up-client` it writes `reported.d/ipsec0/<child>`: the virtual IP as a host
address (`PLUTO_MY_SOURCEIP`, or every `PLUTO_MY_SOURCEIP4_n`/`6_n` where
several were given), the far side's subnet as a route (`PLUTO_PEER_CLIENT`,
`0.0.0.0/0` spelled `default`), and any nameservers charon was given
(`PLUTO_DNS4_n`/`6_n`). On `down-client` it empties the fragment. **A fragment
per child, not the single file**: one interface can carry several child SAs,
and with one file each replaces the last -- measured, the sabotage below. An
interface name that is not one, or walks a path, writes nothing.

With `interface ipsec0 { config = "reported" }` that is all it takes today:
`tests/live/ipsec_report.sh`, in a namespace and in `make live`, drives the
command with the environment the probe recorded for two children, applies,
and finds the XFRM interface with the virtual IP and both subnets routed into
it; one child down takes its route and leaves the other's, both down take the
address. With the command writing the single file instead, five checks fail.

**Measured since, by 10.859, and built in 10.860**: a full tunnel needs its
peer pinned to the uplink, and netcfgd pins it. What follows is what this
entry said while it was open. The holder's PrivadoVPN
profile sends all of IPv4 through the tunnel, which reports `route=default` on
`ipsec0` -- and IKE's own packets to the peer must still leave by the uplink,
not into the tunnel they are negotiating. Whether charon's socket bypass
policies keep them out with an XFRM interface, or a host route to the peer is
needed, is for the probe with `remote_ts = 0.0.0.0/0`.

## 10.857 IPsec, step two: strongSwan's half, measured (0324)

0323 left the IKE half to measurement, and this host's strongSwan has no vici
and no `swanctl`, so `tests/ipsec/probe.sh` measures it in Alpine 3.21
(strongSwan 5.9.14): two namespaces, a charon each, IKEv2 with a pre-shared
key, a virtual IP from the server's pool, the client's child SA on step one's
XFRM interface by `if_id`. The SAs carry `if_id 0x7`; charon puts the virtual
IP on `ipsec0` with `install_virtual_ip_on`, or with `install_virtual_ip = no`
reports it over vici and installs nothing -- and placed from outside, as
netcfgd will, the far side answers through the tunnel either way.
`tests/ipsec/twin.sh`: two charons in one namespace, and the second cannot
bind IKE's port. And a child's `updown` command is handed the virtual IP, the
`if_id` and the peer's subnets (`PLUTO_MY_SOURCEIP`, `PLUTO_IF_ID_IN`,
`PLUTO_PEER_CLIENT`) on `up-client`.

So [0324](doc/decision/0324-netcfgd-drives-the-machines-charon-and-places-the-virtual-ip-itself.md):
netcfgd drives the machine's one charon and does not run its own, and each
tunnel's virtual IP reaches its interface through the interface report, which
an updown command netcfgd ships writes -- the operator's child names it beside
the `if_id` lines it needs anyway. No vici client is needed to read anything.
Still to measure: an EAP secret handed over vici rather than written in the
file, which needs a server certificate in the probe. Step three builds
netcfgd's side: the updown command (10.858) -- and, it turned out, not the
loading, which strongSwan's own service does (10.861).

Found on the way, and worth the next person's time: `swanctl.conf` takes no
`;` between keys -- `local { auth = psk; id = srv }` loads as one value and the
whole connection is discarded ("invalid value for: auth"); a relative
`include` in a `strongswan.conf` named by `STRONGSWAN_CONF` resolves against
that file's directory, so charon loaded no plugins and aborted; and a
policy-based server's replies need some route to a device before its policy
takes them.

## 10.856 IPsec, step one: the XFRM interface (0323)

The holder, 2026-11-14: if nothing else is left, do IPsec. [0323](doc/decision/0323-an-ipsec-tunnel-is-an-xfrm-interface-and-the-swanctl-file-is-the-operators.md)
gives the shape: a route-based tunnel, an XFRM interface netcfgd makes, so the
tunnel is an interface like every other; strongSwan driven through `swanctl`,
the connection file the operator's as the `.ovpn` is (0046). This is the
first step, and the one that does not wait on the IKE half.

`device ipsec0 { xfrm { if_id = 7 } }` makes `ip link add ipsec0 type xfrm
if_id 7`: a new device kind, `xfrm`, with one required non-zero key (the kernel
refuses 0, and an IKE connection reaches the device only by the same id).
**The id is observed and compared**: it is fixed at creation, and a device with
another id binds to no SA the connection makes -- up, addressed, carrying
nothing -- so an edited or foreign id is a remake, as a VLAN's id is (0059).
Observed as `xfrm_if_id` on the link, read from `IFLA_XFRM_IF_ID`.

Checked: `lower_test` (an id required, 0 refused); `plan_kind_test` (another
id is a delete and a create naming `xfrm.if_id`, the same id nothing);
`tests/live/links.sh` against the kernel (created with `if_id 0x7` and its
address, edited to 8 and remade with the address back, then nothing to do).
With the comparison removed, both the unit check and the live one fail. The
schema witnesses gain a `k-xfrm` device and the observed field: a variant and
a field added, a minor bump (0020). `bare_ifb`'s size assertion moved to 616.
The suite's own coverage caught two more: the document reader took `if_id = 0`,
which renders a profile the compiler then refuses (its range starts at 1 now),
and the ledger's `link.create`-per-kind witness had to move by hand, as it is
written to. `if_id` is classified ordinary (`tool/privilege-ordinary.txt`):
making a tunnel device is configuring the network, as a VLAN's id or a VRF's
table is.

**Next**, in 0323's order: measure strongSwan's half in a container (Alpine
has `swanctl` and the vici plugin; this host has neither) -- whether netcfgd
runs its own charon, how a virtual IP reaches the interface, and where the
EAP secret goes.

## 10.855 A process any user can start is not evidence of a network manager

10.848 to 10.850 believe connman, iwd and a manager dhcpcd from their processes
-- a name, and for iwd and dhcpcd a command line. **Any local user can start a
process called `iwd`, `connmand` or `dhcpcd`** with whatever command line they
like, and a believed claim makes the supplicant's guard decline to start Wi-Fi
on the radio. So an unprivileged user could switch netcfgd's Wi-Fi off with a
renamed `sleep` -- for connman wherever `/etc/connman` exists, which it does
after a takeover has stopped connman; for iwd and dhcpcd anywhere. Found by
asking who controls each input the new readers trust, which is the question
the fuzz target for them started from.

Now those three are believed only when the system runs them: the process owned
by root, or for dhcpcd by dhcpcd's own user (`dhcpcd`, or `_dhcpcd`), which is
what its manager runs as under privilege separation. A fixture's fake `/proc`
belongs to whoever made it, so the owner of `/proc` counts as root; on the
machine that is root. NetworkManager, networkd and netifd are unchanged: their
claim is a file only root writes, and a process is asked only whether that
file's writer still runs -- networkd as its own user -- so a spoofed one can at
most keep a stale root-written claim alive.

## 10.854 The router test's resolver step waits for the line it checks

`hull-malta` failed at load 30 in `restart.sh`'s resolver step: the wait for
netcfgd to rewrite `lan4.conf` was `grep -q '192.168.7.1'`, which the range's
`192.168.7.100` already matched, so it ended at once ("after 0 s") and the
check ran mid-reload with the file still offering `.53`. The wait and the check
now share one pattern, anchored at the line's end and written for `grep -E`,
since BusyBox's grep on OpenWrt is musl's regex, where `\|` in a basic
expression is not to be relied on; checked against both file states with GNU
grep and with BusyBox in `alpine:3.21`.

## 10.853 `network_arrives.sh` waits for the disable it then reads

At load 33 `make live` failed three checks after `DISABLE [DISABLED] HomeFiber`:
`ncfg status` ran a fixed second later and read the radio before the disable
had reached it, while the script run alone passed. The status path touches
none of this day's contention work. It now waits, bounded by the script's own
`awaits` at fifteen seconds, for status to name HomeFiber, and the checks read
the status taken after; a disable that never shows still fails them. Three runs
alone, all 22.

## 10.852 A sandbox that cannot read pid 1's namespace is not on the host

`make live` after 10.851 failed eight checks in `tui.py`: the plan and events
panes missing, apply's window never shown. The same tree at the start of the
day passed under the same load (45), so it was today's. Inside `unshare -rn`
the TUI's own plan asked the contention check, which asks whether the host's
`/run` is about this namespace by comparing ours with pid 1's -- and pid 1's
`ns/net` cannot be read from a child user namespace, and an unreadable one was
read as "ours". So this host's running connman claimed the test's interface,
and the warning filled the panes. The reading predates 10.848; the new
contenders made it visible.

A root netcfgd can always read pid 1's namespace, and an ordinary user on the
host cannot and is in the machine's namespace all the same, so for both the
answer stays "ours". The process that cannot read it and is not on the host is
one in a child user namespace, so that case is decided by `/proc/self/uid_map`:
the first user namespace maps all of uid space onto itself (`0 0 4294967295`)
and nothing else does. `tui.py` passes; with the decision forced to "ours", the
new check fails.

## 10.851 A fixture's run root takes the machine's `/etc` out of the question

`make live` after 10.848 failed three checks in `network_arrives.sh`: the
daemon never joined the network it was asked to. The script names a fixture
run root (`NCFG_RUN_ROOT`), which switches off the namespace question -- and
`/proc` and `/etc` stayed this host's, where connman runs and `/etc/connman`
exists. So the new connman read claimed the fixture's simulated radio, and the
supplicant guard declined to start a supplicant on it.

The product was not wrong -- unset, a netcfgd in another namespace asks
nothing -- but a named run root is a fixture, and the machine's `/etc` is not
part of it. Now naming one, in the daemon and in `ncfg plan`, sets `etc_root`
to none, so connman, dhcpcd and netifd are not asked; and iwd, judged from a
process's options rather than a file, is asked only where `etc_root` is given,
as the three that describe the machine as a whole. `network_arrives.sh`: 22 of
22. An unnamed run on this host still warns that connman and ifupdown hold
`eth0`.

## 10.850 A dhcpcd running as a manager is a contender, and ifupdown-ng is ifupdown

The shape of 10.848 and 10.849 once more: dhcpcd started with no interface is a
whole network manager -- Raspberry Pi OS's until bookworm, and many minimal
installs' -- taking every interface its configuration does not leave out. It
contends with the dhcpcd clients netcfgd starts per interface, and nothing
here read it.

**Told apart from netcfgd's own by its title**, because dhcpcd retitles itself
and its arguments are gone. Measured with dhcpcd 10.1 in a namespace: the
manager is `dhcpcd: [manager] [ip4]`, one started on an interface `dhcpcd: d0
[ip4]`, and the helpers of either `dhcpcd: [privileged proxy] ...`; before 10
the word was `[master]`. netcfgd starts dhcpcd only on an interface, so a
manager is never netcfgd's. Its claim is every interface but the loopback that
`/etc/dhcpcd.conf`'s `denyinterfaces` does not match and, where
`allowinterfaces` appears, that it does -- fnmatch patterns separated by spaces
or commas, as dhcpcd.conf(5) gives them; Docker's own advice for Raspberry Pi
OS is `denyinterfaces veth*`, which is the case. The remedy is that key. An
unreadable `/proc` finds no manager: the title is the only evidence.

`contention_test` holds a manager with `denyinterfaces`, an older `[master]`
with `allowinterfaces`, and a per-interface dhcpcd that is not one; with the
configuration or the title not read, two checks fail each.

**And ifupdown-ng, Alpine's default `networking`**, which 10.843's ifupdown
read missed: it keeps `/run/ifstate` rather than `/run/network/ifstate`, with
lines `d0=d0 1 explicit`. Measured in `alpine:3.21` with ifupdown-ng installed:
`ifup -a` wrote `lo` and `d0`, `ifdown d0` took its line away. Both files are
read now, the name before `=` the claim in each.

## 10.817 Advertising on OpenWrt 25.12: uradvd

**OpenWrt 25.12 carries no radvd in any feed**, measured 2026-11-12 against every feed's
`index.json` for `aarch64_generic` (base, packages, routing, luci, telephony): `packages` has
`uradvd`, and nothing else sends router advertisements but odhcpd, which is stock. The stock
dnsmasq is built `no-DHCPv6` (its own log line in the guest), so it cannot either. So on the
routers this project is for, `advertise` had no daemon to hand the LAN to: radvd absent,
odhcpd refused by name.

**uradvd became a backend**, `backend = "uradvd"`, and `auto` takes it where there is no
radvd. Chosen over odhcpd because odhcpd is configured only through UCI's
`/etc/config/dhcp` -- the file the stock router's netifd world uses -- where uradvd, like
radvd, is one process per interface netcfgd starts and stops, so the lifecycle in `ra.c`
carries over: a record file under `<run>/radvd/<iface>.conf` holds its arguments one to a
line, and its path rides after `--` (where uradvd stops reading options) as the marker
`ncfg_process_pid_of` matches. uradvd neither detaches nor writes a pid file, so a shell
does both; its reload is a restart, there being no file to re-read, and the program to
restart is the record's `# started as` line, since a command line shows an interpreter
where the program is a script.

Read from `uradvd.c` at the commit 25.12 builds (1e64364d), not from its usage line:

- **`-p`, not `-a`.** Both make a prefix autonomous; `-p` also makes it on-link, which is
  radvd's `AdvOnLink on`. The package's own init script calls `-a` "off link". The first
  version of this backend wrote `-a` and its unit test asserted `-a` -- the test agreed
  with the code it was written beside, which is why `hull-armsr`'s `prefix.sh` asks a
  host on the LAN instead.
- **The default router lifetime is 0**, which tells hosts the router is no default
  gateway; radvd's is 1800. An unset `lifetime` is written as 1800, so one document
  means the same under either daemon.
- **No managed or other-config flag** (both sent as zero), **only /64 prefixes**, at most
  8 prefixes and 3 name servers: each refused under uradvd with its reason rather than
  advertised as something else.

Installing the package enables its init script (`S50uradvd`), which does nothing:
`/etc/config/uradvd` ships `enabled '0'`. The router guide says `apk add uradvd`.

## 10.812 OpenWrt 25.12: netcfgd runs under its procd, and has no package it can install

**OpenWrt 25.12.0, stable since 2026-03, replaced opkg with apk** (apk-tools 3), and 24.10's
security updates end in 2026-09 -- so the routers expected next will most likely run 25.12.
`hull-openwrt` moves to `docker.io/openwrt/rootfs:x86-64-25.12.0` and passes every check
there: procd starts netcfgd and respawns it with the same node key, an edit alone, an edit
as it respawns and a `reload` each apply, a stop holds. The verdict now names the release
that ran, since the image is `netcfgd/openwrt` whatever its base and a store holding one built
from 24.10 would keep running it.

**The package does not reach it.** 10.750's `.ipk` is opkg's, and 25.12 installs apk-v3
packages -- not Alpine's v2 `.apk` either, which `packaging/alpine` makes. Making one needs
apk-tools 3's `mkpkg`, which OpenWrt's own apk 3.0.2 is built without (asked of the 25.12
image). Building apk-tools 3.0.2 from Alpine's source here was refused by this session's
permission check, as code from outside; the other road is the OpenWrt SDK. **The holder's**,
being a build dependency fetched from outside. Until then a router on 25.12 takes netcfgd as
a copied static binary and the procd script, which is what this tier does.

**And a figure that looked alarming and is the rig's:** about 3 MB available while netcfgd
runs, on 25.12 and on 24.10 alike (2.8 MB), netcfgd itself 5.8 MB resident in both. The tier
runs the host's Debian kernel in 128 MB, which leaves 88 MB; OpenWrt's own kernel on malta
left 51 MB of 118 (10.751). So it says nothing about a router, and malta is the tier to read
memory from.

## 10.759 The Rust is retired, and what `make live` said the day before

[0317](doc/decision/0317-the-rust-is-retired.md) is the decision, on the holder's word: retire
the Rust that blocks work or causes extra work. All of it did -- `make check` built the
workspace twice, every shared message was written twice or declared a difference -- and every
gate that read it read only it, measured before anything went. 106,000 lines, 166 files,
eleven make gates -- fmt, clippy, unsafe-policy, executor-policy, test, conformance, agree,
deny, cross, fuzz-rust, nm-containment -- and the nine Python gates 0317 lists.

**`make live` on dcbc20ee, the last run with the Rust in it:** 0 failures; 90 scripts passed;
the Rust test binaries 5, 31 and 17. Six skips, each needing real root, hardware or `nmcli`,
which 10.758's `vm-skipped` covers. It stops at `sandbox_writes.sh` refusing on this sysvinit
machine, by design and last for that reason; `vm-sandbox` runs it under systemd 257.

**What took the Rust's place in the live scripts** is in 0317. Two things went further than
replacing it. `c_wireguard.sh` reads the kernel with `wg` and compares the whole private key
the device holds against the store's, clamped, where the Rust reported only `key_matches`. And
`c/tests/shed_test` now runs in `make live` under `unshare -rn`: its own header says the drop
is observable only from a process with something to shed, `c-test` runs it as a person, and so
the C's privilege drop had never been asserted anywhere. The Rust's `netcfgd-sys` tests were
in `make live` for that reason and the C's equivalent was not.

**A sentence the C printed to operators went with it.** `ncfg_plan_warn_unbuilt` said "That is
not this port catching up: nothing acts on it in the Rust either" -- true and checked against
`crates/` while there were two, meaningless with one. It says "Nothing in netcfgd acts on it,
so there is nothing to wait for" now. Its negative checks in `plan_test.c` and
`plan_gaps_test.c` moved to the new words: left on the old ones they could never fail again.

**`c_daemon_answers.sh` showed that "answered" is not "reached".** With the comparison gone,
the first rewrite checked each verb got a non-empty answer, which the client gives with no
daemon running at all -- it observes and compiles for itself. A reload is the daemon's alone
(`cannot reach the daemon ... this command is answered by netcfgd` without one), so that is
the check that a daemon was there. The same run found `wifi add` now goes through the daemon
and succeeds in a namespace, where both daemons once refused it as "not a radio on this
machine".

**Open, from what went:**
- Five deleted gates held properties the C should hold and has no gate for: every `/etc` path
  written is one the systemd unit grants (`sandbox`), every op the planner can emit has an
  executor arm (`op`), every supplicant setting has a real one behind it
  (`supplicant_coverage`), every config key is classified for privilege (`privilege`), and no
  write failure is dropped silently (`write`). Each read `crates/` and never the C.
  **Four of the five hold the C now (2026-12-12).** `sandbox` and `privilege` were ported as
  `tool/sandbox_gate.py` and `tool/privilege_gate.py`. `op` is the compiler's: the C's executor
  switches in `apply/kernel.c` and `apply/service.c` list every op with no `default`, and `make
  clang` builds with `-Wall -Werror`, so an op added to the taxonomy without an arm does not
  build. `write` is `tool/write_gate.py`, in `make packaging`: a write, rename or sync whose
  result is thrown away, or the `fclose` of a file opened to write, is refused unless cast to
  `(void)`. It found nothing on the day it went in. `supplicant_coverage` is
  `tool/supplicant_coverage_gate.py`: every setting the C sends a supplicant is read back from a
  real one in `tests/live/`, or named in `tool/supplicant-unexercised.txt` with why. Ported, it
  found 20 of 31 read back by nothing; `wifi.sh` and `dot1x.sh` now read back twelve of them
  (WPA2's, a hidden network's scan, one and two pinned access points, roaming's `bgscan`, the
  address policy, PEAP's server checks, EAP-TLS's certificate and key), and eight stay listed:
  the globals an apply sends, which `enterprise.sh` asserts only against a fake supplicant, and
  a mesh point's three, which the wired driver cannot be.
- Under `resolvconf` and `openresolv`, one interface's delivery runs the helper four times,
  twice with an empty `lo.netcfgd` record. Both implementations did it, so the comparison could
  not see it, and `c_dns_delivery.sh` now pins it. Read since: `dns.apply` and `dns.apply f0`
  each deliver every scope, global included, so the second delivery repeats the first.
  Redundant and idempotent; not worth a change on its own.
- `make live-container` now uses `debian:trixie-slim` rather than the Rust image, and the CI
  workflow's jobs build the C; neither has run since (the workflow is off, 2026-09-01).

## 10.748 `radio`: a router's interface is netcfgd's to make

**OpenWrt patches mac80211 to make no interface on a radio.** netifd makes them as it needs
them, so a stock router has `phy0` and no `wlan0`, `device wlan0` named nothing, and netcfgd
could make only a `mesh_point`, whose parent has to exist first. Without netifd, wifi on a router
needed a person with `iw`.

`device wlan0 { radio { phy = "phy0" } }` is a new kind, on `mesh_point`'s pattern: made over
nl80211, never remade by deletion, wanted before it exists. The difference is what names the
radio: `NL80211_ATTR_WIPHY`, read from `/sys/class/ieee80211/NAME/index`, as a phy's number is not
the digits of its name once a driver reloads. A station at first; hostapd or the supplicant makes
of it what it needs. **Named `radio` and not `wifi`**, as `wifi { }` already is the block
beside it saying how it is used. **Rejected: making the interface whenever an access point or a
network names a device that is not there**, which is a typo creating an interface, and needs
somewhere to learn the phy anyway.

**Measured on real OpenWrt** (`hull-malta`): no interface on either radio beforehand, netcfgd makes
both, and a station associates to an access point through the stock `wpad`.

**Which took one fix more**: `SET update_config 0` answers `FAIL` on `wpad`, built with no way
to write a configuration, and that stopped every apply on a stock router. 0015's pin has nothing
to pin there, so a `FAIL` goes on and only no answer at all still fails.

## 10.712 Local requests go over fuzznet: `call ask` first, the control socket behind it

0309 says `ncfg` and the GUI speak fuzznet to the daemon, and only `status`
did. Every request from `ncfg` and from `client/`, so the GUI, the trays and
the NM shim, now goes as `call ask` on the daemon's fuzznet socket, in pieces
past one line. The control socket stays behind it, for a daemon with no node
and for what is listed below. Nothing above the transport changed: the same
line, judged by the same gate, answered by the same dispatcher (0312).

**A request is never sent twice.** `ncfg_fuzznet_ask_here` says whether the
daemon can have seen it. It falls back only where nothing can have run: no
node, nobody listening, or fuzznet refusing the call. Pieces count as nothing
run, since a staged request runs only when asked for whole. Sent and unanswered
is an error, and the client is marked broken. The obvious fallback, "fuzznet
did not answer, so try the socket", would have run an `apply` twice and armed a
second window.

**`ask` is granted to every tier's holder.** fuzznet calls a procedure for the
node's own user unless `local/permit/NAME` grants it, so a GUI user of a root
daemon would have been refused and fallen back: this change would have done
nothing on the machines it is for. `ask` and `askpart` are now granted to
`observe`, `wifi` and `admin`, each named once and root left out. That widens
nothing, because netcfgd's own gate judges each request behind the procedure.

**The wait is five minutes**, as long as an apply can take, against the two
seconds `status` gets.

**Staged pieces are wiped, and go when refused.** Every local client now
stages through `askpart`, so a long `secret_put` or a network with its
passphrase sits there. `part_clear` freed the bytes unwiped, and a request the
reader or the gate refused stayed staged for its minute. The refusal is tested
in `ask_test`. The wipe is by reading only: no test can see freed memory.

**Open, so newline-delimited JSON has not gone yet:**

- **`monitor` is a stream**, and 0312 does not carry one. fuzznet's held stream
  (10.729) carries the kinds, as a fallback; the detail still needs a home.
- ~~A tier of `any` has no grant~~ -- **built by fuzznet as sec 883**, 3b71a88:
  `any=x` lets every local user call a procedure, and is what such a tier
  writes now, for `status` as well. Signalled as inbox 20261104T2251Z.
- ~~**The client still connects to the control socket on open.**~~ It opens on
  fuzznet alone now, where the connect fails and fuzznet answers, with
  `client_test` holding both that and the old sentence for no daemon at all.
- ~~**raidcfgd reads the JSON socket**; the socket cannot go until it has moved.~~
  **It never did.** Written from a misreading of 0309's "adopted", and repeated in
  reports until read against its tree on 2026-11-05: raidcfgd copied the encoding for
  its own daemon's socket, and nothing in its code connects to netcfgd. Nothing outside
  this tree holds the socket up.

**Verified:**

- `client_test`, against fakes: taken over fuzznet, `call ask 0 REQUEST`
  on the wire, sent-and-unanswered an error, and the control socket hearing
  only the one request fuzznet refused. Sabotaged by retrying after a send: three
  checks fail.
- `node_serve.sh`, against a real daemon with its control socket renamed away:
  `plan`, `reload`, and a `config put` long enough for pieces all answer, so
  they can only have come through `ask`. The grants are read back.
- `node_answer_test`: each grant once, root's left out, a name that starts
  another kept apart, and `any` refused.
- `node_fleet.sh`; and live, now on this path: `c_daemon_answers`, `confirm`,
  `config_arrives`, `apply_race`, `remote_tiers`, `control_exposure`, `profile`.
  `make live` as a whole has not been run on it.

## 10.552 The errno was measurable after all, in a vm, and it was the wrong one

"If you need to thoroughly test this kind of stuff you can use a hull VM with a
custom kernel" -- the copyright holder, 2026-10-24, on 10.551's claim that the
kernel's answer could not be measured here. **No kernel had to be built, and
the claim was wrong within the day.** Decision 0291 has the measurement; this
is what it cost and what it changed.

### What made the state reachable

A hull `(backend vm)` guest boots the host's kernel with an **empty module
table** and its own `/proc/sys/kernel/modprobe`. Blocking autoload there leaves
a construct unreachable by the same lookup that fails when it was never
compiled: `nf_tables` asks for the chain type, asks the module loader, asks
again, and returns its own error without regard for why the module never
appeared. So "the modules may be absent, unbuildable or blocked" -- the
sentence 10.551 shipped -- names three states that are one state to the kernel,
and the cheapest of them is a one-line write in a guest.

Neither of the other tiers can do it, which is why this was never measured:
`make live-container` and `make live` share the host's kernel, where both
modules are loaded and a chain type is registered globally.

### What the kernel says, 22 checks in `tests/hull/natcap/`

| state | the answer |
|---|---|
| `nf_tables`, no `nft_chain_nat` | `NFT_MSG_NEWCHAIN` refused, **ENOENT** |
| plus `nft_chain_nat`, no `nft_masq` | `NFT_MSG_NEWRULE` refused, **ENOENT** |
| no nftables module at all | the socket will not open, EPROTONOSUPPORT (93) |

**`EOPNOTSUPP` arrived in no state**, and it is what 0283 and 0287 both
reasoned about and what 10.551's arm hedged on. It is gone from the hint, and
`apply_kernel_test` now asserts it gets nothing: an arm for a code nothing
produces is an untested arm, and its presence is what made the sentence hedge.

Two controls, because three refusals prove nothing on their own: a guest with
the modules loadable applies NAT with all four actions `ok`, and with autoload
blocked a module nothing loaded cannot arrive (`ip link add type dummy` is
refused). Each failing state also asserts its plan held the `nat.replace`,
since a converged machine plans nothing and reports an empty success -- which
is exactly how the first draft of this measured nothing four times over.

### The finding the measurement produced, which is bigger than the errno

**ENOENT cannot carry the diagnosis.** `kernel_nat.c` has always said that
deleting a table which is not there is ENOENT, and that delete is in the
transaction whenever the dump saw the table -- so a table that vanished in the
gap lands on the identical code as a missing module. One errno, three faults,
three different remedies.

The discriminator was arriving with every error and being discarded: an
`NLMSG_ERROR` carries the header of the message that caused it, and
`socket.c:382` already decoded it to spell `RTM_NEWLINK`. It had no name for
anything on the netfilter protocol, so **every nftables refusal in this port's
history read "a netlink request failed"**. `ncfg_nft_message_text` names the
eleven messages netcfgd sends or reads, and the refusal now reads
`NFT_MSG_NEWCHAIN failed` -- which is the difference between "no chain type"
and "no masquerade" stated in the kernel's own vocabulary.

No protocol is threaded to do that, and that is measured rather than assumed:
an nftables message is `(NFNL_SUBSYS_NFTABLES << 8) | kind`, so 2560 or more,
against a largest `RTM_*` of 108. The one collision is `NFNL_MSG_BATCH_BEGIN`,
subsystem 0 type 16, which is `RTM_NEWLINK` exactly; a marker asks for no
acknowledgement and was refused in none of the four states, so it is written
down in `nft.c` rather than guarded.

### Three instrument faults, all of which reported success

The rig's own history is the useful part, because each fault produced a clean
run that measured nothing:

- **`modprobe -r` never unloaded**, netcfgd's table and dummy device holding
  the references, so three states ran with every module loaded. Visible only
  in a state line nobody had asked to be printed.
- **`modprobe dummy nf_tables` loads neither.** The second word is a
  *parameter* of the first module, and the complaint went to a `2>/dev/null`.
  Two states ran with no `nf_tables` while their labels said otherwise.
- **The control on the block tested `sed`'s exit status**, through a pipe, and
  announced "the block is not blocking" directly above the output proving it
  was. A pipeline's status is its last command's.

None of the three would have failed a check, because at that point the script
had no checks -- which is the argument for the rig over a session's one-off
probe, and for the vacuity assertions inside it.

### What is still open

**A probe rather than a refusal.** A hint explains a failure that has already
happened; 0287's red row *before* an apply needs netcfgd to ask what a kernel
supports, and nftables publishes no "list your expression types" request.
Asking by attempting -- a transaction into a throwaway table, rolled back --
is the obvious shape and writes to the kernel to answer a question about it,
so 0291 leaves it to the holder.

**The other ruleset op kinds.** `nat.replace` is one op with one sentence. The
rest of 0283's layers each want one, and each wants a state in the rig rather
than a guess.

**A pinned kernel.** hull declares `(kernel "path:...")` and has not built it,
so the guest runs the host's kernel: the rig can say what 6.12 answers and not
what 5.4 does. The module-blocked state is the same lookup either way, so this
would buy version evidence rather than correctness.

## 10.550 `global { locked = [...] }`, which refuses at plan time

"go ahead", the copyright holder, 2026-10-23. 0290's lock, built on the subject
key from 10.549: a list of subject keys netcfgd may not set, refused by the
planner, with no per-apply waiver.

    global {
        locked = ["mtu:eth0", "addr:eth0/192.0.2.5/24"]
    }

`plan_lock_test` holds it to eleven checks, and the refusal reads:

    locked:  `mtu:eth0` is locked
    lift it: remove `mtu:eth0` from `global { locked = [...] }`

**The `override_with` field names an edit rather than an invocation**, which is
0290's rule rather than a wording choice: a guard's refusal carries `ncfg apply
--allow-disruption <iface>` and a lock has no waiver at all, so naming a flag
there would be a lie in the one field an operator acts on. The test asserts the
absence of `--allow-disruption` for that reason.

### Three things the tree gave for free, and one it refused to

**The model is table-driven**, so one `ncfg_field_t` entry carried the
freeing, copying, comparison and JSON. The hand-written work was the lowering,
the rendering and the refusal.

**No scope entry was needed, and that is the right answer rather than an
omission.** `global` defaults to host-private and the scope table lists only
the keys that travel -- so a lock stays on the machine that declared it, which
is exactly 0290's point: a lock that travelled would let one node's declaration
be distributed to others.

**And the `agree` gate refused the first version.** It compiles the same
configuration with the C and the Rust and compares the documents as values, so
a key the C writes and the Rust does not know makes them differ -- four
fixtures went red. The fix is `NCFG_FF_OMIT_EMPTY`, which is also independently
right: an empty `locked` and no `locked` mean the same thing, unlike
`connectivity.ignore`, where an empty list clears a default and has to be told
apart from silence. With the flag the witnesses are byte-identical and
`answer_test`'s embedded copy of the document response needed no change either
-- both of which I had already edited before finding the flag, and both of
which were reverted.

### The report I wrote and removed

A lock that refused nothing was going to be reported, with a flag per entry
set when it refused something. **It is gone, because a plan contains only
changes**: on a converged machine no lock matches anything, so the line would
fire on every plan -- which is the noise that teaches people to skip the line
that matters.

The hazard it was aimed at is real, and **it is closed in the same session by
the check the report could not be**: a lock whose *class* does not exist can be
known useless without looking at the machine at all. `mut:eth0` and a bare
`eth0` are each warned about once, naming the entry, while `mtu:eth0` is not --
and the warning fires on an entry that can never match rather than on every
converged plan, which is the whole difference.

`ncfg_op_subject_class_known` answers it by **walking the op kinds rather than
from a second list**, so the classes it accepts are exactly the classes
`ncfg_op_subject` can produce and the two cannot drift. The scope half is
deliberately not checked: an interface that does not exist yet is a reasonable
thing to lock in advance, and a class this build does not know is either a typo
or a document written for a newer netcfgd -- which is a thing to say and not a
thing to refuse. 88 bytes, so the installed total is 1180976 of 1181000.

### Two fixture faults, because both were mine

**The MTU is a device's, not an interface's.** The first fixture put `mtu` on
an interface and the document reader refused it: "an interface carries `mtu`,
which this build does not know; a document is refused rather than half read" --
which is the reader doing its job.

**And `link.up` was not planned for that fixture at all**, with or without a
lock, so the assertion "the link still comes up, which a guard would have
stopped" proved nothing in either direction. Replaced with an address beside
the MTU: the lock refuses `mtu:eth0` and the `addr.add` on the same interface
is planned, which is what per-value means and is provable here.

### Measured

`make check` rc=0, every suite passing, the agree gate at 4 configurations
compiled by both programs to the same document, and **the installed size
unchanged at 1180888** -- the lock's code landed inside existing section
padding, which is the likely explanation rather than a measured one.

Schema: a **minor** addition. With `OMIT_EMPTY` a document that locks nothing
renders byte for byte as before, so nothing already written changes; a document
that does lock something carries a key older builds refuse, since this reader
refuses keys it does not know rather than half-reading a document.

### And the plan prints the subject, because the warning promised it

The typo warning says a subject key reads `class:scope` "as `ncfg plan --json`
writes them on each action" -- which was not true when it was written, and is
now. Each action in the plan's JSON carries its `subject`, so **an operator
locking a value copies the key rather than guessing its spelling**. On the
action rather than inside the op writer, because the inverse is written by the
same function and two subjects on one action would be two answers to one
question.

**Blessing the plan witness validated the subject design better than the unit
test did.** 45 actions over a real fixture produced 45 keys, every changed line
in the witness a `"subject"` and nothing else, and they read as intended:
`accept_ra:eth0`, `acl:wlan0/02:00:00:00:00:aa`, `addr:eth0/192.168.1.10/24`,
`backend:eth0/dhcp4`, `bond:bond0`, `dns:host`, `hook:eth0/post_up`,
`iprule:host/100`.

33 of those 45 are distinct, and **every key shared by two actions is one
object with two sides** -- `addr.add` with `addr.del`, `link.up` with
`link.down`, `qdisc.set` with `qdisc.reset`, `link.set_master` with
`link.unset_master`, `ingress.redirect` with its clear. No two different
objects share a key, which is the property the whole design rests on and which
a hand-built fixture could not have shown.

### What is still open, in the order it is cheapest

The guard keyed on subjects rather than on interface names (0289), which needs
a declaration surface for a guard on a subject -- today a guard lives in an
interface block and there is nowhere to write `route:eth0/default`; and a
rule's standing (0287), which needs the capability translation to make its red
row say anything.

## 10.541 The generation check, and a queue-shaped fixture that broke six checks

"do the generation check then, let's try to grow into this, we are never going
to get everything perfect straight away... Approximately right is better than
very detailed/specific and completely wrong." -- the copyright holder,
2026-10-23, after 0283 and 0284 named it as the first thing that does not wait
on a design answer.

**What it closes is the report, not the write.** A transaction is atomic, so
netcfgd's own table is never half-applied; but the conflict list comes from two
dumps taken one after another, and docker, podman, libvirt and `firewalld`
commit tables between them on a real machine. The dumps cannot tell -- each is
well-formed -- so the list names a table that has gone or misses one that
arrived, silently and only sometimes.

nftables offers no compare-and-swap. What it does offer is a counter the kernel
bumps on every commit, so: read it, take the dumps, read it again. Equal means
they describe one ruleset.

`ncfg_nft_build_gen_request` and `ncfg_nft_gen_read` are 40 lines in `nft.c`,
and `observe/netfilter.c` brackets its two dumps with them, **three attempts**
and then a warning. Bounded on purpose: a container host starting a compose
file is a machine whose ruleset changes faster than two dumps take, and the
honest answer there is the last reading plus a sentence saying it may be torn,
not an unbounded retry inside a pass that has a deadline.

### Three details that are the whole correctness of it

**A kernel that will not say is not a kernel that moved.** No generation -- an
older kernel, a netlink this process may not ask -- means no check, and the
observation stands exactly as it did before this existed. The alternative is
three readings and a warning on every pass on such a machine.

**Absent is not zero.** A reply with no `NFTA_GEN_ID` is refused rather than
read as a generation of 0, because a counter can hold 0 and two unrelated
replies would then compare equal -- which is the one way this check could
report a ruleset as settled when it had moved.

**No `NLM_F_DUMP`.** There is one generation, not a list of them, and asking
for a dump of it is answered differently by different kernels -- the sort of
difference that appears on one machine and not another. Asserted in
`nft_test`, flags and all.

### The test says which reading was kept, and the fixture had to change to let it

The retry case answers **different uplinks in its two rounds**: `wan0` in the
torn one, `wan1` in the settled one, plus a conflicting table that only the
second round can see. So the assertion distinguishes a retry from a reader that
noticed nothing and got lucky, which an identical second round could not.
Controlled by making the mismatch unnoticed, where both checks fail.

**And adding a third request to the fixture broke six checks that had nothing
to do with it.** `current_test`'s nftables seam is a *queue*: replies are
served in request order, so the generation request ate the answer meant for the
rule dump and everything shifted by one. The fixture now answers four requests
-- generation, rules, chains, generation -- and the comment at it says why,
because the next request added here will do the same thing again. A fake that
serves a sequence is a fake that encodes the caller's order as a fact.

### What it cost, and what is still open

**128 bytes**: the installed total went from 1176624 to 1176752 of a 1177000
ratchet, which leaves 248. Two extra netlink round trips per observation, both
tiny. 0283's size question is now a near-term one rather than a design-time
one: the next feature of any size raises the ratchet deliberately or lands
outside the default build.

**What no mechanism can close**: a change landing between the second generation
read and the transaction. The write is safe regardless -- atomic, and only
netcfgd's table -- so what remains is a report computed moments before a
change, which is a property of a ruleset with several writers rather than a
defect to fix.

## 10.478 `profile save` through the C daemon refused its own snapshot -- fixed

Found by running the suite on a machine with inotify available, which this one
had not been for the whole of the work above.

`tests/live/c_daemon_answers.sh` fails two checks. The transcript names the
sides: `expected:` is the Rust's and `actual:` is the C's, and what the C says
where the Rust saves is

    ncfg: saving `saved` would not reproduce what this machine is running, so
    nothing was kept. That is a fault in the snapshot rather than in your
    configuration; write the profile by hand and please report it. The two
    differ in a block this cannot name.

So the C's daemon renders the running document, recompiles it, finds the result
unequal and rolls the whole save back -- about a configuration the Rust saves
without complaint. The message asks the operator to report it, which is this
entry.

**It is the daemon path, not the CLI path.** `tests/live/profile.sh` passes and
covers `ncfg profile save` run locally; this one goes over the socket, where
the document being reproduced is the daemon's own `desired` rather than a fresh
compile. That distinction is why two days of renderer round-trip work did not
touch it.

**The polling fallback was hiding it.** Measured across three full runs, same
tree:

    run 4   config watcher polling    c_daemon_answers.sh  all checks passed
    run 5   config watcher polling    c_daemon_answers.sh  all checks passed
    run 6   config watcher inotify    c_daemon_answers.sh  2 check(s) failed

And it reproduces standalone on the inotify path, so it is deterministic here
rather than a race inside a long run.

### Reproduced in forty lines, and the condition is exact

`sh -x` on the script named the step a hand-built reproduction was missing --
`ncfg wifi add TestNet --open`, immediately before the save -- and with the
script's own shape (its own config directory, a run directory beside it,
`--no-apply-on-start`, the five verbs in order) a local probe refuses
identically.

Bisected by omitting one verb at a time:

    all five verbs                     refuses
    without the `extra0` drop-in       saves
    without `secret set`               refuses
    without `wifi add TestNet`         saves

**So it takes a declared device with no interface AND a network, together.**
Either alone round-trips. The secret is irrelevant.

### Three plausible causes ruled out

  * **A stale daemon document.** The daemon's `desired.json` and a fresh
    `ncfg show --json` of the same directory are identical, key for key -- so
    the snapshot is not being rendered from a document that has drifted from
    the configuration.
  * **The writing verbs themselves.** put/rm/put, `secret set` and `wifi add`
    through the daemon do not break it without the device block present.
  * **A bare `device` block alone.** It renders and recompiles cleanly on its
    own, with or without the network's absence.

### Root-caused: the daemon's document is stale, and nothing promised otherwise

Instrumented `write_profile_snapshot` to print the counts, which is the step
this entry named:

    running: nets=0 devs=2 ifaces=1 | to_write: nets=0 devs=2 ifaces=1

**The document handed to `profile save` has no networks**, while
`desired.json` on disk has one and the configuration directory carries
`conf.d/wifi-TestNet.conf`. So nothing downstream is misbehaving: the renderer
is right, `copy_json` is right, `ncfg_render` correctly fails on a refusal and
did not refuse, and `profile save` honestly refuses because a snapshot of a
document without the network cannot reproduce a directory that has it. The
message is accurate; the input was wrong.

Confirmed by changing one thing:

    wifi add, then save                     running nets=0   refuses
    wifi add, then `ncfg reload`, then save  running nets=1   saves

**`ncfg wifi add` writes the drop-in through the daemon and does not make the
daemon re-read it.** Nor does `config put`: both leave it to the config
watcher, which is asynchronous. `config put` gets away with it here only
because three other verbs separate it from the save, while `wifi add` is
immediately before it -- so this is a race between the watcher and the next
request, not a property of either verb.

And the client already claims otherwise: `config put` prints *"stored `extra`
and re-read its configuration"*, which is a promise nothing enforces.

**The operational consequence is not confined to the suite.** A script writing
`ncfg wifi add X && ncfg profile save P` is racing the daemon, and the two
outcomes are a refusal -- which is the good one -- or a profile saved without
the network, depending on whether the watcher has fired.

### Fixed: `ok` now means in force

`wrote_configuration` in `daemon_answer.c` wraps the six kinds that write
something the compiler reads -- the two `config` verbs, the two `wifi` ones and
the two `profile` ones -- and re-reads before the reply goes out. Six, not the
four this entry first named: `profile set` changes the selection and `profile
save` writes a snapshot and a selection, and both change what compiles.

Secrets are deliberately outside it. A `@secret:` reference is a name in the
document and the store holds the value, so writing one changes nothing the
compiler reads.

**The hazard I flagged dissolved on measurement rather than being accepted.**
The worry was that a reload re-materialises every hook, which is the mechanism
behind 10.470's silently disarmed hash control. But the watcher reloads on the
same write a moment later -- measured, `desired.json` ends with the network
even when the save was refused -- so this changes **when** the reload happens
and not **whether**. It adds no recompile and no re-materialisation that was
not already coming, and 10.470's reload was spurious where this one is not:
the configuration really did change. `hooks.sh` passes with the fix in, which
is the check that matters for 0063.

A reload that fails is logged rather than turned into a failed write: the file
is on disk either way, `reload` keeps the previous desired document when the
new one does not compile, and calling the write failed would be the one untrue
answer available.

    c_daemon_answers.sh   all checks passed   (was 2 failed)
    hooks.sh              all checks passed
    config_arrives.sh     11 of 11
    profile.sh            all checks passed
    make -C c test        0 failures

Confirmed suite-wide afterwards: a full `make live` with zero failing checks,
73 scripts passing, and nothing left in `/tmp` by the suite.

### And the lens this defect suggests comes up clean

The shape worth generalising is **a message asserting a fact the code does not
establish** -- "stored `x` and re-read its configuration" was true of neither
half until now. Swept for other success messages making a checkable claim, and
the three sharpest are all honest:

  * *"and removed the credential `%s`, which nothing refers to now"* --
    `wifi_profile.c` recompiles **after** the removal, asks
    `ncfg_secret_referring_to` of the whole document rather than of the other
    networks, and fails closed: a configuration that cannot be read back keeps
    every credential, because removing one on a guess is unrecoverable (0042).
  * *"stored <path> (0600)"* -- measured: the file is 600 and the directory it
    goes in is 700.
  * *"nothing in the configuration refers to `@secret:x` yet"* -- the same
    reference check, run in the other direction.

So this was an isolated claim rather than a habit, which is worth knowing
before anybody sweeps the messages again.

### What was unnamed before this, kept for the method

Which block differs. The Rust's successful snapshot is on record in full and
emits, in order, `override interface dd0`, `override network "TestNet"`,
`override device dd0`, `override device extra0` -- so whatever the C writes,
that is the shape that compiles back. The C's own snapshot was not captured: it
writes, recompiles, compares and removes faster than a 10ms poll of the
directory catches, so the next attempt wants the file held open or the compare
instrumented rather than the directory watched.

The suspicion worth testing first, from `profile_save.c`'s own order: the fold
comes out of `conf.d` before the overrides are collected, so a device declared
*only* in a folded drop-in is no longer declared in the base when
`collect_overrides` runs -- and the `!declared` skip added for 10.418's
invented devices would then drop it. A document carrying a network is what
makes that reachable, and why is the part not yet understood.

## The offload disagreement is not mine to close

`src/observe/offloads.c` reads `ACTIVE` and the executor writes `WANTED`, so a
feature the device forces on is reported on although `link.set_offloads` cannot
move it -- and a document naming it `off` plans that op **on every pass, for
ever**. Measured on this machine: `rx-checksum` is in `ACTIVE` and absent from
`WANTED` on the loopback, on `docker0` and on both WireGuard devices. The
mirror case is the same shape: `WANTED` without `ACTIVE` is a feature asked for
and not delivered, and a document naming it `on` plans it for ever too. It is
the convergence failure this port has found in the NAT pass and twice in
WireGuard.

**I did not close it, and the reason is worth writing down rather than
attempting.** The planner needs a third fact -- *this feature cannot be moved*
-- and `offloads` is a list of names with no room for it. Both ways of giving
it somewhere to live turned out to be decisions above this work:

  * **A new field on `ncfg_observed_link_t`** changes `doc/schema/observed.json`,
    which is a frozen witness both languages read. `ObservedLink` in
    `crates/netcfgd-model/src/observed.rs` carries `deny_unknown_fields`, so the
    Rust would reject the witness outright and its own test would fail. Closing
    it in C alone is not possible; closing it in both is a schema change to the
    on-disk format of the daemon currently managing this workstation.
  * **A member outside the type table** -- filled by the offloads round, read by
    the planner, never serialised -- avoids the schema entirely, but
    `ncfg_observed_free` frees through `ncfg_type_free` and the table is the
    only walk there is, so such a member would simply leak. Giving the model a
    second free path is a change to how every observed type is released.

Neither is a judgement call to make while porting a module, and the first
touches a file the live daemon writes. Raised rather than decided.

**And the flaky Rust test has a cause now.**
`probe::tests::require_lease_false_runs_the_probe_with_no_lease_at_all` failed
again inside a full `make check` and passed on the next run, and this time it
printed one: `cannot run /tmp/ncfg-probe-lease-.../probe.sh: Text file busy (os
error 26)`. `ETXTBSY` from `execve` is a writable descriptor still open on the
script being run -- the test writes it and execs it, and under `cargo test`'s
threads the close and the exec race. Recorded rather than fixed, which is this
branch's rule for the Rust: it is a defect in a test of code being deprecated,
and the cause is here for whoever schedules it.

## 10.60 The packaged install is a machine this tree cannot see

Two reports from one install, arriving while the gui work above was underway.
Decision 0173 has what was decided; what belongs here is what they say about
where the faults were.

**Both are the developer's build and the packaged build differing, and neither
difference had a voice.** Here, the qtty submodule is checked out and
`/etc/netcfgd` is a scratch directory in `/tmp`. There, the submodule may never
have been fetched and `/etc` is behind `ProtectSystem=`. Every test in this
repository runs in the first world.

**The tui one is three defensible pieces making an indefensible whole.**
`gui.pro` compiles the TUI only when qtty is present -- right, since a clone
without `--recurse-submodules` still has to build. `install-gui` makes the
`netcfgd-tui` symlink -- right, since the binary handles the name. `main.cpp`
reads that name only under `#ifdef NETCFGD_QTTY` -- right, since there is
nothing to read it for otherwise. Put together: a terminal command that opens
a window and refuses `--tui` as an unknown option, on a package that built
cleanly. **No single reviewer of any one file would have called it wrong.**

That is the argument for the runtime refusal over a build-time one. A build
that failed for a missing submodule would be worse -- the GUI is meant to
build without it -- so what was missing is the program saying, at the moment
somebody asks for the thing it does not have, that it does not have it.

**The write one is 0171's message doing its job and arriving too late.** The
sentence was right: it named the directory, the errno and `ReadWritePaths=`.
What was wrong is that the machine was in that state from the moment netcfgd
started and said nothing until a button was pressed. **A condition that is
true at startup is reported at startup**, and the general form is worth
keeping: when a diagnostic is good and still feels like a failure, ask when
the condition became true rather than how to word it better.

**The probe writes rather than reads.** netcfgd is root and root walks through
a mode; it does not walk through a read-only mount. `access(2)` and a `stat`
both answer *yes* on exactly the machine the check exists for -- the same trap
`sandbox_writes.sh`'s own header records for its first version, which used a
`chmod` and passed with the fix removed.

**And the control is what makes the check worth having.** A warning printed
unconditionally would satisfy the grep on every machine, so the live test
starts the same daemon on the same directory with no read-only mount and
asserts silence -- plus that it started at all, or the silence would be a
daemon that never ran.

### What is still open, and it is not ours to close from here

The shipped `netcfgd.service` has carried `ReadWritePaths=/etc` since
`aef7d4a` (2026-08-21). A machine without it is running an older unit, a
drop-in that overrides it, or a daemon not restarted since the package moved.
**This tree cannot tell which**, and naming a cause it has not established
would be a diagnosis with unearned authority -- so the message names the
mechanism and the command that shows it (`systemctl cat netcfgd`) and stops.

The packaging question underneath is real and is recorded rather than
answered: `debian/postinst` runs the selector only on a first install, so an
upgraded machine keeps whatever was running and whatever unit it had loaded.
Whether an upgrade should re-select is the copyright holder's call.

## 10.58 Five verbs, one refusal, five answers -- and one that was not true

Reported: *"fix all the `cannot write` bugs when changing config in netcfgd.
Because it happens every time I try to change anything."*

Every config-changing verb was run against a directory it may not write, with
no daemon listening. The table is the whole finding:

    config put      could not write .../conf.d/thing.conf:
                    No such file or directory (os error 2)
    config rm       could not remove ...: Permission denied
    profile save    could not create .../profile/office: Permission denied
    secret set      could not create .../secrets: Permission denied
    wifi add        cannot write ... and nothing is listening on ... -- so
                    there is nowhere to put this network. Start netcfgd, or
                    run this as somebody who can write the configuration

**The first row is a lie and the last row is the answer**, and they are the
same situation. Decision 0171 has the four faults and what was decided; what
belongs here is what the exercise says about how they survived.

**Enumerating beat querying, again.** Four of the five faults are invisible
to anyone reading the code for "cannot write": three verbs report an errno
that is perfectly correct and useless, and the fourth -- `ncfg profile save`
never sending `Request::ProfileSave` -- has no error message at all to grep
for. What found them was running every member of the population and putting
the answers next to each other. One row differing from four is a finding a
table shows and a reading does not.

**The good message was the oldest one.** `wifi add` has said both halves
since 0127. Nothing carried it to the verbs added since, and nothing could
have: it was a `format!` inside one match arm. It is `refused_locally` now,
and `wifi add` uses it rather than its own copy -- one fewer place for the
next verb to not find.

**A classification set "from nothing else" is a comment that ages.**
`InstallError::denied` said it was set "from `ErrorKind::PermissionDenied`
and from nothing else". That was true, deliberate, and left the two-halves
message switched off in exactly the case this tree keeps meeting:
`ProtectSystem=` is a mount rather than a mode, so it answers `EROFS`. The
sentence describing the limit is what made it look considered.

### The fallback that spoke over its cause

`write_atomically` falls back to writing in place when the directory refuses
a staged temporary. The fallback opens an existing file **on purpose** (0161)
-- so for a new file it answers `ENOENT`, and that answer replaced the
`EROFS` that was the reason. An operator asking to create a drop-in was told
the drop-in did not exist.

`netcfgd-dns` has the same fallback and has always taken the staging error as
an argument and named both halves. The host copy's own doc comment predicted
this: *"Two copies of one rule is how they come to disagree."* It was right,
and the copy carrying the warning is the one that drifted. **A note saying a
duplication is dangerous does not make the duplication safe**, and the file
that carries the note is not thereby the file that stays correct.

### The bug the fix uncovered, and the half left open

Making `profile save` reach the daemon meant `profile.sh` could finally
exercise it -- and it failed, on the configuration that file must have:

    profile/weekend/00-saved.conf:10:2: `control` is already set in `global`

The renderer marks a redefined `interface`, `device`, `network` or
`bluetooth` block `override` and never marks `global` one, deliberately
(0147). So a snapshot restating `global { control { ... } }` collides with
the base -- and **every machine whose desktop client can reach the daemon has
that block**, because 0127 requires it to grant access. `ncfg profile save`
did not work on the machines most likely to run it.

Dropping what the base already says identically fixes it and changes no
effective document. **What is still open is a profile carrying a `global`
setting the base sets differently.** The language cannot express it: `global`
merges, `override global` would replace the block and discard the parts the
snapshot does not mention, and there is no per-setting override inside it.

The option, its cost and whose it is: a per-setting `override` inside
`global` would make profiles able to change a control policy or a DNS
default, at the cost of a syntax whose merge rules are already the subject of
0147; leaving it means a profile can never differ from the base on a global
setting, which nobody has yet asked for. **That is the copyright holder's to
settle**, not a call to make while fixing a message -- it is refused with the
existing message rather than written out broken.

### What the tests could not have caught

`sandbox_writes.sh` made real read-only mounts and drove `ncfg` **directly**,
so the client-asks-daemon collapse 0127 built had never met one. That is why
a daemon whose sandbox refuses every write went unnoticed twice (0161, 0164)
and was reported from a desktop both times. It drives a daemon now.

`profile.sh` exists because the profile verbs "had never been spoken to a
running daemon", and it went on not speaking to `save` -- the one verb that
was not speaking either. **A test written to close a gap can leave the same
gap open for the member nobody listed**, which is the exhaustiveness question
asked of a name, met in a file rather than in an assertion.

## 10.46 What the systemd sandbox has actually bought, measured

Asked by the copyright holder 2026-09-06, after the fifth defect it produced:
does netcfgd gain anything from being sandboxed, given it runs as root
regardless -- and is a mechanism built on bind mounts safe to depend on at all.
The decision is the holder's. The measurement is not, so it is here.

**The record, from this repository's own history.** Four shipped defects, every
one created by the sandbox rather than caught by it:

| commit | what the sandbox forbade | what the operator saw |
|---|---|---|
| `d0ad78b` | `CapabilityBoundingSet` had no `CAP_CHOWN` | the control socket stayed `root:root`, so a policy naming `group:netcfgd` was a lie and both clients were refused |
| `aef7d4a` | `ReadOnlyPaths=/etc/netcfgd`, surviving 0127 | every client write the socket exists to carry, refused -- and `ProtectSystem=full` made `/etc` read-only under a comment claiming it avoided that |
| `a3f2c2a` | `CapabilityBoundingSet` below dhcpcd's privsep | `chroot: Operation not permitted`, no lease, an interface waiting for carrier for ever |
| `0064b8b` | `ReadWritePaths` granting a file, not its directory | `write_resolv_conf` failing with `EROFS` on every systemd machine |

**Against zero recorded instances of it preventing anything.** That asymmetry
is not an argument by itself -- a guard that has never fired may still be
holding -- but the direction of the ledger is a fact and it had not been
written down.

**Every one was invisible to the tests, and structurally so.** Not one of the
57 live scripts starts netcfgd through a systemd unit -- they run the binary
directly, 40 of them inside an `unshare` and the rest making their own
namespaces or none. That is the right way to test the software and it is
exactly why none of them could see any of these: the sandbox was the one part
of the deployment nothing exercised, until `tests/live/sandbox_writes.sh` and
`tool/sandbox_gate.py`.

**What it genuinely buys, stated fairly.** netcfgd holds `CAP_NET_ADMIN` and
runs hooks as root, so an attacker who controls it already has every route,
every address, the resolver, and the secrets under `/etc/netcfgd/secrets` --
the machine's traffic, in other words. What the sandbox still denies is
*persistence and lateral movement*: no writing `/usr` or `/boot`, no editing
another daemon's unit, no reading `/home`. `NoNewPrivileges`,
`MemoryDenyWriteExecute` and `RestrictNamespaces` are ordinary exploit
mitigation and cost nothing. So the gain is real and it is second-order: it
does not protect what netcfgd owns, it limits what a compromise reaches next.

**The portability objection is the stronger half, and it is measured.**
`packaging/` ships glue for systemd, OpenRC, procd and sysvinit; `make
apk-container` builds for a container; M5 supports a read-only root. **Only one
of those five has any of this.** A container without `CAP_SYS_ADMIN` cannot
make the mount namespace the mechanism needs, and a hardened kernel with
`kernel.unprivileged_userns_clone=0` refuses the namespace outright. So on most
of netcfgd's own targets the sandbox is already absent, which settles one
question completely: **the code must be correct without it.**

It is. That is what the live suite has been proving all along, and it is why
all four defects were systemd-only. Which means the sandbox can only ever fail
in one direction -- forbidding something the code legitimately does -- and every
one of the four is that shape: two lists that must agree, kept in step by
memory. That is `tool/sandbox_gate.py`'s reason for existing.

**So the recommendation is not to remove it but to forbid it from being
load-bearing, and to enforce that rather than intend it.** Three things, two
of which are now done:

- **A writer that the sandbox can forbid notices and adapts rather than
  aborting** (0161). The same code runs under OpenRC where nothing forbids
  anything, so aborting is only ever correct on one platform out of five.
- **The gate checks how, not only whether.** It reported "allowed" throughout
  the `resolv.conf` defect, because it asked whether the path was permitted
  when the requirement was whether its *directory* was. It now names the paths
  granted as files and says their writes are not atomic -- one today,
  `/etc/resolv.conf`.
- **Still open: nothing checks the unit against a running systemd.** The gate
  is static by construction and says so.

**So what is the actual state? Root everywhere, confined on one init out of
four.** Asked directly by the holder, and measured rather than assumed by
reading all four scripts:

| init | how it starts netcfgd | confinement |
|---|---|---|
| systemd | `ExecStart=/usr/sbin/netcfgd`, no `User=` | `CapabilityBoundingSet` of six, ambient three, `ProtectSystem=full` + `ReadWritePaths=/etc` (four narrower paths until 0164), `ProtectHome`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `LockPersonality` |
| OpenRC | `command="/usr/sbin/netcfgd"` | none |
| procd | `procd_set_param command /usr/sbin/netcfgd` | none |
| sysvinit | `start-stop-daemon --start --exec` | none |

Nothing grants capabilities on the binary either: no `setcap` in
`debian/postinst`, `debian/rules` or the APKBUILD.

**netcfgd runs as root under all four**, systemd included -- the unit sets no
`User=`. What differs is the ceiling. A bounding set caps what a process may
ever hold *including* root's, so under systemd netcfgd is a root process
limited to six capabilities, and under the other three it is a root process
with all of them. That difference is real, costs nothing, and is the one part
of the unit that is not ambient theatre.

**It is also the part that has bitten twice**, which is the whole argument in
miniature: `d0ad78b` because the set omitted `CAP_CHOWN` and the control socket
could not be given to its policy group, and `a3f2c2a` because it sat below what
dhcpcd's own privsep needs to chroot and drop privileges. A ceiling that is
free until it is wrong, and wrong is a lease that never arrives.

**The three unconfined inits are not missing a facility, they are declining
one.** OpenRC has `command_user` and `capabilities`, procd has
`procd_set_param user`, `capabilities`, `no_new_privs` and `seccomp`,
`start-stop-daemon` has `--chuid`. Measured: netcfgd uses none of them, zero
times. So the asymmetry is a choice that was never written down until now, and
the recommendation is to keep it and say so rather than to close it. Porting
the allow-list to three more inits is three more copies of two lists that must
agree, which is the shape that produced every defect in the table above, for a
mitigation that does not protect anything netcfgd owns.

**What is worth having instead is the same on every init, because it is inside
the program**: the three tiers (0013), `admin` deliberately not being root with
`check_content` refusing privileged productions, a client that cannot write
configuration and must ask the daemon (0127), and syscalls confined to one
audited crate (constraint 4). None of that depends on the init, and all of it
survives a container, a read-only root and a hardened kernel.

**And one boundary where netcfgd does not do what works. Named vaguely at
first, and the vague version pointed at the wrong thing** -- it said the HTTP
parse, which is the least interesting part of it. There are three boundaries in
`netcfgd-host/src/portal.rs`, and they are not equally interesting:

1. **Name resolution, and this is the real one.** `probe` calls
   `to_socket_addrs`, which is glibc's `getaddrinfo` -- confirmed by symbol
   table rather than assumed: `nm -D target/release/netcfgd` shows
   `U getaddrinfo@GLIBC_2.2.5`. So NSS modules and a DNS response parser, in C,
   run **in the process holding `CAP_NET_ADMIN`**, against the resolver the
   network being probed has just handed over. CVE-2015-7547 is that exact
   shape. netcfgd is not special in calling `getaddrinfo`; it is unusual in
   calling it seconds after joining an untrusted network, with those
   capabilities, at that network's suggestion. Opt-in: no URL, no probe (0061,
   0095).
2. **The HTTP exchange.** A 1024-byte ceiling, the status line and nothing
   else, `from_utf8_lossy`, nothing the far side can make it allocate, in Rust.
   Negligible, and it is what the first version of this entry emphasised.
3. **The verdict reaching a root shell. Fixed.** A `Portal` detail becomes
   `NCFG_REASON` for the `portal`-phase hooks, which netcfgd runs as root, and
   on the not-HTTP branch it carried `{status_line:?}` -- whatever answered on
   port 80. `{:?}` escapes quotes, newlines and non-printables and leaves
   `` ` ``, `$`, `;`, `|`, `&` and `*` exactly as they arrived. Not command
   injection by itself: an environment variable is not re-parsed, and an
   unquoted expansion word-splits and globs rather than running anything. It is
   still attacker-chosen text in a root script's environment, and a hook that
   `eval`s its reason is a mistake netcfgd should not make possible. It is now
   printable ASCII from a small set, dots for the rest, 64 characters and an
   ellipsis -- `HTTP/1.0 302 Found` survives intact, which is what an operator
   reads it for.

**The first test of that fix proved the helper and not the wiring**, and was
caught by bypassing the call site rather than deleting the function: green
either way. The test that counts drives `verdict`, whose output is what becomes
`NCFG_REASON`, and it fails with the attack text quoted back in the message.

**~~What is left is (1)~~ -- done, and it is the first privilege separation
inside netcfgd.**
[0162](doc/decision/0162-the-probe-gives-up-what-it-does-not-need.md). The
probe runs in a child that has shed every capability: `PR_SET_NO_NEW_PRIVS`,
the ambient set cleared, the bounding set dropped, effective/permitted/
inheritable zeroed -- and then the *outcome* verified, so a caller that gets an
error does not go on to do the thing it was dropping privilege for. `exec` and
not merely `fork`, because netcfgd is multithreaded and a forked child may call
only async-signal-safe functions until it execs, while `getaddrinfo` allocates;
the child is a fresh image of the same binary under `netcfgd-probe`, which is
what the multi-call layout already provides and which nothing on disk is called.

Asked whether it was expressible in C: yes, and more naturally than in Rust,
since `fork`, `pipe`, `prctl` and `capset` are C APIs that Rust reaches only
through `unsafe` and libc. The design survives the transition unchanged.

**It would have shipped broken, and the way it was caught is the point.**
`PR_CAPBSET_DROP` needs `CAP_SETPCAP`; netcfgd's unit grants six capabilities
and that is not one. A first version treated the resulting `EPERM` as fatal, so
the helper refused to run -- on the packaged install it was written for, and on
any machine where netcfgd is not root. **That is a fifth entry for the table
above, and it would have been added by the change written to argue against
it.** One command as an ordinary user found it. `EPERM` is tolerated now
because `NO_NEW_PRIVS` is already set and the end state is checked rather than
each step trusted.

The first test was wrong twice over: it shed inside a libtest worker and read
`/proc/self/status`, which reports the thread group leader, so it saw a full
set after a successful shed -- capabilities are per-thread and the two halves
were about different threads. It also spawned a child that re-ran its own
spawner, took ninety seconds, and stopped only because a child that has shed
skips. It sheds in a thread now, runs in eight milliseconds, and has a
companion asserting the other thread kept what it had -- without which a pass
would be equally consistent with the whole process having been disarmed.

**The child stops being root too, and the id is the kernel's.** Asked which
user: the packaging creates a `netcfgd` *group* for the control socket and no
user, so there is nothing netcfgd-specific to become, and `nobody` by name
means `getpwnam`, which means NSS -- the C library the change exists to keep
away. So it is `/proc/sys/kernel/overflowuid`, 65534, the id the kernel
substitutes for one it cannot map and the same number `nobody` carries on
Debian and Alpine. It matters on top of the capabilities because uid 0 reads
what uid 0 *owns*, and `/etc/netcfgd/secrets` is 0600 root's -- every
passphrase and 802.1X credential on the machine. A user namespace with one
mapping has no id to become; `shed` reports which of the two it reached rather
than failing, because uid 0 inside such a namespace is not the machine's root.

**What is still open is the second candidate**, and the reason to do it is
better than the one first given here -- which was memory safety, and is wrong.
`netcfgd-compile` is `#![forbid(unsafe_code)]`, so the class privilege
separation classically defends against does not exist in it. What does exist is
this: the release profile sets `panic = "abort"` and `overflow-checks = true`,
so **a panic anywhere in the compiler takes the whole daemon with it** -- an
index, a slice on a character boundary, an arithmetic overflow on a span -- and
`catch_unwind` cannot help under abort. A malformed file at reload, or crafted
text from an `admin`-tier caller through `ConfigPut`, is then a way to stop
netcfgd. Separation contains that: the child aborts, the parent reports a
diagnostic and stays up.

**And there is a complication the portal did not have.** The daemon's reload
does not call a pure compiler: it passes `RunHooks`, which *materialises hook
scripts under `/run/netcfgd/hooks` as root during compilation*. A child with no
privileges cannot write them. So the split is not "text in, document out" -- it
is either the child returning hook bodies for the parent to write, which is a
larger protocol, or the hook materialisation moving out of compilation
entirely, which is the tidier answer and a bigger change. Compiles reached with
`NoHooks` are pure and would separate trivially, but they are validation paths;
leaving reload in-process would leave the case that matters.

That choice -- which of the two shapes -- is the holder's, and it is why this
is recorded rather than done alongside the probe.
The config compiler parses text from an `admin` caller who is deliberately not
root, and could have the same treatment. It is not done, and the decision is
the holder's. The child also stays uid 0: dropping the uid as well is stronger
and needs a uid to drop *to*, which is a packaging question. What the
capability drop buys without it is that a compromise in the resolver cannot
configure an interface, open a raw socket, load a module or override a file
permission -- `CAP_DAC_OVERRIDE` is a capability, so even uid 0 loses it.

**And the objection reaches the new test hardest, which is worth conceding.**
`sandbox_writes.sh` reproduces the sandbox with `unshare -rm` and bind mounts,
so it skips on exactly the hardened kernels where the question matters most.
The unit test beside it covers the `EACCES` half with a `chmod` and runs
anywhere. That split is the honest state: the portable half of the coverage
tests the portable half of the failure.

## From fmake: what `--eject deb` found in this tree's `fmake.toml`

Written from fmake's tree on 2026-09-15, after packaging a copy of this
one at `6f756f4` with fmake's `--eject deb` (fmake's sections 227-236)
and comparing with `debian/`. fmake builds one of this tree's five
packages -- `netcfgd-gui`; the daemon, CLI, `-nm`, `-modem` and
`-trinity` are the Cargo workspace fmake does not build, as the README
says -- and that package built and passed lintian (one warning, the man
page the hand-written package lacks too) once the copy declared three
things fmake already models and this tree's `fmake.toml` does not:

- `[project] test-env = ["QT_QPA_PLATFORM=offscreen"]`: `access_frame`
  aborts for want of a display under `make test`; `gui/Makefile` sets
  it per test.
- `[target.client_test] test-args = ["doc/schema/socket.json"]`: run
  from the tree root it looks for `../doc/schema/socket.json`. (fmake's
  own README shows exactly this key, taken from this tree.)
- `test-group = "live"` on the eight `gui/tests/live/live_*.cpp`: they
  need a running daemon, and `make test` in the ejected Makefile ran
  them with the rest. `@test live` in each file says the same thing
  where the file is. Since fmake's section 242 (2026-09-17) a `live/`
  directory under a test directory is the `live` group
  by itself, so none of the eight needs the key any more; whether to
  drop them is this tree's call.

Two facts about this tree that fmake cannot express and did not try
to: the licence is `MIT or Apache-2.0` in `debian/copyright` with no
text at the root, and fmake identifies a licence from a `LICENSE` file
by its text -- a dual licence has no single text, and the copy used a
GPL-3 text as a fixture, which says nothing about netcfgd. And the
`netcfgd-tui` symlink beside `netcfgd-gui` is an alias fmake's install
model has no row for.

`Build-Depends` came out as `qt6-base-dev, qt6-base-dev-tools` -- the
second derived from the moc the build ran, which the first attempt
lacked and a clean chroot would have missed. Nothing here was changed.

## From fuzznet: the scope vocabulary, and logging to adopt, 2026-10-03

Written from fuzznet's tree on 2026-10-03, at fuzznet `96fa137`. Nothing
in this tree was changed; this tree builds nothing against fuzznet today,
so none of it breaks anything here. It is what exists for when it does.

- **The scope vocabulary this tree asked for (its sec 402) is built**:
  fuzznet sec 420, `d2f5de3`, `state/scope.h` -- host-private at zero, so
  an unknown byte reads as the narrowest, then host, group, estate;
  widening by reach; `fzn_scope_subject` deriving a `state/` subject per
  scope and id. Nobody told this tree when it landed. The placeholder enum
  this tree keeps can go when it takes the type. Carriage does not yet
  filter by reach.
- **Estate logging, decided by the holder and built** (fuzznet secs 428
  and 456 to 468). This tree is named there, with raidcfgd, as a natural
  first adopter: a root daemon running external tools. What exists:
  - `log/capture` and `log/capture_run` (sec 441, `524db86`): a tool's
    output -- `ip`, `nft` -- made into entries, one line one entry, escaped
    so a tool cannot forge a line, stdout and stderr at levels the caller
    chooses, the closing entry with the exit status, secret arguments
    written `***`.
  - `log/entry`: every entry named `MACHINE/USER/PROGRAM/PID@STARTMS#POS`,
    the classic positional line, no JSON (the holder's rule).
  - `log/logger` (`FZN_LOG_FILE`): per-user files -- `/var/log/fuzznet`
    for root -- rotation, a 256 KiB flight recorder dumped on a crash;
    `log/pack` (`FZN_LOG_PACK`, links libzstd) with a hash-chain trailer;
    `log/retain` prune and keep rules; `log/gather` for reading another
    host's log, host-private unless that host says `--log-scope=estate`.
  - Causes on the wire (sec 462): a request may carry the names of the
    entries it was made for, so one grep follows work across hosts. **A
    wire break** for anything speaking fuzznet's remote hop: a node built
    before `ab316d8` answers such a request as an unknown one.
- Adoption is a cross-project pass, per the guidelines; this is the signal
  that it can start, not a request to start it.

## From fmake: the crate-name collision your `fmake.toml` describes is gone

Written from fmake's tree on 2026-10-07, measured against a copy of this
one at `6dd29e49` with fmake at `4707e0e`. Nothing here was changed
except this entry.

**The finding is one paragraph of a comment, not a decision.** This
tree's `fmake.toml` excludes the Rust half, and the first reason it gives
is still exactly right: a Cargo workspace with registry dependencies and
features is Cargo's, and driving rustc a crate at a time would not build
it. The second reason is out of date. It says that left alone, fmake
"reads them and stops before compiling anything", because sixteen of the
eighteen crate roots are `src/lib.rs` and a target is named for what it
is rooted in:

    !!! two targets are both called 'lib':
        crates/netcfgd-cli/src/lib.rs
        crates/netcfgd-daemon/src/lib.rs

**That no longer happens.** The report this tree made -- the comment says
"Reported to fmake" -- arrived and was answered: fmake's section 150
names a crate target after its enclosing directory, so these are
`netcfgd-cli` and `netcfgd-daemon`. Measured by dropping `crates`,
`backend` and `adapter` from the exclude list in a scratch copy: no
collision, the crates compile, and fmake stops one step further on, at
the boundary the comment's first reason already names:

    * netcfgd-daemon did not link
      crates/netcfgd-daemon/src/lib.rs and [fifteen others] are separate
      crates, and fmake does not make one available to the other: that
      is a dependency graph, and it lives in a build file fmake does not
      read
      `mod' draws a file into this crate; `use othercrate::' needs Cargo

So the exclusion stays and only the stated mechanism has moved on. Worth
correcting because a session reading that comment learns fmake collides
on crate names, which would be a reason not to re-evaluate it, and the
standing directive asks for exactly that re-evaluation occasionally.

One thing the same run showed, for whatever it is worth here: with the
Rust half excluded as this tree ships it, fmake builds `netcfgd-gui` and
six files do not compile -- two of this tree's `gui/tests` and four in
`qtty`, which fmake names as another project's checkout rather than this
tree's source. The two local ones fail with *expected primary-expression
before '(' token*, which looks like a Qt macro this tree's own build
defines and `fmake.toml` does not; fmake has nothing to say about it
beyond the compiler's words, and whether it matters is this tree's call.
