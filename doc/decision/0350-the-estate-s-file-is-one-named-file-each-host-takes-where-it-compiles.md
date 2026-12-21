# 0350: the estate's file is one named file, each host takes it where it compiles

Status: accepted
Date: 2026-12-21
Milestone: M8; the carrying half of [0285](0285-the-network-is-reconciled-the-way-a-host-is.md)
Follows: 0285, [0339](0339-live-rules-win-and-there-is-no-controller.md), project.md 10.1027 (named files), 10.1085 (`ncfg config compare`)

## Context

scope.c says which keys are the estate's: a network and its `@secret:` reference, an
access point, a zone, the resolvers. They are meant to be the same on every host. Until
now they reached the hosts as a drop-in put on each one (`ncfg config put --at`), and a
host that was off, or was edited by hand, kept its own. 10.1085 made that visible. This
record decides how such keys reach every host and stay the same there. The README has
said since the start that this "is being built on fuzznet".

The holder settled the frame: fuzznet does all replication (2026-09-29, journal 10.355),
and there is no controller (0339). Any member may say a static value, and fuzznet decides
whose word stands.

## Decision

**The estate's keys travel as one file, fuzznet's named file `netcfgd.estate`** (its sec
1821, already netcfgd's for list files in 10.1027). Every netcfgd subscribes to it, so a
version lands at `/var/lib/netcfgd/named/netcfgd.estate` by rename, with its SHA-256
beside it.

- **Publishing is `ncfg config publish FILE`.** It runs on any member that fuzznet lets
  publish: any member, or those named in the estate setting `named-publishers`. Before
  anything leaves, the command refuses a FILE that sets any key a host keeps for itself,
  and a FILE that does not compile alone. That way a mistake is told to the person who
  made it, not to every host's log.
- **Each host takes a version only if it can.** The version must hold only the estate's
  keys, and the host's whole configuration must still compile with it. The host then
  writes it as the drop-in `conf.d/00-estate.conf` and reloads. A version it cannot take
  is refused, and the last version it took stays in force. The refusal is logged once,
  and stands as the alarm `netcfgd.estate` for as long as it lasts. A refused version is
  tried again at every look, every 10 s, because the host's own files may change under it.
- **It comes first among the drop-ins.** A host that is to differ says so with an
  `override` in a drop-in of its own. A host that defines the same block without one
  refuses the version, loudly. A host's own written word is not overwritten, which is
  0339's order of hand-written over the estate's general rules.
- **To withdraw it, publish an empty file.** A version that is not there changes nothing:
  a host that has not received it yet is not a host that was told to drop it.

## Rejected

- **A fuzznet setting per key**, which is what 10.355's record encoder was headed for.
  A setting's value holds 256 bytes and its key 64 of a few characters, so a network
  named by its SSID, or a list of resolvers, does not fit without hashing and splitting.
  Keys written one by one also reach a host one by one, so between two of them it holds
  half a change. A named file is carried whole, and is checked whole before it is taken.
- **The estate's file after the host's own drop-ins**, so that the estate wins. That
  would overwrite what a person wrote on a machine without their knowing, which is what
  NetworkManager does to `/etc/network/interfaces` and the reason people leave it.
- **Reading the landed file directly as a layer.** A version that broke a host's
  configuration would then take effect before anything had judged it. The copy in
  `conf.d` is written only once the whole compiles with it.

## Consequences

- `ncfg config compare` sees the estate's file as any other drop-in. A host that refused
  a version shows the older values there, and the alarm says why.
- Who may publish is fuzznet's `named-publishers`. netcfgd adds no permission of its
  own, as the holder had it for all replication.
- Not built: the window's side of publishing, and a per-host view of which version each
  host took (each host's log and alarm say it today).
