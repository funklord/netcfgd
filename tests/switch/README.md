# A simulated managed switch

A test rig for configuring switches over SNMP without a switch: a Linux
bridge with `vlan_filtering 1` and eight dummy ports `p1`..`p8`, in a network
namespace of its own, managed by net-snmp's `snmpd`. Its VLAN tables come
from `qbridge_agent.py`, a `pass_persist` handler that reads the bridge on
every request and changes it on every SET, so what a manager configured is
what the kernel forwards with.

## Running it

    make switch-rig-check                                   # the acceptance test
    unshare -rn sh tests/switch/rig.sh                      # a rig to poke at
    unshare -rn sh tests/switch/rig.sh -- COMMAND...        # a rig for COMMAND

`unshare -rn` (`-r` is `--map-root-user`) gives CAP_NET_ADMIN over a fresh
network namespace and nothing outside it; `rig.sh` refuses to run in a
namespace that already holds links. It listens on `udp:127.0.0.1:16161`
(`RIG_PORT`), prints the v2c read-write community and two v3 authPriv users
(SHA-256/AES-128 and SHA/AES-128), and passes them to COMMAND as `RIG_*`
variables. Without a command it stays up for `RIG_LIFETIME` seconds (3600) or
until interrupted; `RIG_KEEP=1` keeps its directory of logs and state.
Requires `snmpd` and `snmp` (net-snmp 5.9), `iproute2` and Python 3; only the
standard library.

`check.sh` configures the rig with `snmpset` alone: VLAN 10 "staff" by
createAndWait, name and active; port 3 moved into it untagged with PVID 10
(add tagged, set PVID, drop from VLAN 1 untagged, set untagged); the
kernel's view read back with `bridge -j vlan show`; the refusals; VLAN 10
destroyed after port 3 is moved back; ifAlias; PoE.

## What it models

- BRIDGE-MIB `dot1dBase` and `dot1dBasePortIfIndex`.
- Q-BRIDGE-MIB `dot1qBase` (`dot1qMaxVlanId` 4094), `dot1qVlanCurrentTable`
  (egress, untagged; active rows only), `dot1qVlanStaticTable` (name,
  egress, forbidden, untagged, RowStatus) and `dot1qPvid`. PortList octet 1
  is ports 1..8, most significant bit the lowest port.
- POWER-ETHERNET-MIB `pethPsePortAdminEnable` and a detection status that
  follows it; no power is delivered, the state is a file.
- IF-MIB `ifName` and `ifAlias` are snmpd's own; nothing is added.
- The rules real switches enforce, each refusal logged in `agent.log`:
  RowStatus createAndGo, createAndWait then active, notInService, destroy;
  a port untagged in one VLAN only; untagged ports must be members; a PVID
  names a VLAN the port is a member of; a port cannot leave, nor a VLAN be
  destroyed, while it is a PVID; VLAN 1 cannot be destroyed; egress and
  forbidden exclude each other; VIDs 1..4094; names up to 32 octets; type
  checks (`dot1qPvid` is Unsigned32, not INTEGER).

Names, forbidden ports, rows not yet active and PoE live in the state file;
the kernel has no place for them. A VLAN with no ports exists in the kernel
as a VLAN of the bridge device itself.

## A real lldpd: `RIG_LLDPD=1`

    make switch-lldpd-check

With `RIG_LLDPD=1` the switch has 16 ports, p3 is a veth with the ifIndex 16
whose other end is `eth0` in a peer namespace, snmpd is an AgentX master,
and the switch's LLDP-MIB is served by a real lldpd as its AgentX subagent,
hearing a second lldpd on `eth0` (`peer-host`, MAC 02:00:5e:00:00:99, port
aliased "uplink of peer"). lldpd numbers a port by its ifIndex, so p3's rows
carry 16, which as a bridge port is p16. `lldpd_check.sh` lists the neighbour
by `ncfg`, aliases p3, sets the port ID to the MAC address, then stops the peer's lldpd. lldpd drops to _lldpd, so
the namespace maps the user's subordinate uids:

    unshare --map-users=auto --map-groups=auto --map-user=0 --map-group=0 -n \
        env RIG_LLDPD=1 sh tests/switch/rig.sh -- COMMAND...

Debian's lldpcli is executable by group adm only, and lldpd stays paused
without it, so `lldpd_resume.py` stands in for it (`lldpd -L`) over
liblldpctl. Each lldpd has its own control socket and an empty configuration
in the rig's directory; a system lldpd is not touched.

## What it does not

- **No atomicity.** net-snmp hands a `pass_persist` handler one SET line per
  varbind, in the ACTION phase, with no undo: a multi-varbind SET whose
  third varbind is refused has already applied the first two. A real switch
  may roll back. The rig is not an atomicity oracle; test a manager's
  ordering with it, not its reliance on rollback.
- **Errors come in ACTION.** Some switches refuse in the earlier check phase.
  The error status is the same; the point at which it is reached is not.
- No vendor save or commit OIDs (copy running to startup, `writeMem`):
  configuration is live at once and gone with the namespace.
- LLDP is a fixture, not a protocol: the agent serves LLDP-MIB or LLDP-V2-MIB
  rows from `$RIG_LLDP`, a JSON file the command writes (its shape is at the
  top of `qbridge_agent.py`); no file, no LLDP MIB. No LLDP frame is sent --
  except with `RIG_LLDPD=1`, below (project.md 10.1118).
- No spanning tree, no MAC table (`dot1qTpFdbTable`), no traps.
- One subtlety of snmpd: a SET on a row that does not exist yet reaches the
  handler only if snmpd's GET for it answers with something. The agent
  answers a GET of a missing `dot1qVlanStaticTable` instance with a type
  snmpd does not know, which makes the SET go through and the GET answer
  noSuchInstance (`ABSENT` in `qbridge_agent.py` has the source references).
