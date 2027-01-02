#!/usr/bin/env python3
"""The kernel is reached from the files that are named for it, and no others.

Constraint 4 was `forbid(unsafe_code)` outside one audited crate until 0317
retired the Rust. What it bounded was audit surface: the places that open a
channel to the kernel or to another program, reviewed to one bar. C refuses
none of that at compile time, so project.md restates it as a property, and
this is the property with something behind it.

WHAT THIS CHECKS, over `c/src/` with comments and string literals removed:

  * a netlink socket -- `socket(AF_NETLINK, ...)` or `PF_NETLINK` -- is opened
    in `c/src/sys/` and nowhere else;
  * any other `socket(` call, and any `exec*(`, `fork(` or `posix_spawn*(`,
    is in `c/src/sys/` or in a file ALLOWED names for it, with the reason
    the file needs it.

A file listed for something it no longer does is refused too, so the list
shrinks to the truth rather than standing open for the next caller.

WHAT THIS DOES NOT SEE

`ioctl`, `open` of a device node or a `/proc` file, and raw `syscall` --
each a way to the kernel, and each common enough in ordinary code that a
line-level gate would list half the tree. Nor what the listed files do
with what they open.
"""

import pathlib
import re
import sys

SOURCES = pathlib.Path("c/src")
AUDITED = SOURCES / "sys"

SOCKET = re.compile(r"(?<![\w.>])socket\s*\(([^;]*)")
NETLINK = re.compile(r"\b[AP]F_NETLINK\b")
START = re.compile(r"(?<![\w.>])(exec(?:ve|v|vp|vpe|l|lp|le)|fork|posix_spawnp?)\s*\(")

# Each file outside sys/ that opens a socket or starts a program, and why.
ALLOWED = {
	"socket": {
		"apply/dhcpcd_control.c": "dhcpcd's control socket",
		"backend/openvpn/management.c": "OpenVPN's management socket",
		"backend/snmp/session.c": "SNMP's UDP to a managed switch this host sets (10.1116)",
		"backend/iptv/iptv.c": "IGMP and the kernel's multicast router, in a process with no privilege (10.1178)",
		"backend/clat/clat.c": "neighbour discovery for the one address IPv4 is translated to (10.1181)",
		"backend/ipv6_relay/ipv6_relay.c": "neighbour discovery on the links that share a /64 (10.1179)",
		"backend/mdns/mdns.c": "mDNS carried between networks, in a process with no privilege (10.1176)",
		"backend/station/hold.c": "the key exchange's frames on a radio whose port is shut (0348)",
		"backend/supplicant/client.c": "wpa_supplicant's control socket",
		"backend/unifi/tls.c": "HTTPS to a UniFi controller this host sets (10.1114)",
		"cli/ask.c": "the client's socket to the daemon",
		"cli/pair.c": "pairing's UDP exchange with a host",
		"cli/tui_term.c": "the TUI's socket to the daemon",
		"daemon/wake.c": "the frame that wakes a sleeping device, sent and nothing read (10.1189)",
		"daemon/server.c": "the daemon's own listening socket",
		"host/portal.c": "the captive-portal probe's HTTP request",
		"main/rescue_main.c": "rescue's mDNS answers",
		"node/node.c": "the fuzznet node's UDP socket",
		"rescue/rescue.c": "rescue's ARP and ICMP probes, raw by necessity",
	},
	"start": {
		"apply/hook.c": "an operator's hook script",
		"apply/wg_endpoint.c": "a WireGuard peer's name looked up apart from the daemon",
		"backend/backend_run.c": "the backends: supplicant, dhcpcd, hostapd and the rest",
		"backend/dns/deliver.c": "resolvconf or openresolv",
		"backend/carrier/route_keeper.c": "a carrier's root half, which sets its routes and nothing else (10.1179)",
		"backend/clat/clat.c": "the DNS asked apart, since the resolver waits (10.1181)",
		"backend/carrier/carrier.c": "what carries mDNS or television detaching from netcfgd, as the station does",
		"backend/openconnect/holder.c": "openconnect, and its holder detaching from netcfgd as a backend does (10.1215)",
		"backend/station/process.c": "the station program detaching from netcfgd, as a backend does",
		"cli/tunnel_login.c": "openconnect, as the person signing in to a VPN (10.1217)",
		"daemon/probe.c": "an uplink probe, a program the operator named (0119)",
		"host/portal.c": "the portal check's child, which does the hostile half",
		"host/secrets.c": "a secret's command",
		"main/daemon_answer.c": "swanctl, started detached to bring a tunnel up or down",
		"main/daemon_main.c": "the daemon starting over on itself once the fuzznet store opens",
		"main/daemon_rival.c": "netcfgd_select.sh reassert, keeping what netcfgd replaced down (10.1033)",
		"main/rescue_main.c": "rescue starting its own netcfgd",
	},
}


def code_only(text):
	"""TEXT with comments and string and character literals blanked."""
	out = []
	index = 0
	length = len(text)
	while index < length:
		pair = text[index:index + 2]
		if pair == "/*":
			end = text.find("*/", index + 2)
			end = length if end < 0 else end + 2
			out.append(re.sub(r"[^\n]", " ", text[index:end]))
			index = end
		elif pair == "//":
			end = text.find("\n", index)
			end = length if end < 0 else end
			index = end
		elif text[index] in "\"'":
			quote = text[index]
			end = index + 1
			while end < length and text[end] != quote:
				end += 2 if text[end] == "\\" else 1
			out.append(quote + quote)
			index = end + 1
		else:
			out.append(text[index])
			index += 1
	return "".join(out)


def main():
	if not AUDITED.is_dir():
		print("boundary-gate: %s is missing, so nothing was checked" % AUDITED)
		return 1
	failures = []
	seen = {"socket": set(), "start": set()}
	files = sorted(SOURCES.rglob("*.c"))
	calls = 0
	for path in files:
		name = path.relative_to(SOURCES).as_posix()
		audited = path.is_relative_to(AUDITED)
		code = code_only(path.read_text(encoding="utf-8", errors="replace"))
		for kind, pattern in (("socket", SOCKET), ("start", START)):
			for match in pattern.finditer(code):
				calls += 1
				line = code.count("\n", 0, match.start()) + 1
				if kind == "socket" and NETLINK.search(match.group(1)) and not audited:
					failures.append("%s:%d opens a netlink socket outside %s/"
					                % (path, line, AUDITED))
					continue
				if audited:
					continue
				seen[kind].add(name)
				if name not in ALLOWED[kind]:
					what = "opens a socket" if kind == "socket" else "starts a program"
					failures.append("%s:%d %s and is not in ALLOWED[%r]"
					                % (path, line, what, kind))
	for kind, listed in ALLOWED.items():
		for name in sorted(set(listed) - seen[kind]):
			failures.append("ALLOWED[%r] names %s, which no longer does" % (kind, name))
	for failure in failures:
		print("boundary-gate: " + failure)
	if failures:
		print("boundary-gate: a new way out goes in %s/, or into ALLOWED with its reason" % AUDITED)
		return 1
	print("boundary-gate: %d file(s), %d call(s); netlink only in %s/, %d other socket "
	      "file(s) and %d starting programs, each named" % (len(files), calls, AUDITED,
	                                                      len(seen["socket"]), len(seen["start"])))
	return 0


if __name__ == "__main__":
	sys.exit(main())
