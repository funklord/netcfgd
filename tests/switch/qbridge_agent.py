#!/usr/bin/python3 -I
# A managed switch's VLAN tables, served to net-snmp's snmpd over its
# `pass_persist` protocol, from and onto a real Linux bridge.
#
# The bridge is the switch: VLAN membership, tagging and PVIDs are read from
# the kernel on every request (`bridge -j vlan show`, `ip -j link`) and a SET
# changes the kernel, so what a manager configured is what forwards frames.
# What the kernel has no place for -- VLAN names, forbidden ports, rows created
# and not yet active, PoE -- is kept in a JSON state file, locked for each
# request, since snmpd runs one copy of this program per registered subtree.
#
# Protocol (snmpd.conf(5), "pass_persist"), one request per line group:
#	PING                        -> PONG
#	get OID / getnext OID       -> OID, TYPE, VALUE on three lines, or NONE
#	set OID, "TYPE VALUE"       -> DONE, or an SNMP error word
# Each SET line carries one varbind, so nothing here can make a multi-varbind
# request atomic; snmpd gives a pass_persist handler no way to.
#
# Standard library only; run with `python3 -I`. It ends when snmpd closes its
# stdin (EOF or an empty line), which snmpd does when it exits.

import argparse
import fcntl
import json
import logging
import os
import re
import subprocess
import sys

log = logging.getLogger("qbridge")

BRIDGE_MIB = (1, 3, 6, 1, 2, 1, 17)
BASE = BRIDGE_MIB + (1,)
BASE_PORT_TABLE = BASE + (4, 1)
QBRIDGE = BRIDGE_MIB + (7, 1)
QBASE = QBRIDGE + (1,)
VLAN_CURRENT = QBRIDGE + (4, 2, 1)
VLAN_STATIC = QBRIDGE + (4, 3, 1)
PORT_VLAN = QBRIDGE + (4, 5, 1)
POE_PORT = (1, 3, 6, 1, 2, 1, 105, 1, 1, 1)
# LLDP-MIB (IEEE 802.1AB-2005) and LLDP-V2-MIB (802.1AB-2009), from the MIB
# texts IEEE 802.1 publishes: the local port table is {LocalSystemData 7}
# and the remote table {RemoteSystemsData 1} in both.
LLDP_V1 = (1, 0, 8802, 1, 1, 2, 1)
LLDP_V2 = (1, 3, 111, 2, 802, 1, 1, 13, 1)
LLDP_LOC_PORT = (3, 7, 1)
LLDP_REMOTE = (4, 1, 1)
# Where the LLDP rows come from (--lldp): a JSON file the test writes,
# {"version": 1 or 2, "neighbours": [{"port": "p3", "chassis_subtype": 4,
# "chassis": "02:00:5e:00:00:99", "port_subtype": 5, "port_id": "65:74:68:30",
# "port_description": "...", "system_name": "..."}]}, IDs as colon hex. No
# file: no LLDP MIB at all, as a switch without an LLDP agent.
lldp_path = None

STATIC_NAME = 1
STATIC_EGRESS = 2
STATIC_FORBIDDEN = 3
STATIC_UNTAGGED = 4
STATIC_ROW_STATUS = 5

ROW_ACTIVE = 1
ROW_NOT_IN_SERVICE = 2
ROW_NOT_READY = 3
ROW_CREATE_AND_GO = 4
ROW_CREATE_AND_WAIT = 5
ROW_DESTROY = 6

TRUTH_TRUE = 1
TRUTH_FALSE = 2

VID_MIN = 1
VID_MAX = 4094
DEFAULT_VID = 1
NAME_MAX = 32
COMMAND_TIMEOUT = 10

# How a row that does not exist yet is made creatable. snmpd asks `get`
# before every SET and, on NONE, refuses the SET as notWritable without ever
# passing it on -- so a RowStatus createAndGo could never reach us. A reply
# with a type word snmpd does not know is the way through: snmpd has by then
# recorded that the object is writable, and the unknown type makes the GET
# itself answer noSuchInstance, as it should (pass_persist.c and
# pass_common.c in net-snmp 5.9.4: `*write_method` is set before the type is
# parsed, and an unknown type returns NULL silently).
ABSENT = "absent"


class Refusal(Exception):
	"""A SET the switch refuses; `word` is the pass_persist error word."""

	def __init__(self, word, reason):
		super().__init__(reason)
		self.word = word
		self.reason = reason


def oid_parse(text):
	text = text.strip().lstrip(".")
	if not text:
		return ()
	if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", text):
		raise ValueError("not a numeric OID: %r" % text)
	return tuple(int(part) for part in text.split("."))


def oid_text(oid):
	return "." + ".".join(str(part) for part in oid)


def run(argv):
	"""Run a command, bounded; return its stdout or raise with its stderr."""
	try:
		done = subprocess.run(argv, capture_output=True, text=True,
		                      timeout=COMMAND_TIMEOUT)
	except subprocess.TimeoutExpired:
		log.error("command timed out after %ds: %s", COMMAND_TIMEOUT,
		          " ".join(argv))
		raise
	if done.returncode != 0:
		log.error("command failed with status %d: %s: %s", done.returncode,
		          " ".join(argv), done.stderr.strip())
		raise RuntimeError(done.stderr.strip() or "status %d" % done.returncode)
	return done.stdout


class State:
	"""The JSON state file, under an exclusive lock while a request runs."""

	def __init__(self, path):
		self.path = path
		self.lock_file = None
		self.data = {}

	def __enter__(self):
		self.lock_file = open(self.path + ".lock", "a")
		fcntl.flock(self.lock_file, fcntl.LOCK_EX)
		try:
			with open(self.path, "r", encoding="utf-8") as stream:
				self.data = json.load(stream)
		except FileNotFoundError:
			self.data = {}
		except (OSError, ValueError) as error:
			log.error("state file %s unreadable, starting empty: %s",
			          self.path, error)
			self.data = {}
		for key in ("names", "pending", "forbidden", "poe"):
			self.data.setdefault(key, [] if key == "pending" else {})
		return self

	def save(self):
		temporary = self.path + ".new"
		with open(temporary, "w", encoding="utf-8") as stream:
			json.dump(self.data, stream, indent=1, sort_keys=True)
			stream.write("\n")
		os.replace(temporary, self.path)

	def __exit__(self, *exc):
		fcntl.flock(self.lock_file, fcntl.LOCK_UN)
		self.lock_file.close()
		return False


class Switch:
	"""A snapshot of the bridge: ports, VLAN membership and flags."""

	def __init__(self, bridge, state):
		self.bridge = bridge
		self.state = state
		links = json.loads(run(["ip", "-j", "link", "show", "master", bridge])
		                   or "[]")
		links.sort(key=lambda link: link["ifindex"])
		# port number -> (ifindex, name); 1-based, in ifindex order, which
		# is creation order: the rig makes p1..p8 in turn.
		self.ports = {}
		self.port_of_name = {}
		self.port_mac = {}
		for number, link in enumerate(links, start=1):
			self.ports[number] = (link["ifindex"], link["ifname"])
			self.port_of_name[link["ifname"]] = number
			self.port_mac[number] = link.get("address", "00:00:00:00:00:00")
		bridge_link = json.loads(run(["ip", "-j", "link", "show", "dev",
		                              bridge]))[0]
		self.bridge_address = bridge_link.get("address", "00:00:00:00:00:00")
		# vid -> {port: set of flags}; port 0 is the bridge itself (self)
		self.members = {}
		for entry in json.loads(run(["bridge", "-j", "vlan", "show"]) or "[]"):
			name = entry.get("ifname")
			if name == bridge:
				port = 0
			elif name in self.port_of_name:
				port = self.port_of_name[name]
			else:
				continue
			for vlan in entry.get("vlans", []):
				first = vlan["vlan"]
				last = vlan.get("vlanEnd", first)
				flags = set(vlan.get("flags", []))
				for vid in range(first, last + 1):
					self.members.setdefault(vid, {})[port] = flags
		# Forget what the state file says about VLANs the kernel no
		# longer holds, so a VLAN removed behind our back does not
		# come back with an old name.
		pending = [vid for vid in state.data["pending"] if vid in self.members]
		if pending != state.data["pending"]:
			log.info("dropping pending rows the kernel no longer holds: %s",
			         sorted(set(state.data["pending"]) - set(pending)))
			state.data["pending"] = pending

	def vids(self):
		return sorted(self.members)

	def is_active(self, vid):
		return vid in self.members and vid not in self.state.data["pending"]

	def egress(self, vid):
		return {port for port in self.members.get(vid, {}) if port != 0}

	def untagged(self, vid):
		return {port for port, flags in self.members.get(vid, {}).items()
		        if port != 0 and "Egress Untagged" in flags}

	def forbidden(self, vid):
		return set(self.state.data["forbidden"].get(str(vid), []))

	def pvid(self, port):
		for vid, ports in self.members.items():
			if "PVID" in ports.get(port, ()):
				return vid
		return 0

	def name(self, vid):
		name = self.state.data["names"].get(str(vid))
		if name is not None:
			return name.encode("utf-8", "surrogateescape")
		if vid == DEFAULT_VID:
			return b"default"
		return b"VLAN%04d" % vid

	def port_list(self, ports):
		octets = bytearray((len(self.ports) + 7) // 8)
		for port in ports:
			octets[(port - 1) // 8] |= 0x80 >> ((port - 1) % 8)
		return bytes(octets)

	def port_list_parse(self, octets):
		ports = set()
		for index, octet in enumerate(octets):
			for bit in range(8):
				if octet & (0x80 >> bit):
					ports.add(index * 8 + bit + 1)
		unknown = sorted(port for port in ports if port not in self.ports)
		if unknown:
			raise Refusal("wrong-value",
			              "PortList names ports %s; this switch has 1..%d"
			              % (unknown, len(self.ports)))
		return ports

	def poe_enabled(self, port):
		return self.state.data["poe"].get(str(port), TRUTH_TRUE)

	def objects(self, root):
		"""Every object under `root`, as (oid, type, value) in OID order."""
		found = []

		def add(oid, kind, value):
			if oid[:len(root)] == root:
				found.append((oid, kind, value))

		# BRIDGE-MIB dot1dBase
		mac = bytes(int(part, 16) for part in self.bridge_address.split(":"))
		add(BASE + (1, 0), "octet", mac)
		add(BASE + (2, 0), "integer", len(self.ports))
		add(BASE + (3, 0), "integer", 2)    # transparent-only
		for port in sorted(self.ports):
			add(BASE_PORT_TABLE + (1, port), "integer", port)
		for port in sorted(self.ports):
			add(BASE_PORT_TABLE + (2, port), "integer", self.ports[port][0])
		# Q-BRIDGE-MIB dot1qBase
		active = [vid for vid in self.vids() if self.is_active(vid)]
		add(QBASE + (1, 0), "integer", 1)            # dot1qVlanVersionNumber
		add(QBASE + (2, 0), "integer", VID_MAX)      # dot1qMaxVlanId
		add(QBASE + (3, 0), "gauge", VID_MAX)        # dot1qMaxSupportedVlans
		add(QBASE + (4, 0), "gauge", len(active))    # dot1qNumVlans
		# dot1qVlanCurrentTable, index (TimeMark 0, vid): active rows only
		for column, ports_of in ((4, self.egress), (5, self.untagged)):
			for vid in active:
				add(VLAN_CURRENT + (column, 0, vid), "octet",
				    self.port_list(ports_of(vid)))
		# dot1qVlanStaticTable
		for vid in self.vids():
			add(VLAN_STATIC + (STATIC_NAME, vid), "string", self.name(vid))
		for column, ports_of in ((STATIC_EGRESS, self.egress),
		                         (STATIC_FORBIDDEN, self.forbidden),
		                         (STATIC_UNTAGGED, self.untagged)):
			for vid in self.vids():
				add(VLAN_STATIC + (column, vid), "octet",
				    self.port_list(ports_of(vid)))
		for vid in self.vids():
			add(VLAN_STATIC + (STATIC_ROW_STATUS, vid), "integer",
			    ROW_ACTIVE if self.is_active(vid) else ROW_NOT_IN_SERVICE)
		# dot1qPortVlanTable dot1qPvid
		for port in sorted(self.ports):
			add(PORT_VLAN + (1, port), "gauge", self.pvid(port))
		# POWER-ETHERNET-MIB pethPsePortTable, index (group 1, port)
		for port in sorted(self.ports):
			add(POE_PORT + (3, 1, port), "integer", self.poe_enabled(port))
		for port in sorted(self.ports):
			# pethPsePortDetectionStatus: disabled(1) or searching(2);
			# nothing is ever plugged in
			add(POE_PORT + (6, 1, port), "integer",
			    2 if self.poe_enabled(port) == TRUTH_TRUE else 1)
		self.lldp_objects(add)
		found.sort(key=lambda item: item[0])
		return found

	def lldp_objects(self, add):
		"""LLDP-MIB's local ports and neighbours, or LLDP-V2-MIB's, from
		the --lldp file. LLDP-MIB numbers a port by its bridge port, as the
		MIB says it should; V2 names the interface by its ifIndex. A local
		port's description is "Port N", not its ifName, so a reader that
		names the port has to go by the number."""
		if not lldp_path or not os.path.exists(lldp_path):
			return
		with open(lldp_path, encoding="utf-8") as handle:
			fixture = json.load(handle)
		version = fixture.get("version", 1)
		mib = LLDP_V1 if version == 1 else LLDP_V2
		for port in sorted(self.ports):
			local = port if version == 1 else self.ports[port][0]
			mac = bytes(int(part, 16) for part in self.port_mac[port].split(":"))
			add(mib + LLDP_LOC_PORT + (2, local), "integer", 3)  # macAddress
			add(mib + LLDP_LOC_PORT + (3, local), "octet", mac)
			add(mib + LLDP_LOC_PORT + (4, local), "string", b"Port %d" % port)
		first = 4 if version == 1 else 5
		for number, row in enumerate(fixture.get("neighbours", []), start=1):
			port = self.port_of_name.get(row["port"])
			if port is None:
				log.warning("an LLDP neighbour on %s, which is no port here", row["port"])
				continue
			if version == 1:
				index = (0, port, number)
			else:
				index = (0, self.ports[port][0], 1, number)
			values = (
				("integer", row["chassis_subtype"]),
				("octet", bytes(int(part, 16) for part in row["chassis"].split(":"))),
				("integer", row["port_subtype"]),
				("octet", bytes(int(part, 16) for part in row["port_id"].split(":"))),
				("string", row.get("port_description", "").encode("utf-8")),
				("string", row.get("system_name", "").encode("utf-8")),
			)
			for offset, (kind, value) in enumerate(values):
				add(mib + LLDP_REMOTE + (first + offset,) + index, kind, value)

	# -- kernel changes ---------------------------------------------------

	def port_name(self, port):
		return self.ports[port][1]

	def kernel_set_flags(self, vid, port, pvid, untagged):
		argv = ["bridge", "vlan", "add", "vid", str(vid),
		        "dev", self.port_name(port)]
		if pvid:
			argv.append("pvid")
		if untagged:
			argv.append("untagged")
		run(argv)

	def kernel_remove(self, vid, port):
		run(["bridge", "vlan", "del", "vid", str(vid),
		     "dev", self.port_name(port)])


def value_parse(line):
	"""Split snmpd's "TYPE VALUE" line into (type, value)."""
	kind, _, rest = line.partition(" ")
	kind = kind.lower()
	if kind in ("string", "octet"):
		if len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"':
			rest = rest[1:-1]
		if kind == "string":
			return "octets", rest.encode("latin-1")
		try:
			return "octets", bytes(int(part, 16) for part in rest.split())
		except ValueError:
			raise Refusal("wrong-type", "octet value is not hex: %r" % rest)
	if kind in ("integer", "gauge", "unsigned", "counter", "timeticks"):
		try:
			number = int(rest)
		except ValueError:
			raise Refusal("wrong-type", "%s value is not a number: %r"
			              % (kind, rest))
		return ("integer" if kind == "integer" else "unsigned"), number
	return kind, rest


def expect(kind, value, wanted, what):
	if kind != wanted:
		raise Refusal("wrong-type", "%s wants %s, got %s %r"
		              % (what, wanted, kind, value))


def vid_of(oid, prefix, what):
	if len(oid) != len(prefix) + 1:
		raise Refusal("no-creation", "%s index %s is not one VID"
		              % (what, oid_text(oid[len(prefix):])))
	vid = oid[-1]
	if not VID_MIN <= vid <= VID_MAX:
		raise Refusal("no-creation", "%s VID %d is outside %d..%d"
		              % (what, vid, VID_MIN, VID_MAX))
	return vid


def set_row_status(switch, vid, status):
	exists = vid in switch.members
	if status in (ROW_CREATE_AND_GO, ROW_CREATE_AND_WAIT):
		if exists:
			raise Refusal("inconsistent-value",
			              "VLAN %d exists; create%s refused"
			              % (vid, "AndGo" if status == ROW_CREATE_AND_GO
			                 else "AndWait"))
		# The bridge itself joins, so a VLAN with no ports still exists
		# in the kernel; it carries no traffic until a port joins.
		run(["bridge", "vlan", "add", "vid", str(vid),
		     "dev", switch.bridge, "self"])
		if status == ROW_CREATE_AND_WAIT:
			switch.state.data["pending"].append(vid)
		log.info("VLAN %d created, row %s", vid,
		         "active" if status == ROW_CREATE_AND_GO else "notInService")
		return
	if status == ROW_DESTROY:
		if not exists:
			log.info("destroy of VLAN %d, which does not exist: nothing to do",
			         vid)
			return
		if vid == DEFAULT_VID:
			raise Refusal("inconsistent-value",
			              "VLAN %d is the default VLAN and cannot be destroyed"
			              % vid)
		holding = sorted(port for port in switch.ports
		                 if switch.pvid(port) == vid)
		if holding:
			raise Refusal("inconsistent-value",
			              "VLAN %d is the PVID of ports %s; move them first"
			              % (vid, holding))
		for port in sorted(switch.egress(vid)):
			switch.kernel_remove(vid, port)
		if 0 in switch.members[vid]:
			run(["bridge", "vlan", "del", "vid", str(vid),
			     "dev", switch.bridge, "self"])
		data = switch.state.data
		data["names"].pop(str(vid), None)
		data["forbidden"].pop(str(vid), None)
		if vid in data["pending"]:
			data["pending"].remove(vid)
		log.info("VLAN %d destroyed", vid)
		return
	if not exists:
		raise Refusal("inconsistent-value",
		              "rowStatus %d on VLAN %d, which does not exist"
		              % (status, vid))
	if status == ROW_ACTIVE:
		if vid in switch.state.data["pending"]:
			switch.state.data["pending"].remove(vid)
			log.info("VLAN %d row made active", vid)
		return
	if status == ROW_NOT_IN_SERVICE:
		if vid == DEFAULT_VID:
			raise Refusal("inconsistent-value",
			              "VLAN %d cannot be taken out of service" % vid)
		if vid not in switch.state.data["pending"]:
			switch.state.data["pending"].append(vid)
			log.info("VLAN %d row taken out of service", vid)
		return
	raise Refusal("wrong-value", "rowStatus %d cannot be set" % status)


def set_egress(switch, vid, ports):
	current = switch.egress(vid)
	clash = sorted(ports & switch.forbidden(vid))
	if clash:
		raise Refusal("inconsistent-value",
		              "ports %s are forbidden in VLAN %d" % (clash, vid))
	leaving = current - ports
	holding = sorted(port for port in leaving if switch.pvid(port) == vid)
	if holding:
		raise Refusal("inconsistent-value",
		              "ports %s leaving VLAN %d have it as PVID" % (holding, vid))
	for port in sorted(ports - current):
		switch.kernel_set_flags(vid, port, pvid=False, untagged=False)
		log.info("port %d (%s) joins VLAN %d tagged", port,
		         switch.port_name(port), vid)
	for port in sorted(leaving):
		switch.kernel_remove(vid, port)
		log.info("port %d (%s) leaves VLAN %d", port, switch.port_name(port),
		         vid)


def set_untagged(switch, vid, ports):
	egress = switch.egress(vid)
	outside = sorted(ports - egress)
	if outside:
		raise Refusal("inconsistent-value",
		              "ports %s are not members of VLAN %d; add them to its "
		              "egress first" % (outside, vid))
	for port in sorted(ports):
		for other in switch.vids():
			if other != vid and port in switch.untagged(other):
				raise Refusal("inconsistent-value",
				              "port %d is already untagged in VLAN %d"
				              % (port, other))
	current = switch.untagged(vid)
	for port in sorted(ports ^ current):
		untagged = port in ports
		switch.kernel_set_flags(vid, port, pvid=switch.pvid(port) == vid,
		                        untagged=untagged)
		log.info("port %d (%s) %s in VLAN %d", port, switch.port_name(port),
		         "untagged" if untagged else "tagged", vid)


def set_forbidden(switch, vid, ports):
	clash = sorted(ports & switch.egress(vid))
	if clash:
		raise Refusal("inconsistent-value",
		              "ports %s are members of VLAN %d and cannot be forbidden"
		              % (clash, vid))
	switch.state.data["forbidden"][str(vid)] = sorted(ports)
	log.info("VLAN %d forbidden ports now %s", vid, sorted(ports))


def set_pvid(switch, port, vid):
	if not VID_MIN <= vid <= VID_MAX:
		raise Refusal("wrong-value", "PVID %d is outside %d..%d"
		              % (vid, VID_MIN, VID_MAX))
	if vid not in switch.members:
		raise Refusal("inconsistent-value", "PVID %d names no VLAN" % vid)
	if port not in switch.egress(vid):
		raise Refusal("inconsistent-value",
		              "port %d is not a member of VLAN %d" % (port, vid))
	switch.kernel_set_flags(vid, port, pvid=True,
	                        untagged=port in switch.untagged(vid))
	log.info("port %d (%s) PVID now %d", port, switch.port_name(port), vid)


def set_one(bridge, state_path, oid, kind, value):
	with State(state_path) as state:
		switch = Switch(bridge, state)
		if oid[:len(VLAN_STATIC)] == VLAN_STATIC and len(oid) > len(VLAN_STATIC):
			column = oid[len(VLAN_STATIC)]
			prefix = VLAN_STATIC + (column,)
			vid = vid_of(oid, prefix, "dot1qVlanStaticTable")
			if column == STATIC_ROW_STATUS:
				expect(kind, value, "integer", "dot1qVlanStaticRowStatus")
				set_row_status(switch, vid, value)
			elif column in (STATIC_NAME, STATIC_EGRESS, STATIC_FORBIDDEN,
			                STATIC_UNTAGGED):
				expect(kind, value, "octets", "dot1qVlanStatic column %d"
				       % column)
				if vid not in switch.members:
					raise Refusal("no-creation",
					              "VLAN %d does not exist; create it with "
					              "its rowStatus first" % vid)
				if column == STATIC_NAME:
					if len(value) > NAME_MAX:
						raise Refusal("wrong-length",
						              "VLAN name is %d octets, at most %d"
						              % (len(value), NAME_MAX))
					text = value.decode("utf-8", "surrogateescape")
					switch.state.data["names"][str(vid)] = text
					log.info("VLAN %d named %r", vid, text)
				elif column == STATIC_EGRESS:
					set_egress(switch, vid, switch.port_list_parse(value))
				elif column == STATIC_FORBIDDEN:
					set_forbidden(switch, vid, switch.port_list_parse(value))
				else:
					set_untagged(switch, vid, switch.port_list_parse(value))
			else:
				raise Refusal("not-writable", "dot1qVlanStatic column %d"
				              % column)
		elif oid[:len(PORT_VLAN) + 1] == PORT_VLAN + (1,) \
		     and len(oid) == len(PORT_VLAN) + 2:
			port = oid[-1]
			expect(kind, value, "unsigned", "dot1qPvid")
			if port not in switch.ports:
				raise Refusal("no-creation", "no port %d" % port)
			set_pvid(switch, port, value)
		elif oid[:len(POE_PORT) + 2] == POE_PORT + (3, 1) \
		     and len(oid) == len(POE_PORT) + 3:
			port = oid[-1]
			expect(kind, value, "integer", "pethPsePortAdminEnable")
			if port not in switch.ports:
				raise Refusal("no-creation", "no PoE port 1.%d" % port)
			if value not in (TRUTH_TRUE, TRUTH_FALSE):
				raise Refusal("wrong-value", "TruthValue %d" % value)
			switch.state.data["poe"][str(port)] = value
			log.info("PoE on port %d (%s) %s", port, switch.port_name(port),
			         "enabled" if value == TRUTH_TRUE else "disabled")
		else:
			raise Refusal("not-writable", "nothing writable at %s"
			              % oid_text(oid))
		state.save()


def value_text(kind, value):
	if kind == "octet":
		return " ".join("%02x" % octet for octet in value)
	if kind == "string":
		if all(0x20 <= octet < 0x7f for octet in value):
			return value.decode("ascii")
		raise ValueError("string not printable")
	return str(value)


def answer(kind, value):
	"""Prefer `string` for printable text and fall back to `octet`."""
	if kind == "string":
		try:
			return "string", value_text("string", value)
		except ValueError:
			return "octet", value_text("octet", value)
	if kind == ABSENT:
		return kind, ""
	return kind, value_text(kind, value)


def lookup(bridge, state_path, root, oid, next_one):
	with State(state_path) as state:
		objects = Switch(bridge, state).objects(root)
	for found, kind, value in objects:
		if (found > oid) if next_one else (found == oid):
			return found, kind, value
	if not next_one and oid[:len(VLAN_STATIC)] == VLAN_STATIC \
	   and len(oid) == len(VLAN_STATIC) + 2 \
	   and STATIC_NAME <= oid[len(VLAN_STATIC)] <= STATIC_ROW_STATUS:
		return oid, ABSENT, b""
	return None


def serve(arguments):
	root = oid_parse(arguments.root)
	stdin = sys.stdin.buffer
	stdout = sys.stdout

	def reply(*lines):
		stdout.write("".join(line + "\n" for line in lines))
		stdout.flush()

	def read_line():
		line = stdin.readline()
		if not line:
			return None
		return line.decode("latin-1").rstrip("\n")

	log.info("serving %s from bridge %s, state %s", oid_text(root),
	         arguments.bridge, arguments.state)
	while True:
		command = read_line()
		if command is None or command == "":
			log.info("stdin closed; exiting")
			return 0
		command = command.strip().lower()
		if command == "ping":
			reply("PONG")
			continue
		if command in ("get", "getnext"):
			text = read_line()
			if text is None:
				return 0
			try:
				oid = oid_parse(text)
				found = lookup(arguments.bridge, arguments.state, root, oid,
				               command == "getnext")
			except Exception as error:
				log.error("%s %s failed: %s", command, text, error)
				found = None
			if found is None:
				reply("NONE")
			else:
				kind, value = answer(found[1], found[2])
				reply(oid_text(found[0]), kind, value)
			continue
		if command == "set":
			text = read_line()
			value_line = read_line()
			if text is None or value_line is None:
				return 0
			try:
				oid = oid_parse(text)
				kind, value = value_parse(value_line)
				set_one(arguments.bridge, arguments.state, oid, kind, value)
				log.info("set %s = %s: done", text, value_line)
				reply("DONE")
			except Refusal as refusal:
				log.warning("set %s = %s refused (%s): %s", text, value_line,
				            refusal.word, refusal.reason)
				reply(refusal.word)
			except Exception as error:
				log.error("set %s = %s failed: %s", text, value_line, error)
				reply("commit-failed")
			continue
		log.warning("unknown command %r ignored", command)
		reply("NONE")


def main():
	parser = argparse.ArgumentParser(
		description="Serve a Linux bridge's VLANs as BRIDGE-MIB, "
		            "Q-BRIDGE-MIB and POWER-ETHERNET-MIB over pass_persist.")
	parser.add_argument("--bridge", default="br0")
	parser.add_argument("--state", required=True,
	                    help="JSON file for what the kernel does not hold")
	parser.add_argument("--root", default=".1.3.6.1.2.1.17",
	                    help="the subtree this copy was registered for")
	parser.add_argument("--log", help="file to log every decision to")
	parser.add_argument("--lldp", help="JSON file of LLDP neighbours to serve")
	arguments = parser.parse_args()
	global lldp_path
	lldp_path = arguments.lldp
	if arguments.log:
		handler = logging.FileHandler(arguments.log)
		handler.setFormatter(logging.Formatter(
			"%(asctime)s qbridge[%(process)d] %(levelname)s %(message)s"))
		log.addHandler(handler)
		log.setLevel(logging.INFO)
	else:
		log.addHandler(logging.NullHandler())
	return serve(arguments)


if __name__ == "__main__":
	sys.exit(main())
