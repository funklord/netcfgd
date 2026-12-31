#!/usr/bin/env python3
"""Every block in `netcfgd.conf.example` compiles.

The file calls itself "every feature, with the syntax to use it", the postinst
points an operator at it as the thing to read on a machine with no network, and
until this gate existed **nothing checked a word of it**. The Makefile installs
it and removes it; that is all.

Two faults had already been found in it by reading, both in one session: it had
no `probe` block at all while shipping a `probe` feature with a script, and it
told the reader to write `mac_policy = "random"`, which the compiler rejects
with "one of permanent, per_network, per_connection".

WHAT THIS INSPECTS, AND WHAT IT DOES NOT

Every commented top-level block is uncommented and compiled on its own. That
catches the fault that costs a reader the most -- copying a block that cannot
work -- and it pins the ones that currently do.

**It does not read prose.** The `mac_policy = "random"` above was in a
sentence, not a block, and this gate would have passed the file carrying it.
Saying so here rather than letting the gate's name imply otherwise: a check
that is trusted for more than it does is worse than no check, because the next
person stops reading the file by hand.

THESE BLOCKS ARE EXPECTED NOT TO COMPILE ALONE, and they are named rather than
skipped by pattern, so that another joining them is a failure:

  - `override interface` needs the block it overrides.
  - one `interface eth0` carries a per-interface `dns` scope with routing
	domains, which needs the `global` block whose `dns_mode` can express them;
	alone it compiles against the default mode `none` and is refused.
  - the `linkset` names the links it chooses between, and a member that
	resolves to nothing is refused on purpose -- an `uplink` naming an
	interface this configuration does not describe answers "disconnected" for
	ever with nothing saying why.
  - the `access_point "Family"` names a `host_list`, and a list nothing
	declares is refused on purpose: read as empty it would shut every station
	out of an allow list, or keep nobody out of a deny list.
  - the `interface "br0"` applying a block list names it, for the same reason
	(0305): a list read as empty leaves a LAN unfiltered while it reads as
	filtered.
  - the `global` turning UPnP on names its LAN and its uplink, and an uplink
	with no `interface` block is refused on purpose (0310): a mapping on an
	uplink that does not translate opens nothing anybody outside can reach.
  - the `access_point "Office"` mapping a RADIUS VLAN names the bridge the
	VLAN goes to, and a bridge nothing declares is refused on purpose
	(10.950): hostapd would make one, and nothing would address it.
  - the `firewall` choosing htb classes names the device whose tree they are
	in, and a class no tree has is refused on purpose (10.1008): the
	packet would go to the default with nothing said.
  - the `interface wg0` with `away_from` is a tunnel's by its `device` block, which is
	the one above it (10.1186).

Each is correct as documentation and meaningless in isolation. A gate that
silently tolerated "anything that does not compile" would tolerate the next
real error too.
"""

import os
import re
import subprocess
import sys
import tempfile

EXAMPLE = "doc/netcfgd.conf.example"
# **The C, which is what ships** (0266). This read the Rust's debug build until
# 2026-10-29, when an access point key the C had and the Rust did not -- 10.587's
# `fast_roaming` -- was refused by the program nobody installs: `linkage`'s
# reason for moving, met by this gate a release later. The block heads below
# are read out of the C's lowering as well, since 10.588.
NCFG = "./c/ncfg"

# Where the compiler decides what a top-level block is. The list is read from
# it rather than written here, for the reason the planner's `FIRED_PHASES`
# gives: a second copy is a thing that goes stale, and this one would go stale
# in the direction of passing.
LOWER = "c/src/compile/lower.c"

# The blocks that cannot stand alone, by the line they start on and their first
# line. Both are checked, so moving one without updating this is a failure
# rather than a silent pass.
EXPECTED_INCOMPLETE = {
	"override interface eth0 {",
	'interface eth0 {\n\tconfig = "dhcp"\n\tdns {',
	'linkset "uplink" {',
	'access_point "Family" {',
	'interface "br0" {\n\tconfig = "192.168.1.1/24"\n\tdhcp_server {\n\t\tdns_forward = true\n',
	'global {\n\tupnp {',
	'access_point "Office" {\n\tdevice = "wlan0"\n\twifi {\n\t\tradius {\n'
	'\t\t\tserver = "192.0.2.5"\n\t\t\tsecret = "@secret:office-radius"\n\t\t\tvlan',
	'firewall {\n\tpostrouting {\n\t\tpolicy = "accept"\n\t\tcontinue "sip"',
	# Expanded against a cable and a radio, and refused where there are none
	# (10.1040); lower_test compiles it, and the shipped profiles, over a laptop.
	'global {\n\tcable_and_wifi = "switch"',
	# Only a tunnel is taken down by place, and the `device` block is what says that this
	# is one (10.1186).
	'interface wg0 {\n\tconfig    = "10.9.0.2/24"\n\taway_from',
	# The networks each names, every one an `interface` block's (10.1176, 10.1178).
	'global {\n\tiptv {',
	'global {\n\tipv6_relay {',
	'global {\n\tmdns_between = [',
	# Joins the interface in the block above it (10.1066).
	'translation "wan0" {',
}


def blocks(text):
	"""Every commented top-level block, uncommented, with its starting line."""
	found, current, depth, start = [], [], 0, 0
	for number, line in enumerate(text.split("\n"), 1):
		if not line.startswith("#"):
			continue
		body = line[1:]
		if depth == 0 and body.strip().endswith("{"):
			current, depth, start = [body], body.count("{") - body.count("}"), number
			continue
		if depth > 0:
			current.append(body)
			depth += body.count("{") - body.count("}")
			if depth == 0:
				found.append((start, "\n".join(current)))
				current = []
	return found


def compiles(text):
	"""`ncfg plan` on this block alone. Returns the first diagnostic, or None.

	A diagnostic is `file:line:column:`, which is what the compiler prints and
	what a warning does not. Warnings are expected here -- most of these blocks
	describe hardware the machine running the gate does not have.
	"""
	with tempfile.TemporaryDirectory() as directory:
		with open(os.path.join(directory, "netcfgd.conf"), "w") as handle:
			handle.write(text + "\n")
		result = subprocess.run(
			[NCFG, "plan"],
			env=dict(
				os.environ,
				NCFG_CONFIG_DIR=directory,
				NCFG_RUN_DIR=os.path.join(directory, "run"),
			),
			capture_output=True,
			text=True,
			timeout=60,
			check=False,
		)
		output = result.stdout + result.stderr
		for line in output.split("\n"):
			if re.match(r"^ncfg: .*:\d+:\d+:", line):
				return line.split(": ", 1)[1]
	return None


def block_heads():
	"""Every top-level block head the compiler accepts, read from `lower.c`.

	The `strcmp(head, "...")` arms of the dispatch over the merged document --
	the C's, since the C ships (0266); this read the Rust's `match` until the
	C gained `mesh` (10.588) and the Rust could not have said so. Nested heads
	-- `wifi`, `bridge`, `probe` and the rest -- are not this question: they
	cannot be written on their own, and the gate above compiles the blocks that
	contain them.
	"""
	text = open(LOWER).read()
	return sorted(set(re.findall(r'strcmp\(head, "([a-z_]+)"\) == 0', text)))


def check_every_block_is_documented():
	"""Every block the language accepts is written down in the example.

	**`bluetooth` was in the language from 0149 and in this file never.** The
	file calls itself "every feature, with the syntax to use it" and the
	postinst points an operator at it as the thing to read on a machine with no
	network -- and a block that is missing entirely is invisible to the gate
	above, which only compiles what is there. A feature nobody can find is not
	far from a feature nobody has.

	Returns 0 when every head appears, 1 when one does not.
	"""
	heads = block_heads()
	if len(heads) < 6:
		print(
			f"example-gate: only {len(heads)} block head(s) read from {LOWER};"
			" the extraction is broken, which looks exactly like a pass",
			file=sys.stderr,
		)
		return 1

	text = open(EXAMPLE).read()
	missing = [
		head
		for head in heads
		if not re.search(rf"^#(override )?{head}[ \t{{]", text, re.MULTILINE)
	]
	for head in missing:
		print(
			f"example-gate: the language has a `{head}` block and {EXAMPLE} has none",
			file=sys.stderr,
		)
		print(
			"example-gate:   the file calls itself every feature with the syntax to"
			" use it",
			file=sys.stderr,
		)
	if missing:
		return 1
	print(f"example-gate: {len(heads)} block head(s) in the language, all documented")
	return 0


def main():
	if not os.path.exists(NCFG):
		print("example-gate: ncfg is not built", file=sys.stderr)
		return 1
	found = blocks(open(EXAMPLE).read())
	if len(found) < 50:
		# The extractor silently finding nothing is the failure mode this gate
		# shares with every other: a pass over an empty list reports success
		# exactly as loudly as a real one.
		print(
			f"example-gate: only {len(found)} blocks found in {EXAMPLE};"
			" the extractor is broken, not the file",
			file=sys.stderr,
		)
		return 1

	failures, allowed = [], set()
	for start, text in found:
		expected = any(text.startswith(prefix) for prefix in EXPECTED_INCOMPLETE)
		problem = compiles(text)
		if problem and expected:
			allowed.add(text.split("\n")[0])
		elif problem:
			failures.append((start, text.split("\n")[0], problem))
		elif expected:
			failures.append(
				(start, text.split("\n")[0], "compiles alone now; take it off the list")
			)

	for start, first, problem in failures:
		print(f"example-gate: {EXAMPLE}:{start}: {first}", file=sys.stderr)
		print(f"example-gate:   {problem}", file=sys.stderr)
	if failures:
		print(f"example-gate: {len(failures)} block(s) do not compile", file=sys.stderr)
		return 1
	print(
		f"example-gate: {len(found)} blocks in {EXAMPLE} compile"
		f" ({len(allowed)} known-incomplete, named)"
	)
	return check_every_block_is_documented()


if __name__ == "__main__":
	sys.exit(main())
