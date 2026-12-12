#!/usr/bin/env python3
"""Every setting netcfgd sends a supplicant is read back from a real one.

The Rust had this as `supplicant_coverage`, over `backend/netcfgd-supplicant`
and its real-supplicant suite; 0317 deleted it with the Rust, and 10.759
listed it as the one property of the five the C still had no gate for. It
exists because the measurements kept being made and thrown away: each round
of the wifi audit checked a new setting against a real `wpa_supplicant` by
hand, wrote the transcript into a decision record, and deleted the script.

WHAT THIS CHECKS

The settings the C sends, read from the source that sends them: the variable
named in each `add_plain`, `add_quoted`, `add_secret`, `add_certificate` and `add_setting`
call in `c/src/backend/supplicant/network.c` (both names of a `? :`), and
every `"SET <name>` global under `c/src/`. Each must be read back somewhere
in `tests/live/*.sh` -- `get_network <id> <name>`, `get <name>`, or a
shell helper named `get` or `<something>_get` called with it -- or be named in
`tool/supplicant-unexercised.txt` with a reason. A name listed there that is
read back after all, or that nothing sends any more, is refused too, so the
list only shrinks to the truth.

WHAT THIS DOES NOT PROMISE

That the value is right: a check may read a setting and compare it with
anything. And a read-back proves the supplicant took the setting, which is
more than acceptance -- `SET okc 7` also answers OK -- but a test that reads
a setting and asserts nothing about it counts here.
"""

import pathlib
import re
import sys

NETWORK = pathlib.Path("c/src/backend/supplicant/network.c")
SOURCES = pathlib.Path("c/src")
LIVE = pathlib.Path("tests/live")
UNEXERCISED = pathlib.Path("tool/supplicant-unexercised.txt")

ADDED = re.compile(r"\badd_(?:plain|quoted|secret|certificate|setting)\(\s*out\s*,\s*([^,]+),")
NAME = re.compile(r'"([a-z_0-9]+)"')
GLOBAL = re.compile(r'"SET ([a-z_0-9]+)')


def sent():
	"""Each setting the C sends, with where it is sent from."""
	found = {}
	text = NETWORK.read_text(encoding="utf-8")
	for match in ADDED.finditer(text):
		line = text.count("\n", 0, match.start()) + 1
		for name in NAME.findall(match.group(1)):
			found.setdefault(name, "%s:%d" % (NETWORK, line))
	for path in sorted(SOURCES.rglob("*.c")):
		text = path.read_text(encoding="utf-8", errors="replace")
		for match in GLOBAL.finditer(text):
			line = text.count("\n", 0, match.start()) + 1
			found.setdefault(match.group(1), "%s:%d (global)" % (path, line))
	return found


def read_back(names):
	"""The names a live script reads back from a supplicant, and where."""
	where = {}
	for path in sorted(LIVE.glob("*.sh")):
		for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
			if line.lstrip().startswith("#"):
				continue
			for name in names:
				pattern = (r"(\bget_network\s+\S+|\b(?:\w+_)?get)\s+\"?" + re.escape(name) + r"\b")
				if re.search(pattern, line):
					where.setdefault(name, "%s:%d" % (path, number))
	return where


def unexercised():
	listed = {}
	if not UNEXERCISED.exists():
		return listed
	for number, line in enumerate(UNEXERCISED.read_text(encoding="utf-8").splitlines(), 1):
		line = line.strip()
		if not line or line.startswith("#"):
			continue
		name, _, reason = line.partition(" ")
		listed[name] = (number, reason.strip())
	return listed


def main():
	if not NETWORK.exists():
		print("supplicant-coverage-gate: %s is missing, so nothing was checked" % NETWORK)
		return 1
	settings = sent()
	if not settings:
		print("supplicant-coverage-gate: read no setting out of the C, so nothing was checked")
		return 1
	shown = read_back(settings)
	listed = unexercised()
	failures = []
	for name, origin in sorted(settings.items()):
		if name in shown and name in listed:
			failures.append("`%s` is read back at %s and still listed in %s:%d: drop the line"
			                % (name, shown[name], UNEXERCISED, listed[name][0]))
		elif name not in shown and name not in listed:
			failures.append("`%s`, sent at %s, is read back from a real supplicant nowhere in %s/"
			                % (name, origin, LIVE))
	for name, (number, reason) in sorted(listed.items()):
		if name not in settings:
			failures.append("%s:%d names `%s`, which the C no longer sends" % (UNEXERCISED, number, name))
		elif not reason:
			failures.append("%s:%d names `%s` with no reason" % (UNEXERCISED, number, name))
	for failure in failures:
		print("supplicant-coverage-gate: " + failure)
	if failures:
		return 1
	print("supplicant-coverage-gate: %d setting(s) sent; %d read back from a real supplicant, "
	      "%d listed as not" % (len(settings), len(shown), len(listed)))
	return 0


if __name__ == "__main__":
	sys.exit(main())
