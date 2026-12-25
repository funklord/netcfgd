#!/usr/bin/env python3
"""Where something is on the phone's screen, from what `uiautomator dump` wrote:

    place.py DUMP NAME [WITHIN]

prints the middle of the last thing whose accessible name (its content-desc, or
its text) is NAME, as "X Y", and nothing where there is none. NAME is a regular
expression matched whole. WITHIN, where given, is a part its resource-id must
hold: Qt names each widget by the chain of objects it is in, so `qtkit_sheet`
takes a row of a drop-down list and not a cell of the table under it.

reader.sh pressed fixed places, and once the window had not yet read the host
its buttons stood 50 pixels higher and the press missed (project.md 10.1122).
Qt answers what a screen reader asks with the same names TalkBack reads out, so
this is where a person using one would find them.
"""
import re
import sys
import xml.etree.ElementTree as tree


def main():
	dump, name = sys.argv[1], re.compile(sys.argv[2])
	within = sys.argv[3] if len(sys.argv) > 3 else ""
	try:
		root = tree.parse(dump).getroot()
	except (OSError, tree.ParseError):
		return
	found = None
	for node in root.iter("node"):
		said = node.get("content-desc") or node.get("text") or ""
		if not name.fullmatch(said) or within not in (node.get("resource-id") or ""):
			continue
		corners = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds") or "")
		if not corners:
			continue
		left, top, right, bottom = map(int, corners.groups())
		# A node scrolled out of sight is reported at 0,0 to 0,0.
		if right > left and bottom > top:
			found = ((left + right) // 2, (top + bottom) // 2)
	if found:
		print(*found)


main()
