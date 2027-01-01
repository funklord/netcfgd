#!/usr/bin/env python3
"""The window and each test of it name every source of it that they need to link.

Each test under `gui/tests` is a project of its own that lists the files of
`gui/src` it is built from. When a dialog starts using a new file, the
projects that build that dialog need the file too, and nothing says so until
one is linked. `make -C gui test` links those in `gui/tests` itself; the ones in
`gui/tests/live` are linked by `tests/live/gui_wifi.sh` alone, so nine of them
were unbuildable from the day the dialogs got `choice_edit.cpp`, and every
test of the window against a running daemon was off.

The window's own `gui.pro` is asked too: it did not link for a day with every test of
the new dialog passing, as its file was in the test's list and not in the window's
(project.md 10.1203).

This asks it of the text: for each `src/NAME.cpp` a project lists, each
`#include "other.h"` in it or in its header whose `other.cpp` is in `gui/src`
has to be listed as well, `other.h` where it has a Q_OBJECT, and `qtkit.pri` or
`fuzznet_tree.pri` where it includes from there. It reads includes and not symbols, so a file included
for a constant is asked for too; where that is ever wrong, the header is what
to split.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "gui" / "src"
LEAST = 40


def needed_by(name):
	found = set()
	for path in (SOURCE / f"{name}.cpp", SOURCE / f"{name}.h"):
		if path.exists():
			for other in re.findall(r'^\s*#include "((?:\.\./)?[a-z0-9_]+)\.h"', path.read_text(), re.M):
				other = (path.parent / f"{other}.cpp").resolve()
				if other.exists():
					found.add(str(other.relative_to(SOURCE).with_suffix("")))
	return found


def both(name):
	"""A source of the window and its header, as one text."""
	return "".join(path.read_text() for path in (SOURCE / f"{name}.cpp", SOURCE / f"{name}.h")
		if path.exists())


def main():
	projects = [ROOT / "gui" / "gui.pro"] + sorted((ROOT / "gui" / "tests").glob("*.pro")) + \
		sorted((ROOT / "gui" / "tests").glob("[!b]*/*.pro"))
	if len(projects) < LEAST:
		print(f"probe-sources-gate: only {len(projects)} project(s) found, too few to mean anything")
		return 1
	bad = 0
	for project in projects:
		text = re.sub(r"#.*", "", project.read_text())
		# One that takes all of gui/src has every file of it, and so needs the list.
		if re.search(r"\$\$files\(\S*src/\*\.cpp\)", text):
			if "fuzznet_tree.pri" not in text:
				print(f"{project.relative_to(ROOT)}: builds all of src, which needs fuzznet_tree.pri")
				bad += 1
			continue
		listed = set(re.findall(r"src/((?:phone/)?[a-z0-9_]+)\.cpp", text))
		for name in sorted(listed):
			if '#include "qtkit/' in (SOURCE / f"{name}.cpp").read_text() and "qtkit.pri" not in text:
				print(f"{project.relative_to(ROOT)}: builds {name}.cpp, which needs qtkit.pri")
				bad += 1
			if '#include "gui/estate_tree.h"' in both(name) and "fuzznet_tree.pri" not in text:
				print(f"{project.relative_to(ROOT)}: builds {name}.cpp, which needs fuzznet_tree.pri")
				bad += 1
			if "Q_OBJECT" in both(name) and f"src/{name}.h" not in text:
				print(f"{project.relative_to(ROOT)}: builds {name}.cpp, and has {name}.h in no HEADERS")
				bad += 1
			for other in sorted(needed_by(name) - listed):
				print(f"{project.relative_to(ROOT)}: builds {name}.cpp, which needs {other}.cpp")
				bad += 1
	if bad:
		print(f"probe-sources-gate: {bad} source(s) missing")
		return 1
	print(f"probe-sources-gate: {len(projects)} project(s) list every source they need")
	return 0


if __name__ == "__main__":
	sys.exit(main())
