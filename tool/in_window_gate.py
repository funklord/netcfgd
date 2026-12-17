#!/usr/bin/env python3
"""Nothing in gui/src makes a window of its own past in_window.h.

On Android a second window ends the app while a screen reader runs (project.md
10.1068), so dialogs, boxes, menus and drop-down lists go through
gui/src/in_window.h, which is Qt's own on a desktop. A plain `dialog.exec()`
compiles, works on every desktop and on a phone without TalkBack, and nothing
would say so: this does. It reads text, so it sees the calls below and not a
window made some other way.

tray.cpp is left out: a tray is a desktop's.
"""
import re
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "gui" / "src"
LEAST = 60
APART = {"in_window.cpp", "tray.cpp"}
CALLS = [
	(r"\b(?:dialog|box|menu|\w*_dialog|\w*_box|\w*_menu)(?:\.|->)exec\(", "ncfg_exec() or qtkit_exec_menu()"),
	(r"\b(?:dialog|box)(?:\.|->)open\(", "ncfg_open()"),
	(r"\bQMessageBox::(?:question|warning|information|critical|about)\(", "ncfg_box() or ncfg_about()"),
	(r"\bQInputDialog::get\w+\(", "ncfg_ask_text() or ncfg_ask_item()"),
	(r"\bnew QComboBox\b|: public QComboBox\b|: QComboBox\(", "qtkit_combo_box"),
	(r"->popup\(|\.popup\(", "qtkit_popup_menu()"),
]


def code_only(text):
	"""The text with its comments blanked, each line where it was."""
	return re.sub(r"/\*.*?\*/|//[^\n]*", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)


def main():
	files = sorted(p for p in SOURCE.rglob("*") if p.suffix in (".cpp", ".h") and p.name not in APART)
	if len(files) < LEAST:
		print(f"in-window-gate: only {len(files)} file(s) found, too few to mean anything")
		return 1
	bad = 0
	for path in files:
		for number, line in enumerate(code_only(path.read_text()).split("\n"), 1):
			for pattern, instead in CALLS:
				if re.search(pattern, line):
					print(f"{path.relative_to(SOURCE.parent.parent)}:{number}: makes a window, which ends "
					      f"the app on a phone with a screen reader; use {instead}")
					bad += 1
	if bad:
		print(f"in-window-gate: {bad} call(s)")
		return 1
	print(f"in-window-gate: {len(files)} file(s), none makes a window of its own")
	return 0


if __name__ == "__main__":
	sys.exit(main())
