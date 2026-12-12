#!/usr/bin/env python3
"""No write failure in the C is dropped without saying so.

The Rust had this as `write`, a gate over `crates/` refusing a write whose
`Result` nothing read; 0317 deleted it with the Rust, and 10.759 listed the
property as one the C should hold and had no gate for. Measured on the day
this was written, the C held it: every discarded `fclose` closed a file opened
for reading, and no write, rename or sync had its result thrown away. This
keeps it so.

WHAT THIS CHECKS

A statement that calls one of WRITES and throws its result away -- the call
is the whole statement, `write(fd, ...);` -- is refused. So is a discarded
`fclose` of a handle the same file opened with a mode that writes (`w`, `a`
or `+`), or whose `fopen` it cannot find: `fclose` is where a buffered
write's failure is reported, and the last chance to see a full disk.

A cast to `(void)` passes. It is the C spelling of "dropped on purpose",
and a reader can see it; what this gate refuses is the silent kind.

WHAT THIS DOES NOT SEE

A result assigned and never read, and netcfgd's own writers
(`ncfg_*_write*`), whose results the compiler would have to be told about
with `warn_unused_result`. Nor `close`: closing a descriptor that was only
read, or a socket, reports nothing worth acting on, and telling those from
a written file needs more than a line. Nor the tests, whose fixtures fail
loudly enough on their own.
"""

import pathlib
import re
import sys

ROOTS = ("c/src", "client", "adapter/netcfgd-nm/c")

WRITES = ("write", "pwrite", "writev", "fwrite", "rename", "renameat",
          "renameat2", "fsync", "fdatasync", "ftruncate", "link", "linkat",
          "symlink", "symlinkat", "chmod", "fchmod")

DISCARDED = re.compile(r"^\s*(" + "|".join(WRITES) + r"|fclose)\s*\((.*)")
OPENED = re.compile(r"\b(\w+)\s*=\s*fopen\s*\([^,]*,\s*\"([^\"]*)\"")


def opened_mode(lines, before, handle):
	"""The mode of the nearest fopen of HANDLE above line BEFORE, or None."""
	for line in reversed(lines[:before]):
		match = OPENED.search(line)
		if match and match.group(1) == handle:
			return match.group(2)
	return None


def is_statement(lines, number, start):
	"""Whether the call opening at LINES[NUMBER][START] is a whole statement.

	A line can open with the call and still test its result --
	`    write(fd, ...) != n) {`, the second line of an `if` -- so the call's
	parentheses are followed to their close, across lines, and only a `;`
	straight after it makes the result discarded."""
	depth = 0
	text = lines[number][start:]
	for line in lines[number + 1:number + 40]:
		text += "\n" + line
	for index, character in enumerate(text):
		if character == "(":
			depth += 1
		elif character == ")":
			depth -= 1
			if depth == 0:
				return text[index + 1:].lstrip().startswith(";")
	return False


def check(path, lines):
	refusals = []
	calls = 0
	for number, line in enumerate(lines):
		match = DISCARDED.match(line)
		if not match or not is_statement(lines, number, match.start(1)):
			continue
		calls += 1
		name, rest = match.group(1), match.group(2)
		if name == "fclose":
			handle = rest.split(")")[0].strip()
			mode = opened_mode(lines, number, handle)
			if mode is not None and not re.search(r"[wa+]", mode):
				continue
			why = ("opened to write (\"%s\")" % mode if mode is not None
			       else "with no fopen of `%s` above it" % handle)
			refusals.append("%s:%d: fclose %s, its result dropped"
			                % (path, number + 1, why))
			continue
		refusals.append("%s:%d: %s's result dropped" % (path, number + 1, name))
	return calls, refusals


def main(argv):
	base = pathlib.Path(argv[1]) if len(argv) > 1 else pathlib.Path(".")
	files = []
	for root in ROOTS:
		directory = base / root
		if directory.is_dir():
			files.extend(path for path in sorted(directory.rglob("*.c"))
			             if "tests" not in path.relative_to(directory).parts)
	if not files:
		print("write-gate: found no C under %s, so nothing was checked"
		      % ", ".join(ROOTS))
		return 1
	calls = 0
	refusals = []
	for path in files:
		lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
		found, refused = check(path.relative_to(base), lines)
		calls += found
		refusals.extend(refused)
	for refusal in refusals:
		print("write-gate: " + refusal)
	if refusals:
		print("write-gate: say what the failure means, or cast to (void) "
		      "where dropping it is the point")
		return 1
	print("write-gate: %d file(s), %d discarded write-path call(s), each a "
	      "read handle's fclose" % (len(files), calls))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
