#!/usr/bin/env python3
"""`make live`, several scripts at a time.

One after another the live scripts take over an hour, so nobody ran them, and faults the
window's probes had caught sat there for a week (project.md 10.1203). Each makes its own
namespace and files, so they can run beside each other.

The list is the recipe of `live:` in the Makefile, read here, so that there is one list: what
only builds, or builds and runs, goes first and in its order, and then the scripts. One that
fails is run again alone, as a loaded machine fails what waits for a clock, and said to have
been; the run fails where it fails again. One that cannot run here, for want of root or of
systemd, is named at the end and is no failure, nor a pass. Run by `make live-parallel`, whose exports it needs.

    tool/live_parallel.py [JOBS] [SCRIPT...]
"""
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

LOGS = "build/live-log"
# Past any script's own bound, which is LIVE_TIMEOUT's.
LIMIT = 3600
SCRIPT = re.compile(r"tests/live/([\w-]+\.(?:sh|py))")
NOT_RUN = re.compile(r": skipping: |NCFG_LIVE is set but ")
ALONE = re.compile(r"(?:\w+=\S+ )*timeout ")


def recipe(timeout, jobs):
	"""The commands of `live:`, as the shell would be given them."""
	with open("Makefile", encoding="utf-8") as makefile:
		lines = makefile.read().replace("\\\n", "").split("\n")
	at = lines.index("live:") + 1
	commands = []
	while at < len(lines) and lines[at].startswith("\t"):
		command = lines[at].strip()
		at += 1
		if command.lstrip("@").startswith("#"):
			continue
		for name, value in (("$(LIVE_TIMEOUT)", timeout), ("$(MAKE)", f"make -j{jobs}"),
				("$(firstword $(MAKEFLAGS))", "")):
			command = command.replace(name, value)
		command = command.lstrip("@").replace("$$", "\0")
		if "$(" in command:
			sys.exit(f"live_parallel: cannot expand: {command[:120]}")
		commands.append(command.replace("\0", "$"))
	return commands


def run(name, command):
	"""One command, its output in a file. Whether it passed, or None where it could not run."""
	path = os.path.join(LOGS, name + ".log")
	began = time.monotonic()
	with open(path, "wb") as log:
		try:
			status = subprocess.run(["sh", "-c", command], stdin=subprocess.DEVNULL, stdout=log,
				stderr=subprocess.STDOUT, timeout=LIMIT, check=False).returncode
		except subprocess.TimeoutExpired:
			status = 124
	with open(path, encoding="utf-8", errors="replace") as log:
		said = log.read().strip().split("\n")[-1][:100]
	passed = None if NOT_RUN.search(said) else status == 0
	print(f"{ {True: 'ok  ', False: 'FAIL', None: 'none'}[passed]} {int(time.monotonic() - began):4}s {name}: {said}",
		flush=True)
	return passed


def main():
	jobs = int(sys.argv[1]) if len(sys.argv) > 1 else 6
	only = set(sys.argv[2:])
	commands = recipe(os.environ.get("LIVE_TIMEOUT", "600"), jobs)
	scripts, first = [], []
	for command in commands:
		found = SCRIPT.search(command)
		if found and (ALONE.match(command) or command.startswith("if command -v python3")):
			scripts.append((found.group(1), command))
		else:
			first.append(command)
	if not scripts:
		sys.exit("live_parallel: no script found in the recipe of `live:`")
	unknown = only - {name for name, _ in scripts}
	if unknown:
		sys.exit(f"live_parallel: not in the recipe: {' '.join(sorted(unknown))}")
	failed = []
	if only:
		scripts = [job for job in scripts if job[0] in only]
	else:
		# The first of these makes the home the rest use, and the logs beside it.
		subprocess.run(["sh", "-c", first[0]], check=True)
	os.makedirs(LOGS, exist_ok=True)
	if not only:
		for number, command in enumerate(first[1:], 1):
			if not run(f"build-{number}", command):
				failed.append(f"build-{number}")
	# A script run twice with other settings has two logs.
	named = [(f"{name}.{number}", command) for number, (name, command) in enumerate(scripts)]
	with ThreadPoolExecutor(jobs) as pool:
		ended = list(pool.map(lambda job: run(*job), named))
	again = [job for job, passed in zip(named, ended) if passed is False]
	unable = [name for (name, _), passed in zip(named, ended) if passed is None]
	if again:
		print(f"once more, alone: {len(again)}", flush=True)
	for name, command in again:
		if not run(name + ".alone", command):
			failed.append(name)
	if unable:
		print(f"could not run here, and say nothing: {' '.join(unable)}")
	print(f"live_parallel: {len(named)} script(s), {len(again)} run again alone, "
		f"{len(failed)} failed{': ' if failed else ''}{' '.join(failed)}; logs in {LOGS}")
	return 1 if failed else 0


if __name__ == "__main__":
	sys.exit(main())
