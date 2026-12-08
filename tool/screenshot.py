#!/usr/bin/env python3
"""The README's pictures, made from the current build: `make screenshots`.

Two of them, under doc/screenshot/:

  plan.svg  `ncfg plan` under a pseudo-terminal, so it prints as it does
            for a person, rendered as SVG text -- a few kilobytes, readable
            in a diff, sharp at any zoom;
  gui.png   the Qt window, grabbed under the offscreen platform.

**Demo data only, and nothing of this machine's.** The whole run happens in
a user, network, mount and UTS namespace of its own (`unshare -rnmu`, no
root): a hostname of `router`, interfaces made for the purpose from dummy
links, a configuration written here from documentation addresses, and a
daemon whose config, run and supplicant directories are a temporary
directory and a tmpfs over /run. sysfs is mounted again inside, since /sys/class/net otherwise
describes the network namespace that mounted it -- this machine's.

Every step is bounded: the namespace run by a wall clock from outside, the
daemon's socket by a wait of ten seconds, each program by its own timeout,
and what a pty is read for by a byte cap. The daemon is killed and waited
for before its directory is removed.

Regenerate when what the pictures show changes visibly, not per build: each
file is replaced, never versioned beside the last (harmonization.md, *Show
it*). The renderer follows apt-emerge's tool/screenshot.py.
"""

import html
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "doc", "screenshot")
DAEMON = os.path.join(ROOT, "c", "netcfgd")
CLI = os.path.join(ROOT, "c", "ncfg")
GUI = os.path.join(ROOT, "gui", os.environ.get("GUI_BUILD_DIR", "build"), "netcfgd-gui")
INSIDE = "NCFG_SCREENSHOT_INSIDE"

# A small router: an uplink with a static address and a default route, and a
# two-port LAN bridge with an address in each family. Documentation ranges
# (RFC 5737, RFC 3849) throughout.
CONFIG = """\
global { control { view = "any" } }
interface eth0 {
	config = "192.0.2.10/24"
	routes = "default via 192.0.2.1"
}
device br0 {
	bridge {
		members = ["eth1", "eth2"]
		stp     = true
	}
}
interface br0 {
	config = ["198.51.100.1/24", "2001:db8:1::1/64"]
}
"""
# Fixed, locally administered MACs, so the window's picture changes only
# when the window does.
LINKS = [("eth0", "02:00:5e:00:00:10"), ("eth1", "02:00:5e:00:00:11"),
         ("eth2", "02:00:5e:00:00:12")]
# The daemon's own default, on a tmpfs over this namespace's /run, so the
# window names the socket a real machine has rather than a scratch path.
RUN = "/run/netcfgd"

# xterm's 16 colours, as most dark terminal themes draw them
PALETTE = ["#000000", "#cd3131", "#0dbc79", "#e5e510", "#2472c8", "#bc3fbc",
           "#11a8cd", "#e5e5e5", "#666666", "#f14c4c", "#23d18b", "#f5f543",
           "#3b8eea", "#d670d6", "#29b8db", "#ffffff"]
FG, BG = "#d4d4d4", "#1e1e1e"
FONT, CHAR_W, LINE_H, PAD = 14, 8.43, 18, 16


def under_pty(argv, env, limit=1 << 20, timeout=30):
	"""Run argv under a pty and return what it wrote and its exit code. A
	pty, not a pipe, so the program prints as it would for a person."""
	pid, fd = pty.fork()
	if pid == 0:
		os.execve(argv[0], argv, env)
	out = bytearray()
	deadline = time.monotonic() + timeout
	while len(out) < limit:
		left = deadline - time.monotonic()
		if left <= 0:
			os.kill(pid, 9)
			os.waitpid(pid, 0)
			raise RuntimeError(f"{' '.join(argv)}: no end in {timeout}s")
		ready, _, _ = select.select([fd], [], [], left)
		if not ready:
			continue
		try:
			chunk = os.read(fd, 65536)
		except OSError:             # EIO: the child closed the terminal
			break
		if not chunk:
			break
		out += chunk
	os.close(fd)
	_, status = os.waitpid(pid, 0)
	return out.decode("utf-8", "replace"), os.waitstatus_to_exitcode(status)


def spans(line):
	"""Split one line at its SGR sequences: [(text, colour, bold)]."""
	out, fg, bold = [], None, False
	for part in re.split(r"(\x1b\[[0-9;]*m)", line):
		m = re.fullmatch(r"\x1b\[([0-9;]*)m", part)
		if not m:
			if part:
				out.append((part, fg, bold))
			continue
		for code in [int(c) if c else 0 for c in m[1].split(";")]:
			if code == 0:
				fg, bold = None, False
			elif code == 1:
				bold = True
			elif code == 22:
				bold = False
			elif 30 <= code <= 37:
				fg = code - 30
			elif 90 <= code <= 97:
				fg = code - 90 + 8
			elif code == 39:
				fg = None
	return out


def svg(title, text):
	text = re.sub(r"\x1b\[[0-9;]*[A-LN-Za-ln-z]", "", text)   # not SGR
	lines = ["$ " + title] + [l.split("\r")[-1] for l in
	                          text.replace("\r\n", "\n").rstrip("\n").split("\n")]
	cols = max(len(re.sub(r"\x1b\[[0-9;]*m", "", l)) for l in lines)
	w = int(cols * CHAR_W + 2 * PAD)
	h = len(lines) * LINE_H + 2 * PAD
	body = []
	for i, line in enumerate(lines):
		y = PAD + (i + 1) * LINE_H - 4
		parts = [(line[2:], None, True)] if i == 0 else spans(line)
		if i == 0:
			parts.insert(0, ("$ ", 2, True))
		tspans = []
		for t, fg, bold in parts:
			colour = PALETTE[fg + (8 if bold and fg is not None and fg < 8 else 0)] \
			         if fg is not None else FG
			weight = ' font-weight="bold"' if bold else ""
			tspans.append(f'<tspan fill="{colour}"{weight}>{html.escape(t)}</tspan>')
		body.append(f'<text x="{PAD}" y="{y}" xml:space="preserve">'
		            + "".join(tspans) + "</text>")
	return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
	        f'viewBox="0 0 {w} {h}" role="img">\n<title>{html.escape(title)}</title>\n'
	        f'<rect width="100%" height="100%" rx="6" fill="{BG}"/>\n'
	        f'<g font-family="DejaVu Sans Mono, Menlo, Consolas, monospace" '
	        f'font-size="{FONT}">\n' + "\n".join(body) + "\n</g>\n</svg>\n")


def replace(path, data):
	"""Write beside, then rename: a failed run leaves the old picture."""
	mode = "wb" if isinstance(data, bytes) else "w"
	with open(path + ".new", mode) as f:
		f.write(data)
	os.replace(path + ".new", path)
	print(f"wrote {os.path.relpath(path, ROOT)}")


def sh(*argv):
	subprocess.run(argv, check=True, timeout=10)


def inside():
	"""In the namespaces: build the demo machine and photograph it."""
	sh("mount", "-t", "sysfs", "sysfs", "/sys")
	sh("hostname", "router")
	sh("ip", "link", "set", "lo", "up")
	sh("mount", "-t", "tmpfs", "-o", "size=16m", "tmpfs", "/run")
	for link, mac in LINKS:
		sh("ip", "link", "add", link, "address", mac, "type", "dummy")

	with tempfile.TemporaryDirectory(prefix="ncfg-screenshot.") as work:
		etc, wpa, run = os.path.join(work, "etc"), os.path.join(work, "wpa"), RUN
		for d in (etc, wpa, run, "/run/user"):
			os.mkdir(d)
		with open(os.path.join(etc, "netcfgd.conf"), "w") as f:
			f.write(CONFIG)
		# Nothing of the person running this: their home, desktop theme and
		# saved window settings stay out of the picture.
		env = {
			"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
			"HOME": work,
			"XDG_CONFIG_HOME": os.path.join(work, "config"),
			"XDG_RUNTIME_DIR": "/run/user",
			"LANG": "C.UTF-8",
			"TERM": "xterm-256color",
			"COLUMNS": "100",
			"NCFG_CONFIG_DIR": etc,
			"NCFG_RUN_DIR": run,
			# Without it the daemon sweeps this machine's supplicant sockets.
			"NCFG_WPA_CTRL_DIR": wpa,
		}
		log = open(os.path.join(work, "daemon.log"), "w")
		daemon = subprocess.Popen([DAEMON, "--no-apply-on-start"], env=env,
		                          stdout=log, stderr=subprocess.STDOUT)
		try:
			listening = os.path.join(run, "fuzznet.sock")
			deadline = time.monotonic() + 10
			while not os.path.exists(listening) and time.monotonic() < deadline:
				time.sleep(0.1)
			if not os.path.exists(listening):
				log.flush()
				sys.stderr.write(open(log.name).read())
				sys.exit("screenshot: the daemon never bound its socket")

			text, rc = under_pty([CLI, "plan"], env)
			if rc != 0:
				sys.stderr.write(text)
				sys.exit(f"screenshot: ncfg plan exited {rc}")
			replace(os.path.join(OUT, "plan.svg"), svg("ncfg plan", text))

			# The window shows the router converged: what the plan said, done.
			applied = subprocess.run([CLI, "apply"], env=env, timeout=60,
			                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
			if applied.returncode != 0:
				sys.stderr.write(applied.stdout.decode("utf-8", "replace"))
				sys.exit(f"screenshot: ncfg apply exited {applied.returncode}")

			shot = os.path.join(work, "gui.png")
			gui_env = dict(env, QT_QPA_PLATFORM="offscreen",
			               NETCFGD_GUI_THEME="light",
			               NETCFGD_GUI_SCREENSHOT=shot)
			done = subprocess.run([GUI, "--socket", os.path.join(run, "netcfgd.sock")],
			                      env=gui_env, timeout=60)
			if done.returncode != 0 or not os.path.exists(shot):
				sys.exit(f"screenshot: netcfgd-gui exited {done.returncode}")
			with open(shot, "rb") as f:
				replace(os.path.join(OUT, "gui.png"), f.read())
		finally:
			daemon.terminate()
			try:
				daemon.wait(5)
			except subprocess.TimeoutExpired:
				daemon.kill()
				daemon.wait()
			log.close()


def main():
	if os.environ.get(INSIDE):
		inside()
		return
	for path in (DAEMON, CLI, GUI):
		if not os.access(path, os.X_OK):
			sys.exit(f"screenshot: {os.path.relpath(path, ROOT)} is not built")
	if not shutil.which("unshare"):
		sys.exit("screenshot: needs unshare(1), for a machine of its own")
	os.makedirs(OUT, exist_ok=True)
	# The namespaces end with this process: every link, mount and the
	# hostname go with them, and nothing is left on this machine.
	done = subprocess.run(["unshare", "-rnmu", sys.executable, "-I",
	                       os.path.abspath(__file__)],
	                      env=dict(os.environ, **{INSIDE: "1"}), timeout=180)
	sys.exit(done.returncode)


if __name__ == "__main__":
	main()
