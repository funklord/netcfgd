"""drive.py HULL DIR -- the LinkIt board run for tests/hull/linkit/run.sh.

Serves DIR/srv on the host's loopback, boots DIR/router.conf on a hull core of
its own (DIR/run, so another rig's machines and names are not in its way),
fetches the payload onto the board over its switch's port 0 and starts
switch.sh and router.sh there from the console. Once router.sh has made
netcfgd the router, asks the LAN host on port 1 (lanhost.sh, by `hull exec`)
and watches what the board puts out of ports 1 and 2 (`hull segment ...
capture`); then has router.sh put OpenWrt back and starts malta's guest.sh.
What they say between SWITCH-BEGIN and SWITCH-END, ROUTER-BEGIN and
ROUTER-END, and GUEST-BEGIN and GUEST-END, and what the LAN host and the
ports showed, is the verdict, written to DIR/verdict and printed. A run with
DIR/srv's payload broken on purpose (run.sh's LINKIT_BREAK) ends after the
ports, without guest.sh; one on OpenWrt 24.10 (DIR/only-router) runs
router.sh alone.

HOW IT STOPS: every wait has a limit, below; the board is stopped and the web
server ended in `finally`, whatever happened; `hull run` is under a timeout of
its own besides."""
import os
import re
import socket
import struct
import subprocess
import sys
import time

hull, where = sys.argv[1], os.path.abspath(sys.argv[2])
BOOT_S = 240      # OpenWrt is at its console in about 10 s on an idle host
FETCH_S = 300     # the LAN (180 s at most at a load of 150), the download, the unpacking
ROUTER_S = 1500   # switch.sh, then router.sh's plan (600 s at most) and lease (120)
LANHOST_S = 240   # lanhost.sh's lease, pings, name and connection
GUEST_S = 1500    # malta's guest takes about 10 minutes two emulators deep
console_log = os.path.join(where, "console.log")
run_dir = os.path.join(where, "run")
os.makedirs(run_dir, mode=0o700, exist_ok=True)
os.chmod(run_dir, 0o700)
env = dict(os.environ, XDG_RUNTIME_DIR=run_dir)


def say(text):
	print("linkit: " + text, flush=True)


def heard():
	"""The router's console. With two machines hull begins each line with its
	machine's name, `router | `: the router's are kept without it, the other
	machine's left out."""
	try:
		text = open(console_log, "rb").read().replace(b"\r", b"").decode(errors="replace")
	except FileNotFoundError:
		return ""
	kept = []
	for line in text.split("\n"):
		if line.startswith("router | "):
			kept.append(line[len("router | "):])
		elif not re.match(r"^[a-z0-9-]+ \| ", line):
			kept.append(line)
	return "\n".join(kept)


def sources(path):
	"""Every IPv4 address a pcap's frames came from, ARP's sender or IP's
	source, tagged or not: what a port put out, as hal9001's port_watch reads
	its ports. hull writes pcap 2.4 of Ethernet, in ns or us."""
	heard = set()
	try:
		data = open(path, "rb").read()
	except FileNotFoundError:
		return None
	if len(data) < 24:
		return heard
	order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
	at = 24
	while at + 16 <= len(data):
		length = struct.unpack(order + "I", data[at + 8:at + 12])[0]
		frame = data[at + 16:at + 16 + length]
		at += 16 + length
		kind_at = 16 if frame[12:14] == b"\x81\x00" else 12
		kind, body = frame[kind_at:kind_at + 2], frame[kind_at + 2:]
		if kind == b"\x08\x06" and len(body) >= 28:
			heard.add(socket.inet_ntoa(body[14:18]))
		elif kind == b"\x08\x00" and len(body) >= 20:
			heard.add(socket.inet_ntoa(body[12:16]))
	return heard


def segment(*words):
	"""`hull segment ...` on this run's core; what it said, where it failed."""
	done = subprocess.run([hull, "segment"] + list(words), env=env, stdout=subprocess.PIPE,
	                      stderr=subprocess.STDOUT, timeout=60)
	return "" if done.returncode == 0 else done.stdout.decode(errors="replace").strip()


def ports_and_host(wan):
	"""The LAN host's lines and what ports 1 and 2 put out while it asked,
	as verdict lines, ending in a VERDICT of their own."""
	lines = []
	captures = {1: ("lan7688", os.path.join(where, "port1.pcap")), 2: ("wan7688", os.path.join(where, "port2.pcap"))}
	for port, (name, path) in captures.items():
		if os.path.exists(path):
			os.unlink(path)
		why = segment(name, "capture", "router", "out", path)
		if why:
			lines.append("missed: no capture of port %d: %s" % (port, why))
	try:
		asked = subprocess.run([hull, "exec", "lanbox", "--", "sh", "/payload/lanhost.sh"], env=env,
		                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LANHOST_S)
		said = asked.stdout.decode(errors="replace").replace("\r", "").split("\n")
	except subprocess.TimeoutExpired:
		said = ["missed: the LAN host did not finish in %d s" % LANHOST_S]
	for name, _ in captures.values():
		segment(name, "capture", "stop")
	time.sleep(1)
	if not any(l == "LANHOST-END" for l in said):
		lines.append("missed: the LAN host's script never ended: %s" % " | ".join(said[-5:]))
	asked = [l for l in said if l.startswith(("ok ", "missed: "))]
	# Its six, each said: a script that stopped early has missed the rest.
	if len(asked) != 6:
		lines.append("missed: the LAN host said %d of its 6 lines" % len(asked))
	lines += [l.replace("ok ", "ok lan host: ", 1) if l.startswith("ok ") else
	          l.replace("missed: ", "missed: lan host: ", 1) for l in asked]
	# The ISP's listener, by who it saw connect: the WAN's address alone.
	peers = open(os.path.join(where, "wanbox", "verdict", "peers")).read().split() \
		if os.path.exists(os.path.join(where, "wanbox", "verdict", "peers")) else []
	if peers and all(p == wan for p in peers):
		lines.append("ok the ISP saw the connection from the WAN's %s" % wan)
	else:
		lines.append("missed: the ISP saw connections from %s, not the WAN's %s alone" % (peers, wan))
	heard = {port: sources(path) for port, (_, path) in captures.items()}
	for port, wanted, unwanted in ((2, [wan], "192.168.7."), (1, ["192.168.7.1"], wan)):
		got = heard[port]
		if got is None:
			lines.append("missed: port %d's capture was never written" % port)
			continue
		leaked = sorted(a for a in got if a.startswith(unwanted)) if unwanted.endswith(".") else \
			sorted(a for a in got if a == unwanted)
		shown = ", ".join(sorted(got)) or "nothing"
		if all(w in got for w in wanted) and not leaked:
			lines.append("ok port %d put out %s, none of %s" % (port, shown, unwanted))
		else:
			lines.append("missed: port %d put out %s: wanted %s, and nothing of %s" %
			             (port, shown, " ".join(wanted), unwanted))
	lines.append("VERDICT bad" if any(l.startswith("missed: ") for l in lines) else "VERDICT ok")
	return lines


def wait_for(pattern, seconds, since=0):
	"""The first match of `pattern` in what the console said after `since`, or None at `seconds`."""
	end = time.monotonic() + seconds
	while time.monotonic() < end:
		found = re.search(pattern, heard()[since:], re.M)
		if found:
			return found
		if board.poll() is not None:
			return None
		time.sleep(0.5)
	return None


# A port nothing holds, given back for the server to take.
probe = socket.socket()
probe.bind(("127.0.0.1", 0))
port = probe.getsockname()[1]
probe.close()
server = subprocess.Popen(["timeout", str(BOOT_S + FETCH_S + 60), sys.executable, "-I", "-m", "http.server",
                           str(port), "--bind", "127.0.0.1", "--directory", os.path.join(where, "srv")],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
open(console_log, "wb").close()
broken = os.path.exists(os.path.join(where, "break"))
only_router = os.path.exists(os.path.join(where, "only-router"))
board = subprocess.Popen(["timeout", "-k", "10", str(BOOT_S + FETCH_S + ROUTER_S + LANHOST_S + GUEST_S + 60),
                          hull, "run", "-f",
                          os.path.join(where, "router.conf")],
                         stdout=open(console_log, "ab"), stderr=subprocess.STDOUT, env=env)
console = None
verdict = []
try:
	if not wait_for(r"Please press Enter", BOOT_S):
		say("VERDICT bad: OpenWrt never reached its console")
		sys.exit(1)
	kernel = re.search(r"Linux version \S+", heard())
	say("booted, " + (kernel.group(0) if kernel else "its kernel unnamed"))
	console = subprocess.Popen([hull, "exec", "router", "--", "console"], stdin=subprocess.PIPE,
	                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
	time.sleep(1)
	# Enter again every few seconds: one typed before procd hands over the
	# console is lost, and nothing says when that is.
	prompt = None
	for _ in range(6):
		mark = len(heard())
		console.stdin.write(b"\r\n")
		console.stdin.flush()
		prompt = wait_for(r"root@\S+:", 5, mark)
		if prompt:
			break
	if not prompt:
		say("VERDICT bad: no shell on the console")
		sys.exit(1)
	# The marker is typed split, so that the console's echo of this line, wrapped
	# at 80 columns, cannot hold it alone on a line before it is said.
	# br-lan holds port 0 too, where hull's NAT is, so the host's 127.0.0.1 is
	# 10.0.2.2 from an address of the NAT's own; it goes again before the test.
	line = ("n=0; until ip addr show br-lan 2>/dev/null | grep -q inet || [ $n -ge 180 ]; do sleep 1; n=$((n+1)); done; "
	        "ip addr add 10.0.2.15/24 dev br-lan; "
	        "wget -q -O /tmp/payload.tar http://10.0.2.2:%d/payload.tar && tar -xf /tmp/payload.tar -C / && "
	        "rm /tmp/payload.tar && echo PAYLOAD-\"\"IN; ip addr del 10.0.2.15/24 dev br-lan; "
	        "%ssh /payload/router.sh up > /dev/console 2>&1\r\n") % (
	            port, "" if only_router else "sh /payload/switch.sh > /dev/console 2>&1; ")
	mark = len(heard())
	console.stdin.write(line.encode())
	console.stdin.flush()
	if not wait_for(r"^PAYLOAD-IN$", FETCH_S, mark):
		say("VERDICT bad: the payload never arrived")
		sys.exit(1)
	say("payload in; the switch's test, then the router's")
	if not wait_for(r"^ROUTER-END", ROUTER_S, mark):
		say("VERDICT bad: router.sh never finished")
		sys.exit(1)
	address = re.search(r"^WAN-ADDRESS (\S*)", heard()[mark:], re.M)
	wan = address.group(1) if address else ""
	say("netcfgd is the router, its WAN %s; the LAN host asked, ports 1 and 2 watched" % (wan or "unleased"))
	ports = ports_and_host(wan)
	if not broken and not only_router:
		middle = len(heard())
		console.stdin.write(b"sh /payload/router.sh down > /dev/console 2>&1; sh /payload/guest.sh > /dev/console 2>&1\r\n")
		console.stdin.flush()
		say("OpenWrt put back; the guest's test is running")
		if not wait_for(r"^GUEST-END", GUEST_S, middle):
			say("VERDICT bad: the guest never finished")
			sys.exit(1)
	text = heard()[mark:]
	blocks = (("SWITCH-BEGIN", "SWITCH-END"), ("ROUTER-BEGIN", "ROUTER-END"), ("GUEST-BEGIN", "GUEST-END"))
	for begin, end in blocks[1:2] if only_router else blocks[:2] if broken else blocks:
		if begin not in text or end not in text:
			verdict.append("VERDICT bad: nothing between %s and %s" % (begin, end))
			continue
		verdict += text[text.index(begin) + len(begin):text.index(end)].strip("\n").split("\n")
		if begin == "ROUTER-BEGIN":
			verdict += ports
finally:
	if console:
		console.terminate()
	for machine in ("router", "lanbox", "wanbox"):
		subprocess.run([hull, "stop", machine], env=env, stdout=subprocess.DEVNULL,
		               stderr=subprocess.DEVNULL, timeout=60)
	try:
		board.wait(timeout=60)
	except subprocess.TimeoutExpired:
		board.kill()
	server.terminate()
	if not verdict:
		print("".join("linkit: console: " + l + "\n" for l in heard().split("\n")[-30:]), end="")

open(os.path.join(where, "verdict"), "w").write("\n".join(verdict) + "\n")
for l in verdict:
	say(l)
oks = sum(1 for l in verdict if l.startswith("VERDICT ok"))
bad = any(l.startswith("VERDICT bad") for l in verdict)
# One of switch.sh's, router.sh's and the ports', then the two of malta's guest.
if bad or oks != (2 if only_router else 3 if broken else 5):
	say("VERDICT bad")
	sys.exit(1)
say("VERDICT ok")
