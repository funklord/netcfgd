"""drive.py HULL DIR -- the LinkIt board run for tests/hull/linkit/run.sh.

Serves DIR/srv on the host's loopback, boots DIR/router.conf on a hull core of
its own (DIR/run, so another rig's machines and names are not in its way),
fetches the payload onto the board over its switch's port 0 and starts
switch.sh and then malta's guest.sh there from the console. What they say
between SWITCH-BEGIN and SWITCH-END, and GUEST-BEGIN and GUEST-END, is the
verdict, written to DIR/verdict and printed.

HOW IT STOPS: every wait has a limit, below; the board is stopped and the web
server ended in `finally`, whatever happened; `hull run` is under a timeout of
its own besides."""
import os
import re
import socket
import subprocess
import sys
import time

hull, where = sys.argv[1], os.path.abspath(sys.argv[2])
BOOT_S = 240      # OpenWrt is at its console in about 10 s on an idle host
FETCH_S = 120     # the address, the download and the unpacking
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
board = subprocess.Popen(["timeout", "-k", "10", str(BOOT_S + FETCH_S + GUEST_S + 60), hull, "run", "-f",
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
	line = ("n=0; until ip addr show br-lan 2>/dev/null | grep -q inet || [ $n -ge 60 ]; do sleep 1; n=$((n+1)); done; "
	        "ip addr add 10.0.2.15/24 dev br-lan; "
	        "wget -q -O /tmp/payload.tar http://10.0.2.2:%d/payload.tar && tar -xf /tmp/payload.tar -C / && "
	        "rm /tmp/payload.tar && echo PAYLOAD-\"\"IN; ip addr del 10.0.2.15/24 dev br-lan; "
	        "sh /payload/switch.sh > /dev/console 2>&1; sh /payload/guest.sh > /dev/console 2>&1\r\n") % port
	mark = len(heard())
	console.stdin.write(line.encode())
	console.stdin.flush()
	if not wait_for(r"^PAYLOAD-IN$", FETCH_S, mark):
		say("VERDICT bad: the payload never arrived")
		sys.exit(1)
	say("payload in; the guest's test is running")
	if not wait_for(r"^GUEST-END", GUEST_S, mark):
		say("VERDICT bad: the guest never finished")
		sys.exit(1)
	text = heard()[mark:]
	for begin, end in (("SWITCH-BEGIN", "SWITCH-END"), ("GUEST-BEGIN", "GUEST-END")):
		if begin not in text or end not in text:
			verdict.append("VERDICT bad: nothing between %s and %s" % (begin, end))
			continue
		verdict += text[text.index(begin) + len(begin):text.index(end)].strip("\n").split("\n")
finally:
	if console:
		console.terminate()
	for machine in ("router", "lanbox"):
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
# One of switch.sh's, then the two of malta's guest.
if bad or oks != 3:
	say("VERDICT bad")
	sys.exit(1)
say("VERDICT ok")
