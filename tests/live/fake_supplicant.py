#!/usr/bin/env python3
"""A wpa_supplicant control socket with canned answers.

The one thing this repository cannot produce on demand is a radio. wifi.sh
already drives a *real* wpa_supplicant, which is what proves netcfgd's client
speaks the protocol correctly -- but a real supplicant with no radio finds no
networks, so nothing downstream of "the scan returned" can be exercised.

That matters for the NetworkManager shim, whose entire job downstream of a scan
is arithmetic: dBm becomes a percentage, a boolean and the configuration become
three bitfields, hex becomes octets. Those are the conversions a client
actually renders, and they are untestable against an empty list.

So this answers the four commands netcfgd sends, with results chosen to have
known answers on the other side -- including, since 0282, one network whose
name is hidden and one secured by OWE, because a scan row is where netcfgd
decides both and a shape no fake produces is a shape only a hand-written
fixture covers. It is a fake radio, not a fake supplicant
protocol: the wire format here is the real one, and if netcfgd's parser changes
its mind about it, wifi.sh is what notices.

    fake_supplicant.py <ctrl-dir> <interface> [pidfile]

and, since it also has to be the supplicant netcfgd *starts*, the form netcfgd
invokes with:

    fake_supplicant.py -B -D<driver> -i <interface> -C <ctrl-dir> -P <pidfile>

That second form is why `NCFG_WPA_SUPPLICANT` exists. Everything a test could
fake before -- the radio, the control socket, the canned scan -- stopped short
of the one step that had actually broken: netcfgd deciding to start a
supplicant and starting it. A test that pre-starts the fake proves nothing
about that, and since the guard against taking over a live foreign supplicant
landed it proves less than nothing, because netcfgd correctly declines a socket
somebody else is already answering.

Speaks the same unix datagram protocol wpa_supplicant does: a client binds its
own address, sends a command, and gets one reply.
"""

import atexit
import os
import select
import socket
import sys
import time

# BSSID, frequency, signal (dBm), flags, ssid.
#
# The signal levels are chosen for what they become. -40 dBm is NM's top of
# scale and must give 100; -100 is the bottom and must give 0; -53 is what a
# real NetworkManager reported as 79 while the shim was written, and is the one
# cross-check available for the conversion.
#
# **Entries are appended, never inserted.** `network_id` is the index into this
# list and tests assert `id=0` and `id=1`; putting an entry in the middle would
# renumber networks nobody touched.
#
# The last two were added by 0282, for shapes the frozen witness carried by
# hand and lost when 0281 re-authored those lines to what this file answers:
#
#   * `Guest` is OWE, which netcfgd reads off the flags and nothing else --
#     there is an access point called `OWNIT_24GHz_8A41A0` in range of the
#     machine that classifier was written on, so a check over the whole row
#     would call it OWE. Reporting no `WPA`, it is also the one network here
#     that is encrypted without being `secured`, which is the pair a client
#     has to render as "open, and private";
#   * the last hides its name, which really does arrive as a row with nothing
#     after the fourth tab. netcfgd's row parser was written for that and no
#     fake had ever sent one, so the empty-ssid branch was reached only by a
#     hand-written fixture.
NETWORKS = [
    ("00:11:22:33:44:55", 2412, -53, "[WPA2-PSK-CCMP][ESS]", "HomeFiber"),
    ("66:77:88:99:aa:bb", 5180, -40, "[ESS]", "Cafe"),
    ("cc:dd:ee:ff:00:11", 2437, -100, "[WPA2-PSK-CCMP][WPS][ESS]", "Distant"),
    ("22:33:44:55:66:77", 5200, -60, "[WPA2-EAP-CCMP][ESS]", "Enterprise"),
    ("44:55:66:77:88:99", 5220, -47, "[RSN-OWE-CCMP][ESS]", "Guest"),
    ("88:99:aa:bb:cc:dd", 2462, -66, "[WPA2-PSK-CCMP][ESS]", ""),
]

# The one this fake radio claims to be associated with.
#
# **A list so it can move.** A real station changes network when the one it is
# on goes out of range and another it holds credentials for is present, and
# every consequence netcfgd owns hangs off that -- the route metric the network
# carries, the lease, the resolver. `JOIN` below is how a test says it happened;
# `ROAM` is the *same* network under a different access point and is a different
# thing entirely.
ASSOCIATED = [NETWORKS[0]]


def network_id(entry):
	"""The configured-network id a real supplicant would put in an event.

	**Every event here said `id=0` and that was a fixture built from the
	reader rather than from the thing modelled**: netcfgd never read the
	field, so nothing noticed that a `JOIN` to a different network announced
	itself with the first network's id. It is the field that separates a roam
	from a network change (decision 0239), so a fake that hard-codes it cannot
	tell the two apart and neither can anything tested against it.

	The index into `NETWORKS` is the id, which is what a supplicant populated
	in order would hand out.
	"""
	return NETWORKS.index(entry)

# One 802.1X authentication, as a real supplicant emits it.
#
# **Taken from a journal rather than from memory**, which is the whole reason
# this exists: `evidence.md` says a stand-in reproduces the half of a tool you
# have seen, and nothing here had ever seen an EAP exchange. netcfgd has a
# `dot1x` path, and until this every test of it drove a station that
# authenticated by never trying.
#
# Captured from wpa_supplicant 2.10 against a real enterprise network, eleven
# authentications over thirteen days, all identical in shape (project.md
# 10.365). The order below is chronological from that log, not a guess at a
# plausible one.
#
# Two details that look like defects in a fixture and are not:
#
#   * **`depth=2` twice.** The root certificate is announced once per chain
#     verification and the supplicant verifies twice, so 22 `PEER-CERT` lines
#     covered 11 authentications of a three-certificate chain.
#   * **`method=13 -> NAK` before `method=25`.** The server proposes EAP-TLS,
#     the station refuses it, and PEAP is what they settle on. A fake that
#     emitted only the accepted method would never exercise a reader that has
#     to skip the refused one.
#
# The subjects and DNS names are invented -- `example.invalid`, which cannot
# resolve -- because the real ones are an employer's internal PKI. The SHAPE is
# the measured thing and the contents are not.
EAP_EXCHANGE = [
	"CTRL-EVENT-EAP-STARTED EAP authentication started",
	"CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=13 -> NAK",
	"CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=25",
	"CTRL-EVENT-EAP-METHOD EAP vendor 0 method 25 (PEAP) selected",
	"CTRL-EVENT-EAP-PEER-CERT depth=2 subject='/C=SE/O=Example/CN=Example Root CA'"
	" hash=1111111111111111111111111111111111111111111111111111111111111111",
	"CTRL-EVENT-EAP-PEER-CERT depth=2 subject='/C=SE/O=Example/CN=Example Root CA'"
	" hash=1111111111111111111111111111111111111111111111111111111111111111",
	"CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/C=SE/O=Example/CN=Example Issuing CA'"
	" hash=2222222222222222222222222222222222222222222222222222222222222222",
	"CTRL-EVENT-EAP-PEER-CERT depth=0"
	" subject='/C=SE/O=Example/CN=radius.example.invalid'"
	" hash=3333333333333333333333333333333333333333333333333333333333333333",
	"CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius.example.invalid",
	"CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius2.example.invalid",
	"CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully",
]

# The other success line the same supplicant emitted, once in thirteen days,
# and the reason it is here rather than folded into the list above: a reader
# matching the exact sentence would pass eleven times and fail on the twelfth.
# `EAP lower-layer` is how a test asks for it.
EAP_SUCCESS_LOWER = (
    "CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully"
    " (based on lower layer success)"
)

# **No failure sequence, deliberately.** Nothing in the captured thirteen days
# failed an authentication, so every `CTRL-EVENT-EAP-FAILURE` this could emit
# would be invented -- and a fixture whose failure path is invented is how a
# reader comes to expect text no supplicant sends. `TROUBLE <event text>` is
# how a test drives an event this file has not measured, which keeps the
# invention in the test that wants it rather than in the fake everything else
# shares.

# What `LIST_NETWORKS` reports, as `(id, ssid, flags)`.
#
# **Empty by default, which is the answer every other test needs**: with no
# networks listed netcfgd adds one rather than selecting one it thinks is
# already there, and exercising the add is what wifi_journey.sh is for. The
# `DISABLE` command below is how a test that cares says otherwise, so a fake
# radio can hold a network the supplicant has given up on -- the state no test
# could produce before, because producing it for real means failing to
# authenticate against an access point that is not here.
KNOWN = []

# Return codes the next scans should fail with, one each, set by
# `FAIL_NEXT_SCAN`. Empty means every scan succeeds, which is the state every
# other test needs.
FAIL_SCAN = []

# How the next joins should fail, one each, set by `FAIL_NEXT_JOIN`. Empty
# means every join succeeds, which is what every other test needs.
FAIL_JOIN = []
NO_WORD = []

# Whether the next scans should be answered and then never spoken of again.
SILENT_SCAN = []


def hexify(text):
	return "".join(f"{byte:02x}" for byte in text.encode())


def scan_results():
	header = "bssid / frequency / signal level / flags / ssid"
	rows = [
	    f"{bssid}\t{frequency}\t{signal}\t{flags}\t{ssid}"
	    for bssid, frequency, signal, flags, ssid in NETWORKS
	]
	return "\n".join([header, *rows]) + "\n"


def status():
	bssid, frequency, _signal, _flags, ssid = ASSOCIATED[0]
	# A radio about to be refused is not on the network already.
	if FAIL_JOIN:
		return "wpa_state=SCANNING\n"
	return (
	    f"bssid={bssid}\n"
	    f"freq={frequency}\n"
	    f"ssid={ssid}\n"
	    "wpa_state=COMPLETED\n"
	    "key_mgmt=WPA2-PSK\n"
	)


terminating = False


def answer(command):
	if command == "PING":
		return "PONG\n"
	# **How netcfgd stops a supplicant, and the fake could not do it.**
	# `stop_backend` sends TERMINATE over the control socket rather than
	# signalling a pid -- decision 0014's rule that a daemon is stopped through
	# its own interface. This fake answered nothing to it, so it never exited,
	# and no test in the suite could verify that stopping a supplicant works at
	# all. Found when `displace.sh` asserted a released radio's supplicant was
	# gone and it was still there.
	#
	# Answer first and exit after, because a real supplicant replies OK and
	# then goes: a client that gets no reply cannot tell "stopped" from
	# "wedged", which is exactly the distinction 0141 turns on.
	if command == "TERMINATE":
		global terminating
		terminating = True
		return "OK\n"
	# A real supplicant answers OK and then sends unsolicited events to this
	# connection. Answering FAIL -- which is what this fake did before the roam
	# watcher existed -- makes a client reconnect and attach forever, which is
	# how that watcher's own behaviour under a refusing supplicant was found.
	if command in ("ATTACH", "DETACH"):
		return "OK\n"
	if command == "SCAN":
		# Handled in the loop below, which is where the listeners are: a real
		# supplicant answers OK and then sends CTRL-EVENT-SCAN-RESULTS when the
		# radio has finished, and since 0194 netcfgd waits for the second.
		# Reaching here would mean the loop stopped doing that.
		return "OK\n"
	if command == "SCAN_RESULTS":
		return scan_results()
	if command == "STATUS":
		return status()
	if command == "LIST_NETWORKS":
		header = "network id / ssid / bssid / flags"
		rows = [f"{id}\t{ssid}\tany\t{flags}" for id, ssid, flags in KNOWN]
		return "\n".join([header, *rows]) + "\n"
	# The association commands, answered the way a supplicant would. This is
	# what lets a test assert that a D-Bus `ActivateConnection` became a
	# `SELECT_NETWORK` on a control socket, rather than only that it returned
	# without an error.
	# **`ADD_NETWORK` is remembered, because a real one is.** It used to
	# return an id and append nothing, so `LIST_NETWORKS` reported zero
	# however many networks had been handed over -- and netcfgd reads zero
	# listed against a document that wants some as "this supplicant was
	# emptied", which short-circuits the digest comparison and plans
	# `wifi.set_profiles` again. So the machine could never converge in this
	# fixture: `wifi_journey.sh`'s convergence check failed on a daemon that
	# was behaving correctly, and its "a rotated passphrase is planned" check
	# above it passed for the wrong reason, since the plan was there either
	# way. A fake that answers half of `ADD_NETWORK` is this suite's own
	# version of the trap it keeps recording about stand-ins.
	if command == "ADD_NETWORK":
		KNOWN.append((len(KNOWN), "", ""))
		return f"{len(KNOWN) - 1}\n"
	# The ssid arrives separately, and `LIST_NETWORKS` reports it, so the
	# entry has to learn it. Only `ssid` is tracked: it is the one field that
	# comes back out, and a fake that stored the rest would be storing it for
	# nobody.
	if command.startswith("SET_NETWORK "):
		parts = command.split(" ", 3)
		if len(parts) == 4 and parts[2] == "ssid":
			id = int(parts[1]) if parts[1].isdigit() else -1
			if 0 <= id < len(KNOWN):
				# Quoted it is text, and bare it is hex, which LIST_NETWORKS
				# gives back as text.
				said = parts[3].strip()
				if not said.startswith('"'):
					said = bytes.fromhex(said).decode("utf-8", "backslashreplace")
				KNOWN[id] = (id, said.strip('"'), KNOWN[id][2])
		return "OK\n"
	# `REMOVE_NETWORK all` is what netcfgd sends before repopulating, and
	# leaving the entries behind would make the next `LIST_NETWORKS` report
	# the old set as well as the new one.
	if command == "REMOVE_NETWORK all":
		KNOWN.clear()
		return "OK\n"
	if command.startswith("REMOVE_NETWORK "):
		id = command.split(" ", 1)[1].strip()
		if id.isdigit():
			KNOWN[:] = [(n, ssid, flags) for n, ssid, flags in KNOWN if n != int(id)]
		return "OK\n"
	if command.startswith(("ENABLE_NETWORK ", "SELECT_NETWORK ",
	                       "DISABLE_NETWORK ", "SET ")):
		return "OK\n"
	if command == "DISCONNECT":
		return "OK\n"
	# Everything netcfgd might send that this does not model. FAIL is a real
	# supplicant answer and netcfgd handles it; inventing a success would make
	# a test pass for a command that did nothing.
	return "FAIL\n"


def announce(server, attached, lines):
	"""Send each line to every attached monitor, as an event.

	Factored out when the EAP sequence arrived: the same four lines were
	written at five call sites, and a sequence of eleven events written that
	way is a loop somebody gets subtly wrong once.

	`<3>` is the priority prefix a real supplicant puts on control events, and
	the callers that already carried it keep it: it is part of what netcfgd
	parses, so a fake that dropped it would be testing a different protocol.
	"""
	for line in lines:
		for listener in attached:
			try:
				server.sendto(line.encode(), listener)
			except OSError:
				pass
		# **Printed, like every command is.** An event this fake emitted was
		# invisible from outside: the log carried what netcfgd SENT and
		# nothing about what it was told, so a test asserting on an event
		# sequence had nothing to read and passed whether or not the sequence
		# was ever sent. Measured -- removing the EAP exchange entirely left
		# `network_arrives.sh` green. doc/journal.md 10.335.
		print("-> %s" % line, flush=True)


def reply(server, sender, payload):
	"""Answer a sender that may already have gone away.

	The senders in `roam.sh` bind a socket, send one datagram and exit without
	waiting for anything back -- so by the time this replies, the process is
	often gone and the reply gets ECONNREFUSED. Unguarded, that raised OSError
	out of the receive loop, where the outer handler caught it and let the fake
	shut down *cleanly*: no traceback, no message, just a supplicant that had
	stopped answering. Every send after it then failed, and the report said only
	that a socket was missing.

	Caught once in a full `make live` in a container, after roam.sh was changed
	to say which precondition had failed rather than raising FileNotFoundError
	from a heredoc. A reply nobody is waiting for is not a reason to stop
	serving.
	"""
	if not sender:
		return
	try:
		server.sendto(payload, sender)
	except OSError:
		pass


def _unlink(path):
	try:
		os.unlink(path)
	except OSError:
		pass


def parse_netcfgd_argv(argv):
	"""netcfgd's own command line, or None if this is the positional form.

	Only the flags netcfgd passes, and it is deliberately not a general
	getopt: a fake that accepted more than the real caller sends would let a
	change in that caller go unnoticed here, which is the whole reason this
	file exists rather than a mock.
	"""
	if not any(argument.startswith("-") for argument in argv):
		return None
	interface = ctrl_dir = pidfile = None
	daemonise = False
	rest = list(argv)
	while rest:
		flag = rest.pop(0)
		if flag == "-B":
			daemonise = True
		elif flag == "-i" and rest:
			interface = rest.pop(0)
		elif flag == "-C" and rest:
			ctrl_dir = rest.pop(0)
		elif flag == "-P" and rest:
			pidfile = rest.pop(0)
		elif flag.startswith("-D"):
			continue  # the driver; a fake radio has none
		elif flag == "-s":
			# Log to syslog. netcfgd passes it so a real supplicant's faults
			# are readable at all -- before that it daemonised and wrote to a
			# stdout nothing was reading. A fake has no syslog to write to and
			# nothing to say, so accepting it is the whole of the behaviour.
			#
			# Accepted rather than ignored by a catch-all: this fake refuses
			# flags it does not know on purpose, because a flag netcfgd starts
			# passing that the fake silently swallows is a flag no test covers.
			continue
		else:
			print(f"fake_supplicant: unhandled flag {flag}", file=sys.stderr)
			return False
	if not interface or not ctrl_dir:
		print("fake_supplicant: -i and -C are required", file=sys.stderr)
		return False
	return (ctrl_dir, interface, pidfile, daemonise)


def main():
	parsed = parse_netcfgd_argv(sys.argv[1:])
	if parsed is False:
		return 2
	if parsed is not None:
		ctrl_dir, interface, pidfile, daemonise = parsed
		if daemonise:
			# `-B` means background, and a real supplicant forks only once its
			# control interface is up -- netcfgd relies on that, and talks to
			# the socket the moment the start returns, to give it its
			# networks. So the parent waits for the child to say it has bound
			# the socket, and exits only then.
			#
			# **It used to return straight after the fork**, under a comment
			# saying it must not, and the child bound its socket a moment
			# later. Usually that was soon enough; on a loaded machine it was
			# not, the start failed at the socket, and `live_wifi` saw an
			# activation that never scanned -- 0 rows, then 6 on the next
			# scan. Measured by delaying the child's bind by a second: those
			# two checks, with those two numbers (10.614).
			ready, told = os.pipe()
			if os.fork() > 0:
				os.close(told)
				# Bounded, so a child that dies before binding fails the start
				# rather than hanging it: EOF or ten seconds, whichever first.
				readable, _, _ = select.select([ready], [], [], 10)
				return 0 if readable and os.read(ready, 1) == b"1" else 1
			os.close(ready)
			os.setsid()
			return serve(ctrl_dir, interface, pidfile, told)
		return serve(ctrl_dir, interface, pidfile)

	if len(sys.argv) not in (3, 4):
		print(__doc__.strip().splitlines()[-3], file=sys.stderr)
		return 2
	return serve(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None)


def serve(ctrl_dir, interface, pidfile, told=None):
	# An optional pid file, because since 0080 a control socket does not prove a
	# supplicant is running and netcfgd is right about that: it asks whether the
	# pid file at $run/supplicant/<iface>.pid names a live process *whose own
	# command line contains that path*. A fake offering only a socket is one
	# netcfgd correctly decides is not there -- so it starts a real
	# wpa_supplicant, which binds this same socket path and answers scans from a
	# radio that does not exist. Every wireless check downstream then reads
	# blank, which is what nm.sh did for as long as 0080 has been in the tree.
	#
	# Passing the path as an argument is what makes the marker match; writing
	# the file is what makes the pid real. Both are needed and neither alone.
	if pidfile:
		os.makedirs(os.path.dirname(pidfile), exist_ok=True)
		with open(pidfile, "w") as handle:
			handle.write(f"{os.getpid()}\n")
		# **The file goes before the process does**, as a real supplicant's
		# does: it removes its own pid file on the way out. A caller waiting on
		# the file therefore sees "gone" early, and under load early enough
		# for a start to meet the old one. FAKE_SUPPLICANT_EXIT_DELAY_MS holds
		# that gap open on purpose, so supplicant_launch_test can hold the
		# stop to waiting on the process rather than the file. Unset, nothing
		# waits, and the live scripts are as fast as they were.
		delay = int(os.environ.get("FAKE_SUPPLICANT_EXIT_DELAY_MS", "0") or "0")
		atexit.register(lambda: (_unlink(pidfile), time.sleep(delay / 1000.0)))
	os.makedirs(ctrl_dir, exist_ok=True)
	path = os.path.join(ctrl_dir, interface)
	if os.path.exists(path):
		os.unlink(path)

	server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
	server.bind(path)
	# Announce readiness on stdout so the shell can wait for it rather than
	# sleeping and hoping -- and to a `-B` parent, which is waiting to exit.
	print("ready", flush=True)
	if told is not None:
		os.write(told, b"1")
		os.close(told)

	# Who has sent ATTACH. A real wpa_supplicant sends unsolicited events only
	# to connections that asked, which is the whole reason netcfgd's roam
	# watcher has to send one -- so a fake that broadcast to everybody would let
	# a client that forgot ATTACH pass (0091).
	attached = set()

	try:
		while True:
			data, sender = server.recvfrom(4096)
			command = data.decode(errors="replace").strip()
			if command == "ATTACH" and sender:
				attached.add(sender)
			elif command == "DETACH" and sender:
				attached.discard(sender)
			# `ROAM <bssid>` is not a wpa_supplicant command. It is this fake's
			# way of being told to emit the event a real one emits when the
			# station moves, which needs two access points and a radio.
			# `JOIN <ssid>` is not a wpa_supplicant command either. It is how a
			# test says the station left one network for another -- which needs
			# two networks in range and a radio -- so that `STATUS` reports the
			# new one from here on and netcfgd sees what it would see.
			#
			# The event is the same `CTRL-EVENT-CONNECTED` a real supplicant
			# sends in both cases. A fake that sent something special here
			# would be testing a protocol no supplicant speaks.
			#
			# **What differs is the id inside it**, and this file used to say
			# the two "arrive identically and it is `STATUS` that tells them
			# apart" -- which was true of the fake and not of a supplicant.
			# `CONNECTED` carries the configured network's id, so a `JOIN`
			# names a different one and a `ROAM` names the same one.
			# `EAP` and `EAP lower-layer` drive one 802.1X exchange without a
			# join, for a test about the authentication rather than about the
			# association. Not a wpa_supplicant command, like `JOIN` and
			# `ROAM`: what it stands for needs a RADIUS server.
			elif command == "EAP" or command == "EAP lower-layer":
				lines = list(EAP_EXCHANGE)
				if command.endswith("lower-layer"):
					lines[-1] = EAP_SUCCESS_LOWER
				announce(server, attached, [f"<3>{line}" for line in lines])
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command.startswith("JOIN "):
				wanted = command.split(None, 1)[1]
				match = [n for n in NETWORKS if n[4] == wanted]
				if not match:
					print(f"{command} (no such network)", flush=True)
					reply(server, sender, b"FAIL\n")
					continue
				ASSOCIATED[0] = match[0]
				# **An enterprise network authenticates before it connects**,
				# which is the order the capture shows and the reason this is
				# here rather than only behind the `EAP` command: a test that
				# joins an EAP network should see what a station joining one
				# actually sees, without having to know to ask.
				if "EAP" in match[0][3]:
					announce(server, attached,
					         [f"<3>{line}" for line in EAP_EXCHANGE])
				event = (
				    "<3>CTRL-EVENT-CONNECTED - Connection to "
				    f"{match[0][0]} completed [id={network_id(match[0])} id_str=]"
				)
				announce(server, attached, [event])
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			# `DISABLE <ssid> <flags>` and `TROUBLE <event text>` are not
			# wpa_supplicant commands either, and are here for the same reason
			# `JOIN` and `ROAM` are: what they stand for needs an access point
			# that refuses this station, which is not a thing a test can
			# arrange. `DISABLE` puts a network into `LIST_NETWORKS` carrying
			# the flags a real supplicant would give it; `TROUBLE` sends one
			# event, verbatim, to whoever attached.
			#
			# Verbatim on purpose. The texts the tests send are copied out of a
			# real supplicant's journal, so what is being checked is netcfgd's
			# reading of the real format and not this file's idea of it.
			# **A scan is two things: an answer and, later, an event.** A fake
			# that only answered OK made every netcfgd scan wait out its full
			# patience and then report the results as stale, because the
			# supplicant it was talking to never said it had finished. There is
			# no radio here so there is nothing to wait for -- the event goes
			# out immediately, which is the fake's usual bargain: the protocol
			# is real, the hardware's timing is not.
			#
			# `FAIL_NEXT_SCAN <ret>` is how a test asks for the other outcome.
			# A *mode* rather than an event a test sends directly, because the
			# connection netcfgd scans on attaches for that scan and goes: an
			# event sent out of band arrives at nobody, and the test would pass
			# on a fake talking to itself.
			# **A join is two things as well**: OK to the command, and later an
			# event saying what became of it. The fake answered only the first,
			# which is exactly the gap 0197 closed in netcfgd -- so a fake that
			# kept the old shape would make every join here wait out its full
			# patience and then be reported as not having happened.
			#
			# `FAIL_NEXT_JOIN <reason>` is the other outcome, as a mode, for
			# the reason FAIL_NEXT_SCAN is one.
			elif command.startswith("FAIL_NEXT_JOIN "):
				FAIL_JOIN.append(command.split(None, 1)[1])
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			# What a real one has to say of the network it is on already: nothing.
			elif command == "NO_WORD_OF_NEXT_JOIN":
				NO_WORD.append(command)
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command.startswith("SELECT_NETWORK ") and NO_WORD:
				NO_WORD.clear()
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command.startswith("SELECT_NETWORK "):
				if FAIL_JOIN:
					why = FAIL_JOIN.pop(0)
					event = ('<3>CTRL-EVENT-SSID-TEMP-DISABLED id=0 ssid="'
					         + ASSOCIATED[0][4] + '" auth_failures=1 duration=10 reason='
					         + why)
				else:
					event = ("<3>CTRL-EVENT-CONNECTED - Connection to "
					         + ASSOCIATED[0][0]
					         + f" completed [id={network_id(ASSOCIATED[0])} id_str=]")
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				for listener in attached:
					try:
						server.sendto(event.encode(), listener)
					except OSError:
						pass
				continue
			elif command.startswith("FAIL_NEXT_SCAN "):
				FAIL_SCAN.append(command.split(None, 1)[1])
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			# `SILENT_NEXT_SCAN` answers the next `SCAN` with OK and then says
			# nothing at all, which is a radio that took the request and never
			# came back. It is how a test gets a scan that lasts its full
			# patience without waiting on real hardware.
			elif command == "SILENT_NEXT_SCAN":
				SILENT_SCAN.append(True)
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command == "SCAN":
				if SILENT_SCAN:
					SILENT_SCAN.pop(0)
					print("SCAN", flush=True)
					reply(server, sender, b"OK\n")
					continue
				if FAIL_SCAN:
					event = f"<3>CTRL-EVENT-SCAN-FAILED ret={FAIL_SCAN.pop(0)}"
				else:
					event = "<3>CTRL-EVENT-SCAN-RESULTS "
				print("SCAN", flush=True)
				reply(server, sender, b"OK\n")
				for listener in attached:
					try:
						server.sendto(event.encode(), listener)
					except OSError:
						pass
				continue
			elif command.startswith("DISABLE "):
				# Flags first, name last, because the name is the one that can
				# contain a space -- and a name with a space in it is exactly
				# what these tests are here to carry through.
				parts = command.split(None, 2)
				if len(parts) != 3:
					print(f"{command} (needs flags and an ssid)", flush=True)
					reply(server, sender, b"FAIL\n")
					continue
				KNOWN.append((len(KNOWN), parts[2], parts[1]))
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command.startswith("TROUBLE "):
				event = "<3>" + command.split(None, 1)[1]
				for listener in attached:
					try:
						server.sendto(event.encode(), listener)
					except OSError:
						pass
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			elif command.startswith("ROAM "):
				bssid = command.split(None, 1)[1]
				# The id stays: this is the *same* network under a different
				# access point, which is the whole difference between `ROAM`
				# and `JOIN`.
				event = (
				    "<3>CTRL-EVENT-CONNECTED - Connection to "
				    f"{bssid} completed [id={network_id(ASSOCIATED[0])} id_str=]"
				)
				for listener in attached:
					try:
						server.sendto(event.encode(), listener)
					except OSError:
						pass
				print(command, flush=True)
				reply(server, sender, b"OK\n")
				continue
			# Logged so a test can assert which commands a D-Bus call produced.
			# Secrets are redacted: `SET_NETWORK 0 psk "..."` carries the
			# passphrase, and a test fixture writing one to a log is the habit
			# this project refuses to get into.
			# Every keyword that carries key material, not just the two a
			# passphrase uses. An enterprise network sends `password` and
			# `private_key`, and a fixture logging one is the habit this
			# refuses to get into -- the comment above said so while the list
			# below covered only WPA-Personal.
			first = command
			for keyword in (" psk ", " sae_password ", " password ",
			                " private_key ", " private_key_passwd "):
				first = first.split(keyword)[0]
			print(first, flush=True)
			reply(server, sender, answer(command).encode())
			# TERMINATE was answered above; going now is the other half. The
			# socket is removed on the way out, as a real one does, so a client
			# that reconnects gets "no such file" rather than a socket nothing
			# is behind -- which is 0080's case and a different fault to
			# diagnose.
			if terminating:
				break
	except (KeyboardInterrupt, OSError):
		pass
	finally:
		server.close()
		if os.path.exists(path):
			os.unlink(path)
	return 0


if __name__ == "__main__":
	sys.exit(main())
