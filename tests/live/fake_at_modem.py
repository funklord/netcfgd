#!/usr/bin/env python3
"""An AT modem with no radio behind it, on a pty.

The same trade `fake_mbimcli.sh` makes and for the same reason: the one thing
this repository cannot produce on demand is hardware. What is faked is the
modem, not the wire -- this is a real character device with real termios, so
the helper's `stty`, its CR-terminated writes and its byte-at-a-time reads are
all exercised rather than stubbed.

Three things a plausible fake would get wrong and this one does not:

  - **Answers are CR-terminated, not LF.** A modem sends `\\r\\n` between the
    echo and the answer but the helper is written not to depend on LF arriving,
    and a fake that sent tidy lines would let a reader that requires them pass
    here and hang on hardware.

  - **`AT+CGATT?` reports 0 until the APN is set.** The interesting bug is a
    helper that reports success before attaching, and a modem that answered 1
    immediately could not catch it.

  - **An APN the subscription does not carry is accepted and silently
    replaced**, which is what a real network does: `--wrong-apn` makes
    `+CGCONTRDP` report a different APN from the one set. A fake that
    echoed back whatever it was given would make it impossible to test the
    one failure that matters most, because it looks like success.

  - **The substitution appears in `+CGCONTRDP` and never in `+CGDCONT?`**,
    which is the whole shape of it. `+CGDCONT=` writes a register and
    `+CGDCONT?` reads that register back, so on real hardware it answers with
    the request no matter what the network did; the grant is in the *dynamic*
    parameters. This fake used to put the substituted APN into `+CGDCONT?`
    as well, which made a helper reading the wrong register look correct --
    the fake had been built to match the code rather than the modem, so the
    test agreed with the defect. Decision 0208.

  - **`+CGCONTRDP` carries the resolvers too**, in fields 6 and 7, and they
    are not the ones the module's own DHCP hands out. `--no-cgcontrdp` models
    the firmware that refuses the command at all, which must read as "not
    known" rather than as "granted what was asked".

Not a general AT emulator: it knows the commands this helper sends and answers
ERROR to everything else, which is what a modem does for a command it lacks.
"""

import argparse
import os
import pty
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--print-path", action="store_true")
parser.add_argument("--wrong-apn", default="", help="what the network substitutes")
parser.add_argument(
	"--no-cgcontrdp",
	action="store_true",
	help="answer ERROR to +CGCONTRDP, as firmware that lacks it does",
)
parser.add_argument("--dns", default="10.255.0.10,10.255.0.42")
parser.add_argument("--never-attach", action="store_true")
# An LTE module that does not dial for itself: attached from the start, its
# context inactive until `AT+CGACT=1,1` (10.1098).
parser.add_argument("--lte-no-autoconnect", action="store_true")
parser.add_argument("--iccid", default="8944000000000000000")
# A modem that hears and says nothing: the helper must say so rather than
# carry on as though it had been answered.
parser.add_argument("--deaf", action="store_true")
# An Ericsson F5521gw says `*EMRDY: 1` unasked (funklapthai, 2026-12-15): sent
# before each answer, it must not be taken for one.
parser.add_argument("--ready-noise", action="store_true")
# The SIM (10.1045): none at all, locked by a PIN with this many tries left,
# or locked by its PUK. Each PIN offered is appended to --attempts, so a test
# counts what the helper spent.
parser.add_argument("--no-sim", action="store_true")
parser.add_argument("--sim-pin", default="")
parser.add_argument("--pin-tries", type=int, default=3)
parser.add_argument("--no-cpinr", action="store_true")
parser.add_argument("--puk", action="store_true")
parser.add_argument("--attempts", default="")
# On another operator's network while this file is there (10.1197), and a module
# that will not take its last context down, as LTE ones may not.
parser.add_argument("--roaming-while", default="")
parser.add_argument("--keeps-context", action="store_true")
args = parser.parse_args()
if args.sim_pin:
	state_locked, state_tries = True, args.pin_tries
else:
	state_locked, state_tries = False, 0

primary, secondary = pty.openpty()
path = os.ttyname(secondary)
if args.print_path:
	sys.stdout.write(path + "\n")
	sys.stdout.flush()

state = {"apn": "", "echo": True, "locked": state_locked, "tries": state_tries}


def answer(text):
	os.write(primary, text.encode())


buffer = b""
while True:
	try:
		chunk = os.read(primary, 1)
	except OSError:
		break
	if not chunk:
		break
	buffer += chunk
	if not buffer.endswith(b"\r"):
		continue
	line = buffer.decode(errors="replace").strip()
	buffer = b""
	if not line:
		continue

	if args.deaf:
		continue
	if state["echo"]:
		answer(line + "\r")
	if args.ready_noise:
		answer("\r\n*EMRDY: 1\r\n")

	if line == "ATE0":
		state["echo"] = False
		answer("\r\nOK\r\n")
	elif line == "AT+CMEE=2":
		answer("\r\nOK\r\n")
	elif line == "AT+CPIN?":
		if args.no_sim:
			answer("\r\n+CME ERROR: SIM not inserted\r\n")
		elif args.puk:
			answer("\r\n+CPIN: SIM PUK\r\n\r\nOK\r\n")
		elif state["locked"]:
			answer("\r\n+CPIN: SIM PIN\r\n\r\nOK\r\n")
		else:
			answer("\r\n+CPIN: READY\r\n\r\nOK\r\n")
	elif line.startswith("AT+CPINR"):
		if args.no_cpinr:
			answer("\r\nERROR\r\n")
		else:
			answer("\r\n+CPINR: SIM PIN,%d,10\r\n\r\nOK\r\n" % state["tries"])
	elif line.startswith("AT+CPIN="):
		offered = re.findall(r'"([^"]*)"', line)
		offered = offered[0] if offered else ""
		if args.attempts:
			with open(args.attempts, "a") as log:
				log.write("attempt\n")
		if state["locked"] and offered == args.sim_pin:
			state["locked"] = False
			answer("\r\nOK\r\n")
		else:
			state["tries"] = max(0, state["tries"] - 1)
			answer("\r\n+CME ERROR: incorrect password\r\n")
	elif line.startswith("AT+CGDCONT=") and "," in line:
		wanted = re.findall(r'"([^"]*)"', line)
		# The request, stored as written. A real module keeps what it was
		# given here whatever the network later grants, so the substitution
		# below is deliberately NOT applied to this register.
		state["apn"] = wanted[-1] if wanted else ""
		answer("\r\nOK\r\n")
	elif line == "AT+CGDCONT?":
		answer('\r\n+CGDCONT: 1,"IP","%s",,0,0\r\n\r\nOK\r\n' % state["apn"])
	elif line.startswith("AT+CGCONTRDP"):
		# What the network granted, which is where a substitution shows. Only
		# answered once there is a context to describe -- before the APN is
		# set there is nothing attached and the module says ERROR, which is
		# also what firmware lacking the command says.
		if args.no_cgcontrdp or not state["apn"]:
			answer("\r\nERROR\r\n")
		else:
			grant = args.wrong_apn or state["apn"]
			first, _, second = args.dns.partition(",")
			answer(
				'\r\n+CGCONTRDP: 1,5,"%s","10.8.40.56","10.8.40.56",'
				'"%s","%s",,,,,1500\r\n\r\nOK\r\n' % (grant, first, second)
			)
	elif line == "AT+CGREG?":
		roams = args.roaming_while and os.path.exists(args.roaming_while)
		answer("\r\n+CGREG: 0,%d\r\n\r\nOK\r\n" % (5 if roams else 1))
	elif line == "AT+CGACT=0,1":
		if args.keeps_context:
			answer("\r\n+CME ERROR: 151\r\n")
		else:
			state["down"] = True
			answer("\r\nOK\r\n")
	elif line in ("AT+CGATT=0", "AT+CGATT=1"):
		state["down"] = line.endswith("0")
		answer("\r\nOK\r\n")
	elif line == "AT+CGATT?":
		up = (state["apn"] or args.lte_no_autoconnect) and not args.never_attach
		up = up and not state.get("down")
		answer("\r\n+CGATT: %d\r\n\r\nOK\r\n" % (1 if up else 0))
	elif line == "AT+CGACT?":
		if args.lte_no_autoconnect:
			active = state.get("activated", False)
		else:
			active = bool(state["apn"]) and not args.never_attach
		active = active and not state.get("down")
		answer("\r\n+CGACT: 1,%d\r\n\r\nOK\r\n" % (1 if active else 0))
	elif line == "AT+CGACT=1,1":
		if args.never_attach:
			answer("\r\n+CME ERROR: 133\r\n")
		else:
			state["activated"] = True
			state["down"] = False
			answer("\r\nOK\r\n")
	elif line in ("AT+CCID", "AT+QCCID"):
		answer("\r\n+CCID: %s\r\n\r\nOK\r\n" % args.iccid)
	elif line == "AT+CEER":
		answer('\r\n+CEER: "No cause information available"\r\n\r\nOK\r\n')
	else:
		answer("\r\nERROR\r\n")
