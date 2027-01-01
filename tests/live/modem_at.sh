#!/bin/sh
# The AT modem helper, against a modem that is a pty.
#
#     sh tests/live/modem_at.sh
#
# No root and no hardware: `fake_at_modem.py` is a real character device with
# real termios, so the helper's `stty`, its CR-terminated writes and its
# byte-at-a-time reads are exercised rather than stubbed. What is faked is the
# radio, not the wire.
#
# ## THE CASE THIS EXISTS FOR
#
# **A modem attaches on an APN the subscription does not carry.** The network
# does not refuse the request -- it substitutes its own default and the attach
# succeeds. A helper that reported the APN it *asked for* would print the same
# sentence for a working link and a useless one, and the first version of the
# helper did exactly that. The check below is the one that caught it.
#
# **And then it stopped catching it.** The substitution appears in
# `AT+CGCONTRDP`, which reports what the network granted; the helper read
# `AT+CGDCONT?`, which reads back the register the helper itself wrote and so
# always agrees with the request. The fake was written to match the helper
# rather than the modem -- it put the substituted APN into `+CGDCONT?` too --
# so case 3 passed against code that could not have detected a substitution on
# real hardware. Both are corrected together, and with the fake right the old
# helper fails case 3. Decision 0208.

set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)
helper="$repo/helper/netcfgd-modem-at"
fake="$repo/tests/live/fake_at_modem.py"

skip() {
	if [ -n "${NCFG_LIVE:-}" ]; then
		echo "modem_at.sh: NCFG_LIVE is set but this cannot run: $1" >&2
		exit 1
	fi
	echo "modem_at.sh: skipping: $1"
	exit 0
}

command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"
[ -x "$helper" ] || skip "the helper is not executable"

work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-modem-at.XXXXXX")
modem=
cleanup() {
	status=$?
	set +e
	if [ -n "$modem" ]; then
		kill "$modem" 2>/dev/null
		wait "$modem" 2>/dev/null
	fi
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT PIPE TERM

failures=0
check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		echo "       expected: $3"
		echo "       actual:   $2"
		failures=$((failures + 1))
	fi
}
contains() {
	case $2 in
	*"$3"*) echo "ok   $1" ;;
	*)
		echo "FAIL $1"
		echo "       expected to contain: $3"
		echo "       actual:              $2"
		failures=$((failures + 1))
		;;
	esac
}
lacks() {
	case $2 in
	*"$3"*)
		echo "FAIL $1"
		echo "       should not contain: $3"
		failures=$((failures + 1))
		;;
	*) echo "ok   $1" ;;
	esac
}

# One modem per case, because the fake's substitution is set at startup and a
# shared one could not carry both.
start_modem() {
	# Removed first: the wait below is for the file to become non-empty, and a
	# leftover from the previous case satisfies that immediately -- handing the
	# helper a pty that has already been closed, where it waits out its whole
	# timeout on every command. Which is what it did.
	rm -f "$work/pty"
	python3 "$fake" --print-path "$@" > "$work/pty" 2>"$work/pty.err" &
	modem=$!
	waited=0
	while [ ! -s "$work/pty" ]; do
		waited=$((waited + 1))
		[ "$waited" -gt 100 ] && { echo "modem_at.sh: the fake never started" >&2; exit 1; }
		sleep 0.1
	done
	port=$(cat "$work/pty")
}
stop_modem() {
	# `|| true` on the wait, and it is load-bearing under `set -e`: waiting on
	# a process killed by a signal returns 128+signal, which is 143 here, and
	# an unguarded non-zero takes the whole script with it. That is what this
	# did -- the run stopped after the fifth check with no failure reported,
	# because the trap fired and cleaned up rather than the test continuing.
	# `dhcpcd.sh` records the same family of mistake in an AND-list.
	kill "$modem" 2>/dev/null || true
	wait "$modem" 2>/dev/null || true
	modem=
}

# 1. A modem that has not been given an APN is not attached. The control: if
#    this reported attached, every check below would pass for nothing.
start_modem
out=$(sh "$helper" status -p "$port" 2>&1 || true)
contains "an unconfigured modem reports registered" "$out" "+CGREG: 0,1"
contains "and not attached" "$out" "+CGATT: 0"

# 2. Setting the APN attaches, and the helper says which APN is in effect.
out=$(sh "$helper" attach -p "$port" -a im.cxn 2>&1 || true)
contains "setting an APN attaches" "$out" "attached on im.cxn"
lacks "and does not warn when the network took the APN it was given" \
	"$out" "SUBSTITUTED"
# Said every time, because an attach is not connectivity: on the wrong APN the
# bearer is up and carries almost nothing.
contains "and says an attach is not connectivity" "$out" "carries traffic"
stop_modem

# 3. **The case this file exists for.** The network substitutes its own APN,
#    the attach succeeds, and the helper must report what is in effect rather
#    than what it asked for.
start_modem --wrong-apn xlm.cxn
out=$(sh "$helper" attach -p "$port" -a im.cxn 2>&1 || true)
contains "a substituted APN is reported as the one in effect" "$out" "attached on xlm.cxn"
lacks "and never as the one that was asked for" "$out" "attached on im.cxn"
contains "and the substitution is called out" "$out" "SUBSTITUTED"
contains "naming both APNs" "$out" "asked for \`im.cxn\`, got \`xlm.cxn\`"
# The same reply carries the resolvers the context was given, and they are not
# the ones the module's own DHCP advertises -- those are on its pre-attach
# subnet and answer nothing. An interface that took its lease's nameservers
# here would come up addressed, routed and unable to resolve.
contains "and the granted resolvers are reported" "$out" "granted resolvers: 10.255.0.10 10.255.0.42"
stop_modem

# 3b. **The register that carries the substitution is the one that must be
#     read.** `+CGDCONT?` is the request written back out, so a helper reading
#     it reports `im.cxn` here and misses the substitution entirely. Asserted
#     directly against the fake so that the claim about the two registers is
#     checked rather than described.
start_modem --wrong-apn xlm.cxn
# Attach first: there is no context to describe until one is up, and a module
# with nothing attached answers ERROR to `+CGCONTRDP` exactly as one lacking
# the command does. The output is not what this case reads -- `status` below
# is -- so it is dropped deliberately.
sh "$helper" attach -p "$port" -a im.cxn >/dev/null 2>&1 || true
out=$(sh "$helper" status -p "$port" 2>&1 || true)
contains "the request register still answers with the request" "$out" '+CGDCONT: 1,"IP","im.cxn"'
contains "and the grant register answers with the grant" "$out" '+CGCONTRDP: 1,5,"xlm.cxn"'
stop_modem

# 6. **A module that does not implement `+CGCONTRDP` leaves the grant
#    unknown**, and unknown must not be filled in with the request. Firmware
#    without the command, and a modem manager that takes this port back on
#    registration, produce the same silence -- and a helper that answered it
#    with the APN it asked for would be asserting the one thing it could not
#    check.
start_modem --no-cgcontrdp
out=$(sh "$helper" attach -p "$port" -a im.cxn 2>&1 || true)
contains "an attach with no readable grant still succeeds" "$out" "netcfgd-modem-at: attached"
lacks "and does not name an APN it could not read" "$out" "attached on"
contains "and says the APN is the request rather than the grant" \
	"$out" "not known to be what is in force"
lacks "and does not claim a substitution it cannot see" "$out" "SUBSTITUTED"
stop_modem

# 4. The ICCID, which is how netcfgd learns which SIM is current. A board that
#    switches SIMs behind the modem cannot be asked which is selected -- the
#    mux is invisible to the module -- so the card's own identifier is the fact.
start_modem --iccid 8944111122223333444
out=$(sh "$helper" iccid -p "$port" 2>&1 || true)
contains "the iccid is readable" "$out" "8944111122223333444"
stop_modem

# 4b. An LTE module that does not dial for itself (10.1098): attached from
#     registration with no context active. `+CGATT: 1` is not a bearer: the
#     helper activates context 1 itself, after its wait, and only then says
#     attached. Before, it said attached at once and the ECM link stayed dark.
start_modem --lte-no-autoconnect
out=$(sh "$helper" attach -p "$port" -a im.cxn 2>&1 || true)
contains "an LTE module attached with no context has it activated" "$out" "activating context 1"
contains "  and is then attached" "$out" "netcfgd-modem-at: attached"
stop_modem

# 5. A modem that registers but never attaches fails rather than hanging, and
#    says so. A helper that waited for ever here is one that never reports a
#    dead bearer.
start_modem --never-attach
if sh "$helper" attach -p "$port" -a im.cxn > "$work/out" 2>&1; then
	echo "FAIL a modem that never attaches is a failure"
	failures=$((failures + 1))
else
	echo "ok   a modem that never attaches is a failure"
fi
contains "and says how long it waited" "$(cat "$work/out")" "not attached after"
stop_modem

# 6. **The quirks table's matching half.**
#
#    A lookup that has never matched anything reports "unknown module" for
#    every module and looks exactly like one that works. The pty above is not
#    a USB device and finds nothing, which is the right answer and proves only
#    the not-found path -- so this builds the sysfs shape a real module has and
#    checks the found path too.
sysroot="$work/sys"
mkdir -p "$sysroot/class/tty" \
	"$sysroot/devices/usb1/1-1/1-1:1.0/ttyUSB3"
printf '2c7c\n' > "$sysroot/devices/usb1/1-1/idVendor"
printf '6007\n' > "$sysroot/devices/usb1/1-1/idProduct"
ln -s "../../devices/usb1/1-1/1-1:1.0/ttyUSB3" "$sysroot/class/tty/ttyUSB3"
# The ids sit on the device *above* the interface the tty belongs to, which is
# why the lookup walks up rather than reading one directory.
ln -s .. "$sysroot/devices/usb1/1-1/1-1:1.0/ttyUSB3/device"

start_modem
out=$(NCFG_SYS_ROOT="$sysroot" NCFG_MODEM_QUIRKS="$repo/helper/modem-quirks" \
	sh "$helper" status -p "$port" 2>&1 || true)
lacks "a port whose sysfs says nothing is not claimed as known" "$out" "known module"
stop_modem

# The same helper, told to look at a tty name the fake sysfs describes. The
# port it talks to is still the pty -- what is being tested is the lookup, not
# the modem.
out=$(NCFG_SYS_ROOT="$sysroot" NCFG_MODEM_QUIRKS="$repo/helper/modem-quirks" \
	sh -c '. /dev/stdin' <<QUIRK 2>&1 || true
port=/dev/ttyUSB3
sysroot="\$NCFG_SYS_ROOT"
table="\$NCFG_MODEM_QUIRKS"
device=\$(readlink -f "\$sysroot/class/tty/\$(basename \$port)/device" 2>/dev/null)
while [ -n "\$device" ] && [ "\$device" != "/" ]; do
	if [ -r "\$device/idVendor" ] && [ -r "\$device/idProduct" ]; then
		grep -i "^\$(cat \$device/idVendor):\$(cat \$device/idProduct)[[:space:]]" "\$table"
		break
	fi
	device=\$(dirname "\$device")
done
QUIRK
)
contains "and a module the table knows is found by its usb id" "$out" "2c7c:6007"
contains "with what was measured about it" "$out" "autoconnect=yes"

# 6. The APN netcfgd published, read from the file rather than a flag.
#    0150 put the APN in the document and 0152 published it here; this is the
#    half that makes that reach the modem. Without it the document holds a
#    value nothing consumes, which is 0061's disease.
start_modem
export NCFG_RUN_DIR="$work/run"
mkdir -p "$NCFG_RUN_DIR/modem"
printf '# wwan0, netcfgd'"'"'s SIM selection\nsim=esim\napn=im.cxn\n' \
	> "$NCFG_RUN_DIR/modem/wwan0"

out=$(sh "$helper" attach -p "$port" -i wwan0 2>&1 || true)
contains "the apn is taken from the file netcfgd published" "$out" "im.cxn"

# An explicit flag still wins, so the script stays runnable by hand -- but the
# disagreement is said rather than silently resolved. An APN left stale in a
# unit file quietly overriding the document is the confusion 0150 settled.
out=$(sh "$helper" attach -p "$port" -i wwan0 -a other.cxn 2>&1 || true)
contains "an explicit apn overrides it" "$out" "other.cxn"
contains "and the override is called out" "$out" "overrides"
contains "naming what netcfgd published" "$out" "im.cxn"

# No file is not an error: a device with no `modem` block publishes nothing,
# and the helper is still usable with a flag. `-w 0` because with `-a` given
# there is nothing to wait for and the wait below must not be exercised here.
rm -f "$NCFG_RUN_DIR/modem/wwan0"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn 2>&1 || true)
contains "no published file is not an error" "$out" "im.cxn"
lacks "and nothing is claimed to be overridden" "$out" "overrides"

# 8. **The race an init system creates.** netcfgd writes that file when it
#    reconciles, not when it starts, so a helper started beside the daemon can
#    look first -- and with no APN it sets none, which on a module that dials
#    itself means attaching on whatever the network gives a blank request. That
#    default routes almost nothing, so half a second of ordering produces a
#    link that looks up and carries nothing.
#
#    The file is written a second into the wait, from a subshell, so what is
#    being checked is that the helper was still waiting rather than that it
#    was lucky.
rm -f "$NCFG_RUN_DIR/modem/wwan0"
(
	sleep 2
	mkdir -p "$NCFG_RUN_DIR/modem"
	printf 'sim=socket\napn=late.cxn\n' > "$NCFG_RUN_DIR/modem/wwan0"
) &
writer=$!
out=$(sh "$helper" attach -p "$port" -i wwan0 -w 20 2>&1 || true)
wait "$writer" 2>/dev/null || true
contains "a late publication is waited for" "$out" "published"
contains "and its apn is the one used" "$out" "attached on late.cxn"

# 9. **The card, paired with the source it was read on.** A muxed board cannot
#    be asked which SIM is selected -- the mux is outside the module -- so the
#    card's own identifier is the only fact that says. The pairing is made here
#    rather than by netcfgd, because this is the only place both are true at
#    the same moment.
#
#    A modem of its own, with the ICCID named here: asserting a value this case
#    did not set would be pinning whatever the previous case happened to leave
#    behind, which is a test that passes for a reason it does not state.
stop_modem
start_modem --iccid 8944111122223333444
rm -rf "$NCFG_RUN_DIR/modem/wwan0" "$NCFG_RUN_DIR/reported" "$NCFG_RUN_DIR/reported.d"
mkdir -p "$NCFG_RUN_DIR/modem"
printf 'sim=esim\napn=im.cxn\n' > "$NCFG_RUN_DIR/modem/wwan0"
out=$(sh "$helper" attach -p "$port" -i wwan0 2>&1 || true)
contains "the card is read and said" "$out" "esim holds card 8944111122223333444"
report=$(cat "$NCFG_RUN_DIR/reported.d/wwan0/modem-at" 2>/dev/null || echo MISSING)
contains "an interface report is written" "$report" "iccid=8944111122223333444"
contains "naming the source it was read on" "$report" "sim=esim"

# **As a fragment, and never as the interface's own report file.** On ECM the
# DHCP client owns `reported/<interface>` -- it is the thing that brought the
# interface up -- and both writers rename over the same path, so whichever went
# last won outright. This helper took that file for one commit, and the cost
# was measured both ways: a lease renewal erased the card, and an attach left a
# cellular link with an address, a route and no resolver at all.
if [ -e "$NCFG_RUN_DIR/reported/wwan0" ]; then
	echo "FAIL the helper does not take the interface's own report file"
	failures=$((failures + 1))
else
	echo "ok   the helper does not take the interface's own report file"
fi

# And the two coexist: a DHCP client's report and this fragment are read
# together, which is what makes the fragment the right place rather than merely
# a different one.
mkdir -p "$NCFG_RUN_DIR/reported"
printf '# wwan0, from a dhcpcd lease. Written by netcfgd.\ndns=10.0.0.1\n' \
	> "$NCFG_RUN_DIR/reported/wwan0"
out=$(sh "$helper" attach -p "$port" -i wwan0 2>&1 || true)
lease=$(cat "$NCFG_RUN_DIR/reported/wwan0" 2>/dev/null || echo MISSING)
contains "a lease's nameservers survive an attach" "$lease" "dns=10.0.0.1"
card=$(cat "$NCFG_RUN_DIR/reported.d/wwan0/modem-at" 2>/dev/null || echo MISSING)
contains "and the card is still reported beside them" "$card" "iccid=8944111122223333444"
rm -rf "$NCFG_RUN_DIR/reported"

# **And no addressing, which is the half that must stay absent.** On ECM the
# address is a DHCP lease; a helper reporting one would be a second writer for
# a job the client already does. The report carries two keys and nothing else.
lacks "and no address" "$report" "address="
lacks "no gateway" "$report" "gateway="
lacks "and no nameserver" "$report" "dns="

# No source published means no pairing, and an unpaired card is not written.
# netcfgd could not use it: an ICCID with no idea which source it belongs to is
# a fact about nothing, and guessing would be worse than staying quiet.
rm -rf "$NCFG_RUN_DIR/modem/wwan0" "$NCFG_RUN_DIR/reported.d"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn 2>&1 || true)
contains "an attach with no published source still works" "$out" "attached on"
lacks "and claims no card" "$out" "holds card"
if [ -e "$NCFG_RUN_DIR/reported.d/wwan0/modem-at" ]; then
	echo "FAIL an unpaired card is not reported"
	failures=$((failures + 1))
else
	echo "ok   an unpaired card is not reported"
fi

# And the wait is bounded rather than indefinite: a device with no `modem`
# block never publishes, and holding the modem down for ever over a file that
# is never coming would be worse than attaching without an APN.
rm -f "$NCFG_RUN_DIR/modem/wwan0"
out=$(sh "$helper" attach -p "$port" -i wwan0 -w 2 2>&1 || true)
contains "a file that never appears is given up on" "$out" "did not appear in 2s"
contains "and says what that may cost" "$out" "route almost nothing"
unset NCFG_RUN_DIR
stop_modem

# 10. **A modem that answers nothing is said to**, since every caller goes on
#     with `|| true`: without the line, `status` exited 0 having learnt
#     nothing, which is what the F5521gw got before the port was held open.
start_modem --deaf
out=$(sh "$helper" status -p "$port" -t 1 2>&1 || true)
contains "a modem that answers nothing is said to" "$out" "no answer to \`AT+CGREG?\`"
stop_modem

# 11. And a module's unsolicited `*EMRDY: 1` before an answer is not taken
#     for it: the answer still arrives and is read.
start_modem --ready-noise
out=$(sh "$helper" status -p "$port" 2>&1 || true)
contains "an unsolicited line before the answer leaves the answer read" "$out" "+CGREG: 0,1"
lacks "  and nothing goes unanswered" "$out" "no answer"
stop_modem

# 12. **The SIM, and its PIN** (10.1045). A stand-in `ncfg` answers `secret
#     get` from a directory, as the daemon would from its store; the PIN is
#     1234 throughout, so no output may contain it.
mkdir -p "$work/secrets" "$work/run/modem"
printf '1234\n' > "$work/secrets/simpin"
cat > "$work/ncfg" <<'FAKE'
#!/bin/sh
[ "$1" = secret ] && [ "$2" = get ] && cat "$NCFG_SECRETS_DIR/$3"
FAKE
chmod +x "$work/ncfg"
export NCFG_MODEM_NCFG="$work/ncfg" NCFG_SECRETS_DIR="$work/secrets" NCFG_RUN_DIR="$work/run"

start_modem --no-sim
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -t 2 2>&1 || true)
contains "a module with no SIM says so" "$out" "no SIM in the module"
lacks "  and goes no further" "$out" "activating context"
out=$(sh "$helper" status -p "$port" 2>&1 || true)
contains "  and status shows the SIM's state" "$out" "SIM not inserted"
stop_modem

start_modem --sim-pin 1234
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -t 2 2>&1 || true)
contains "a locked SIM with no PIN configured says what to add" "$out" "no PIN is configured"
stop_modem

: > "$work/attempts"
start_modem --sim-pin 1234 --attempts "$work/attempts"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "the PIN in the secret unlocks the SIM" "$out" "took the PIN"
contains "  and the attach goes on" "$out" "attached"
lacks "  and the PIN is in no output" "$out" "1234"
stop_modem

printf '9999\n' > "$work/secrets/simpin"
: > "$work/attempts"
start_modem --sim-pin 1234 --attempts "$work/attempts"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "a wrong PIN is refused, and said" "$out" "refused the PIN"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "  and is not tried again" "$out" "not tried again until"
check "  so the SIM was offered it once, not on every restart" \
	"$(wc -l < "$work/attempts" | tr -d ' ')" "1"
lacks "  and the wrong PIN is in no output either" "$out" "9999"
sleep 1
printf '1234\n' > "$work/secrets/simpin"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "  until the secret is set anew" "$out" "took the PIN"
stop_modem

: > "$work/attempts"
rm -f "$work/run/modem/wwan0.pin-refused"
start_modem --sim-pin 1234 --pin-tries 1 --attempts "$work/attempts"
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "with one try left the PIN is not spent" "$out" "the last is a person's"
check "  and the SIM was offered nothing" "$(wc -l < "$work/attempts" | tr -d ' ')" "0"
stop_modem

start_modem --puk
out=$(sh "$helper" attach -p "$port" -i wwan0 -a im.cxn -P simpin -t 2 2>&1 || true)
contains "a SIM locked by its PUK is said, and no PUK tried" "$out" "never tries"
stop_modem
unset NCFG_MODEM_NCFG NCFG_SECRETS_DIR NCFG_RUN_DIR

echo
if [ "$failures" -eq 0 ]; then
	echo "modem_at.sh: all checks passed"
else
	echo "modem_at.sh: $failures failed"
	exit 1
fi
