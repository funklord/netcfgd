#!/bin/sh
# The MBIM and umbim helpers and a SIM: absent, locked by a PIN, refused, out
# of tries, locked by its PUK (project.md 10.1045). The AT helper's are in
# modem_at.sh, against its pty.
#
#     sh tests/live/modem_pin.sh
#
# No root, no modem and no namespace: the bearer is never reached in the cases
# that refuse, and `connect` is let fail at the bearer in the ones that unlock,
# which is past the point under test. The modem is `fake_mbimcli.sh`; a stand-in
# `ncfg` answers `secret get` from a directory, as the daemon does from its
# store. The PIN is 1234 throughout, so no output may contain it.
#
# HOW IT STOPS: every helper run is bounded by `timeout 30`; nothing is
# backgrounded.

set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)
helper="$repo/helper/netcfgd-modem-mbim"
work=$(mktemp -d "${TMPDIR:-/tmp}/ncfg-mbim-pin.XXXXXX")
trap 'rm -rf "$work"' EXIT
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
has() { case $2 in *"$3"*) echo yes ;; *) echo no ;; esac; }

mkdir -p "$work/secrets" "$work/run/modem"
printf '1234\n' > "$work/secrets/simpin"
cat > "$work/ncfg" <<'FAKE'
#!/bin/sh
[ "$1" = secret ] && [ "$2" = get ] && cat "$NCFG_SECRETS_DIR/$3"
FAKE
chmod +x "$work/ncfg"
export MBIMCLI="$repo/tests/live/fake_mbimcli.sh" NCFG_MODEM_NCFG="$work/ncfg"
export NCFG_SECRETS_DIR="$work/secrets" NCFG_RUN_DIR="$work/run"
export FAKE_MBIMCLI_LOG="$work/log" FAKE_MBIMCLI_UNLOCKED="$work/unlocked"
# Each case stops at the bearer at the latest: the connect is made to fail.
export FAKE_MBIMCLI_CONNECT_FAILS=1

run() {
	rm -f "$work/log" "$work/unlocked"
	: > "$work/log"
	timeout 30 sh "$helper" connect -d /dev/cdc-wdm0 -i wwan0 -a im.cxn "$@" 2>&1 || true
}
entered() { grep -c -- '--enter-pin' "$work/log" || true; }

out=$(FAKE_MBIMCLI_READY=sim-not-inserted run -P simpin)
check "a module with no SIM says so" "$(has x "$out" "no SIM in the module")" yes
check "  and dials nothing" "$(grep -c -- '--connect' "$work/log" || true)" 0

out=$(FAKE_MBIMCLI_SIM_PIN=1234 run)
check "a locked SIM with no PIN configured says what to add" \
	"$(has x "$out" "no PIN is configured")" yes

out=$(FAKE_MBIMCLI_SIM_PIN=1234 run -P simpin)
check "the PIN in the secret unlocks the SIM" "$(has x "$out" "took the PIN")" yes
check "  and the connect is tried" "$(grep -c -- '--connect' "$work/log" || true)" 1
check "  and the PIN is in no output" "$(has x "$out" 1234)" no

printf '9999\n' > "$work/secrets/simpin"
out=$(FAKE_MBIMCLI_SIM_PIN=1234 run -P simpin)
check "a wrong PIN is refused, and said" "$(has x "$out" "refused the PIN")" yes
out=$(FAKE_MBIMCLI_SIM_PIN=1234 run -P simpin)
check "  and is not tried again" "$(has x "$out" "not")$(entered)" yes0
check "  and is in no output" "$(has x "$out" 9999)" no
sleep 1
printf '1234\n' > "$work/secrets/simpin"
out=$(FAKE_MBIMCLI_SIM_PIN=1234 run -P simpin)
check "  until the secret is set anew" "$(has x "$out" "took the PIN")" yes

rm -f "$work/run/modem/wwan0.pin-refused"
out=$(FAKE_MBIMCLI_SIM_PIN=1234 FAKE_MBIMCLI_PIN_TRIES=1 run -P simpin)
check "with one try left the PIN is not spent" "$(has x "$out" "the last is a person's")$(entered)" yes0

out=$(FAKE_MBIMCLI_PUK=1 run -P simpin)
check "a SIM locked by its PUK is said, and nothing entered" \
	"$(has x "$out" "never tries")$(entered)" yes0

# umbim, OpenWrt's: `pinstate` exits 2 where a PIN is required.
export UMBIM="$repo/tests/live/fake_umbim.sh" FAKE_UMBIM_LOG="$work/ulog"
export FAKE_UMBIM_UNLOCKED="$work/uunlocked" FAKE_UMBIM_DEREGISTERED=1
uhelper="$repo/helper/netcfgd-modem-umbim"
urun() {
	rm -f "$work/ulog" "$work/uunlocked"
	: > "$work/ulog"
	timeout 30 sh "$uhelper" connect -d /dev/cdc-wdm0 -i wwan1 -a im.cxn "$@" 2>&1 || true
}
unlocked() { grep -c ' unlock ' "$work/ulog" || true; }

out=$(FAKE_UMBIM_SIM_PIN=1234 urun)
check "umbim: a locked SIM with no PIN configured says what to add" \
	"$(has x "$out" "no PIN is configured")" yes
out=$(FAKE_UMBIM_SIM_PIN=1234 urun -P simpin)
check "umbim: the PIN in the secret unlocks the SIM" "$(has x "$out" "took the PIN")" yes
check "  and the sequence goes on" "$(grep -c ' subscriber' "$work/ulog" || true)" 1
check "  and the PIN is in no output" "$(has x "$out" 1234)" no
printf '9999\n' > "$work/secrets/simpin"
out=$(FAKE_UMBIM_SIM_PIN=1234 urun -P simpin)
check "umbim: a wrong PIN is refused" "$(has x "$out" "refused the PIN")" yes
out=$(FAKE_UMBIM_SIM_PIN=1234 urun -P simpin)
check "  and not tried again" "$(unlocked)" 0
rm -f "$work/run/modem/wwan1.pin-refused"
printf '1234\n' > "$work/secrets/simpin"
out=$(FAKE_UMBIM_SIM_PIN=1234 FAKE_UMBIM_PIN_TRIES=1 urun -P simpin)
check "umbim: with one try left the PIN is not spent" \
	"$(has x "$out" "the last is a person's")$(unlocked)" yes0
out=$(FAKE_UMBIM_PUK=1 urun -P simpin)
check "umbim: a PUK lock is said, and nothing entered" "$(has x "$out" "never tries")$(unlocked)" yes0

echo
if [ "$failures" -eq 0 ]; then
	echo "modem_pin.sh: all checks passed"
else
	echo "modem_pin.sh: $failures check(s) failed"
	exit 1
fi
