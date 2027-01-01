#!/bin/sh
# A fake `umbim`, for tests/live/umbim.sh.
#
# umbim's real output is `field: value` lines and its real behaviour is a
# sequence of stateful calls carrying a transaction id. Both are reproduced
# here, because what the helper gets wrong is the *sequence* rather than the
# parsing: a modem that answers `caps` and refuses `attach` is the failure
# mode, and a fake that answers everything cannot show it.
#
# Records what it was asked in $FAKE_UMBIM_LOG so a test can assert the order.
set -eu

[ -n "${FAKE_UMBIM_LOG:-}" ] && printf '%s\n' "$*" >> "$FAKE_UMBIM_LOG"

command=
while [ $# -gt 0 ]; do
	case $1 in
	-n) shift ;;
	-t) shift 2 ;;
	-d) shift 2 ;;
	*) command=$1; shift; break ;;
	esac
done

case $command in
caps|subscriber|attach)
	echo "  ${command}: ok"
	;;
pinstate)
	# As OpenWrt's `mbim.sh` reads it (10.1045): exit 2 where a PIN is
	# required, with its type and the attempts left.
	if [ -n "${FAKE_UMBIM_SIM_PIN:-}${FAKE_UMBIM_PUK:-}" ] &&
		{ [ -z "${FAKE_UMBIM_UNLOCKED:-}" ] || [ ! -f "$FAKE_UMBIM_UNLOCKED" ]; }; then
		if [ -n "${FAKE_UMBIM_PUK:-}" ]; then
			echo "  required pin: 11 (puk1)"
		else
			echo "  required pin: 3 (pin1)"
		fi
		echo "  remaining attempts: ${FAKE_UMBIM_PIN_TRIES:-3}"
		exit 2
	fi
	echo "  pinstate: unlocked"
	;;
unlock)
	if [ "${1:-}" = "${FAKE_UMBIM_SIM_PIN:-}" ]; then
		: > "$FAKE_UMBIM_UNLOCKED"
		echo "  unlock: ok"
		exit 0
	fi
	echo "  unlock: failed" >&2
	exit 1
	;;
registration)
	# The failure the monitor loop exists to notice.
	if [ -n "${FAKE_UMBIM_DEREGISTERED:-}" ]; then
		echo "  registration: deregistered" >&2
		exit 1
	fi
	# As umbim prints it: the value, then its name (10.1197).
	if [ -n "${FAKE_ROAMING_WHILE:-}" ] && [ -f "$FAKE_ROAMING_WHILE" ]; then
		echo "  registerstate: 0004 - roaming"
	else
		echo "  registerstate: 0003 - home"
	fi
	;;
connect)
	if [ -n "${FAKE_UMBIM_CONNECT_FAILS:-}" ]; then
		echo "  connect: failed" >&2
		exit 1
	fi
	echo "  connect: activated"
	;;
config)
	if [ -n "${FAKE_UMBIM_NO_ADDRESS:-}" ]; then
		echo "  ipv4mtu: 1500"
		exit 0
	fi
	# Deliberately without a prefix on the v4 address and with one on the v6,
	# because real firmware does both and the helper has to cope with each.
	echo "  ipv4address: 10.64.1.23"
	echo "  ipv4gateway: 10.64.1.24"
	echo "  ipv4dnsserver: 8.8.8.8"
	echo "  ipv4mtu: 1500"
	echo "  ipv6address: 2001:db8::2/64"
	echo "  ipv6dnsserver: 2001:4860:4860::8888"
	;;
disconnect)
	echo "  disconnect: ok"
	;;
*)
	echo "fake_umbim.sh: nothing asked for" >&2
	exit 2
	;;
esac
