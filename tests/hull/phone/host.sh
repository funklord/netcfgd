#!/bin/sh
# The host a phone pairs with, run under `unshare -rn` by back.sh: a netcfgd
# serving a fuzznet node on PORT, in a network namespace of its own, and an
# invite whose address is 10.0.2.2, which is this machine as the emulator's
# phone sees it. relay.py carries the phone's datagrams in.
#
#     unshare -rn sh tests/hull/phone/host.sh WORK PORT
#
# HOW IT STOPS: the daemon is under `timeout 3600` and back.sh kills it; this
# waits for it. Each question to the node is under `timeout 10`.
set -u
work=$1 port=$2
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
ip link set lo up
ip link add dummy0 type dummy
ip link set dummy0 up
mkdir -p "$work/node" "$work/run" "$work/conf" "$work/xdg/fuzznet"
# 00700, not 700: GNU chmod keeps a directory's setgid bit under a setgid
# TMPDIR, and fuzznet will not serve its socket from 2700.
chmod 00700 "$work/node" "$work/xdg" "$work/xdg/fuzznet"
socket=$work/xdg/fuzznet/fuzznetd.sock
# Open to devices as `ncfg pair open` leaves a machine, so the phone's window
# shows this one's links rather than a refusal.
cat > "$work/conf/netcfgd.conf" <<'CONF'
global {
	remote {
		root = true
		visitors = "view"
	}
}
interface dummy0 { config = "192.0.2.10/24" }
CONF
export XDG_RUNTIME_DIR="$work/xdg" NCFG_RUN_DIR="$work/run" NCFG_CONFIG_DIR="$work/conf"
timeout -k 5 3600 "$repo/c/netcfgd" --run-dir "$work/run" --config-dir "$work/conf" \
	--no-apply-on-start --fuzznet-dir "$work/node" --fuzznet-arg "--socket=$socket" \
	--fuzznet-arg --no-log-file --fuzznet-arg "--udp-port=$port" \
	--fuzznet-arg --fuzznet-service=1 --fuzznet-arg --fuzznet-product=6 \
	> "$work/daemon.log" 2>&1 &
daemon=$!
looks=0
until [ -S "$socket" ] || [ "$looks" -gt 40 ]; do
	sleep 0.5
	looks=$((looks + 1))
done
echo "$socket" > "$work/socket"
python3 -I "$repo/tests/hull/phone/ask.py" "$socket" "set setting host net/address 10.0.2.2 $port" \
	> "$work/address.out" 2>&1
python3 -I "$repo/tests/hull/phone/ask.py" "$socket" "add invite delegable" > "$work/invite.out" 2>&1
# And somebody let in from outside its estate, for visit.sh (10.1049): asked of
# the node where a daemon has it, which here is given a socket of its own.
ln -s "$socket" "$work/run/fuzznet.sock" 2>/dev/null
timeout 30 "$repo/c/ncfg" visitor let al --run-dir "$work/run" --config-dir "$work/conf" \
	> "$work/let.out" 2>&1
wait "$daemon"
