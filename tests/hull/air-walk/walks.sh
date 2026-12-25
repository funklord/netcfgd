#!/bin/sh
# Walks of tests/hull/air-walk/run.sh for several seeds at once, three
# machines each, and their verdicts in seed order; a seed wall-N is seed N's
# walk through a wall.
#
#     sh tests/hull/air-walk/walks.sh HULL WHO SEED...
#
# HOW IT STOPS: each walk is under `timeout`, and this waits for those it
# started, by their pids.
set -u
HULL=$1
who=$2
shift 2
dir=${AIR_WALK_DIR:-build/air-walk}
pids=""
for seed in "$@"; do
	mkdir -p "$dir"
	timeout -k 30 600 sh tests/hull/air-walk/run.sh "$HULL" "$who" "$seed" > "$dir/$who-$seed.log" 2>&1 &
	pids="$pids $!"
done
failed=0
for pid in $pids; do
	wait "$pid" || failed=$((failed + 1))
done
for seed in "$@"; do
	cat "$dir/$who-$seed.log"
done
printf 'air-walk: %s: %u walk(s), %u failed\n' "$who" "$#" "$failed"
[ "$failed" -eq 0 ]
