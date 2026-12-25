#!/bin/sh
# hostapd_cli's action for tests/hull/air-advice/ap.sh: each event hostapd
# says on its control socket, with the guest's clock, to /out/NAME-events.
# HOW IT STOPS: it writes one line and ends.
echo "event $(date +%s.%N) $*" >> "/out/$(hostname)-events"
