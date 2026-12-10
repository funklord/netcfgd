#!/bin/sh
# A box as it runs today, for somebody to try netcfgd on by hand.
#
# HOW IT STOPS: hold.sh's hour, or /verdict/stop.
cat /sys/class/net/eth0/address > "/verdict/mac-$1"
hostname "$1"
(sleep 45; sh /payload/setup.sh "$1" > "/verdict/$1-setup.log" 2>&1) &
exec sh /payload/hold.sh "$1"
