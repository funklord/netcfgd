#!/usr/bin/env python3
"""One touch of the emulated phone's own touchscreen, as the bytes its kernel
gives: finger.py X Y down|up, to be written to the device whole.

`adb shell input tap` goes past a screen reader straight to the app, so what it
presses is not what somebody using TalkBack presses (project.md 10.1068); the
touchscreen's own events go through it. `sendevent` starts a program for each
event, and two touches of eight are then no double tap.
"""
import struct
import sys

WIDTH, HEIGHT, MOST = 1080, 1920, 32767
SYN, KEY, ABS = 0, 1, 3


def main():
	x, y, way = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
	if way == "down":
		events = [(ABS, 47, 0), (ABS, 57, 7), (ABS, 53, x * MOST // WIDTH), (ABS, 54, y * MOST // HEIGHT),
		          (ABS, 58, 1024), (ABS, 48, 8)]
	else:
		events = [(ABS, 47, 0), (ABS, 58, 0), (ABS, 57, -1)]
	for kind, code, value in events + [(SYN, 0, 0)]:
		# struct input_event on a 64-bit kernel; the time is its own to fill in.
		sys.stdout.buffer.write(struct.pack("<qqHHi", 0, 0, kind, code, value))


main()
