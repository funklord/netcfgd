#!/usr/bin/env python3
"""Reads one walk of tests/hull/air-walk/run.sh and says how the station roamed.

    analyse.py DIR

DIR holds sta.out (the station machine's lines), walk.rec (hull's record of
the air, where its hull keeps one) and times (what the host knew: the
record's start, when the walk was asked for, when it read the guest's clock,
and the two access points' BSSIDs). Prints a line per phase of the walk, then
a FAIL line for each bound not kept; exits 1 with any.

The walk, from its start, T0 (the first step in the record off 5 m, or
without a record halfway through the host's `move`):
  out    0 to 65 s     5 m to 75 m over 50 s, then 15 s standing
  back   65 to 130 s   75 m to 5 m over 50 s, then 15 s standing
  stand  155 to 245 s  at the midpoint, 40 m, after 25 s walking there

Each crossing is where the two links are equal by the model and each link's
shadowing, measured from the record as the mean of what was heard less the
model, the fading being a mean of nothing -- or without a record from what
the station's link said standing 5 m from each.
"""
import math
import sys

APART = 80.0
SPEED = 70.0 / 50.0
# The bounds, from the numbers measured (project.md 10.1091): a roam within
# ROAM_AFTER_S of the crossing, no gap in the pings over GAP_S while walking,
# at most one roam each crossing, and at most one standing at the midpoint.
ROAM_AFTER_S = float(sys.argv[2]) if len(sys.argv) > 2 else 35.0
GAP_S = float(sys.argv[3]) if len(sys.argv) > 3 else 3.0


def model(distance):
	return -20.0 - 30.0 * math.log10(max(distance, 1.0))


def main():
	where = sys.argv[1]
	times = {}
	with open(where + "/times") as file:
		for line in file:
			key, _, value = line.strip().partition("=")
			times[key] = value
	bssid = {times["bssid1"]: "ap1", times["bssid2"]: "ap2"}
	record_start = float(times["record"])

	# The record, where hull kept one: when the station first stood off 5 m is
	# when the walk began, and every line of it what it heard, against the
	# model, is the shadowing.
	walk_start = None
	off = {"ap1": [], "ap2": []}
	try:
		with open(where + "/walk.rec") as file:
			for line in file:
				words = line.split()
				if line.startswith("#") or len(words) < 4 or words[1] != "sta":
					continue
				ms, x = int(words[0]), float(words[2])
				if walk_start is None and x > 5.05:
					walk_start = record_start + (ms - 200) / 1000.0
				for pair in words[4:]:
					name, _, dbm = pair.partition("=")
					if name in off:
						place = 0.0 if name == "ap1" else APART
						off[name].append(int(dbm) - model(abs(x - place)))
	except OSError:
		pass
	timed_by = "the air's record"
	if walk_start is None:
		# Halfway through the host's `move`, which returns once the core has it.
		walk_start = (float(times["walk"]) + float(times["walked"])) / 2.0
		timed_by = "the host"

	# The guest's clock against the host's, as near as reading its line allows.
	offset = float(times["guest_clock"]) - float(times["host_clock"])
	t0 = walk_start + offset
	samples = []
	pings = []
	with open(where + "/sta.out") as file:
		for line in file:
			words = line.split()
			if len(words) >= 3 and words[0] == "s":
				on = None
				signal = None
				for word in words[2:]:
					if word.startswith("bssid="):
						on = bssid.get(word[6:], word[6:])
					elif word.startswith("signal="):
						signal = int(word[7:])
				samples.append((float(words[1]) - t0, on, signal))
			elif len(words) == 3 and words[0] == "p":
				pings.append(float(words[1]) - t0)
	if not off["ap1"] or not off["ap2"]:
		# No record: the link as the station heard it, 5 m from each, standing at
		# the start on the first and at the far end, where it should be on the second.
		ends = {"ap1": (-8.0, 0.0), "ap2": (52.0, 65.0)}
		for name, (start, end) in ends.items():
			off[name] = [signal - model(5.0) for t, on, signal in samples
			    if start <= t < end and on == name and signal is not None]
			if not off[name]:
				off[name] = [0.0]
	shadow = {name: sum(values) / len(values) for name, values in off.items()}
	ratio = 10.0 ** ((shadow["ap1"] - shadow["ap2"]) / 30.0)
	cross = APART * ratio / (1.0 + ratio)

	# What each station says when it goes off its channel to look: the cost of
	# a roam, counted over the whole walk.
	looks = 0
	with open(where + "/sta.out") as file:
		for line in file:
			if (line.startswith("station log: ") and "looking" in line) or \
			    (line.startswith("wpa: ") and "Request a background scan" in line):
				looks += 1
	# A guest starved of the processor samples late and reads the host's clock
	# late: what it says then is about the machine it ran on, not the roam.
	walking = [t for t, _, _ in samples if -8.0 <= t < 245.0]
	starved = max((b - a for a, b in zip(walking, walking[1:])), default=999.0)
	if not walking or walking[0] > -6.0 or walking[-1] < 243.0 or starved > 2.0 or abs(offset) > 1.0:
		print("FAIL the rig: the station's samples from %.1f s to %.1f s of the walk, %.1f s apart at most, "
		    "its clock read %+.1f s off: too loaded a machine to judge a roam on" % (walking[0] if walking else 0.0,
		        walking[-1] if walking else 0.0, starved, offset))
		return 1
	before = [on for t, on, _ in samples if -8.0 <= t < 0.0]
	print("walk: timed by %s; shadow ap1 %+.1f dB, ap2 %+.1f dB; the links cross at %.1f m; guest clock %+.2f s "
	    "off the host's; %d looks off the channel" % (timed_by, shadow["ap1"], shadow["ap2"], cross, offset, looks))
	fails = []
	if not before or before[-1] != "ap1":
		fails.append("the station was not on ap1, 5 m from it, before the walk")
	phases = [
		("out", 0.0, 65.0, (cross - 5.0) / SPEED, "ap2"),
		("back", 65.0, 130.0, 65.0 + (75.0 - cross) / SPEED, "ap1"),
		("stand", 155.0, 245.0, None, None),
	]
	for name, start, end, crossing, toward in phases:
		inside = [(t, on, signal) for t, on, signal in samples if start <= t < end]
		if not inside or inside[-1][0] < end - 2.0:
			fails.append("%s: the station's samples end before the phase does" % name)
			continue
		roams = 0
		last = None
		left = None
		arrived = None
		for t, on, signal in inside:
			if on is None:
				continue
			if last is not None and on != last[1]:
				roams += 1
				if on == toward and arrived is None:
					arrived = t
					left = last[2]
			last = (t, on, signal)
		dark = sum(b[0] - a[0] for a, b in zip(inside, inside[1:]) if a[1] is None)
		replies = [t for t in pings if start <= t < end]
		edges = [start] + replies + [end]
		gap = max(b - a for a, b in zip(edges, edges[1:]))
		after = "-" if arrived is None or crossing is None else "%+.1f" % (arrived - crossing)
		print("phase %s: roams=%d roam_after_crossing_s=%s left_at_dbm=%s longest_ping_gap_s=%.1f "
		    "no_link_s=%.1f replies=%d" % (name, roams, after, left if left is not None else "-", gap, dark,
		        len(replies)))
		if toward is not None:
			if arrived is None:
				fails.append("%s: the station never roamed to %s, the nearer" % (name, toward))
			elif arrived - crossing > ROAM_AFTER_S:
				fails.append("%s: the roam to %s came %.1f s after the crossing, over %.0f" % (name, toward,
				    arrived - crossing, ROAM_AFTER_S))
			if roams > 1:
				fails.append("%s: %d roams for one crossing" % (name, roams))
			if gap > GAP_S:
				fails.append("%s: the pings stopped for %.1f s, over %.0f" % (name, gap, GAP_S))
		elif roams > 1:
			fails.append("%s: %d roams standing still at the midpoint" % (name, roams))
	for fail in fails:
		print("FAIL " + fail)
	return 1 if fails else 0


if __name__ == "__main__":
	sys.exit(main())
