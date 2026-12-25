#!/usr/bin/env python3
"""Reads one walk of tests/hull/air-walk/run.sh and says how the station roamed.

    analyse.py DIR [ROAM_AFTER_S GAP_S DUE_S STEP_S]

DIR holds sta.out (the station machine's lines: what its radio was on every
200 ms and the replies to a ping, each by the guest's clock), walk.rec (hull's
record of the air, 0.90-068: each step's wall-clock time, where the station
stood, each link's parts as the step weighed them, and a mark for each
decision the station logged, with the guest's clock as it logged it) and
times (the two access points' BSSIDs, and the host's reading of the guest's
clock, for a record with no marks). Prints a line per phase of the walk, then
a FAIL line for each bound not kept; exits 1 with any. The record's marks,
the decisions, go to DIR/decisions with their times in the walk.

The walk, from its start, T0 (when the record has the station leave 5 m):
  out    0 to 65 s     5 m to 75 m over 50 s, then 15 s standing
  back   65 to 140 s   75 m to 5 m over 50 s, 15 s standing, and 10 s of the walk
                       to the midpoint, to 19 m: a crossing near 100 s has its
                       35 s to be roamed in (10.1127)
  stand  155 to 245 s  at the midpoint, 40 m, after 25 s walking there

What the air gave each link is read from the record, not worked out again:
its path, the dBm less that step's fading -- distance, the link's shadow and
any wall crossed -- and what was heard, the dBm with the fading. A phase's
crossing is the first step at which the path of the access point ahead is
the louder; it is due a roam once what was heard over the last second puts
the one held below -70 and the one ahead 8 dB above it, the station's own
rule (project.md 10.1091). Where it is due because the path held fell 6 dB or
more within the two seconds before -- a wall passed, a door closed -- the
roam is held to STEP_S rather than DUE_S: the station reads the link every
second there and looks again on a fall of 3 dB, so it has no look period to
wait out.
"""
import datetime
import sys

SPEED = 70.0 / 50.0
# The bounds (project.md 10.1091, 10.1126): a roam within ROAM_AFTER_S of the
# crossing and within DUE_S of when what was heard first met the rule, STEP_S
# where the link held fell in a step to meet it; no
# roam to an access point whose path was more than FADE_DB below the one left,
# one fading's deviation; no gap in the pings over GAP_S while walking; at
# most one roam each crossing, and at most one standing at the midpoint.
ROAM_AFTER_S = float(sys.argv[2]) if len(sys.argv) > 2 else 35.0
GAP_S = float(sys.argv[3]) if len(sys.argv) > 3 else 3.0
DUE_S = float(sys.argv[4]) if len(sys.argv) > 4 else 30.0
STEP_S = float(sys.argv[5]) if len(sys.argv) > 5 else 12.0
STEP_DB = 6.0
FADE_DB = 3.0
BELOW_DBM = -70.0
MARGIN_DB = 8.0


def utc(text):
	"""hull's UTC, 2026-12-24T01:02:03.456Z, as seconds of the epoch."""
	moment = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")
	return moment.replace(tzinfo=datetime.timezone.utc).timestamp()


def read_record(path):
	"""The station's steps, its links and the marks, each at the host's UTC."""
	steps = []
	links = {"ap1": [], "ap2": []}
	marks = []
	walls = []
	late = []
	at = None
	at_ms = 0
	with open(path) as file:
		for line in file:
			words = line.split()
			if not words or line.startswith("#"):
				continue
			if words[0] == "step" and len(words) >= 3:
				at_ms, at = int(words[1]), utc(words[2])
				for word in words[3:]:
					if word.startswith("late="):
						late.append(int(word[5:]))
			elif words[0] == "link" and len(words) >= 4 and words[2] == "sta" and words[3] in links and at:
				parts = dict(word.split("=", 1) for word in words[4:] if "=" in word)
				when = at + (int(words[1]) - at_ms) / 1000.0
				dbm = float(parts["dbm"])
				links[words[3]].append((when, dbm, dbm - float(parts["fading"])))
			elif words[0] == "mark" and len(words) >= 5:
				# `mark MS UTC WHO GUEST_CLOCK TEXT`, as run.sh writes them.
				try:
					marks.append((utc(words[2]), float(words[4]), " ".join(words[5:])))
				except ValueError:
					pass
			elif words[0] == "wall":
				walls.append(" ".join(words[2:]))
			elif words[0][0].isdigit() and len(words) >= 3 and words[1] == "sta" and at:
				steps.append((at + (int(words[0]) - at_ms) / 1000.0, float(words[2])))
	return steps, links, marks, walls, late


def value_at(track, t, index):
	"""The last step's value at or before t, of a link's (when, dbm, path)."""
	found = None
	for entry in track:
		if entry[0] > t:
			break
		found = entry[index]
	return found


def heard(track, start, end):
	"""What a link was heard at over [start, end), the mean of its steps."""
	values = [dbm for when, dbm, _ in track if start <= when < end]
	if not values:
		value = value_at(track, start, 1)
		return value
	return sum(values) / len(values)


def main():
	where = sys.argv[1]
	times = {}
	with open(where + "/times") as file:
		for line in file:
			key, _, value = line.strip().partition("=")
			times[key] = value
	bssid = {times["bssid1"]: "ap1", times["bssid2"]: "ap2"}
	try:
		steps, links, marks, walls, late = read_record(where + "/walk.rec")
	except OSError as error:
		print("FAIL the rig: no record of the air: %s" % error)
		return 1

	# The walk began where the record first has the station off 5 m, less the
	# time it took to get there.
	t0 = None
	for when, x in steps:
		if x > 5.05:
			t0 = when - (x - 5.0) / SPEED
			break
	if t0 is None or not links["ap1"] or not links["ap2"]:
		print("FAIL the rig: the record never has the station walk, or hear both access points")
		return 1
	# The guest's clock against the host's: a mark is written after the guest
	# logged it, never before, so the least of the differences is the nearest.
	if marks:
		offset = min(mark_utc - guest for mark_utc, guest, _ in marks)
		clock_by = "%d marks" % len(marks)
	else:
		offset = float(times["host_clock"]) - float(times["guest_clock"])
		clock_by = "the host's reading"
	for track in links.values():
		track[:] = [(when - t0, dbm, path) for when, dbm, path in track]
	with open(where + "/decisions", "w") as file:
		for mark_utc, guest, text in marks:
			file.write("%+7.1f s  %s\n" % (guest + offset - t0, text))

	samples = []
	pings = []
	looks = 0
	# netcfgd's looks as it logged them, and the kernel's scans as `iw event`
	# saw them begin: a look that began none was refused, and what it read
	# was an older one's.
	said_looks = []
	scans = []
	with open(where + "/sta.out") as file:
		for line in file:
			words = line.split()
			if len(words) >= 3 and words[0] == "s":
				on = None
				for word in words[2:]:
					if word.startswith("bssid="):
						on = bssid.get(word[6:], word[6:])
				samples.append((float(words[1]) + offset - t0, on))
			elif len(words) == 3 and words[0] == "p":
				pings.append(float(words[1]) + offset - t0)
			elif len(words) >= 3 and words[0] == "d" and ": looking " in line:
				said_looks.append(float(words[1]) + offset - t0)
			elif len(words) >= 4 and words[0] == "event:" and line.rstrip().endswith("scan started"):
				scans.append(float(words[1].rstrip(":")) + offset - t0)
			elif (line.startswith("station log: ") and "looking" in line) or \
			    (line.startswith("wpa: ") and "Request a background scan" in line):
				# What each station says when it goes off its channel to look:
				# the cost of a roam, counted over the whole walk.
				looks += 1

	# A guest starved of the processor samples late, and an air whose steps
	# ran late changed what was heard late: what either says then is about the
	# machine it ran on, not the roam.
	walking = [t for t, _ in samples if -8.0 <= t < 245.0]
	starved = max((b - a for a, b in zip(walking, walking[1:])), default=999.0)
	if not walking or walking[0] > -6.0 or walking[-1] < 243.0 or starved > 2.0 or max(late, default=0) > 2000:
		print("FAIL the rig: the station's samples from %.1f s to %.1f s of the walk, %.1f s apart at most, "
		    "the air's steps %d ms late at most: too loaded a machine to judge a roam on" % (
		        walking[0] if walking else 0.0, walking[-1] if walking else 0.0, starved, max(late, default=0)))
		return 1
	before = [on for t, on in samples if -8.0 <= t < 0.0]
	print("walk: timed by the air's record, the guest's clock by %s (%+.2f s); %s; %d late steps; "
	    "%d looks off the channel" % (clock_by, offset, "walls " + ", ".join(walls) if walls else "no walls",
	        len(late), looks))
	fails = []
	unstarted = [t for t in said_looks if not any(t - 2.0 <= scan <= t + 0.5 for scan in scans)]
	if said_looks:
		print("looks: %d logged, %d began no scan%s" % (len(said_looks), len(unstarted),
		    "" if not unstarted else " (at %s s)" % ", ".join("%+.1f" % t for t in unstarted)))
	if unstarted:
		fails.append("%d of %d looks the station logged began no scan: the kernel refused them, and "
		    "what was read after was an older look's" % (len(unstarted), len(said_looks)))
	if not before or before[-1] != "ap1":
		fails.append("the station was not on ap1, 5 m from it, before the walk")
	phases = [
		("out", 0.0, 65.0, "ap1", "ap2"),
		("back", 65.0, 140.0, "ap2", "ap1"),
		("stand", 155.0, 245.0, None, None),
	]
	instants = sorted(set(when for when, _, _ in links["ap1"] + links["ap2"]))
	for name, start, end, behind, ahead in phases:
		inside = [(t, on) for t, on in samples if start <= t < end]
		if not inside or inside[-1][0] < end - 2.0:
			fails.append("%s: the station's samples end before the phase does" % name)
			continue
		roams = 0
		last = None
		arrived = None
		for t, on in inside:
			if on is None:
				continue
			if last is not None and on != last:
				roams += 1
				if on == ahead and arrived is None:
					arrived = t
			last = on
		dark = sum(b[0] - a[0] for a, b in zip(inside, inside[1:]) if a[1] is None)
		replies = [t for t in pings if start <= t < end]
		edges = [start] + replies + [end]
		gap = max(b - a for a, b in zip(edges, edges[1:]))
		if ahead is None:
			print("phase %s: roams=%d longest_ping_gap_s=%.1f no_link_s=%.1f replies=%d" % (name, roams, gap,
			    dark, len(replies)))
			if roams > 1:
				fails.append("%s: %d roams standing still at the midpoint" % (name, roams))
			continue
		crossing = None
		due = None
		for t in instants:
			if not start <= t < end:
				continue
			if crossing is None and value_at(links[ahead], t, 2) >= value_at(links[behind], t, 2):
				crossing = t
			held, other = heard(links[behind], t - 1.0, t), heard(links[ahead], t - 1.0, t)
			if due is None and held < BELOW_DBM and other >= held + MARGIN_DB:
				due = t
		# Due by a fall in a step, or by the walk's slow fade.
		stepped = due is not None and \
		    value_at(links[behind], due - 2.0, 2) - value_at(links[behind], due, 2) >= STEP_DB
		bound = STEP_S if stepped else DUE_S
		margin = None
		said = "-"
		if arrived is not None:
			margin = value_at(links[ahead], arrived, 2) - value_at(links[behind], arrived, 2)
			said = "%.0f/%.0f" % (heard(links[behind], arrived - 2.0, arrived),
			    heard(links[ahead], arrived - 2.0, arrived))

		def since(moment):
			return "-" if arrived is None or moment is None else "%+.1f" % (arrived - moment)

		print("phase %s: roams=%d crossing_s=%s roam_after_crossing_s=%s roam_after_due_s=%s%s "
		    "path_margin_db=%s heard_left/ahead_dbm=%s longest_ping_gap_s=%.1f no_link_s=%.1f replies=%d" % (
		        name, roams, "-" if crossing is None else "%.1f" % crossing, since(crossing), since(due),
		        "(stepped)" if stepped else "",
		        "-" if margin is None else "%+.1f" % margin, said, gap, dark, len(replies)))
		if arrived is None:
			fails.append("%s: the station never roamed to %s, the nearer" % (name, ahead))
		else:
			if crossing is not None and arrived - crossing > ROAM_AFTER_S:
				fails.append("%s: the roam to %s came %.1f s after the crossing, over %.0f" % (name, ahead,
				    arrived - crossing, ROAM_AFTER_S))
			if due is not None and arrived - due > bound:
				fails.append("%s: the roam to %s came %.1f s after what was heard called for it%s, over %.0f" % (
				    name, ahead, arrived - due, " by a fall in a step" if stepped else "", bound))
			if margin < -FADE_DB:
				fails.append("%s: the station roamed to %s while its path was %.1f dB below %s's" % (name, ahead,
				    -margin, behind))
		if roams > 1:
			fails.append("%s: %d roams for one crossing" % (name, roams))
		if gap > GAP_S:
			fails.append("%s: the pings stopped for %.1f s, over %.0f" % (name, gap, GAP_S))
	for fail in fails:
		print("FAIL " + fail)
	return 1 if fails else 0


if __name__ == "__main__":
	sys.exit(main())
