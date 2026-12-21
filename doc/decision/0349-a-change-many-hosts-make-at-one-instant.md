# 0349: a change many hosts make at one instant

Status: accepted
Date: 2026-12-20
Milestone: M8; the network half of [0285](0285-the-network-is-reconciled-the-way-a-host-is.md)
Follows: 0285, [0286](0286-two-apply-modes-and-values-that-come-from-another-host.md) (its *atomic* mode), [0343](0343-a-change-from-another-host-stands-once-that-host-is-heard-again.md)

## Context

The holder, for 0285: "they all need to apply after receiving directives simultaneously".
A renumbering, a key both ends must have, a VLAN along a path: on some hosts and not on
others, these cut a network in two. The README has promised it since; until now a change for
many hosts was `ncfg config put --at` each in turn, and 0343 undid one that moved a host.

## Decision

**`ncfg together DIR`**, where `DIR/HOST/NAME.conf` is what each host gets and an empty
`NAME.absent` takes a drop-in away.

1. **Held and judged.** Every host is handed its files, applies nothing, and says whether it
   could: they compile together with what it has, its estate could still reach it, it has
   something to go back to, and nothing but somebody's session is in the way. One that could not
   ends it with nothing changed anywhere.
2. **Told when**, as a number of milliseconds to wait.
3. **Applied** by each, alone, under a window, at that moment.
4. **Kept** only where all of them are heard to have the whole of it in force. Otherwise those
   that are reached put it back at once, and the rest by themselves.

Whoever asks may be one of them, under `here` or its own name.

## A wait, and not a time of day

0285 had the directive carry an instant, met by each host's own clock, and a host refuse where
its clock was not known to be right. **The asker measures instead**: how long each host takes to
answer, and from it a wait for each that ends at the same moment. It is wrong by no more than
that answer took, 2 to 15 ms in the test, and an answer slower than 250 ms is measured again. No
host's clock has to be right, none is refused for it, and what 0285 wanted of an instant given
beforehand holds: once told, a host needs no further message. A host that comes to it too late,
having slept, does not apply it, for 0285's reason: it would be the one that differs. **Too late is
half the time to be told in, and 10 seconds at most** (2026-12-21; two seconds until then), as the
others hold the change that long and the asker can still hear from it. A round of fuzznet's that
asks hosts no longer there holds netcfgd's own tick for up to 3 s each, and a host in
`node_together.sh` came 5.8 s late and refused what it could have made.

Three hosts in namespaces on a loaded machine changed address 90 ms apart, which is their own
work after the same moment, not the moment.

## Finding a host that has moved

0343 said a host cannot be moved from afar through the address it is moved from. All of them
moving at once, nobody can tell anybody where it went. **So each tells whoever asks where it will
be, before it goes**: the address is in the files it holds. One that gets its address by DHCP
cannot say, and is found if it is found. The asker's own node is pointed at each new address
(fuzznet's `net/via/`) from the moment on. fuzznet reads it at once since 922cc9ee, so **the window
is 90 seconds**, where it was three minutes while that waited for the next round: three hosts moved
together stood 3 to 20 seconds after the instant in twenty runs, and
within one at 0d3aca2e.

**The estate is told once the change stands, and not before.** Published beforehand, as it was at
first, an undone change left every host looking for the others where they no longer were, for over
two minutes. So the asker's node, which does know, carries the new addresses to the rest, and the
command waits until it has them; after a change that was undone it waits until each host is heard
where it was.

An address set by hand in `net/address` is not netcfgd's, and is not moved.

## What a session does not hold up

An ssh session or an operator of the estate keeps a link from being changed (10.1042), and whoever
asks for this is an operator. Their asking is the consent, and the window is what it is worth.
**A mounted share still refuses**, when the host is judged: nobody asked what is mounted, and an
undo comes too late for it.

## Rejected

- **A "go" message**: 0285, and unchanged. Lost to one host, that host is the partition.
- **Telling the change to stand host by host as each is heard**, as 0343 does for one. The first
  ones would keep what a later one cannot have.
- **Going ahead without a host that is off.** It would come up on the old network and be found
  by nobody. Leave its directory out, knowing that.
- **A coordinator that must come back.** Killed after the hosts are told, it leaves them to make
  the change and undo it, which is worse than calling it off and better than half of it.

## What it does not do

- **Make before break**, which 0285 prefers wherever it can be had, is two ordinary changes a
  person makes. Where every host moves to a new address the command says so before the instant, and
  goes on: whoever asked for one moment may have a reason, and a file is not rewritten for them.
- **The last message can be lost.** Every host has the change, all are told that it stands, and
  one is not heard to have been told: told again until its window closes, and then said. No
  protocol closes that; what it needs is a host cut off in the second after it answered.
