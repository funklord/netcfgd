# 0343: a change from another host stands once that host is heard again

Status: accepted
Date: 2026-12-11
Milestone: M8, taking netcfgd into use
Follows: [0312](0312-the-control-vocabulary-is-one-fuzznet-procedure.md), which let
a client ask another host

## What happened

The holder's three machines were set up in virtual machines and configured from
one of them. A wrong address for the port another host is reached by, put from the
desktop, was applied at once and cut that host off. Nothing put it back: the
configuration set no `confirm`, the file was on disk, and the next boot would have
come up cut off too. A window from `confirm` would not have helped either, since a
change asked for through the daemon was read before the pass that applies it, was
taken for drift, and never got one.

## The decision

**A change that comes from another host waits, for a minute, to hear from a host
that said it would report back.** Nobody has to set or answer anything:

1. Before it writes, the client says `confirm` with `reached`, a number that only
   rises. A host that knows it waits for that client's next change; one that does
   not refuses the member, and is written to as before.
2. The host applies the change under a window, and keeps what each file under
   `conf.d` held before it in `<run>/undo`.
3. The client says `reached` again. Heard once, the host answers; **heard twice,
   the change stands**, since the second shows that the first answer arrived. A
   change that lets questions in and no answers out is undone as well.
4. Not heard within the minute, the host puts back its network *and the files*,
   and says so to whoever asks next. So does a start that finds the window open.

On a network that still works this takes under a second.

**The wait is only for a client that said it reports back.** An older one would
otherwise have its good changes undone a minute later with nobody told, which is
worse than what it has today.

**Where the host's own configuration sets `confirm`, that window is a person's**:
being reached does not close it, and the client says that `ncfg confirm --at` does.

**A firewall that shuts the estate out is refused rather than tried.** The kernel
goes on letting an open conversation through after the rule for it has gone, so the
host is heard and the change would stand, until the conversation is forgotten and
nobody gets in. What the document accepts is asked instead: an `input` that drops
and has no rule for UDP 48090 is not written, and the answer gives the rule.

## What it does not do

**A host cannot be moved to another address from afar through the address it is
moved from.** It is not found at the new one within the minute, so the change is
undone. That is the safe answer to a change that looks the same as a mistake;
on the machine itself it is an ordinary change.

## Rejected

- **Asking the person to confirm**, as `confirm` does. The one who was cut off
  cannot, and the one who was not has to for every change.
- **Any request after the change as proof.** Another host's window asking for the
  status says nothing about the one that made the change, and a request whose
  answer never arrives would count.
- **Refusing every change to the link the question came in by.** Most are fine.
