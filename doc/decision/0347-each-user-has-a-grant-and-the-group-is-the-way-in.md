# 0347: each user has a grant, and the group is only the way in

Status: accepted
Date: 2026-12-13
Amends: [0327](0327-three-tiers-view-laptop-root.md), whose top tier's word becomes `admin`;
[0314](0314-a-client-configures-this-machine-or-is-a-host-of-its-own.md), whose rejection of
reaching a remote through root this reverses

## The holder's words

"So initially we add the pertinent users to netcfgd group to allow them to talk to netcfgd,
then we (as root) set the user permissions (default laptop) for that local user in the context
of netcfgd, we do the exact same process for raidcfgd separately as this user is not really a
member of fuzznet, they are coming in through local authentication and everything they do
happens in the root daemon. The GUI in this case is just a viewport/remote control."

"Root access also means access to the rest of the estate, and lower access tiers can only
access the local machine."

And, correcting how that was restated: "the group membership is for talking to netcfgd from
your user, the permission is set per user per app in netcfgd or another fuzznet app from
anywhere. But yes we should have 4 tiers: none, view, laptop, admin and on top of that whether
or not they have estate wide access."

## The decision

- **The `netcfgd` group is the way to the socket, and nothing more.** Its members reach the
  daemon; what they may do there is their grant.
- **A grant is per user and per app**: `control { user NAME { tier = ...; estate = ... } }`
  in netcfgd's configuration, `ncfg control user NAME TIER [estate]` from the command line.
  raidcfgd keeps grants of its own. A user named in a grant is judged by it alone.
- **Four tiers: `none`, `view`, `laptop`, `admin`.** `none` shuts a member of the group out
  without taking them out of it. `admin` is what 0327 called `root`, and `root` is still read
  as it. A user not named is judged by the principals as before, which by default give the
  group `laptop` -- the holder's default.
- **`estate` is a second, separate answer**: whether through this machine's daemon the user
  reaches the estate's other hosts. Root always does; a grant of `none` never does, whatever
  it says; nobody judged by the principals alone does.
- **Only uid 0 writes a grant on this machine**: `user`'s keys are classified as
  authorization, so a caller holding `admin` through a grant still cannot widen anybody's.

## Built after this record, in the order it needs

- The estate reached through the root daemon, for a user whose grant says `estate`, with the
  user named in what is relayed so the other host can tell who asked -- 0314's reason for
  rejecting this.
- Grants set "from anywhere": an administrator with estate access setting a user's grant on
  another host.
- The window's access view editing grants, through the root helper's `user` verb.

## Rejected

- **Keeping one principal per tier and only renaming.** It cannot say "this member of the
  group, less" without a group per person, which is the per-user grant written badly.
- **Making grants estate-wide, one table for every host.** A user is a local account; `alice`
  on two machines need not be one person, and fuzznet's users-apart-from-estates proposal
  (its sec 1819) is open. Each host keeps its own grants, set from anywhere.
- **Opening the socket to a user granted by name but outside the group.** The holder's model
  makes the group the way in; a grant alone opening the socket would be a second way.
