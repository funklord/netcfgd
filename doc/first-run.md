# Running netcfgd for the first time

## A server, or a desktop on a cable

One command, on a Debian or Devuan machine that gets its network from
ifupdown, ConnMan, NetworkManager or systemd-networkd now:

```
sudo apt install ./netcfgd_0.99-005_amd64.deb
```

With no configuration in `/etc/netcfgd`, it writes one from what the machine
runs now -- addresses and leases, bridges, bonds and VLANs, frame sizes, the
nameservers -- as one file for each link in `/etc/netcfgd/conf.d`, which the
window and `ncfg config` change too, and takes the network over as it stands. A fixed address, a
storage net and a mounted NAS stay up meanwhile. Where the machine has no
default route 30 seconds later, it goes back to what ran before by itself.

Then, in this order:

```
cat /etc/netcfgd/netcfgd.conf     # what it left out, and why
cat /etc/netcfgd/conf.d/*.conf    # what it wrote
ncfg plan                         # says `nothing to do`
sudo netcfgd_select.sh back       # if you want the old way back, at any time
```

Switching by hand, `sudo netcfgd_select.sh netcfgd --keep-up --confirm=120`
goes back by itself unless `sudo netcfgd_select.sh confirm` comes within two
minutes.

Look at the first before installing, if you would rather: `ncfg draft` prints
that configuration and changes nothing, and needs only the program.

**Your firewall stays your firewall.** Rules from iptables-persistent, Docker
or firewalld go on as they were; netcfgd adds none of its own until its
configuration has a `firewall` block.

**To have it in netcfgd instead**, `ncfg firewall import` prints what iptables or
nftables holds as that block and says what would not come along, and changes nothing. `ncfg firewall
import take` switches to it, and back by itself unless `ncfg confirm` follows within
two minutes. The old rules are kept: `ncfg config rm firewall` brings them back.

**Change it like this**, so that a mistake made over ssh comes back by itself:

```
echo 'global { confirm = 60 }' | sudo tee /etc/netcfgd/conf.d/50-confirm.conf
sudo editor /etc/netcfgd/conf.d/interface-eth0.conf
```

netcfgd applies the file when you save it, and undoes that after 60 seconds unless you say `ncfg confirm`. A file that
does not compile changes nothing, and `ncfg plan` names the line.

**To see and change one machine from another**, join them once. On the machine to
be reached, then on the one you sit at:

```
sudo ncfg pair open               # this machine may be reached by its estate
sudo ncfg pair                    # prints a code, good once, for ten minutes
```
```
ncfg join FZI1:...                # the code; as yourself, not as root
ncfg status --at nas              # by the name it calls itself
```

It comes in on UDP port 48090. A firewall you loaded yourself has to let that in;
`ncfg pair` names the firewall and the line to add.

**A third machine** is brought into the same estate rather than joined by you
again. Take a new code from a machine that is in it, and on the new one:

```
sudo ncfg pair open
sudo ncfg pair join FZI1:...      # this one as root: the machine joins, not you
```

From then on every machine is in `ncfg --at` and in the window's list, within a
minute or two. Look first, then change:

```
ncfg plan --at backup             # what it would do now
ncfg config list --at backup      # the files it has
ncfg config get interface-eth1 --at backup > eth1.conf
ncfg config put interface-eth1 --replace --at backup < eth1.conf
```

Some settings are the estate's rather than one machine's -- a network and its
passphrase's name, a zone, the resolvers -- and are meant to be the same on all of
them. `ncfg config compare` says where they are not, and who has which:

```
ncfg config compare               # every machine of the estate
ncfg config compare nas backup    # these two
```

To make them the same, put what they share in one file -- networks, zones,
resolvers, nothing of any one machine's own -- and publish it to all of them:

```
sudo ncfg config publish site.conf
```

Each machine takes it within a minute or two, as its first drop-in. One whose own
files say otherwise keeps what it had and says why, until you change one or the
other.

**A change that cuts the other machine off undoes itself.** It is kept once that
machine has heard from yours after it, which is a moment; if it has not within a
minute, it puts back what it had, and `ncfg` says so. `--at estate` changes every
machine at once, each undoing its own.

**A change several machines need at the same moment** -- moving them all to new
addresses, say, where half of them moved is a network in two -- goes in with
`ncfg together`. A directory holds a directory for each machine, named as `--at`
takes it, or `here` for this one, with the files it is to have:

```
renumber/here/interface-eth0.conf
renumber/nas/interface-eth0.conf
renumber/backup/interface-eth0.conf
ncfg together renumber            # asks each first, then all at once, 10 s on
```

Each is asked first whether it could, and nothing happens unless all of them
can. A move to new addresses can often be made with nothing cut at all, and `ncfg` says
so: put the old address and the new one in `config` on every machine, then take the old
away. Otherwise they make it within milliseconds of each other, and it is kept only
once every one of them is heard to have it: otherwise each puts back what it had,
by itself if nobody reaches it, within a minute and a half. A file named `NAME.absent`
takes `NAME` away.

**A machine that is only to watch** the others, or one you trust with less, is held
to that from any of them that may change the rest:

```sh
sudo ncfg hosts let monitor view  # it reads the others, and changes nothing there
sudo ncfg hosts let               # who is held to what
sudo ncfg hosts let monitor default   # and no longer
```

It is the machine that is held, whoever uses it, and every fuzznet program there, not
netcfgd alone. The words are `none`, `view`, `laptop` and `admin`, and each machine's own
`remote` block still says the most that any other may do on it. This machine cannot be
held from itself, as it could not take that back.

**Somebody from outside your estate**, who looks after this machine for you, is
let in by a name and a password rather than joined:

```sh
sudo ncfg visitor let al laptop   # prints a name, a password and a code to give them
sudo ncfg visitor                 # who may come, and who is in now
sudo ncfg visitor forbid al       # and no longer
```

netcfgd takes nobody until the configuration says how far they may go, and `let`
prints what to write. They go there with `ncfg visit CODE al`, and while that
runs `ncfg plan --at KEY` and the rest reach this machine; in the window it is
**Another host...**, with the same code, name and password.

**A laptop on wifi** is the one case the package does not take over by itself,
because whose networks it joins is for you to say. It writes down the rest,
leaves everything running, and two commands finish it:

```
sudo ncfg wifi import take        # the networks saved here, passphrases with them
sudo netcfgd_select.sh netcfgd
```

`ncfg wifi import` alone lists them first, and `take "Home Net"` takes only
that. It reads what NetworkManager, iwd, wpa_supplicant or
`/etc/network/interfaces` saved, and changes nothing of theirs. One whose
passphrase is in your keyring, or that belongs to a single user, it names and
leaves: `sudo ncfg wifi add "Home Net"` asks for the passphrase.

If the network is not up half a minute after the second, with a mistyped
passphrase for one, what ran before comes back by itself: `ncfg wifi forget
"Home Net"`, add it, and switch again. A cable takes over from the wifi whenever one is
in. `sudo netcfgd_select.sh back` is what ran before, at any time.

The rest of this page is the other way there, from source and one interface at
a time.

# A laptop, one interface at a time

This is the wired-first, wifi-second sequence for taking a machine that
currently runs NetworkManager. Follow it in order: every change gets a
commit-confirm window that reverts by itself if you lose the machine, and the
interface you have not handed over yet is what covers the case a revert cannot
-- see "What `revert` restores, and what it does not".

**Read the last section before you start.** netcfgd has never driven a real
radio.

## What works

Wired DHCP and static addressing. Wifi with WPA2, WPA3, OWE and enterprise
EAP. RFC 4941 temporary addresses, if you ask for them: `config = "slaac privacy
prefer_temporary"` on an interface that autoconfigures. Preference between uplinks, so the cable wins when it is plugged in and
wifi takes over when it is not, with no command run. DNS through
`resolv.conf`, `resolvconf`, openresolv, `systemd-resolved`, dnsmasq or
unbound. Drift detection, commit-confirm, and an authorisation tier that lets
an ordinary user join wifi without being able to reconfigure the machine.

## Before you start

You want two things: a way back in, and a way to see what happened.

- **A second way onto the machine**, or physical access to the console. If you
  do this over the network you are betting on the step that is least tested.
- **The interface names**, from `ip -br link`. This guide uses `enp0s31f6` and
  `wlp0s20f3`; yours will differ.

Nothing below needs root until step 4. `ncfg plan` reads the kernel and your
config and changes nothing, so run it as often as you like.

Steps 1 to 6 are `ncfg` from a root shell and need no access policy at all.
Step 7 is for when you want a client that is *not* run as root -- the TUI in
your own terminal, or the GUI -- which a default install refuses.

**This guide assumes netcfgd was installed from source** -- `make install`
and `make install-systemd` -- which installs the unit and selects nothing, so
NetworkManager is still running and still owns every interface. That is what
makes the gradual handover in steps 3 to 6 possible: NetworkManager keeps the
wifi, and it is your way back while you hand over the wire.

**The Debian package does not leave the machine in that state.** On a fresh
install it runs `netcfgd_select.sh netcfgd`, which stops, disables and
**masks** NetworkManager, systemd-networkd, connman, wpa_supplicant and
ModemManager -- unless the machine's way out is a wifi network it cannot write
down, when it leaves everything running and says what is missing. It prints
what it did and how to undo it. If it took over, netcfgd already owns the
machine: read section 8 first, and treat steps 3 to 6 as a description of the
other route rather than as instructions.

## 1. Write a config

`/etc/netcfgd/netcfgd.conf`:

```ini
global {
	dns { mode = "write_resolv_conf" }
}

interface enp0s31f6 {
	preference = 100
	config     = "dhcp"
	dns        { }
}

device wlp0s20f3 {
	wifi {
		backend            = "wpa_supplicant"
		mac_policy         = "per_network"
		scan_randomization = true
	}
}

interface wlp0s20f3 {
	preference = 600
	config     = "dhcp"
	dns        { }
}

network "YourNetworkName" {
	wifi { psk = "@secret:home" }
}
```

`dns { }` is not decoration. It is how you say "use the nameservers this network
hands out": netcfgd owns `/etc/resolv.conf` in the mode above, and without that line
the lease's servers are reported and not used -- deliberately, because a network you
joined does not get to decide where your queries go unless you say so. `ncfg plan`
tells you when a lease offered servers and nothing asked for them.

`preference` is the whole switching feature: it becomes the route metric, so
100 beats 600 and the cable wins, and it ties each interface's routes to its
carrier so unplugging withdraws the wired route rather than leaving a black
hole with the better metric.

The passphrase does not go in this file. It goes in
`/etc/netcfgd/secrets/home`, mode 0600, with nothing but the passphrase in it
-- one trailing newline is stripped, anything more is kept. netcfgd refuses to
read a secret any other user can, and refuses an inline passphrase outright, so
the config stays safe to commit.

Any credential a config refers to is stored the same way, and there is a command
for it rather than an editor and a `chmod`:

```
sudo ncfg secret set wg-key
value for `wg-key`:
```

It asks with echo off, writes the file at 0600, and then tells you which blocks
refer to that name -- or that nothing does yet, which is how a name typed one way
in the config and another at the prompt gets caught now instead of as "no such
secret" the first time the tunnel comes up. `--replace` is needed to overwrite one
that already exists. A credential goes to the thing that needs it; only
`root` on the machine itself can have one shown.

You do not have to write either of those two pieces by hand:

```
sudo ncfg wifi add "YourNetworkName"
passphrase for `YourNetworkName`:
```

writes the `network` block into `/etc/netcfgd/conf.d/wifi-YourNetworkName.conf`
and the passphrase into `secrets/YourNetworkName` at mode 0600, prompts without
echoing, and compiles the result before leaving it there. The passphrase is
never a command-line argument -- `ps` would show it to every user on the machine
-- so pipe it in (`printf '%s\n' "$pass" | sudo ncfg wifi add ...`) if you are
scripting. `--open` for a network with no passphrase, `--owe` for one that is
encrypted with no passphrase ("Enhanced Open", which `--open` would not join),
`--hidden` for one that does not broadcast its SSID, `--metric N` when several
are in range (lower wins), and `--id` for an SSID that is not usable as a
filename. The file it writes is
ordinary configuration: read it, edit it, commit it, or delete it to forget the
network.

To let a phone onto a network this machine has, or onto an access point it runs:

```
sudo ncfg wifi code "YourNetworkName"
```

draws the code a phone's camera joins by. It holds the passphrase, so it needs
the `root` tier and is refused with `--at`. A network with a login (802.1X) has
no such code.

## 2. Read the plan

```
ncfg plan
```

This tells you what netcfgd would do, and -- more usefully at this stage --
what else is managing your interfaces:

```
warning: NetworkManager also manages wlp0s20f3. Two daemons on one interface
will fight, and whichever applied last wins until the other notices.
```

Expect that warning for anything NetworkManager currently owns. It is the
reason for the next step.

## 3. Hand over the wired interface only

```
sudo nmcli device set enp0s31f6 managed no
ncfg plan
```

The warning for `enp0s31f6` should be gone and the one for `wlp0s20f3` should
remain. **Wifi is still NetworkManager's, and that is deliberate**: it is your
way back if the next step goes wrong.

Handing a device over does not delete NetworkManager's profile for it. `nmcli
device set enp0s31f6 managed yes` gives it straight back.

## 4. Start netcfgd, without letting it apply

Install the service file for whichever init you run -- `make install-systemd`,
`install-sysvinit` (Devuan, or Debian with `sysvinit-core`), `install-openrc` or
`install-procd`. Then start it **once** with
`--no-apply-on-start`, so it observes and changes nothing:

```
sudo netcfgd --no-apply-on-start &
```

Under systemd, add the flag to a drop-in for the first run, or just run it in a
terminal as above and start the service properly afterwards.

## 5. Make the first change, with a net

```
sudo ncfg apply --confirm-within 60
```

The change goes in and a 60-second timer starts. If you can still reach the
machine, keep it:

```
sudo ncfg confirm
```

If something is wrong and you *can* still reach it, undo it now:

```
sudo ncfg revert
```

And if you cannot reach it at all, do nothing. After 60 seconds netcfgd reverts
by itself, which is the case the whole mechanism exists for.

At this point wired should work through netcfgd and wifi should still work
through NetworkManager. `ip route show default` will show both, with the wired
route at metric 100. Now start the service normally, so it comes up at boot:

```
sudo systemctl enable --now netcfgd
```

### What "revert" restores, and what it does not

Reverting the first apply removes every address, route, link and helper netcfgd
installed, and touches nothing it did not. That is the exact undo of what it
did.

It does not put the device back on NetworkManager. Once you have run `nmcli
device set enp0s31f6 managed no`, "the way it was" *is* unconfigured -- so if
netcfgd's config was wrong, a revert leaves you with a working machine and an
idle interface, not with your old setup. Getting the old setup back is `nmcli
device set enp0s31f6 managed yes`.

That is the other reason this guide does wired first: while you are finding
this out, the wifi still works.

## 6. Hand over the wifi

Once wired has been stable for a while:

```
sudo nmcli device set wlp0s20f3 managed no
sudo ncfg apply --confirm-within 60
```

netcfgd starts a `wpa_supplicant` of its own, with no configuration file, and
supplies every network over its control socket. If you had a NetworkManager
profile for the same network, netcfgd does not read it -- the `network` block
in your config is the only thing it will join. That is the point, and it will
surprise you once: a network you could previously join from the applet is not
available until it is in the config.

At this stage, if it goes wrong, `nmcli device set wlp0s20f3 managed yes` and
`sudo systemctl stop netcfgd` puts it back.

## 7. If you want a client that is not run as root

Everything above is `ncfg` from a root shell, which needs no policy at all.
For `ncfg tui` in your own terminal, the GUI or its tray icon, be in the
`netcfgd` group. The packages make it, empty, and **by default it holds the
`view` and `laptop` tiers**; `root` stays root's.

```sh
sudo usermod -aG netcfgd "$USER"   # adduser on Alpine
```

`laptop` is what a person at their own machine needs -- joining, adding and
forgetting networks, the radio and the VPN on and off -- and it includes
`view`, reading. The third tier is `root`, and it is called that because it
is: whoever may change the routes and resolvers chooses where the machine's
traffic goes. Open it to a group only if you mean that group to have root.

Then log out and back in -- the kernel gives a session its group memberships
when it starts, so a shell you already had open still has the old set. `ncfg
control show` prints the policy at any time, and `ncfg control set` changes
it -- `--laptop root` closes a machine to the group, `--laptop group:staff`
opens it to another -- in the `global` block you wrote in step 1 rather than a
second one. The client's access tab does the same through `Administrator
Mode...`, and that mode is also how the window does a `root` thing for you.

**What that does not give you is `root`**, and the difference matters more
than it looks:

| tier | what a client can then do |
|---|---|
| `view` | see what the network is doing |
| `laptop` | `view`, and scan, join, leave, **add** and forget a wireless network, radios and the VPN on and off |
| `root` | `laptop`, and everything else -- apply, reload, revert |

So with `laptop` a desktop session can watch the network, switch between
networks, and add the one it is standing in front of -- which is what a laptop
actually needs. It still cannot apply an unrelated configuration change,
revert one, or reload the daemon; those are `root`, and the tier is named for
what it is: whoever may change the routes and resolvers chooses where the
machine's traffic goes, so opening `root` to a group gives that group root
([0327](decision/0327-three-tiers-view-laptop-root.md)).

Adding a network used to need the top tier as well, which meant granting a desktop
group the whole machine's networking in order to join a cafe. What changed is
[0124](decision/0124-adding-a-network-is-the-wifi-tier-because-0117-made-it-safe.md):
the request that adds a network carries an SSID and a passphrase and cannot
express anything else, so it no longer has to be trusted as though it carried
a config file.

## 8. Replacing NetworkManager entirely

Steps 1 to 7 leave both daemons installed and running, each owning different
interfaces. That is the right place to stay for a while. When you want netcfgd
to *be* the network manager, there are two halves and they are separate
decisions.

**The daemon.** Copy the drop-in the package ships as documentation:

```
mkdir -p /etc/systemd/system/netcfgd.service.d
cp /usr/share/doc/netcfgd/netcfgd-exclusive.conf \
   /etc/systemd/system/netcfgd.service.d/
systemctl daemon-reload
```

**Without systemd** -- Devuan, or anything else running sysvinit or OpenRC --
there is no drop-in, and `netcfgd_select.sh netcfgd` is the whole of this half:
it stops the other managers' init scripts and disables them at boot
(`update-rc.d disable`, or `rc-update del`), and enables netcfgd's. It is what
the Debian package runs on a fresh install, there as here.

The systemd drop-in adds `Conflicts=` for six units -- NetworkManager, systemd-networkd,
connman, wpa_supplicant, ModemManager and systemd-resolved -- so starting
netcfgd stops them. The file is the authority on that list rather than this
sentence, which has already been wrong: read
`/usr/share/doc/netcfgd/netcfgd-exclusive.conf`, which says beside each one
why it is there.

The drop-in is not installed into place by the package. That is not the same
as the package leaving your other daemons alone, and this section used to say
it was: `postinst` stops, disables and masks the competitors on a fresh
install. What the drop-in adds on top is that they stay stood down every time
netcfgd starts, rather than once at install time.

**The D-Bus interface**, if you want `nmcli`, `nmtui`, `nm-applet` or
`plasma-nm` to keep working against netcfgd. That is the `netcfgd-nm` package:

```
apt install netcfgd-nm
systemctl enable --now netcfgd netcfgd-nm
systemctl disable NetworkManager
```

Only one process can own `org.freedesktop.NetworkManager`, so the shim's unit
carries the conflict itself rather than as an opt-in.

### Getting NetworkManager back

**This is the important half, and it needs no network.** If you installed
the package, one command does it:

```
netcfgd_select.sh networkmanager
```

**Use that rather than the two `systemctl` lines below if the units are
masked, because on a masked unit `systemctl enable --now` fails outright**
with `Unit NetworkManager.service is masked.` -- and masked is what a package
install leaves them. The script unmasks first, and then does four things the
two commands do not:

- **Removes the stale runtime claims.** A stopped NetworkManager leaves
  `/run/NetworkManager/devices/<ifindex>` behind, and networkd leaves
  `/run/systemd/netif/links/<ifindex>`. netcfgd reads those to decide whether
  somebody else holds an interface, so they strand interfaces in both
  directions.
- **Clears the orphaned children.** A supplicant or DHCP client started by the
  outgoing daemon outlives it -- `KillMode=process` -- so the radio stays held
  by a process whose parent is gone.
- **Takes away what netcfgd set up**: its firewall, its addresses, routes and
  rules, and the bridges and VLANs it made. Stopping netcfgd leaves all of it
  in the kernel, where a firewall would go on filtering with nothing to show
  it and a port in a bridge is no use to the next manager. So the machine has
  no firewall of netcfgd's from then on: if you relied on it, have another.
- **Waits for a default route** and says whether one arrived, up to 30 seconds
  (`--no-wait` to skip, `--dry-run` to see what it would do first).

**`systemd-resolved` and `ModemManager` are stood down too, and nothing
starts them again.** If this machine resolved names through `systemd-resolved`
before netcfgd, it has no resolver until you start it:
`systemctl unmask --now systemd-resolved`. The same for `ModemManager` if a
modem applet was how you used cellular.

**From a source install, where nothing is masked**, the two commands are
still the whole of it:

```
systemctl disable --now netcfgd netcfgd-nm
systemctl enable --now NetworkManager
```

Why that works, and why each part is there:

- **`Conflicts=` is symmetric.** `systemctl start NetworkManager` stops
  netcfgd by itself, so you do not have to get the order right.
- **`disable`, not just `stop`.** `netcfgd.service` has `Restart=on-failure`.
  A stop from the conflict is not a failure, so starting NetworkManager does
  win -- but a *crash-looping* netcfgd restarts and takes the bus name back,
  and "netcfgd is not working" is exactly that case.
- **Nothing here is a package operation.** No `apt remove`, no diverted files,
  nothing overwritten. Reinstalling a package is the one recovery step that
  needs the network you have just lost, so the switch deliberately never
  requires it.
- **NetworkManager still knows your networks.** Neither netcfgd nor the shim
  ever writes in `/etc/NetworkManager/system-connections`, and only `ncfg wifi
  import` reads it. Its profiles are exactly as it left them.

If you also copied the exclusive drop-in, remove it, or netcfgd will stop
NetworkManager again the next time anything starts it:

```
rm /etc/systemd/system/netcfgd.service.d/netcfgd-exclusive.conf
systemctl daemon-reload
```

**Both daemons enabled at once is the one state to avoid.** `Conflicts=`
carries no ordering, so at boot the winner is whichever systemd reaches
first. Enable exactly one.

## 9. A cellular modem

Nothing above applies to a modem, because netcfgd does not drive one. It reads
files and configures interfaces; a **helper** talks to the module. That is
decision 0044 and it is why this section is a list of things to run rather than
a block of configuration.

It is a separate package:

```sh
apt install netcfgd-modem
```

`Architecture: all` — three helpers, the quirks table, a udev rule, a systemd
template unit and two SIM-select hook examples, none of it compiled and none of
it useful on a machine with no modem.

**Which helper is a property of the module, not a choice.** A module offering
only ECM presents no `/dev/cdc-wdm` for `mbimcli` to open, so its whole control
surface is AT over a tty. `/usr/share/netcfgd/modem-quirks` says which is which
for the modules anybody has measured:

```
2c7c:6007  data=ecm helper=at at=3 autoconnect=yes
```

`data=ecm helper=at` is the case this section covers.

### What to write

Two blocks, and note what the interface block does **not** have:

```
device wwan0 {
	modem {
		sim = ["socket", "esim"]
		apn = "internet.cxn"
	}
}

interface wwan0 {
	config = "dhcp"
	probe {
		command = "/usr/share/netcfgd/probe/default"
		args    = ["wwan0"]
	}
}
```

**No `dns { }`, and that is the setting.** On ECM the module runs a DHCP server
and hands over the address the operator assigned, so `config = "dhcp"` is
right. The same DHCP also offers nameservers, and on the module measured they
answer nothing at all -- they are on the module's own pre-attach subnet. The
resolvers that work arrive in the PDP context and change with the APN. An
interface takes its lease's nameservers only where it carries a `dns { }`
block, so leaving it off is how you say "the address, not the resolvers".

**Abroad.** A modem is used on another operator's network unless its `modem`
block says `roaming = false`. Then it carries nothing there, `ncfg modem` says
that it is held, and it connects again once it is on its own network. A SIM
made for machines is often on another's network everywhere: leave it out there.

**`wwan0` is probably not what yours is called.** The ECM interface is a
`cdc_ether` device and its name is derived from the module's MAC, so it is
`enx…`. Use the real name -- and do not go looking for it by name pattern,
because the wired ports carry `enx…` altnames too. `ls -l /sys/class/net/*/device/driver`
is the honest way to find it.

### What to run

```sh
udevadm control --reload && udevadm trigger
systemctl enable --now netcfgd-modem-at@wwan0
journalctl -u netcfgd-modem-at@wwan0 -n 20 -o cat
```

The udev rule gives the AT port a stable name, `/dev/netcfgd-modem-at`, and
asks ModemManager to leave it alone. Both matter: `ttyUSB3` is not stable
across a modem reset, and a reset is ordinary operation here -- **a SIM switch
is a modem reset**. And ModemManager takes both AT ports once the modem
registers, which is exactly when the PDP context first has something worth
reading.

### Whether it worked

In increasing order of what each actually proves:

```sh
ncfg modem                       # which SIM source, and the APN asked for
ip -4 addr show dev wwan0        # the lease arrived
ip -4 route                      # and a default route
curl -4 -o /dev/null -w '%{http_code} %{size_download}\n' \
     https://deb.debian.org/debian/dists/trixie/Release
```

**Do not stop at `ping`, and do not add `-k`.** A cellular link that pings is
not a cellular link that works: asking for an APN a subscription does not carry
gets the network's own default rather than an error, and on that default ICMP
succeeds everywhere while every other address blackholes the SYN. The bearer is
up, the modem says so, and nothing useful crosses it. `-k` hides the other
half, a missing CA bundle, which fails at certificate setup and reads exactly
like the operator blocking 443.

The helper says which APN the network **granted**, which is a different thing
from the one asked for:

```
netcfgd-modem-at: attached on im.cxn
netcfgd-modem-at: THE NETWORK SUBSTITUTED THE APN
netcfgd-modem-at:   asked for `internet.cxn`, got `im.cxn`
```

That is not a fault to fix -- it is the network answering as it pleases, and
both of those carry traffic. It is here so that the case where the substituted
APN routes nothing is visible rather than silent.

### Switching SIM

netcfgd decides **which** source it wants, records what worked, falls back when
a probe fails, and publishes the choice. Making the hardware agree is a
`pre_up` hook, because the mux select line is your board's and netcfgd has no
GPIO (0150). Two examples ship:

- **`sim-select-gpiod.example`** is complete for the commonest shape -- a
  select line and a reset line on a GPIO expander, driven with `gpioset` -- and
  leaves you five values at the top: the chip, the two line names, the value
  that selects each source, and which value asserts reset.
- **`sim-select.example`** is the bare frame, for a board whose mux is not
  GPIO at all: a regulator, a vendor sysfs node, a `devmem` poke.

Both are installed non-executable under `/usr/share/netcfgd/hook/`. Copy one,
fill it in, and put it at the path your `pre_up` names.

**The five values are not guessable and the polarity is the one that bites.**
On the board these defaults came from, the reset line reaches the module
through an inverting transistor, so the schematic's net name gives the opposite
of the truth. The select line's sense was established by selecting with the
socket *empty*: a card that answered could only have been the embedded one. If
you are guessing, you have not established it, and guessing wrong is silent --
both sources look identical to everything downstream.

**The reset in that hook is not optional on every module.** Measured on the
EG916Q-GL: `+QSIMDET: 0,0`, so there is no hot-plug detection at all and a card
fitted after boot is invisible until the module is reset.

**And one SIM is visible at a time.** The mux is outside the module, so there
is no way to ask about the other card without switching to it. The ICCID is the
only reliable discriminator -- an ISD-R probe is not, reporting absent at both
mux positions including one holding an eUICC -- and the helper reports it, so
`ncfg modem` says which card each source turned out to hold:

```
wwan0  socket  fallen back
    sources: esim, socket
    apn: internet.cxn
    esim card: 8946080801619663722
    socket card: 8946080023614318322  (in use)
```

**The list fills in as sources are used, and that is the honest shape.** A
source netcfgd has never been on has no card listed, because learning what is
in the other socket costs a switch, a modem reset and the link. Nothing can
show you both at once; this shows you both once both have been tried.

## 10. An OpenWrt router

Everything here has been run on OpenWrt 25.12 in emulators -- arm64, as most routers sold
now are (`make hull-armsr`), big-endian MIPS on OpenWrt's own kernel (`make hull-malta`) and
x86 (`make hull-openwrt`) -- earlier on 24.10, and on no real router yet. A router may have no console, so the rule above matters more:
**leave the port you are connected through with netifd until the end.**

Build the program with OpenWrt's toolchain for your target, then the package. The
Makefiles call `ar` and `nm` by their plain names, so link the toolchain's under those
names ahead of this machine's on `PATH`, as `tests/hull/malta/payload.sh` does:

```sh
make -C c netcfgd-static CC=<target>-openwrt-linux-musl-gcc
sh tool/ipk.sh c/netcfgd-static <architecture> netcfgd.ipk   # `opkg print-architecture`
```

Installing starts nothing and enables nothing, so nothing has changed yet:

```sh
opkg install netcfgd.ipk
```

**On OpenWrt 25.12 there is no `opkg`**: it installs apk packages. Make one with
`make openwrt-apk`, which builds apk-tools 3 from Alpine's source the first time,
fetching it once, and gives the package of the same files:

```sh
make openwrt-apk OPENWRT_ARCH=<arch> CC=<target>-openwrt-linux-musl-gcc   # `apk --print-arch`
```

On the router, from the file -- it is not signed, so apk is told to take it:

```sh
apk add --allow-untrusted netcfgd-<version>-<arch>.apk
```

That starts and enables nothing either, and `apk del netcfgd` takes it away again,
leaving `/etc/netcfgd`.

Write `/etc/netcfgd/netcfgd.conf` for one port that you are **not** connected through,
and read the plan. Where netifd is told of the same device, the plan says so:

```
warning: netifd also manages eth1. Two daemons on one interface will fight
```

They do fight: netifd puts the device in its bridge and netcfgd takes it out again. So
take that device out of `/etc/config/network`, run `/etc/init.d/network reload`, and
only then start netcfgd, with a window:

```sh
/etc/init.d/netcfgd start
ncfg apply --confirm-within 60
ncfg confirm
```

**When the document covers the whole router**, the port you are connected through
included, hand it over with the switcher the package ships. It is held until you
confirm it: netifd is stopped and left enabled, netcfgd started and not yet enabled,
and if `confirm` does not arrive within the window -- because the switch cut you off --
it switches back by itself. A reboot inside the window comes up on netifd.

```sh
netcfgd_select.sh netcfgd            # 120 s to confirm; --confirm=N for another window
netcfgd_select.sh confirm            # from a new session, once you are back in
netcfgd_select.sh netifd --confirm=0 # and back, at once, whenever you want
```

Measured under procd in `make hull-openwrt-select` (project.md 10.874).

**On wifi, OpenWrt makes no interface on a radio**, so name the radio's `phy`, from
`ls /sys/class/ieee80211`, and netcfgd makes one. Leave it out of
`/etc/config/wireless`, or disable it there:

```
device wlan0 {
	radio { phy = "phy0" }
}
```

**OpenWrt's firewall is still there.** It rejects input on a device it has no zone for,
which stops a DHCP server on it. Give the device a zone, or stop `firewall` once netcfgd's
`firewall` block does its work, and disable it so a reboot does not bring it back. `ncfg
plan` warns when another table filters at the same hooks. Know that stopping or restarting
it runs `fw4 flush`, which deletes every nftables table on the router, netcfgd's with the
rest: netcfgd puts its own back within five seconds, and for those seconds the router has
no NAT and no port forwards. When everything is handed over and confirmed, `/etc/init.d/netcfgd enable` is what
makes it survive a reboot.

**Flow offloading goes with `firewall`, and comes back with one line.** If the router had
"software flow offloading" or "hardware flow offloading" on in its firewall settings, it
was `firewall`'s, and stopping `firewall` ends it. `global { flow_offload = "software" }`
puts it in netcfgd's own table, over every interface with `forwarding` or `nat`;
`"hardware"` hands established flows to the switch where its driver can take them, and
`ncfg plan` names the devices first -- a driver that cannot refuses, and with it the whole
table, NAT included, so try `"software"` first. A device your firewall holds to a rate or
to certain hours keeps going through the processor, or the rule would not hold it.
Decision 0319.

**A router has no screen to show a pairing code, so it takes yours.** Make the code on
the phone or desktop that runs your estate, then give it to the router over SSH, with
`remote { view = true }` in its `global` block so its node has a port to ask from:

    ssh root@192.168.1.1 ncfg pair join -    # paste the code, then Ctrl-D

It answers with the estate it joined, or says why within two minutes. The code is used
once and lives as long as its maker said, ten minutes unless told. Decision 0320.

**IPv6 on the LAN needs a daemon to send the advertisements.** netcfgd decides what the
hosts are told -- `advertise { prefixes = ["@pd:wan0"] }` on the LAN, the prefix your ISP
delegated -- and hands the sending to radvd or to uradvd. OpenWrt 25.12 carries no radvd in
any feed, so install uradvd:

```sh
apk add uradvd
```

Its own service does nothing as shipped (`enabled '0'` in `/etc/config/uradvd`); netcfgd
starts one for each interface it advertises on. uradvd sends neither the managed nor the
other-config flag and takes only a /64, so a document asking for those is refused under it
rather than advertised as something else.

**The LAN's name server is OpenWrt's own dnsmasq**, which answers DNS on every address the
router has, the LAN's included. So `dns_forward` in a `dhcp_server` block cannot be had beside
it: netcfgd's forwarder for that LAN cannot bind port 53, and the server runs DHCP alone,
offering the router's address, while `ncfg plan` warns that the forwarder is not running. Say
so in the document instead -- leave `dns_forward` off and offer the router:

```
dhcp_server {
	dns = ["192.168.1.1"]   # this interface's own address
}
```

**DHCPv6 needs `dnsmasq-full`.** OpenWrt's stock dnsmasq is built without DHCPv6, so a
`dhcp_server` with a `range6` serves DHCPv4 alone there and `ncfg plan` says so. Router
advertisements, which is how most hosts take an IPv6 address, are `advertise`'s and need
neither.

**WireGuard needs its kernel module**, which the image does not carry: `apk add
kmod-wireguard`. netcfgd speaks to the kernel itself, so `wireguard-tools` is not needed.

**A whole router, as one document.** Each part of this is what `make hull-armsr` runs, on
its own ports: a WAN asking DHCPv4 and DHCPv6 for an address and a delegated /56, NAT out
of it, and a LAN bridge numbered from both and served -- addresses by DHCP, IPv6 by
advertisement (uradvd, above), names by OpenWrt's own dnsmasq:

```
interface wan {
	config = ["dhcp", "dhcp6 pd_length 56"]
	nat    = true
}

device br-lan {
	bridge {
		members = ["lan1", "lan2", "lan3", "lan4"]
	}
}
interface br-lan {
	config     = ["192.168.1.1/24", "@pd:wan=::1/64"]
	forwarding = true
	advertise { prefixes = ["@pd:wan"] }
	dhcp_server {
		dns = ["192.168.1.1"]
	}
}
```

The WAN's IPv6 default route comes from the ISP's router advertisement, which odhcp6c hears
and netcfgd installs; its own address and the ISP's name servers come from the same lease.
On a DSL line the WAN is a PPPoE session over the port instead, and the same DHCPv6 runs
over it:

```
device ppp0 {
	pppoe {
		parent   = "wan"
		username = "you@isp.example"
		password = "@secret:dsl"
	}
}
interface ppp0 {
	config = "dhcp6 pd_length 56"
	routes = "default"
	nat    = true
}
```

with `@pd:ppp0` in place of `@pd:wan` on the LAN. IPv4 over a session is the address IPCP
negotiates, which is pppd's, and its default route is the one `routes` names.

**A firmware upgrade keeps netcfgd**, if you keep settings. The package lists its
configuration, its store and the program itself for `sysupgrade`, because the new image
holds no netcfgd and a port you took out of `/etc/config/network` would otherwise come back
with nothing running it. `sysupgrade -n`, which keeps nothing, loses it all along with the
rest of the router's settings. What comes back is files the package manager no longer
knows. On 25.12 a later `apk add` of the package takes them over as they are; on 24.10,
`opkg install` needs `--force-overwrite`.

## 11. An IPsec tunnel

strongSwan negotiates; netcfgd owns the tunnel's device and its addressing
(decisions 0323 to 0325). The connection stays strongSwan's, in
`/etc/swanctl/conf.d/`, with its credentials, loaded by strongSwan's own service
-- netcfgd loads nothing into charon. What binds the two is an id and a script.

**netcfgd's side** -- an XFRM interface, and the addressing the tunnel reports:

```ini
device ipsec0 {
	xfrm {
		if_id         = 7
		report_writer = "ipsec"   # the account charon runs its updown as;
		                          # omit where that is root
	}
}
interface ipsec0 {
	config = "reported"
}
```

**strongSwan's side** -- three lines added to the child of the connection a
provider hands you, and one setting for charon:

```
children {
	<the child> {
		...
		if_id_in  = 7
		if_id_out = 7
		updown    = /usr/libexec/netcfgd/ipsec-updown ipsec0
	}
}
```

and in `strongswan.conf` (or a file under `strongswan.d/`):

```
charon {
	install_virtual_ip = no
}
```

so the virtual IP the server assigns is not put on whatever device charon
picks: `ipsec-updown` reports it, with the far side's subnets and nameservers,
and netcfgd puts it on `ipsec0`. When the connection carries the whole of IPv4
(`remote_ts = 0.0.0.0/0`), the tunnel takes the default route and netcfgd adds
a host route to the IKE peer by the uplink, so the tunnel's own packets do not
go into it.

**`report_writer` is the one to get right.** Alpine's charon runs the updown as
the `ipsec` account; netcfgd gives that account `ipsec0`'s report directory
when it makes the device, and without it the updown cannot write and the
interface gets nothing -- silently, because the updown never disturbs charon.
Where charon runs the updown as root, leave the key out: Debian's does
(measured in Debian 13, project.md 10.870). Debian's strongSwan service, which
loads `conf.d` as Alpine's does, is a systemd unit only; a Debian without
systemd has no script that starts it. OpenWrt's `swanctl` service loads
`conf.d` as well, beside a connection it writes from UCI, whose `if_id` and
`updown` options are these same lines; its charon stays root too. Install
`strongswan-minimal strongswan-swanctl strongswan-mod-kdf` there: without
`kdf`, which minimal does not pull in on 25.12, IKE fails "key derivation
failed" (10.870, 10.872 -- run under procd in `make hull-openwrt-ipsec`).

Measured end to end in Alpine 3.21 with strongSwan 5.9.14 and a pre-shared key
(`tests/ipsec/e2e.sh`), and with the server proven by a certificate and the
client by EAP-MSCHAPv2, a username and a password -- the shape of a commercial
VPN profile (`tests/ipsec/eap.sh`). Authentication is strongSwan's business and
changes nothing on netcfgd's side.
`ncfg tunnel up ipsec0` and `ncfg tunnel down ipsec0` ask strongSwan to bring it
up or take it down, once the `xfrm` block names the connection and its child
(`connection = "home"`, `child = "all"`); the addressing follows through the
report as above. `start_action = start` in the connection brings it up with
charon instead. Both are in the `laptop` tier, beside joining a network. In the
window, the same two are `bring up` and `take down` in the `devices` tab, on the
tunnel's row.

## 12. A WireGuard VPN, from its provider's file

A VPN's provider hands out a `wg-quick` file. netcfgd takes it in as it is, and
the tunnel is named for the file:

```sh
sudo ncfg tunnel add office.conf     # or: ncfg tunnel add FILE NAME
ncfg tunnel up office                # the `laptop` right is enough for this
ncfg tunnel down office
sudo ncfg tunnel remove office       # its keys too
```

In the window it is under *VPN...* on the *devices* page of *machine*, to add and to
remove, with *bring up* and *take down* beside it. The tray's menu has it under *VPN*.

To have it on whenever the machine is away from home, and off at home, name where it is
not wanted, in the tunnel's `interface` block or as *not needed at* in the window:

```
interface office { away_from = ["Home", "eth0"] }
```

A network's name is one of the `network` blocks; an interface stands for whatever its cable
is plugged into. On a network that wants a sign-in the tunnel waits for it, and
`ncfg tunnel up office` says where it is held off. `ncfg tunnel down office` turns it off
everywhere until it is turned on again.

An OpenVPN file goes the same way, `office.ovpn`, with `--identity NAME` where it
asks for a login. It is stored as a secret, and it has to hold everything itself: a
`ca ca.crt` that refers to a file beside it is refused, with the line. So is anything
that has openvpn run a program. Many providers' files run a script for the DNS, which
netcfgd sets itself; `--leave-out` takes the file in without such lines, and says which.
A file that needs its scripts is put on the machine by root and named by its path, as
`openvpn { config = "/etc/openvpn/office.conf" }`.

Where this machine is the VPN's server, a `wireguard` device with a `listen_port`
and an address such as `10.9.0.1/24`, a phone is let in with one step:

```sh
sudo ncfg tunnel device wg0 phone home.example.org   # where it is reached from outside
sudo ncfg apply
```

It prints the phone's file and a code of it for WireGuard's app to scan, once: the
key in it is kept nowhere. In the window it is *let a device in...* under *VPN...* on the
tunnel's row. Behind a home router, forward the tunnel's UDP port to this machine. Only the
tunnel's own network goes through it; with `--everything` all of the phone's traffic
does, and then this machine has to forward it and translate its address.

It is off until you turn it on, and stays as you left it through a restart. With
`AllowedIPs = 0.0.0.0/0` everything goes through it while it is on, and only its own
nameserver is asked. The keys are stored as secrets and the rest is written to
`/etc/netcfgd/conf.d/office.conf`, which is yours to change. Commands in the file
(`PostUp` and the like) are left out, and it says which.

## 13. A workplace's VPN

Where a workplace uses AnyConnect, GlobalProtect, Fortinet, Pulse or Ivanti, Juniper, F5 or
Array, netcfgd signs in with `openconnect`, which has to be installed. In the window it is
**Devices**, **VPN...**, **add a workplace's VPN...**: a name for it, the server, who made it,
and your username and password. By hand it is two blocks, and the password kept apart:

```
device vpn0 {
	openconnect {
		server   = "vpn.example.com"
		protocol = "gp"
		username = "you"
		password = "@secret:work"
	}
}
interface vpn0 {
	config = "reported"
}
```

```
# ncfg secret put work
# ncfg tunnel down vpn0
# ncfg tunnel up vpn0
```

`protocol` is `anyconnect` where it is left out, and otherwise `gp`, `fortinet`, `pulse`,
`nc`, `f5` or `array`. Only AnyConnect's has been run against a real server.

**If the password is turned down, it is offered once and no more**, because a few wrong
ones lock an account at most workplaces. `ncfg plan` says what the server answered. A new
password signs in again, and so does `ncfg tunnel up vpn0`.

**If the server's certificate is not trusted**, your password is not sent. `ncfg plan` gives
the `server_pin` to write, which is for a workplace whose certificate no public authority
signed: ask it whether that is the right one.

**Where the workplace asks for a code from your phone, or has a web page to sign in on**,
leave `password` out, and sign in yourself each time:

```
$ ncfg tunnel login vpn0
```

It asks here what the server asks, and opens the page in your browser where there is one. In
the window and the tray, turning the VPN on does the same. What you type is stored nowhere.
The codes have been tried against a real server; a web page has not, and GlobalProtect's
cannot be used.

Addresses a workplace asks to be kept out of the tunnel go through it as the rest does.

## When something goes wrong

**Ask what netcfgd thinks it did.** `ncfg status` for what the kernel has,
`ncfg explain interface wlp0s20f3` for why, and `journalctl -u netcfgd` for
what it tried.

**What netcfgd installed is tagged, and you can ask the kernel directly.**
Routes it added carry protocol 110:

```
ip route show proto 110
```

Addresses carry the same tag, but `iproute2` prints it in hex and has no filter
for it, so it is `ip -d addr show` and look for `proto 0x6e`.

Two things are *not* tagged, and both are correct. The subnet route the kernel
derives from an address is `proto kernel`, because the kernel made it, not
netcfgd. And a DHCP lease's address and route belong to the client -- netcfgd
never claims them, which is why it will not remove them either.

**Stopping netcfgd does not undo anything.** It leaves the kernel as it is. To
go back to what the machine ran before, `netcfgd_select.sh back`, or
`netcfgd_select.sh networkmanager`, takes away what netcfgd set up and starts
the other (section 8).

**Nothing in `/etc` is written by netcfgd** except the DNS artifacts, so your
config cannot be corrupted by a failed apply.

### Going back further than the last change

netcfgd keeps the configuration each time a change to it stands, the last twenty,
so yesterday's is still there:

```sh
sudo ncfg config history          # which, when, by whom, and what changed
sudo ncfg config history show 3   # what going back to 3 would change
sudo ncfg config restore 3        # undone in a minute unless you `ncfg confirm`
```

**And a copy for the day the disk dies**, on another machine or a stick:

```sh
sudo ncfg config backup router.tar
sudo ncfg config restore router.tar   # on the new disk, netcfgd installed
```

It is an ordinary tar of the files in `/etc/netcfgd`, but for the passphrases and
keys: those are never in it. The restore names the ones it finds missing, and
`ncfg secret set NAME` puts each back. Not in it either: certificates, and lists kept
outside `/etc/netcfgd`, which the backup says.

## Rough edges to know about

**Nobody has run this against a real radio.** Association is tested against
`mac80211_hwsim` virtual radios, which exercises the whole path from config to
a completed WPA2/WPA3 handshake -- but a real card, real drivers and a real
access point have never been tried. Step 5 is the least proven thing in this
document.

**DNS changes are not reverted by a confirm window.** `ncfg plan` says so:

```
warning: dns.apply cannot be undone; commit-confirm will not revert it
```

If a revert leaves you with the wrong `/etc/resolv.conf`, fix it by hand or
re-apply a corrected config.

**A network that is not in the config cannot be joined.** `ncfg wifi connect`
takes the id of a `network` block, not an SSID from a scan -- so joining
somewhere new means adding it to the config first, which is what `ncfg wifi add`
is for (see below). `ncfg wifi scan` marks which networks in range you can
actually join.

**All eleven hook phases run.** `pre_up`, `up`, `post_up`, `pre_down`, `down`
and `post_down` are the six a plan fires as it brings an interface up or takes
it down; `carrier`, `lease`, `roam`, `portal` and `drift` fire on something the
machine noticed rather than something netcfgd planned. `ncfg plan` names each one
it finds, and warns about any phase this build does not fire -- which is now
none, and stays honest if a phase is ever added without being wired up.

Taking an interface down is five moments, not one: `pre_down` runs while the
interface still works (addresses, routes, all of it -- this is where a script
that needs the network goes), then netcfgd removes the addresses it installed,
then `down` runs with the link still up and the addresses gone, then the link
goes down, then `post_down`.

`on carrier` runs when a cable comes or goes, with `$NCFG_REASON` set to `up` or
`down` -- and once when netcfgd first looks at the interface, so a script that
configures something from the current state does not have to wait for a change. On a
gain it runs after the addressing, so the network works by then; on a loss it runs
before anything is withdrawn, so it can still stop whatever was using it.

`on lease` fires when an address arrives that netcfgd did not install, which is how
it notices a DHCP lease without seeing DHCP. `$NCFG_ADDR` carries it. It fires once
per lease, and not on the apply that starts the client -- the address arrives a
moment later, and the daemon gets there on the netlink event.

**Dynamic DNS is a `lease` hook, shipped ready to fill in**:
`/usr/share/netcfgd/hook/dynamic-dns.example` tells a service (dyndns2, which most speak,
or DuckDNS) the address that arrived, by curl. Copy it to `/etc/netcfgd/hook/dynamic-dns`,
mode 0700 as it holds a password, fill in the four lines, and add
`on lease { /etc/netcfgd/hook/dynamic-dns }` to the interface. An address already taken is
not sent again. Behind another router run it by cron too: the outer address can change with
no lease here.

A `down` hook runs *before* the interface goes and while it still has its
addresses, which is what you want for unmounting something. If it fails, the
interface stays up: the down phases can veto.

**A lease's search suffixes come with its nameservers**, through the `dns { }`
block above -- so `ssh wiki` works on a network that sends a domain. What does *not*
come from a lease is split DNS: a rule sending `*.corp.example` to one resolver and
everything else to another is yours to write, as `dns { domains = [...] }`. A network
you joined does not get to decide that by handing out a lease.

**netcfgd replaces dhcpcd's hook scripts** while it manages an interface, which is
what stops dhcpcd writing `resolv.conf` behind netcfgd's back. If you relied on
dhcpcd's other hooks -- `ntp.conf`, `yp.conf` -- they no longer run.

**Nothing manages `accept_ra`, and its default ignores router advertisements on a
forwarding interface.** Not a laptop problem unless you turn on `forwarding` for a
container bridge or a VM host, at which point IPv6 autoconfiguration on that
interface stops and `ip addr` shows nothing that explains it.

**No internet, and no idea why? `ncfg explain`.** With nothing after it, it names
the first thing that is broken, from the cable and the radio up to the name
server, and what to do about it; the window says the same above its tabs, and
`ncfg --at HOST explain` asks another machine. netcfgd contacts nobody you did not
name, so where it sees nothing wrong it says what it did not check: a `probe` in
the `interface` block has it check an address of your choosing.

**Internet, but slow? `ncfg explain slow`.** It looks for two seconds at the cable or
the Wi-Fi, asks your router and your name server how fast they answer, and says what is
slow and what to do about it; the window has the same under *Help*. Past the router it
measures nothing, and says so: that is what your provider's speed test is for.

**A network that says it wants a sign-in is asked about it.** Newer hotspots
announce, with the lease (DHCP option 114, RFC 8910), an address on their own
side that answers whether this machine is let through and which page to sign in
at. netcfgd asks it over `https`, checked against the system's certificate
authorities, when the interface becomes addressed and until you have signed in.
Nobody but that network learns anything by it, so it needs no setting; a radio
given `portal_check = "none"` is not asked about at all.

**On other networks, captive portal detection needs a URL you choose.**
`portal_check` takes an `http://` URL and netcfgd has no default for it: a daemon that reaches out to a
fixed host to decide whether the internet works is a third party being told when
this machine joins a network. Give it one -- yours, or a `generate_204` endpoint
you trust -- and netcfgd fetches it once when the interface becomes addressed
and runs the interface's `on portal { }` hook if something else answers. Never
`https`: a portal works by intercepting the request, which is exactly what TLS
prevents, so an `https` probe reports no portal on the networks it is for.

**A blocked radio is reported and not cleared.** `ncfg status` says `radio off`,
`ncfg explain interface wlp0s20f3` says which switch and what to do, and a plan
gives the remedy -- but netcfgd never unblocks one by itself: your function key
turning the wifi off is you deciding, not drift to be corrected. You turn it on and
off with `ncfg wifi on` and `off`, in the tray's menu, or in the window's wifi tab. The *moment* a switch flips is seen as it happens -- a
watcher reads `/dev/rfkill`'s event stream and asks for a fresh observation, which
matters most for *un*blocking, since blocking usually takes the interface down and
netlink reports that anyway.

**systemd-networkd detection is unverified.** The NetworkManager path was
checked against a running NetworkManager. The networkd equivalent was written
from its documented layout and has never been run against one, so if you run
networkd, do not trust the absence of a warning.
