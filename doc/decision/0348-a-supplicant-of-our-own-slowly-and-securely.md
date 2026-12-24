# 0348: a supplicant of our own, slowly and securely

Status: accepted
Date: 2026-12-17
Supersedes: the "never" of [0016](0016-which-half-of-a-supplicant-could-ever-be-ours.md), for key management and EAP; its decomposition and its order stand

## Context

0016 split "our own supplicant" into six parts and said two of them, key
management and EAP, would never be netcfgd's. The holder, 2026-12-17, relayed by
hal9001 and then asked directly: "the more we can replace wpa_supplicant the
better", "something we do slowly over time", and to the question whether netcfgd
is to have its own: "yes, but we build it slowly and securely".

What has changed since 0016 is not the risk it named -- KRACK and Dragonblood were
written by specialists -- but what wpa_supplicant costs here: a second daemon with
its own configuration language, a control socket netcfgd has to translate to and
from, and most of netcfgd's wifi faults found so far (the M8 entries) sit in that
join. hal9001 measured a WPA2-PSK station in hostap at about 6,000 lines besides
its crypto.

## Decision

**netcfgd grows its own station, one kind of network at a time, each a step of
its own that is finished before the next is begun.** wpa_supplicant stays the
default for every kind until netcfgd's has run beside it on the holder's machines,
and remains for every kind netcfgd does not yet do.

1. **Open networks.** nl80211's connect with an SSID and no keys: no cryptography
   at all, and the part 0016 already called ours (scan, selection, association).
2. **WPA2-Personal**, the 4-way handshake. The kernel does CCMP; the station
   derives keys (PBKDF2-SHA1, the PRF, AES key wrap, MIC) from vetted primitives
   and parses EAPOL-Key frames.
3. **WPA3-Personal (SAE) and OWE**, after 2 has run for a while.
4. **EAP**, last, and only with a TLS library netcfgd does not write.

"Securely" is the conditions on every step, and a step that cannot meet them waits:

- **No cryptographic primitive written here.** Hash, MAC, key wrap and curve
  operations come from a library with its own audit history; netcfgd writes the
  protocol around them, as fuzznet does around monocypher.
- **Every parser of frames from the air is fuzzed** before it is enabled, as the
  netlink and DHCP parsers are, and holds the same bounds.
- **Tested against hostapd**, in a hull machine with `mac80211_hwsim`, including
  the published attacks on each step's protocol (a replayed message 3 for KRACK,
  the timing and downgrade cases for SAE), before a machine of the holder's runs it.
- **Chosen per radio, and said.** `backend = "netcfgd"` in a device's `wifi` block,
  beside `wpa_supplicant`, the default being wpa_supplicant's until a step is
  settled. Per radio and not per network, as two programs joining with one radio
  would undo each other; a network netcfgd does not join yet is said to be left out.

## Consequences

**The library is Mbed TLS** (the holder, 2026-12-21: "vendor a small one"; project.md 10.1090),
vendored at its long-term release, of it only the four operations step 2 needs. BearSSL, the
smaller one, has no key wrap and no PBKDF2, which this record forbids writing here.

The 802.11r cost 0016 names is paid where netcfgd's station runs: it selects and
holds one BSS, and a mobility domain's fast transition is wpa_supplicant's until a
step of its own takes it on. That is the reason a radio can say which to use.
**FT-PSK took it on** (2026-12-24, project.md 10.1112), as a fifth step on the
same conditions: the key hierarchy from Mbed TLS's primitives, its elements
fuzzed, and the transition tested against hostapd on hull's air. **FT-SAE
followed** the same day (project.md 10.1113), AKM 9 with management frames
protected, and with it FT-PSK where an access point requires them: a network
offering SAE beside FT-SAE -- netcfgd's own default with a `roaming_key` -- is
held by FT-SAE and roams by a transition. FT over 802.1X (AKM 3) is still
wpa_supplicant's.

`doc/decision/0016`'s table stays the map; this record changes which rows are out
of bounds, not the order they are reached in.
