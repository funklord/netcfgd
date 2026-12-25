# A UniFi test controller in hull

Ubiquiti's UniFi OS Server 6.0.24, with UniFi Network 10.6.109 inside it, in a
throwaway hull vm on this machine. It is a controller for netcfgd's UniFi
support to be tested against. It talks to nothing but the internet, through
hull's passt: no real controller, no ui.com account, and nothing on the
holder's network.

    tests/hull/unifi/run.sh up      # fetch (once), build (once), boot, install
    tests/hull/unifi/setup.sh       # local owner, API key, Integration API round trip
    tests/hull/unifi/run.sh down    # ask the guest to end, then stop the vm
    tests/hull/unifi/run.sh clean   # remove the disks: the controller's whole state

The console is at `https://ADDRESS:11443/`, where ADDRESS is what `hull ps`
shows for `unifi` (127.107.14.25 when measured). The port is forwarded on that
address only, not on 127.0.0.1. `setup.sh` prints the owner's name, and keeps
it with the password and the API key in `out/`, which git ignores. Only the
console holds them.

## What is where

| | |
|---|---|
| `hull.conf` | the image (Debian trixie, systemd, podman 5.4.2, slirp4netns, passt, uidmap) and the vm: 8 GB, 4 cpus, the host's kernel, systemd as PID 1 |
| `guest.sh` | the workload: waits for systemd, writes `out/booted`, then holds the vm until `out/stop` appears or 6 h pass |
| `install.sh` | runs in the guest under `hull exec`: the installer, non-interactive, then waits for port 11443 |
| `run.sh` | the host side: fetch and check the installer, make the disks, boot, install, stop |
| `setup.sh` | the host side: first-run setup, API key, Integration API, certificate |
| `~/.cache/netcfgd-unifi/installer/` | `uosserver-6.0.24-linux-x64`, 757,100,887 bytes, sha256 `521b5ba4...1cbcd4`, as Ubiquiti's fw-update API lists it |
| `~/.cache/netcfgd-unifi/disk/` | `home.img` (48G sparse, podman's store, about 2.4 GB used), `uosserver.img` (4G), and `vartmp.img` (8G), which is remade at each `up` and removed at `down` |
| `cache` | a link to `~/.cache/netcfgd-unifi`, made by `run.sh`, so that `hull.conf` can name the disks |

The fw-update API lists the release, with its sha256, here:
`https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-os-server&filter=eq~~channel~~release`
`run.sh fetch` checks the file against it on every `up`.

## The installer

It is a Rust binary with a zip appended. The zip holds `image.tar` (746 MB,
the OCI image), `uosserver`, `uosserver-service`, `updater-service`,
`discovery`, `purge`, `pasta`, `portmap.json` and `mounts.json`. Its options,
from `--help`, are `--non-interactive`, `-f/--force-install`,
`--network-mode slirp4nets|pasta`, `--web-port PORT`, `--uninstall` and `-v`.
It also has a `--setup-token` that `--help` does not show. Its strings say
"The setup token obtained from the organization's identity sync service
settings section", and that it is "required for installation". A plain
`--non-interactive` install did not ask for one.

What it does: it makes the user `uosserver` (uid 1000) with subordinate ids
100000:65536, enables linger, and writes `/usr/local/bin/uosserver`,
`/var/lib/uosserver/{bin,server.conf,portmap.json,mounts.json}` and the
systemd units. It then runs `podman load` on the image as that user, into
rootless podman's vfs store under `/home/uosserver/.local/share/containers`,
and starts `uosserver.service`. Inside the container is a whole systemd with
unifi-core, UniFi Network, nginx, PostgreSQL, MongoDB and RabbitMQ.

Two things had to be found:

- **It must not run under `hull exec` directly.** What `hull exec` starts has
  `no_new_privs`, so the setuid `newuidmap` gains nothing, and `podman load`
  failed with `write to uid_map failed: Operation not permitted`.
  `install.sh` runs it with `systemd-run --wait --pipe`, as a unit of the
  guest's systemd.
- **The base image's apt lists were stale.** `apt-get update` failed every try
  with "File has unexpected size" for trixie-security, because the lists the
  image kept no longer matched the mirror's. The build step empties
  `/var/lib/apt/lists` before each try.

## First-run setup without a Ubiquiti account

This works, and it is what the web wizard's "Proceed Without a UI Account"
does. The calls below are unifi-core 6.0.132's, read from its `service.js` and
then made. Secrets are shown as `<secret>`. A string longer than 24
characters is shown by its length.

**`GET /api/system`**, which needs no login, gives `200`. Before setup, the
answer is the whole system:

    {"isSetup":false,"deviceState":"notSetup","name":"UOS Server",
     "hardware":{"shortname":"UOSSERVER","firmwareVersion":"6.0.24",...},
     "ip":"10.0.2.15","features":{...},...}

`deviceState` is `notReady` while unifi-core is still starting. A setup posted
then took more than 60 s to answer, and the console was set up anyway, so
`setup.sh` waits for `notSetup`. Once the console is set up, a caller who is
not logged in gets less: no `isSetup` and no version, and
`"deviceState":"setup"`.

**`POST /api/setup`**, `Content-Type: application/json`, also without a login:

    {"name":"netcfgd-test","username":"netcfgd","password":"<secret>",
     "timezone":"UTC","country":752,"updateFirmware":false,"sendDiagnostics":false}

The answer is `200`, the new owner (`"isOwner":true,"roles":[{"name":"Owner",...}],
"only_local_account":...`), and the cookie `TOKEN` with the header
`x-updated-csrf-token: <uuid>`. It took 8.2 s. The schema (zod, `kD`) takes
`name` or `hostname`, and either `username` and `password` or `ssoUser`.
`ssoUser` is required only when `NODE_APP_INSTANCE=cloud`. Leaving out
`ssoUser` skips cloud registration ("ssoAuth value missing, skipping cloud
registration"). `updateFirmware` defaults to true, which makes the console
look for an update first.

**`POST /api/auth/login`**, for a console that is already set up:

    {"username":"netcfgd","password":"<secret>","rememberMe":false,"token":""}

The answer is `200`, the user, the `TOKEN` cookie and `x-updated-csrf-token`.
Each call after this one sends the cookie and `X-CSRF-Token: <that uuid>`.

**`POST /proxy/users/api/v2/user/self/keys`**, sent with the cookie and
`X-CSRF-Token`. This is the console's Integrations page:

    {"name":"netcfgd-test"}

The answer is `200`:

    {"code":1,"codeS":"SUCCESS","msg":"success",
     "data":{"id":"<36 chars>","name":"netcfgd-test","full_api_key":"<32 chars>",
             "created_at":"...","updated_at":"...",
             "permissions":{"network.management":["admin"],...},
             "key_permissions":[],"scopes":[...],"creator_user_id":"<36 chars>"}}

The key is shown here once and never again. `GET` on the same path lists the
owner's keys, without the key itself (`{"code":1,...,"data":[]}` before the
first one is made).

## The Integration API

The base is `https://ADDRESS:11443/proxy/network/integration`. Each call sends
`X-API-KEY: <key>` and `Accept: application/json`, and no cookie or CSRF
token. The OpenAPI document ships in the container at
`/usr/lib/unifi/webapps/ROOT/api-docs/integration.json` (version 10.6.109,
44 paths). A copy is kept in
`~/.cache/netcfgd-unifi/integration-10.6.109.json`.

| request | answer |
|---|---|
| `GET /v1/info` | `200 {"applicationVersion":"10.6.109"}` |
| `GET /v1/sites` | `200 {"offset":0,"limit":25,"count":1,"totalCount":1,"data":[{"id":"<uuid>","internalReference":"default","name":"Default"}]}` |
| `GET /v1/sites/{site}/networks?limit=200` | `200`, the page shape again; data `[{"management":"GATEWAY","id":"<uuid>","name":"Default","enabled":true,"vlanId":1,"metadata":{"origin":"SYSTEM_DEFINED","configurable":true},"default":true}]` |
| `POST /v1/sites/{site}/networks` `{"management":"UNMANAGED","name":"netcfgd-vlan10","enabled":true,"vlanId":10}` | `201 {"management":"UNMANAGED","id":"<uuid>","name":"netcfgd-vlan10","enabled":true,"vlanId":10,"metadata":{"origin":"USER_DEFINED"},"default":false}` |
| `GET /v1/sites/{site}/networks/{id}` | `200`, the same object |
| `POST /v1/sites/{site}/wifi/broadcasts` (body below) | `201`, the broadcast, its passphrase included |
| `GET /v1/sites/{site}/wifi/broadcasts/{id}` | `200`, the same, its passphrase included |
| `DELETE /v1/sites/{site}/wifi/broadcasts/{id}` | `200`, empty |
| `DELETE /v1/sites/{site}/networks/{id}` | `200`, empty |
| `GET` either one afterwards | `404 {"statusCode":404,"statusName":"NOT_FOUND","code":"api.resource-not-found","message":...,"timestamp":...,"requestPath":...,"requestId":...}` |

The broadcast:

    {"type":"STANDARD","name":"netcfgd-test","enabled":true,
     "network":{"type":"SPECIFIC","networkId":"<the network's id>"},
     "securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"<secret>","fastRoamingEnabled":false},
     "broadcastingFrequenciesGHz":[2.4,5],
     "hideName":false,"clientIsolationEnabled":false,"uapsdEnabled":false,
     "multicastToUnicastConversionEnabled":false,"arpProxyEnabled":false,
     "bssTransitionEnabled":true,"advertiseDeviceName":false,
     "channel2gLockedTo6":false,"dtimPeriod2gLockedTo3":false}

The answer adds `"id"`, `"metadata":{"origin":"USER_DEFINED"}` and
`"bandSteeringEnabled":false`, and gives the frequencies as `[5,2.4]`.

What the API refused, as errors with this shape: `400 {"statusCode":400,
"statusName":"BAD_REQUEST","code":...,"message":...}`.

- `api.request.error`, "WPA security combined with standard WiFi requires
  fast roaming setting". The schema does not mark `fastRoamingEnabled` as
  required, but a standard WPA2 broadcast without it is refused.
- `api.network.validation.vlan-id-conflict`, "VLAN ID 10 is already in use by
  network: netcfgd-vlan10". A VLAN id can be used by one network only, so a
  run killed between its POST and its DELETE blocks the next. `setup.sh`
  first removes, by name, anything an earlier run left.

For netcfgd, two things follow. The API gives a WPA passphrase back in clear
to anyone holding the key. And deleting a network that a broadcast still
uses has a `force` query parameter, which this round trip did not need.

## The private API, read only

netcfgd reads two paths of the web pages' own API and writes none (project.md
10.1115). Measured 2026-12-25 on this rig, with the same `X-API-KEY` and the
same pinned certificate as the Integration API:

| request | answer |
|---|---|
| `GET /proxy/network/api/s/default/stat/device` | `200 {"meta":{"rc":"ok"},"data":[]}`: no device is adopted here |
| `GET /proxy/network/api/s/default/rest/networkconf` | `200`, the site's networks; `_id` is what a device's ports name, `external_id` the Integration API's id |
| `GET /proxy/network/api/s/nosuch/stat/device` | `401 {"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}` |
| the first, with another key | `401 {"error":{"code":401,"message":"Unauthorized"}}` |

These answers are kept as fixtures in `c/tests/fixture/unifi-private/`
(`*-rig*.json`). Because nothing is adopted, the rows of a real access point or
switch are not seen here: their parsing is tested only against fixtures made by
hand. The field names those fixtures use are 10.6.109's own, read from the
classes in the container's `/usr/lib/unifi/lib/ace.jar`
(`BOOT-INF/lib/internal-dependencies.jar`, `com/ubnt/data/`, and
`api/fields/Device.json` for `port_overrides`).

## Measured

On the ml350, with its load average between 140 and 190 from other sessions
the whole time:

- **Image build**: about 3 minutes, once.
- **From `run.sh up` on empty disks to an answer on 11443**: 342 s. That is
  26 s to boot to systemd `running`, and 257 s for the installer, most of it
  `podman load` into vfs. On an earlier run, at load 143, the installer took
  151 s.
- **From that answer to `deviceState` `notSetup`**: 124 s more.
- **Setup, the key and UniFi Network's Integration API answering**: 144 s more.
- **The whole round trip, from nothing**: 495 s.
- **A second boot of the same disks** gives the same controller. The owner,
  the API key and the certificate are all kept, though the root is new and
  the installer runs again with `--force-install`. From `up` to an answer on
  11443 took 203 s (35 s to boot, 114 s for the installer), and the console
  was set up 1 s later. UniFi Network took about another minute. Until then,
  `/v1/info` answered `200` with the console's HTML page rather than an
  error, so `setup.sh` waits for JSON that names a version.
- **Memory**: the guest uses 2.0 GB, with 3.2 GB of page cache and 5.9 GB
  free. The guest's `user.slice` holds 4.06 GB, of which 1.5 GB is anon,
  with a peak of 4.5 GB. On the host, `hull stats` gives qemu 6.0 GB.
- **Disk**: `/home/uosserver` holds 2.4 GB, which is the vfs store and the
  volumes, and `/var/lib/uosserver` 12 MB. On the host, the images take
  2.44 GB (`home.img`), 81 MB (`uosserver.img`) and 2.58 GB (`vartmp.img`,
  the installer's scratch). The last is gone after `down`.
- **TLS**: a self-signed certificate, `CN=unifi.local`, valid for three years.
  Its SANs are `unifi.local`, `localhost`, `[::1]`, `127.0.0.1` and
  `fe80::1`. **It is made at install.** Each fresh install has its own:
  `8a18f2c1...bdbfda`, `493019ed...7c5f97` and `3d3c0e7c...4b7484` were the
  SHA-256 (DER) of three installs. The certificate is kept across a reboot
  of the same disks. `setup.sh` writes the current one to
  `out/fingerprint`, with the SHA-256 of its public key, which every later
  call pins (`curl --pinnedpubkey`).

## Ports

From the installer's `portmap.json`: UOS 10003/udp (discovery); Network
3478/udp, 5514/udp, 5671, 6789, 8080 (inform), 8444, 8880 to 8882 and 28082;
Identity Hub 9543; unifi-core 11084 on the loopback only. The web port, 11443,
is not in `portmap.json`; it comes from `server.conf` or `--web-port`. Only
11443 is forwarded to the host. A device being adopted would need 8080 and
10003/udp, and a segment rather than passt.
