# multitap-net

Multitap's network core: what piccolo, piccoletto and piccolino use to find,
pair with and talk to each other. No GUI: no SDL, ImGui or Vulkan.

Where things are, one folder per layer (every folder is an include folder, so
a header is included by its bare name):

- `transport/`: the UDP port, LAN discovery, encrypted links and sessions, the
  beacon, WebRTC and its signaling.
- `crypto/`: Noise, CPace and the random source.
- `access/`: this device's identity, the paired devices, pairing, guest links,
  the host side (`net_access`) and the client side (`net_client`).
- `messages/`: the fields every message is made of, browsing and loading games,
  the speed test.
- `share/`: files between devices.

What each part is:

- **One UDP port** (`net_host`; its WebRTC peers in `net_host_rtc`): ENet
  connections and LAN discovery (`net_discovery`) share it; addresses and
  names in `net_address`; `net_memory` keeps ENet's packets from allocating;
  `net_timing` has the timers of paired links and sessions.
- **Encrypted links**: Noise XX (`net_noise`) on Monocypher, one channel set
  per peer (`net_link`, `net_session`).
- **Pairing and capabilities**: a 9-digit code through CPace (`net_cpace`,
  `net_pairing`), made and shown by the device asked to pair (it grants the
  permissions). Its steps as both apps show them, with no GUI, are in
  `net_pair_flow` (PAIR A DEVICE and the side that shows the code), and the
  devices found on the LAN to pick from in `net_discovery_list`. The device's
  identity and one record per paired device with both directions are in
  `net_trust`. Capabilities are independent bits (GAMEPAD,
  STREAM, SETTINGS, SHARE: what a device may use is its grant ∩ what the host
  offers ∩ what it uses), on the host (`net_access`, with
  `net_access_devices`, `net_access_pairing`, `net_access_guest`) and the
  client's side (`net_client`, with `net_client_meeting`, `net_client_guest`);
  guest links (`net_guest`) and the host link (`net_pair_link`); paired
  links (`net_paired_links`): a quiet connection kept to every paired device
  on the LAN, so FORGET, a change of permissions and presence (online /
  offline within a second) reach the other side with no feature in use.
- **Across the internet**: the
  [beacon](https://github.com/multitap-org/multitap-beacon) introduces peers
  and helps punch through NATs (`net_beacon`; its name looked up without
  waiting in `net_beacon_lookup`); it never relays. WebRTC data
  channels (`net_rtc_*`, signaling in `net_signal`) carry the same channels:
  libdatachannel natively, the browser's own WebRTC in Emscripten builds
  (`net_webrtc.js`).
- **Public rooms**: a host's second guest room, listed by the beacon
  (`net_access_public_open`; opened with PUBLISH in `net_signal`), whose guests
  are always asked about. While it is open, connections from outside the local
  network learn nothing about the device and can't pair, except through a shown
  code's own meeting. A visitor reads the list with `net_public_list`,
  measures the latency to each host with `net_ping`, and joins with
  `net_client_join_public`, which checks that it met the listed host.
- **SHARE** (FILE TRANSFER in the apps): listing and copying files between
  devices granted SHARE. The messages are in `net_share`; the shared folders and
  the rules that keep every path inside them in `net_share_folders` (CONFIG
  never shows a device's identity or paired devices); one copy running, with its
  thread, in `net_share_engine`; the side that serves in `net_share_host`, the
  one that asks in `net_share_client`; and `net_share_link` is piccolo's
  connection to another device as its client (FILE MANAGER and PAIR A DEVICE), on
  its own thread.
- Messages: `net_wire` (fields, little-endian numbers, UTF-8 cuts),
  `net_content` (browsing and loading games), `net_content_path` (what a safe
  virtual path is, for games and SHARE), `net_speed` (speed test).

## Building

As a library (how piccolo and piccoletto use it): the program adds
[hosts-common](https://github.com/multitap-org/hosts-common) first, sets
`MULTITAP_DEPS_DIR` to its `deps/` folder (enet, monocypher, beacon;
optionally libdatachannel, and mbedtls for Android), then
`add_subdirectory()`s this folder and links `multitap_net`.

On its own (tests, CI):

```sh
git submodule update --init --recursive --checkout
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMULTITAP_WARNINGS_AS_ERRORS=ON
cmake --build build && ctest --test-dir build
```

The submodules in `deps/` are marked `update = none`, so a program that has
this repo as a submodule doesn't fetch second copies of them.

Code style: [multitap's STYLE.md](https://github.com/multitap-org/multitap).

MIT License (see LICENSE). History: these files lived in
[frontends-common](https://github.com/multitap-org/frontends-common) until
2026-11-25; their history came with them.
