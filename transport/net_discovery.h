#pragma once

// LAN discovery packets, as pure functions (no sockets): net_host.h sends and
// receives them on its UDP port, next to ENet's own traffic, and on the shared
// NET_DISCOVERY_PORT (net_host_listen_discovery).
//
// How discovery works: a client (piccoletto, another piccolo) broadcasts a
// REQUEST to NET_DISCOVERY_PORT; every host that hears it answers the sender
// with a REPLY by unicast, from its game port. The client asks and the host answers (not the host
// announcing itself) because receiving broadcasts is what platforms make
// hard (Android needs a MulticastLock and filters them with the screen off);
// sending one and getting a unicast answer is not.
//
// Layout (little-endian, fixed offsets), version 2 (2026-11-25):
//   REQUEST  "MTAP" | type 1 | version | 0 0 | nonce (u32)            12 bytes
//   REPLY    "MTAP" | type 2 | version | 0 0 | nonce (u32)
//            | port (u16) | kind (u8) | offers (u32) | flags (u8)
//            | name length (u8) | name (UTF-8, no NUL)                21 + name
// Version 3 (2026-11-26) adds the first 8 bytes of the device's public key
// after the flags, so a list can tell "already paired" by key, not by name
// (every install may be called PICCOLO):
//   REPLY v3 ... | flags (u8) | key_id (8 bytes) | name length (u8) | name   29 + name
// flags bit 1: key_id is filled.
// Requests and replies are both version 3: a host only answers requests of its
// own version, so builds from before it don't see newer ones on the LAN
// (nothing was released with them; Andrés, 2026-11-26).
// The nonce lets a client match replies to its own request and ignore stale
// ones. `port` is where the host's ENet listens (its game port, which the
// reply also comes from; the request may have gone to NET_DISCOVERY_PORT).
// `kind` and `offers` say what the device is and what it serves (net_trust.h:
// NetAppKind, NetCaps), so a device lists only those it can use (Andrés,
// 2026-11-25: offers go in discovery, never through the beacon). flags bit 0:
// it says it's a signed build (only a hint for the list: the build proof is
// checked once connected). A version 1 reply (port and name only) still reads,
// with no kind or offers.
// Requests go to NET_DISCOVERY_PORT, where every listener answers whatever its
// game port, and to NET_PICCOLINO_PORT (piccolino, until it opens the other).
//
// Why ENet never mistakes these for its own packets (they share the socket,
// and our check runs first, see net_host.cpp): ENet reads the first two bytes
// as its header, big-endian. "MT" = 0x4D54 has the COMPRESSED flag set and
// peer id 0xD54 (3412): a host without a compressor, or with fewer than 3413
// peers, drops it. Ours have no compressor and a handful of peers.

#include <cstddef>
#include <cstdint>

#include "net_address.h"

constexpr uint8_t NET_DISCOVERY_VERSION = 3;           // the newest reply
constexpr size_t  NET_DISCOVERY_KEY_ID_SIZE = 8;       // the first bytes of the device's public key
constexpr size_t  NET_DISCOVERY_MAX_NAME = 63;   // bytes of UTF-8
constexpr size_t  NET_DISCOVERY_REQUEST_SIZE = 12;
constexpr size_t  NET_DISCOVERY_REPLY_HEADER_SIZE = 21;
constexpr size_t  NET_DISCOVERY_V1_REPLY_HEADER_SIZE = 15;
constexpr size_t  NET_DISCOVERY_V3_REPLY_HEADER_SIZE = NET_DISCOVERY_REPLY_HEADER_SIZE + NET_DISCOVERY_KEY_ID_SIZE;
constexpr size_t  NET_DISCOVERY_MAX_PACKET = NET_DISCOVERY_V3_REPLY_HEADER_SIZE + NET_DISCOVERY_MAX_NAME;

struct NetDiscoveryReply
{
    uint8_t  version = NET_DISCOVERY_VERSION;   // 1: an old device (no kind, no offers); 2: no key_id; written: 2 or 3
    uint32_t nonce = 0;
    uint16_t port = 0;
    uint8_t  kind = 0;          // NetAppKind
    uint32_t offers = 0;        // NetCaps
    bool     signed_build = false;
    uint8_t  key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // version 3: the first bytes of its public key
    bool     key_id_known = false;                     // false from a version 1 or 2 device
    char     name[NET_DISCOVERY_MAX_NAME + 1] = {};   // NUL-terminated
};

// Each write returns the packet's size, or 0 if `capacity` is too small. A
// reply is written in its `version`: 3 (the default) or 2 (no key_id).
size_t net_discovery_write_request(uint8_t* out, size_t capacity, uint32_t nonce);

// The name is cut by whoever fills it (net_host cuts at a UTF-8 boundary).
size_t net_discovery_write_reply(uint8_t* out, size_t capacity, const NetDiscoveryReply* reply);

// False (silently: anyone can send anything to an open port) when the data
// isn't exactly that packet (a request of this version; a reply of version 1,
// 2 or 3). The name comes back cleaned (net_name_clean).
bool net_discovery_read_request(const uint8_t* data, size_t size, uint32_t* nonce);
bool net_discovery_read_reply(const uint8_t* data, size_t size, NetDiscoveryReply* reply);

// --- netplay rooms on the LAN (2026-12-29) -----------------------------------
// A second pair of packets, apart from the devices' REQUEST / REPLY above so
// piccoletto and older builds never see them (their readers want type 1 or
// 2: these are dropped, by them and by ENet, for the reason above). A guest
// broadcasts ROOMS to NET_DISCOVERY_PORT; only a host with an open netplay
// room it lists on the LAN (net_access_guest_set_lan_room) answers ROOM, by
// unicast from its game port, as for a REPLY:
//   ROOMS  "MTAP" | type 3 | version 2 | 0 0 | nonce (u32) | 72 zero bytes       84 bytes
//   ROOM   "MTAP" | type 4 | version 2 | 0 0 | nonce (u32)
//          | port (u16) | key_id (8 bytes) | mode (u8) | seats free (u8) | seats (u8)
//          | game's CRC-32 (u32) | game's size (u64)
//          | host name length (u8) | host name (UTF-8)
//          | core length (u8) | core's library_name (printable ASCII)
//          | version length (u8) | core's library_version (printable ASCII)
//          | build length (u8) | core's build id (hex digits, may be empty)
//          | game length (u8) | game's title (UTF-8)                            42 + texts
// The request is padded to 84 bytes so a reply (361 at most) is never more
// than 4.5 times what asked for it (the amplification a spoofed source gets;
// the rate limits below hold for both pairs together). `mode`: the room's
// (NetGuestNetplayMode, net_guest.h: 1 = LINK, 2 = ROLLBACK, 3 = LINK CABLE). `key_id`: as in
// REPLY v3, so the guest checks the host it connects to is the one that
// answered. The texts are what the guest's list shows: the host's name as its
// guests see it, the game's title (net_guest_title_clean), and the core, which
// the guest looks for among its own. The core's build and the game's CRC-32
// and size (version 2, 2026-12-29) let it get the same core and pick the same
// game before it connects. A version of its own: any other one is refused by
// this reader, as REQUEST / REPLY are (version 1 was never released).
constexpr uint8_t NET_DISCOVERY_ROOMS_VERSION = 2;
constexpr size_t  NET_DISCOVERY_ROOMS_REQUEST_SIZE = 84;
constexpr size_t  NET_DISCOVERY_ROOM_HEADER_SIZE = 37;   // up to the first text's length byte
constexpr size_t  NET_DISCOVERY_ROOM_TEXTS = 5;          // each with a length byte
constexpr size_t  NET_DISCOVERY_ROOM_MAX_HOST = NET_DISCOVERY_MAX_NAME;
constexpr size_t  NET_DISCOVERY_ROOM_MAX_CORE = 64;      // NET_GUEST_MAX_CORE_NAME, _VERSION and _BUILD
constexpr size_t  NET_DISCOVERY_ROOM_MAX_GAME = 64;      // NET_GUEST_MAX_TITLE
constexpr size_t  NET_DISCOVERY_ROOM_MAX_PACKET = NET_DISCOVERY_ROOM_HEADER_SIZE + NET_DISCOVERY_ROOM_TEXTS +
                                                  NET_DISCOVERY_ROOM_MAX_HOST + 3 * NET_DISCOVERY_ROOM_MAX_CORE +
                                                  NET_DISCOVERY_ROOM_MAX_GAME;
static_assert(NET_DISCOVERY_ROOM_MAX_PACKET * 2 <= NET_DISCOVERY_ROOMS_REQUEST_SIZE * 9,
              "a ROOM is at most 4.5 times the ROOMS that asked for it");

struct NetDiscoveryRoom
{
    uint32_t nonce = 0;
    uint16_t port = 0;                                  // where the host's ENet listens
    uint8_t  key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};    // the first bytes of the host's public key
    uint8_t  mode = 0;                                  // NetGuestNetplayMode (1..)
    uint8_t  seats_free = 0;
    uint8_t  seats = 0;                                 // 1.., at least seats_free
    char     host_name[NET_DISCOVERY_ROOM_MAX_HOST + 1] = {};
    char     core_name[NET_DISCOVERY_ROOM_MAX_CORE + 1] = {};
    char     core_version[NET_DISCOVERY_ROOM_MAX_CORE + 1] = {};
    char     core_build[NET_DISCOVERY_ROOM_MAX_CORE + 1] = {};   // hex digits, "" = unknown (NetGuestCore)
    char     game[NET_DISCOVERY_ROOM_MAX_GAME + 1] = {};
    uint32_t game_crc = 0;                              // its content's, as NetGuestGame
    uint64_t game_size = 0;                             // 0 = no content
    // Not on the wire: the client's NetHost fills it as the reply comes in,
    // the time since its last ROOMS request (the list's PING), in ms.
    uint32_t round_trip_ms = 0;
};

// The same rules as above: the writers return the size (0 if it doesn't fit,
// or a text is longer than its limit); the readers are false unless the data
// is exactly that packet of this version. A ROOM's host name and game come
// back cleaned (control characters replaced, as net_name_clean); a core text
// outside printable ASCII, a build that isn't hex digits, a mode 0, no seats
// or more free seats than seats refuse the packet.
size_t net_discovery_write_rooms_request(uint8_t* out, size_t capacity, uint32_t nonce);
bool   net_discovery_read_rooms_request(const uint8_t* data, size_t size, uint32_t* nonce);
size_t net_discovery_write_room(uint8_t* out, size_t capacity, const NetDiscoveryRoom* room);
bool   net_discovery_read_room(const uint8_t* data, size_t size, NetDiscoveryRoom* room);

// --- how many replies a host sends -------------------------------------------
// A reply is up to 92 bytes for a 12-byte request, sent to the request's
// source address, which nothing checks (a LAN host spoofing that address gets a
// small amplification). So a host answers at most
// NET_DISCOVERY_REPLIES_PER_ADDRESS requests per second from one IP address
// (any port: one device's apps) and NET_DISCOVERY_REPLIES_PER_SECOND from
// everyone; past either the request is dropped (the client asks again on its
// next scan). A device scans every 3 s (NET_DISCOVERY_LIST_ASK_SECONDS) with
// one request per port, so a LAN of a few devices, each running a couple of
// apps, sends one or two a second: far below both.
constexpr uint32_t NET_DISCOVERY_REPLIES_PER_ADDRESS = 8;    // per second, from one IP address
constexpr uint32_t NET_DISCOVERY_REPLIES_PER_SECOND = 64;    // per second, from everyone
constexpr uint32_t NET_DISCOVERY_RATE_ADDRESSES = 32;        // addresses counted in one second

struct NetDiscoveryRateAddress
{
    uint8_t  ip[16] = {};
    uint16_t scope = 0;
    uint32_t count = 0;
};

// The counts for the current second (from `since`, net_seconds()). With
// NET_DISCOVERY_RATE_ADDRESSES taken, a new address counts only against the
// total.
struct NetDiscoveryRate
{
    double                  since = -1.0;   // -1: no request yet
    uint32_t                total = 0;
    uint32_t                address_count = 0;
    NetDiscoveryRateAddress addresses[NET_DISCOVERY_RATE_ADDRESSES];
    uint32_t                dropped = 0;    // requests not answered, ever (tests, the log)
};

// May a request from `from` at `now` (net_seconds()) be answered? True counts it.
bool net_discovery_rate_allow(NetDiscoveryRate* rate, NetAddress from, double now);
