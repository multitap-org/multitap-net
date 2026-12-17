#pragma once

// Paired links (Andrés, 2026-12-17: "tenemos que tener siempre una conexión
// básica entre devices aunque no esté usando features"): two paired devices
// that are both online keep a quiet connection between them, whether or not
// a feature is in use, so what one side does reaches the other at once:
// FORGET (the host's `unpair`), a change of permissions (a new welcome: what
// we may use there) and presence (online / offline within a second).
//
// The device that uses (piccoletto) opens them, to the devices it was paired
// with that serve (piccolo): one NetClient each (net_client.h, the same
// welcome as any connection: a paired device's key is checked, the host's
// word is saved in the shared paired list), on a thread of its own polled
// every NET_PAIRED_LINKS_POLL_MS. Each says link_hello instead of hello
// (net_client_set_link; Andrés, 2026-12-17: a light keepalive that shows
// "connected" and nothing more): the host counts it apart from its 8 real
// sessions, shows it nowhere and sends it nothing but welcomes and unpair
// (net_access.h). So a link stays up while a feature connection (GAMEPAD,
// REMOTE PLAY) to the same host runs beside it, and a host that dies mid-game
// is seen within a second. Which devices, and at which LAN address, is the
// app's word (net_paired_links_sync, each frame). Every timer is in
// net_timing.h (NET_LINK_*; Andrés, 2026-12-17). A link that went silent, or
// a try nobody answered, is tried again NET_LINK_RETRY_SECONDS later at the
// address the app gives. One the host refused or closed on purpose (full, an
// older piccolo that doesn't know link_hello, ...) waits longer at each
// refusal in a row: NET_LINK_BACKOFF_SECONDS, doubled up to
// NET_LINK_BACKOFF_MAX_SECONDS, until it's up again or the app gives another
// address (review 2026-12-17: fast tries would use up the address's
// handshakes there, NET_SESSION_ATTEMPTS_PER_ADDRESS, and the app's real
// connection would be refused).
//
// Quick to notice a host gone (net_client_set_timeout): a ping after
// NET_LINK_PING_MS of silence, down once one isn't answered for
// NET_LINK_TIMEOUT_MS (a connect to nobody fails in that time too). A link
// that went down that way (it timed out) is RECONNECTING
// (net_paired_links_reconnecting) for NET_LINK_RECONNECTING_SECONDS, tried
// again all the while; not back by then, the host is gone (OFFLINE). One
// that the host closed or refused is never RECONNECTING: the host is there
// and said so. The traffic: a ping and its answer every 150 ms per host; a
// try to an absent host is a few ENet packets every 1.25 s.
//
// Through the beacon (a want with no LAN address and a beacon's name: the
// browser, which has only WebRTC through the beacon's signaling), the same
// light link: net_client_connect_beacon_named, NetHost's own pings over the
// data channel every NET_LINK_REMOTE_PING_MS, down after
// NET_LINK_REMOTE_TIMEOUT_MS of silence (net_host.h), on both ends, and the
// same RECONNECTING. A try that finds nobody is tried again
// NET_LINK_REMOTE_RETRY_SECONDS later for the first
// NET_LINK_REMOTE_QUICK_TRIES in a row, then at a wait that doubles up to
// NET_LINK_REMOTE_RETRY_MAX_SECONDS (the beacon is asked each time); at most
// NET_PAIRED_LINKS_REMOTE_MAX of them (a browser has a few WebRTC instances:
// net_rtc_emscripten.cpp). A link's client holds its WebRTC instance until
// the client goes: a slot let go has its client destroyed once its close is
// done (NET_LINK_DROP_SECONDS at the earliest, NET_LINK_DROP_LATE_SECONDS
// more at the latest), a new device takes a slot whose client is still there
// first, and no link starts a try through the beacon while
// NET_PAIRED_LINKS_REMOTE_MAX clients hold one, so the links never hold more
// instances than that and the app's own clients always find one.
//
// Presence across the internet for the rest (a phone away from home): the
// beacon asked every NET_LINK_PRESENCE_SECONDS which paired devices
// are registered there now (net_client_ask_presence; its name looked up on a
// thread of its own: DNS blocks, and the links' thread must keep polling).
//
// Every function takes the links' lock itself; the thread takes it for its
// polls. Nothing here touches SDL or the app.

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net_client.h"

constexpr uint32_t NET_PAIRED_LINKS_MAX = 8;              // devices held at once (more are left out)
constexpr uint32_t NET_PAIRED_LINKS_REMOTE_MAX = 4;       // links through the beacon at once (more are left out)
constexpr double   NET_PAIRED_LINKS_LOOKUP_RETRY_SECONDS = 10.0;   // a beacon name that didn't resolve
constexpr uint32_t NET_PAIRED_LINKS_POLL_MS = 20;
constexpr uint32_t NET_PAIRED_LINKS_EVENTS_MAX = 64;      // net_paired_links_take_events' queue (the oldest go)

enum class NetPairedLinkEventType : uint8_t
{
    up,         // connected and welcomed: `caps` (what it lets us use), `host`
    down,       // an up link closed (the host left, stopped answering, or closed it)
    caps,       // it changed what we may use there (`caps`; saved in the paired list as `granted`)
    unpaired,   // it forgot us: gone from our paired list too (saved); its link closes
};

struct NetPairedLinkEvent
{
    NetPairedLinkEventType type = NetPairedLinkEventType::up;
    uint8_t                key[NET_KEY_SIZE] = {};   // the device's
    NetCaps                caps = 0;
    NetDeviceInfo          host;                     // up: what it said about itself
};

// One device the app wants a link to: where it answers on the LAN, or (no
// address: port 0) the beacon to meet it through.
struct NetPairedLinkWant
{
    uint8_t     key[NET_KEY_SIZE] = {};
    NetAddress  address;
    std::string beacon;   // "name" or "name:port"; used only without an address
};

struct NetPairedLink
{
    bool       wanted = false;       // in the app's last set
    uint8_t    key[NET_KEY_SIZE] = {};
    NetAddress address;
    std::string beacon;              // through the beacon when address.port is 0
    bool       up = false;           // welcomed: messages flow
    bool       failed = false;       // its last try or connection ended (nobody there): not up
    double     retry_at = 0.0;
    uint32_t   refusals = 0;         // refused or closed by the host, in a row (the wait grows)
    uint32_t   misses = 0;           // through the beacon: tries nobody answered, in a row (the wait grows)
    double     lost_at = -1.0;       // it went silent then (timed out): RECONNECTING for a while (-1 = not)
    bool       made = false;         // `client` is created (destroyed DROP_SECONDS after the slot is let go)
    double     drop_at = -1.0;       // let go: its client destroyed then (-1 = wanted, or none)
    NetClient  client;
};

struct NetPairedLinks
{
    std::mutex     lock;
    std::thread    thread;
    bool           running = false;
    bool           stopped = false;  // started once only: its clients aren't made again
    NetKeypair     identity;         // ours, for the clients (wiped at stop)
    NetDeviceInfo  info;
    std::string    trust_path;
    NetPairedLink  links[NET_PAIRED_LINKS_MAX];
    std::vector<NetPairedLinkEvent> events;
    // Presence across the internet: a client of its own that only asks.
    NetClient      presence;
    bool           presence_made = false;
    std::string    beacon;           // the name to ask ("" = none)
    NetClientLookup lookup;          // its addresses, looked up on a thread of its own
    std::string    servers_name;     // the name `servers` are for
    NetAddress     servers[NET_BEACON_MAX_SERVERS];
    uint32_t       server_count = 0;
    double         lookup_next = 0.0;
    double         presence_next = 0.0;
};

// `identity`: ours (copied); `info`: this device (what the hellos say);
// `trust_path`: the paired list (net_trust.h), shared with the app's other
// clients and its NetAccess. Once per NetPairedLinks (false after a stop).
bool net_paired_links_start(NetPairedLinks* links, const NetKeypair* identity, const NetDeviceInfo* info,
                            const char* trust_path);
// Closes every link (politely, without waiting) and stops the thread. Safe on
// links that didn't start.
void net_paired_links_stop(NetPairedLinks* links);
// This device's name changed: the next connections say it (net_client_set_name).
void net_paired_links_set_name(NetPairedLinks* links, const char* name);
// The beacon presence asks ("name" or "name:port"; "" = none: nobody is
// registered).
void net_paired_links_set_beacon(NetPairedLinks* links, const char* beacon);

// The devices to hold now, each by its key at the LAN address it answers on
// (the app's paired list; a feature connection to one doesn't change it).
// A device not in it any more is closed (no `down`); one in it whose address
// changed is tried at the new one once its link isn't up. A key not in our
// paired list is never tried.
void net_paired_links_sync(NetPairedLinks* links, const NetPairedLinkWant* wants, uint32_t count);

// The link to `key` is up now.
bool net_paired_links_up(NetPairedLinks* links, const uint8_t* key);
// The link to `key` went silent (it timed out) less than
// NET_LINK_RECONNECTING_SECONDS ago and isn't up again: RECONNECTING.
bool net_paired_links_reconnecting(NetPairedLinks* links, const uint8_t* key);
// The link to `key` isn't up, and its last try (or its connection) ended:
// nobody answered there. False while its first try runs.
bool net_paired_links_failed(NetPairedLinks* links, const uint8_t* key);
// At the beacon's last answer, `key` was registered there (online across the
// internet); false before any answer.
bool net_paired_links_remote(NetPairedLinks* links, const uint8_t* key);

// What happened since the last call, oldest first (moved into `events`).
void net_paired_links_take_events(NetPairedLinks* links, std::vector<NetPairedLinkEvent>* events);
