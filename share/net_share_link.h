#pragma once

// A frontend's connection to another piccolo, as its client, for
// piccolo-share (net_share_client.h), pairing and the paired hosts' grants and
// presence: on its own thread like net_service (NetClient polled about every
// millisecond while a copy runs, so copies aren't paced by the frontend's
// frames; NET_SHARE_LINK_IDLE_MS otherwise), with LAN
// discovery to find piccolos and pairing for a new one (the other side shows
// a code, our user types it: net_pairing.h). piccolo is a host for phones and
// other piccolos and at the same time, through this, a client of one other
// piccolo: two sockets (its listener and this one's ephemeral port).
//
// Every function locks the link's mutex itself; the thread takes it only for
// its short polls. Nothing here touches SDL or the frontend.

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net_client.h"
#include "net_discovery_list.h"
#include "net_share_client.h"
#include "net_share_folders.h"

// The LAN list is net_discovery_list.h's (review n10); these names stay for
// the apps until they move over.
constexpr uint32_t NET_SHARE_LINK_FOUND_MAX = NET_DISCOVERY_LIST_MAX;
constexpr double   NET_SHARE_LINK_DISCOVERY_SECONDS = NET_DISCOVERY_LIST_ASK_SECONDS;   // how often the LAN is asked
constexpr double   NET_SHARE_LINK_FOUND_SECONDS = NET_DISCOVERY_LIST_GONE_SECONDS;      // a piccolo not heard from for this long is gone
constexpr double   NET_SHARE_LINK_PRESENCE_SECONDS = 20.0;   // how often the paired hosts are asked if they are online
constexpr uint32_t NET_SHARE_LINK_EVENTS_MAX = 16;   // net_share_link_take_events' queue (a pairing try makes a handful)

// How long the link's thread waits between polls (review 2026-11-29,
// transport A19: it polled every millisecond, 1000 lock rounds a second, even
// with nothing to do). It waits on the connection's socket, so whatever
// arrives wakes it at once; these are the longest waits. Measured over
// loopback (2026-12-01, a 256 MiB FILE TRANSFER each way, Orange Pi 5 Plus,
// release build): a fixed 2 / 5 / 10 ms sleep cut a copy to about 78 / 50 /
// 30 % of 1 ms's, so a copy keeps 1 ms; waiting on the socket made copies
// faster (get 22 -> 31 MB/s, put 24 -> 37 MB/s: the host's progress and
// acks wake the thread at once), and idle costs 0.3 % of a core instead of
// 2.1 %. A click (connect, list, copy) waits at most NET_SHARE_LINK_IDLE_MS
// to be sent. WebRTC connections don't wake it: theirs is the 1 ms of a copy.
constexpr uint32_t NET_SHARE_LINK_BUSY_MS = 1;    // a copy runs or waits in the queue, a request is out
constexpr uint32_t NET_SHARE_LINK_IDLE_MS = 20;   // nothing to do but listen

using NetShareLinkFound = NetFoundDevice;

enum class NetShareLinkState : uint8_t
{
    off,          // not started
    idle,         // not connected
    connecting,   // connecting or pairing
    ready,        // connected: `caps` says what we may use there
};

// What the frontend shows (a copy, taken under the lock).
struct NetShareLinkStatus
{
    NetShareLinkState state = NetShareLinkState::off;
    // Why the last try (or connection) ended: not_paired too when the host
    // unpaired us while connected (it stays after the connection closes).
    NetClientRefusal  refusal = NetClientRefusal::none;
    NetCaps           caps = 0;            // ready: what the host lets us use there
    std::string       host_name;           // ready, or code_needed: the host's name
    NetAppKind     host_kind = NetAppKind::piccolo;
    NetCaps           host_uses = 0;
    bool              host_signed = false;
    bool              code_needed = false; // pairing: show TYPE THE CODE SHOWN ON <host_name> and take the code
    bool              code_retry = false;  // code_needed: the last one was wrong
    std::vector<NetShareLinkFound> found;   // devices on the LAN, in the order they first answered
    std::vector<std::string> paired;        // the devices we paired with (net_share_link_connect_paired's index)
    std::vector<NetTrustedDevice> paired_devices;   // the same, whole records (both directions)
    bool              trust_readable = true;  // the paired-devices file read (false: `paired` may be missing some; it is not saved over)
    NetClientForget   forget_result = NetClientForget::none;   // the last FORGET's end (net_share_link_forget_host_reachable)
    uint32_t          forget_count = 0;   // FORGETs ended: a new value = a new result
    std::vector<uint8_t>     paired_online; // per `paired`: on the beacon now (1) or not (0); empty = unknown
    bool              newly_paired = false;   // ready: paired on this connection (the DONE screen's ticks follow)
    int32_t           device = -1;            // ready: the host's index in `paired`
    uint8_t           host_key[NET_KEY_SIZE] = {};   // ready: the host's key
};

struct NetShareLink
{
    bool        newly_paired = false;   // the last ready came with newly_paired (cleared on a new connection)
    std::mutex  lock;
    std::thread thread;
    bool        running = false;

    NetClient       client;
    NetHost         discovery;          // its own socket: asks the LAN who's there
    bool            discovery_ready = false;
    NetDiscoveryList lan;               // who answered
    NetShareFolders folders;            // ours (the frontend's settings)
    NetShareClient  share;
    std::vector<uint8_t> out;

    // A close is polite (ENet sends what's queued first): a connect asked
    // meanwhile waits until the old connection is gone.
    bool        closing = false;
    // The host unpaired us on this connection: the `closed` that follows keeps
    // refusal not_paired (cleared when the next connect starts).
    bool        unpaired_by_host = false;
    bool        connect_pending = false;
    NetAddress  connect_address;
    bool        connect_pair = false;   // the pending LAN connect may pair
    std::string connect_code;
    // Across the internet (through the beacon): the pending connect is to
    // paired host `connect_device`, or pairs (`connect_device` -1) with
    // `connect_code`, typed by our user, in the pairing room of the device
    // showing it (GENERATE PAIRING CODE there).
    bool        code_needed = false;    // the client asked for a code (code_needed), our user hasn't typed it
    bool        code_retry = false;
    bool        connect_beacon = false;
    int32_t     connect_device = -1;
    std::string connect_beacon_name;    // the beacon used for it ("name" or "name:port"; the client looks it up)
    std::string beacon;                 // the frontend's beacon setting (net_share_link_set_beacon)
    // Presence: the paired hosts online across the internet, asked every
    // NET_SHARE_LINK_PRESENCE_SECONDS through `beacon` (its own lookup).
    std::string presence_name;
    NetAddress  presence_servers[NET_BEACON_MAX_SERVERS];
    uint32_t    presence_count = 0;
    double      presence_next = 0.0;

    NetShareLinkState state = NetShareLinkState::off;
    NetClientRefusal  refusal = NetClientRefusal::none;

    // The current connection's code_needed, ready, caps, refused and closed, for
    // net_share_link_take_events (at most NET_SHARE_LINK_EVENTS_MAX: the
    // oldest goes first; cleared by each connect).
    std::vector<NetClientEvent> events;
};

// `info`: this device. `devices_path`: the paired devices (net_trust.h, shared
// with this device's NetAccess).
bool net_share_link_start(NetShareLink* link, const NetKeypair* identity, const NetDeviceInfo* info,
                          const char* devices_path);
void net_share_link_stop(NetShareLink* link);
// Started (and not stopped)? Only the frontend's thread starts and stops it,
// so this needs no lock.
bool net_share_link_started(const NetShareLink* link);

// This device's name changed (SETTINGS > NETWORK > NAME; review b1: the link
// kept the name of its first start): the other devices see it from the next
// connection (net_client_set_name). Nothing while the link is stopped: the
// next start takes the name from its `info`.
void net_share_link_set_name(NetShareLink* link, const char* name);

// Our shared folders: where gets land and what puts send.
void net_share_link_set_folders(NetShareLink* link, const NetShareFolderPaths* paths);

// To a device found on the LAN (or any address). `pair`: if it doesn't know
// us, ask to pair (it pops up a code; status code_needed, then
// net_share_link_enter_code). Closes a connection first.
bool net_share_link_connect(NetShareLink* link, NetAddress address, bool pair);
// The code our user typed (status code_needed). False if none is wanted.
bool net_share_link_enter_code(NetShareLink* link, const char* code);
// Across the internet, through the beacon (UDP hole punching, then WebRTC
// through its signaling; net_client_connect_beacon): `server` is the
// frontend's beacon setting ("" = none: the calls below fail).
void net_share_link_set_beacon(NetShareLink* link, const char* server);
// To a piccolo we paired with (the index into the status' `paired`), through
// the beacon it was last reached through (its record's `beacon`), else the
// frontend's setting. (Presence asks only the setting's beacon.)
bool net_share_link_connect_paired(NetShareLink* link, uint32_t device);
// Pairs across the internet with `code`, typed by our user (the other device
// shows it: GENERATE PAIRING CODE, waiting in the code's pairing room on the
// beacon). False if the code isn't 9 digits.
bool net_share_link_pair_beacon(NetShareLink* link, const char* code);
void net_share_link_disconnect(NetShareLink* link);
// The connection's events that pairing follows, since the last call (moved
// into `events`, in order): code_needed, ready, caps, refused and closed, with the
// host, its key and the refusal as the client gave them (`data` is never
// set). So a frontend learns how a try ended from the event, not by polling
// `state` (a refusal within one frame was missed that way: review u33). Only
// the connection asked for by the last connect (net_share_link_connect,
// _connect_paired, _pair_beacon): each connect clears what's left, and the
// end of a connection we closed ourselves (a new connect, disconnect) is not
// in it. A connect the thread can't start gives `refused` (connection).
void net_share_link_take_events(NetShareLink* link, std::vector<NetClientEvent>* events);
// What the device at `device` (the status' `paired` index) may use here: the
// DONE screen's ticks right after pairing, or later (net_client_set_grants:
// saved, and told if we're connected to it).
bool net_share_link_set_grants(NetShareLink* link, uint32_t device, NetCaps grants);
// Forgets the host at `device` (the status' `paired` index): net_client_unpair
// (told if we're connected to it now, else only here). Saved at once.
bool net_share_link_forget_host(NetShareLink* link, uint32_t device);
// The same, telling the host whenever it can (review n15): connected, told
// now; answering on the LAN (the discovery list, by key), the link connects
// there to tell it (net_client_unpair_when_reachable); else only here.
bool net_share_link_forget_host_reachable(NetShareLink* link, uint32_t device);

void net_share_link_status(NetShareLink* link, NetShareLinkStatus* status);

// net_share_client.h's calls, under the link's lock.
void     net_share_link_list(NetShareLink* link, const char* path);
bool     net_share_link_listing(NetShareLink* link, std::string* path, NetShareStatus* status,
                                std::vector<NetShareEntry>* entries);
uint32_t net_share_link_copy(NetShareLink* link, bool to_remote, const char* local, const char* remote, uint64_t size,
                             uint64_t mtime, uint8_t flags);
void     net_share_link_cancel(NetShareLink* link);
void     net_share_link_progress(NetShareLink* link, NetShareProgress* progress, NetShareClientCopy* copy,
                                 uint32_t* queued);
// The copies that ended since the last call (moved into `done`).
void     net_share_link_take_done(NetShareLink* link, std::vector<NetShareClientDone>* done);
// The file manager's rename / delete / new folder on the host (`to`: rename's
// new path, else null); 0 when not connected. Their answers since the last
// call are moved into `done`.
uint32_t net_share_link_op(NetShareLink* link, NetShareOpKind kind, const char* path, const char* to);
// Our own files the copy running reads or writes (host paths: the file a put
// sends, a get's part file and target): this piccolo's file manager doesn't
// rename or delete them meanwhile.
void     net_share_link_busy_paths(NetShareLink* link, std::vector<std::string>* paths);
void     net_share_link_take_ops_done(NetShareLink* link, std::vector<NetShareClientOpDone>* done);
