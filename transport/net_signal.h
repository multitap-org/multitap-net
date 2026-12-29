#pragma once

// WebRTC signaling through the beacon's WebSocket (deps/beacon, PROTOCOL.md
// "Signaling"): how two paired devices exchange the WebRTC offer, answer and
// ICE candidates (net_rtc.h's blobs) when one of them is a browser. The
// beacon only passes them along; the data channels then connect directly
// (ICE, with the beacon as STUN server), and Noise XX runs on them as over
// ENet. No relay: if ICE fails the client says it couldn't connect.
//
// Rooms are the same meeting ids as UDP (net_beacon_host_meeting_id /
// net_beacon_client_meeting_id): one per pairing and direction. The host joins one room per paired device (role host) and re-joins
// every 20 s (the server's keepalive); the client joins its host's room (role
// client) and offers once the host is there. Blobs are encrypted end to end
// (the beacon sees no SDP, so no IPs): XChaCha20-Poly1305 with a random nonce,
// the direction in the associated data, a key both sides derive from their
// pairing (net_beacon_signal_key).
//
// Guest links (net_guest.h): one more room, the link's (role guest host on
// the host, guest on the client). Several guests meet the host there, each
// with an index the beacon gives; the host keeps one WebRTC peer per index.
// Its blobs are sealed with the link's signal key (from the token).
//
// Public rooms (the beacon's PROTOCOL.md): a second guest room beside the
// link's, which the beacon lists. The host opens and refreshes it with PUBLISH
// (its owner key and the room info) instead of a JOIN; from then on it is a
// guest room like the other. One host has at most one of each.
//
// Polled from the owner's loop with the NetSession whose WebRTC peers it
// starts (NetAccess for the host, NetClient for the client). Nothing
// allocates while polling (the rooms only when the paired devices change).

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "beacon_wire.h"
#include "net_ping.h"
#include "net_rtc.h"
#include "net_session.h"

constexpr double NET_SIGNAL_JOIN_SECONDS = 20.0;     // the host's keepalive (the server drops idle sockets at 60 s)
constexpr double NET_SIGNAL_RETRY_SECONDS = 5.0;     // a closed socket: open a new one this long after
constexpr double NET_SIGNAL_CLIENT_SECONDS = 8.0;    // the client: no JOINED by then = the beacon doesn't answer
constexpr uint32_t NET_SIGNAL_MAX_ROOMS = 64;        // the server's limit per socket
constexpr size_t NET_SIGNAL_KEY_SIZE = 32;
constexpr size_t NET_SIGNAL_OVERHEAD = 24 + 16;      // nonce + MAC on every blob
// The host remembers the nonces of the last offers it took: whoever carries the
// blobs (the beacon, or anyone who sees its WebSocket) could replay a sealed
// offer forever, each one taking a peer place until NET_RTC_CONNECT_SECONDS. A
// replayed offer (same nonce) is dropped, and a new offer replaces the room's
// peer that hasn't come up yet instead of taking one more (one waiting WebRTC
// peer per room, or per guest).
constexpr uint32_t NET_SIGNAL_SEEN_OFFERS = 256;
// PUBLISHes at least this far apart: the server takes 30 a minute per socket
// (24 this way, whatever changes in the room).
constexpr double NET_SIGNAL_PUBLISH_GAP_SECONDS = 2.5;
// A server from before public rooms closes the socket at a PUBLISH, and every
// other room goes with it. After this many sockets that closed with a PUBLISH
// unanswered, the next one waits this long.
constexpr uint32_t NET_SIGNAL_PUBLISH_TRIES = 2;
constexpr double NET_SIGNAL_PUBLISH_WAIT_SECONDS = 120.0;

// The default signaling URL for a beacon name ("beacon.get-piccolo.app" ->
// "wss://beacon.get-piccolo.app/signal"); a text with "://" is taken as it is.
std::string net_signal_url(const char* beacon);
// The default STUN URL for a beacon name ("stun:beacon.get-piccolo.app:55430").
std::string net_signal_stun(const char* beacon);

struct NetSignalRoom
{
    BeaconId room;
    uint8_t  key[NET_SIGNAL_KEY_SIZE] = {};
    uint32_t peer = NET_NO_PEER;   // the WebRTC peer this room's signals belong to
    bool     joined = false;       // the beacon answered our JOIN (JOINED) on the socket open now
    bool     guest = false;        // a guest link's room (the private link's or the public room's)
    bool     listed = false;       // that guest room is the public one: PUBLISH opens it, not JOIN
    // Host, guest room: the WebRTC peer of each guest index.
    uint32_t guest_peers[BEACON_SIGNALING_MAX_GUESTS] = {NET_NO_PEER, NET_NO_PEER, NET_NO_PEER, NET_NO_PEER,
                                                         NET_NO_PEER, NET_NO_PEER, NET_NO_PEER, NET_NO_PEER};
};

// The host's public room on the beacon's list.
enum class NetSignalPublicStatus
{
    off,           // no public room, or no signaling to publish it with
    waiting,       // no answer from the beacon yet (or the socket is being opened again)
    listed,        // on the list, as `name`
    refused,       // the beacon doesn't list it: `refusal` (asked again every NET_SIGNAL_JOIN_SECONDS)
    unsupported,   // the beacon seems to be from before public rooms (tried again now and then)
};

// What PUBLISH says and what the beacon answered.
struct NetSignalPublic
{
    uint8_t  owner_key[BEACON_OWNER_KEY_SIZE] = {};
    uint8_t  info[BEACON_ROOM_INFO_SIZE] = {};
    bool     wanted = false;         // a PUBLISH is due (sent once the gap allows)
    double   next = 0.0;             // no PUBLISH before this
    bool     unanswered = false;     // the last PUBLISH on this socket got no answer yet
    uint32_t dropped = 0;            // sockets in a row that closed like that
    char     name[BEACON_ROOM_MAX_NAME + 1] = {};   // the last one it gave the room ("Lively Lynx")
    bool     refused = false;        // its last answer was REFUSED (a room listed before stays listed)
    BeaconRefusal refusal = BeaconRefusal::PUBLIC_FULL;
};

enum class NetSignalRole
{
    host,
    client,
};

enum class NetSignalStatus
{
    off,
    connecting,    // the socket isn't open yet (or is being opened again)
    ready,         // open (its rooms may still be joining: net_signal_rooms_joined)
    unreachable,   // the socket failed or the beacon didn't answer
};

enum class NetSignalFailure
{
    none,
    unreachable,    // client: no answer from the beacon
    host_offline,   // client: the host isn't in its room
    refused,        // client: the beacon refused the room (a guest room full, or too many tries)
};

struct NetSignal
{
    NetSignalRole role = NetSignalRole::host;
    std::string   url;                 // "" = off
    NetRtcSocket* socket = nullptr;
    bool          open = false;
    bool          joined = false;      // the client's JOINED came
    bool          patient = false;     // a pairing client: waits for the host, joins again as the host does
    double        started = -1.0;      // when this socket was opened
    double        next_join = 0.0;
    double        retry_at = 0.0;
    bool          failed_once = false; // the last socket closed without ever opening
    std::vector<NetSignalRoom> rooms;
    NetSignalPublic listing;           // the host's public room (the room marked `listed`)
    NetPingHost   pings;               // the pings it answers there (net_signal_host_answer_pings)
    NetSignalFailure failure = NetSignalFailure::none;
    uint8_t       out[BEACON_SIGNALING_MAX_SIZE] = {};
    uint8_t       plain[BEACON_SIGNALING_MAX_BLOB] = {};
    uint8_t       seen_offers[NET_SIGNAL_SEEN_OFFERS][24] = {};   // nonces of the offers taken (a ring)
    uint32_t      seen_count = 0;
    uint32_t      seen_next = 0;
};

// The host: `url` "" stops. The rooms: one per paired device, from our key
// and theirs, plus the pairing room of an invite (`pair_slot`: the typed
// code's slot, net_beacon_pair_id; nullptr = none). Call again when the list
// changes or an invite starts / ends; rooms that stay keep their peer.
void net_signal_host_start(NetSignal* signal, const char* url);
void net_signal_host_set_rooms(NetSignal* signal, const NetKeypair* own, const uint8_t (*device_keys)[NET_KEY_SIZE],
                               uint32_t count, const char* pair_slot);

// The host's guest link room (`room` nullptr: none). Kept by
// net_signal_host_set_rooms; a new one replaces the old (its guests' peers go).
void net_signal_host_set_guest_room(NetSignal* signal, const BeaconId* room, const uint8_t* key);
// The host's public room, beside the other (`room` nullptr: none, the beacon
// takes it off the list at once). `owner_key` and `info` (BEACON_ROOM_INFO_SIZE
// bytes, beacon_room_info_encode) go in its PUBLISHes. Kept and replaced as
// the guest link's room is.
void net_signal_host_set_public_room(NetSignal* signal, const BeaconId* room, const uint8_t* key,
                                     const uint8_t* owner_key, const uint8_t* info);
// What the public room shows now: published at the next update when it
// changed (NET_SIGNAL_PUBLISH_GAP_SECONDS apart), nothing when it's the same.
void net_signal_host_set_public_info(NetSignal* signal, const uint8_t* info);
// Answers the pings of the public room's visitors, whenever there is one
// (`stun`: as net_session_enable_rtc's). Without this call they get no answer.
void net_signal_host_answer_pings(NetSignal* signal, const char* stun);
// The client: meets the host whose key is `host_key`. False if the keys
// can't be used or there's no WebRTC in this build.
bool net_signal_client_start(NetSignal* signal, const char* url, const NetKeypair* own, const uint8_t* host_key,
                             double now);
// The client that pairs: waits in its code's pairing room (`slot`) until a
// host that typed the code joins (patient: no time limit, no host_offline).
bool net_signal_client_start_pair(NetSignal* signal, const char* url, const char* slot, double now);

// A guest: meets the host of a guest link in its room (`key`: the link's
// signal key).
bool net_signal_client_start_guest(NetSignal* signal, const char* url, const BeaconId* room, const uint8_t* key,
                                   double now);
void net_signal_stop(NetSignal* signal);

// Every poll: the socket, the beacon's messages (starting WebRTC peers in
// `session`), the host's keepalive JOINs, the client's deadline.
void net_signal_update(NetSignal* signal, NetSession* session, double now);
// One message from the beacon's socket (net_signal_update reads them; tests
// feed it).
void net_signal_receive(NetSignal* signal, NetSession* session, const uint8_t* data, size_t size);
// A `signal` event from the session (a blob for the other side of `peer`).
void net_signal_outgoing(NetSignal* signal, uint32_t peer, const uint8_t* blob, size_t size);
// `peer` came through the pairing room of the code whose slot is `slot`.
bool net_signal_host_pairing_peer(const NetSignal* signal, const char* slot, uint32_t peer);
// The session closed `peer`: its room no longer points to it.
void net_signal_peer_gone(NetSignal* signal, uint32_t peer);

NetSignalStatus net_signal_status(const NetSignal* signal, double now);
// Open, and the beacon has answered the JOIN of every room (a room added
// a moment ago may not be there yet: a client arriving before it would be
// told its host is offline). Not the public room: it may be refused, and the
// others work all the same (net_signal_public_status).
bool net_signal_rooms_joined(const NetSignal* signal);
// Host: the beacon has answered the JOIN of the guest link's room on the
// socket open now (a card can be uploaded for it from then on).
bool net_signal_guest_room_joined(const NetSignal* signal);
NetSignalPublicStatus net_signal_public_status(const NetSignal* signal);
// The client's WebRTC peer, once it offered (NET_NO_PEER before).
uint32_t net_signal_client_peer(const NetSignal* signal);
