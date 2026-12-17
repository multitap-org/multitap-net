#pragma once

// Encrypted connections: net_host.h (ENet, one UDP port, discovery) with a
// net_link.h per peer. What frontends use; they never see a byte in the clear
// from the network that the link hasn't authenticated.
//
// A connection is reported (`secured`) only once its Noise handshake is done,
// with the peer's device key. Whether that key is trusted is the frontend's
// call (net_access.h / net_client.h); until it decides, it should send nothing and
// act on nothing. A handshake that fails, or doesn't finish within
// NET_SESSION_HANDSHAKE_SECONDS, closes the connection.
//
// Buffers are made at creation: polling and sending don't allocate (ENet's
// packets come from net_memory's reused blocks: net_memory.h).

#include <cstddef>
#include <cstdint>
#include <vector>

#include "net_host.h"
#include "net_link.h"

constexpr double NET_SESSION_HANDSHAKE_SECONDS = 5.0;
// Connections from one IP address (pending table, per-address-limit; review
// 2026-11-29, access A5's rest): at most this many may sit in the handshake
// at once (each holds a peer place up to NET_SESSION_HANDSHAKE_SECONDS: one
// address could otherwise fill all NET_MAX_PEERS, 5 s at a time, again and
// again), and at most NET_SESSION_ATTEMPTS_PER_ADDRESS new connections per
// NET_SESSION_ATTEMPT_WINDOW_SECONDS (a reconnect loop). Generous on purpose:
// the phones of one household come from one public address across the
// internet. Loopback is exempt (one machine is one user; the tests connect a
// lot), and so is WebRTC (the beacon's signaling already paces it).
constexpr uint32_t NET_SESSION_HANDSHAKES_PER_ADDRESS = 4;
constexpr uint32_t NET_SESSION_ATTEMPTS_PER_ADDRESS = 16;
constexpr double   NET_SESSION_ATTEMPT_WINDOW_SECONDS = 10.0;
constexpr uint32_t NET_SESSION_RECENT_ADDRESSES = 32;   // addresses whose attempts are counted

struct NetSessionPeer
{
    bool    connected = false;     // ENet connected (handshake running or done)
    bool    initiator = false;     // we connected to them
    bool    secured_reported = false;
    double  connected_at = 0.0;    // seconds (steady clock), for the handshake deadline
    NetAddress address;            // where it connected from (the per-address limits)
    NetLink link;
};

// New connections from one address in the current window.
struct NetSessionAttempts
{
    uint8_t  ip[16] = {};
    double   window_start = 0.0;
    uint32_t count = 0;
};

enum class NetSessionEventType
{
    none,
    discovered,   // a discovery reply (`discovered`, from `address`)
    secured,      // handshake done: `peer`, `remote_key`, `handshake_hash`
    message,      // `data`/`size` on `channel` from a secured `peer`
    closed,       // `peer` is gone (`was_secured`: whether `secured` was ever reported)
    beacon,       // a beacon message (`beacon`, from `address`; net_beacon.h)
    signal,       // WebRTC: a blob for the other side of `peer` (`data`/`size`), to send by signaling
};

struct NetSessionEvent
{
    NetSessionEventType type = NetSessionEventType::none;
    uint32_t       peer = NET_NO_PEER;
    NetAddress     address;
    NetChannel     channel = NetChannel::control;
    const uint8_t* data = nullptr;   // message: valid until the next net_session_poll
    size_t         size = 0;
    bool           was_secured = false;
    bool           timed_out = false;   // closed: it went silent (NetEvent's), not closed on purpose
    uint8_t        remote_key[NET_KEY_SIZE] = {};
    uint8_t        handshake_hash[NET_HASH_SIZE] = {};
    NetDiscoveryReply discovered;
    BeaconMessage  beacon;
};

struct NetSession
{
    NetHost        host;
    NetKeypair     identity;           // our device key
    NetSessionPeer peers[NET_MAX_PEERS];
    std::vector<uint8_t> wire;         // sealed packets / handshake replies
    std::vector<uint8_t> payload;      // opened messages
    double         handshake_seconds = NET_SESSION_HANDSHAKE_SECONDS;   // tests shorten it
    NetSessionAttempts recent[NET_SESSION_RECENT_ADDRESSES];
    bool           limit_loopback = false;   // tests set it to check the per-address limits on loopback
};

// `identity` is copied (and wiped on destroy).
bool net_session_create_listener(NetSession* session, uint16_t port, const char* name, const NetKeypair* identity);
bool net_session_create_client(NetSession* session, const NetKeypair* identity);
void net_session_destroy(NetSession* session);

// One event per call; call until false, once per frame. Never blocks.
bool net_session_poll(NetSession* session, NetSessionEvent* event);

// `secured` (or `closed`) follows from net_session_poll.
bool net_session_connect(NetSession* session, NetAddress address, uint32_t* peer);
// Only to a secured peer; at most NET_LINK_MAX_PAYLOAD bytes.
bool net_session_send(NetSession* session, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size);
void net_session_close(NetSession* session, uint32_t peer);
// net_host_peer_set_timeout for one of the session's peers.
bool net_session_set_timeout(NetSession* session, uint32_t peer, uint32_t ping_ms, uint32_t timeout_ms);

// WebRTC (net_host.h): the same session over data channels. The side that
// offers is the Noise initiator, like the side that connects over ENet.
bool net_session_enable_rtc(NetSession* session, const char* stun);
bool net_session_rtc_connect(NetSession* session, uint32_t* peer);
bool net_session_rtc_accept(NetSession* session, uint32_t* peer);
bool net_session_rtc_signal(NetSession* session, uint32_t peer, const uint8_t* data, size_t size);
