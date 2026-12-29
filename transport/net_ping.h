#pragma once

// Pings: the latency from a visitor of the public list to each host, measured
// over a throwaway WebRTC connection (the beacon's PROTOCOL.md, "Ping"). One
// data channel; the visitor sends BEACON_PING_MAX_MESSAGES messages of
// BEACON_PING_MESSAGE_SIZE bytes, one after another, and the host sends each
// back as it came. No Noise, no session, no guest: nothing but the time.
//
// The host answers anybody, so all of it is bounded: BEACON_SIGNALING_MAX_PINGS
// at once, NET_PING_SECONDS each, a few new ones a minute, a few blobs each. Its
// WebRTC peers live in an instance of their own (net_rtc_create_ping), never
// among the session's. net_signal drives it (NetSignal::pings).
//
// The visitor (NetPings) is the app's: one for the list it shows, with a
// signaling socket of its own that closes when nothing is left to measure. The
// time includes how often both sides poll: call net_pings_poll from the network
// thread, not once per frame.

#include <cstddef>
#include <cstdint>
#include <string>

#include "beacon_wire.h"
#include "net_host.h"
#include "net_rtc.h"

constexpr double   NET_PING_SECONDS = 10.0;        // a ping's whole life, as in the beacon
constexpr double   NET_PING_REPLY_SECONDS = 1.0;   // the visitor: a message without its echo by then is lost
constexpr double   NET_PING_LINGER_SECONDS = 1.0;  // the host: from the last echo to the close, so it arrives
constexpr double   NET_PING_IDLE_SECONDS = 30.0;   // the host: no pings for this long, the WebRTC instance goes
constexpr uint32_t NET_PING_MAX_PEERS = 8;         // the host: with those still closing
// New pings a host answers: this many together, then one every this long (the
// beacon's own limit for a room). The others get no answer, should the beacon
// send more.
constexpr uint32_t NET_PING_BURST = 6;
constexpr double   NET_PING_GAP_SECONDS = 2.0;
constexpr uint32_t NET_PING_MAX_BLOBS = 24;        // the host: blobs taken from one ping (its offer and candidates)
// Candidates sent per ping: the socket closes past 20 messages a second (burst
// 60), and the real guests' signaling is on the host's. Our own addresses come
// first and may be many (containers, virtual machines); the ones STUN found,
// which work across the internet, have their own count.
constexpr uint32_t NET_PING_MAX_HOST_CANDIDATES = 6;
constexpr uint32_t NET_PING_MAX_OTHER_CANDIDATES = 4;

// The candidates that went, of each kind.
struct NetPingCandidates
{
    uint32_t host = 0;
    uint32_t other = 0;
};

// --- The host ----------------------------------------------------------------

struct NetPingPlace
{
    uint32_t peer = NET_NO_PEER;   // in NetPingHost::rtc
    double   started = -1.0;       // the clock of net_ping_host_poll, at its first look
    double   close_at = -1.0;      // after the last echo
    uint32_t echoes = 0;
    uint32_t blobs = 0;
    NetPingCandidates sent;
};

struct NetPingHost
{
    bool         on = false;            // net_ping_host_start: not before it
    std::string  stun;                  // "" = none
    NetRtc*      rtc = nullptr;         // from the first ping on
    NetPingPlace places[BEACON_SIGNALING_MAX_PINGS];
    uint32_t     peers = 0;             // WebRTC peers that haven't closed yet
    double       allowed = NET_PING_BURST;   // new pings that may start now
    double       last_poll = -1.0;
    double       last_used = 0.0;
};

// Answers pings from now on (`stun` nullptr or "": addresses of the LAN only).
void net_ping_host_start(NetPingHost* host, const char* stun);
// Ends the pings there are (the public room closed); new ones are answered.
void net_ping_host_clear(NetPingHost* host);
// A visitor's blob, from a PING_SIGNAL with `place`. An offer starts a ping
// there, in place of the one that was.
void net_ping_host_signal(NetPingHost* host, uint32_t place, const uint8_t* blob, size_t size);
// Every poll, until it says false: echoes, closes, and gives the next blob to
// send in a PING_SIGNAL to `place` (valid until the next call).
bool net_ping_host_poll(NetPingHost* host, double now, uint32_t* place, const uint8_t** blob, size_t* size);

// --- The visitor -------------------------------------------------------------

constexpr uint32_t NET_PINGS_MAX = 64;             // rooms (net_public_list.h's NET_PUBLIC_LIST_MAX)
constexpr uint32_t NET_PINGS_AT_ONCE = 4;
// After the first NET_PINGS_AT_ONCE, one every this long: the beacon takes 60 a
// minute from a socket, and 20 messages a second.
constexpr double   NET_PINGS_GAP_SECONDS = 1.05;
constexpr uint32_t NET_PINGS_TRIES = 3;            // a room whose ping places are taken: asked again
constexpr double   NET_PINGS_TRY_SECONDS = 5.0;    // ... this long after
constexpr double   NET_PINGS_SOCKET_SECONDS = 8.0; // the beacon didn't answer
constexpr uint32_t NET_PINGS_SOCKET_TRIES = 2;     // sockets that failed in a row: no room gets an answer

enum class NetPingResult
{
    unknown,     // not one of its rooms
    measuring,   // waiting for its turn, or on its way
    measured,
    no_answer,
};

enum class NetPingStep
{
    waiting,      // for its turn (`next`)
    joining,      // JOIN sent
    connecting,   // the offer is out
    measuring,    // the channel is open
    done,
};

struct NetPing
{
    BeaconId    room = {};
    NetPingStep step = NetPingStep::waiting;
    double      next = 0.0;           // waiting: not before this
    double      started = 0.0;        // joining and later
    uint32_t    tries = 0;
    uint32_t    peer = NET_NO_PEER;
    NetPingCandidates sent;
    uint32_t    messages = 0;         // sent
    bool        waits_echo = false;
    double      message_at = 0.0;
    uint8_t     message[BEACON_PING_MESSAGE_SIZE] = {};   // random: a host can't answer it before it has it
    double      times[BEACON_PING_MAX_MESSAGES] = {};     // seconds, of the echoes that came
    uint32_t    time_count = 0;
    uint32_t    milliseconds = 0;     // the median, once done (0: no answer)
};

struct NetPings
{
    std::string   url;
    std::string   stun;
    NetRtcSocket* socket = nullptr;
    bool          open = false;
    double        socket_started = 0.0;
    double        socket_next = 0.0;     // no new socket before this
    uint32_t      socket_failures = 0;   // in a row
    double        allowed = NET_PINGS_AT_ONCE;   // pings that may start now
    double        last_poll = -1.0;
    NetRtc*       rtc = nullptr;
    NetPing       pings[NET_PINGS_MAX];
    uint32_t      count = 0;
    uint8_t       out[BEACON_SIGNALING_MAX_SIZE] = {};
};

// `url` and `stun`: net_signal_url / net_signal_stun of the beacon with the
// list. nullptr if this build has no WebRTC.
NetPings* net_pings_create(const char* url, const char* stun);
void net_pings_destroy(NetPings* pings);
// The rooms to measure (BeaconRoomRecord::meeting), in the order to do it; call
// it again after each refresh of the list. A room that stays keeps its result
// or goes on, one that isn't there any more is dropped.
void net_pings_set_rooms(NetPings* pings, const BeaconId* rooms, uint32_t count);
void net_pings_poll(NetPings* pings, double now);
// `milliseconds` is set only for `measured` (1 at least).
NetPingResult net_pings_result(const NetPings* pings, const BeaconId* room, uint32_t* milliseconds);
