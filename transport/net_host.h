#pragma once

// One UDP port for everything network: ENet (deps/enet, MIT) for connections
// with a reliable and an unreliable channel, and our own datagrams on the same
// socket (LAN discovery, the beacon's messages: net_beacon.h) picked out
// before ENet sees them.
//
// ENet stays behind this module: nothing outside net_host*.cpp and
// net_address.cpp includes enet.h (tests/net_test.cpp looks inside on
// purpose). No SDL either, so a headless piccolo or a host process could use
// it as it is.
//
// Two kinds of NetHost:
//   - listener: bound to a known port (NET_DEFAULT_PORT unless configured),
//     accepts connections and answers discovery requests with its name, on
//     that port and (net_host_listen_discovery) on NET_DISCOVERY_PORT;
//   - client: an ephemeral port; sends discovery requests and connects.
// Both are polled from the caller's loop (net_host_poll, never blocks).
//
// Channels:
//   control  reliable, in order: everything that must arrive
//   input    unreliable, sequenced (late packets are dropped, never
//            reordered): input frames, which carry the last few frames each
//            so a lost packet costs nothing. The same stream serves remote
//            input (piccoletto) and later rollback netplay.
//   stream   unreliable, sequenced: remote play's frames and audio
//   files    reliable, in order: file transfers (SHARE), apart from control
//   link     reliable, in order: netplay LINK mode's packets (libretro
//            netpacket) between piccolos, apart from control
// (NetChannel below.)
//
// Nothing here authenticates or encrypts: net_session.h does, on top.
//
// IPv6 and IPv4 on the same socket (zpl-c's ENet, dual-stack): a host listens
// on both, and IPv4 peers show up as IPv4-mapped addresses (::ffff:a.b.c.d).
// LAN discovery is IPv4 broadcast (every LAN has IPv4); IPv6 matters across
// the internet, where it often avoids NAT altogether.
//
// Ports (Andrés, 2026-12-04): both are
// below 32768, out of the range Linux and Android hand out at random to
// outgoing connections (32768-60999): on the SHIELD Portable X1 the old
// 55420 was taken by a system app's DNS socket, and piccolo couldn't listen.
//   NET_DISCOVERY_PORT  the same on every device, never a setting. Each
//                       listener opens it besides its game port, with the
//                       address shared (SO_REUSEADDR, and SO_REUSEPORT where
//                       there is one), so two piccolo on one machine both
//                       hear a broadcast. The answer goes out from the game
//                       port and says it: the asker connects there, whatever
//                       port the player picked.
//   NET_DEFAULT_PORT    the game port's default (connections); the player
//                       may change it.

#include <cstddef>
#include <cstdint>
#include <string>

#include "beacon_wire.h"
#include "net_address.h"
#include "net_discovery.h"
#include "net_timing.h"

struct _ENetHost;
struct _ENetPacket;
struct NetRtc;
struct NetDiscoverySocket;   // net_host.cpp: NET_DISCOVERY_PORT's socket

constexpr uint16_t NET_DISCOVERY_PORT = 25600;
constexpr uint16_t NET_DEFAULT_PORT = 25601;
// piccolino listens here, and answers discovery on it until it opens
// NET_DISCOVERY_PORT too (net_host_discover_devices asks both). Still in the
// random range: piccolino's to move.
constexpr uint16_t NET_PICCOLINO_PORT = 55421;
// Connections at once, of every kind (Andrés, 2026-12-17: paired links don't
// take a place): the transport's count, for its tables and ENet's. NetAccess
// keeps its own limits inside it (net_access.h): NET_MAX_SESSIONS real
// sessions (pads, streams, guests, file transfers), NET_MAX_LINKS paired
// links, NET_MAX_WAITING_PEERS unpaired ones, and handshakes in flight in
// what is left.
constexpr uint32_t NET_MAX_PEERS = 32;
constexpr uint32_t NET_NO_PEER = UINT32_MAX;
constexpr uint32_t NET_MAX_DISCOVERED = 16;   // replies kept between two polls; more are dropped
constexpr uint32_t NET_MAX_BEACON_QUEUED = 16;   // beacon messages kept between two polls; more are dropped
// What ENet accepts from a peer (net_host_create_*), instead of its defaults of
// 32 MiB each (a peer that hasn't authenticated could announce a 32 MiB message
// and make us allocate its reassembly buffer). The largest packet we send is
// one sealed Noise message, NET_NOISE_MAX_MESSAGE (65535 bytes: the control
// channel's biggest, a share listing page); the files channel sends 16 KiB
// chunks, input and stream packets are about 1 KiB. 70 KiB is the headroom
// NET_RTC_MAX_MESSAGE gives WebRTC. Waiting data is what one peer may have
// received and not yet had polled (reliable data held for order, fragments
// being put together). The same limit holds on the client's side, where the
// host's stream arrives: one coded frame may be 4.5 MB (NET_STREAM_MAX_CHUNKS,
// frontends-common) in a burst between two polls, and a limit under it would
// drop pieces of every large keyframe. 8 MiB holds one with room, and is still
// a quarter of ENet's default.
constexpr size_t NET_HOST_MAX_PACKET = 70 * 1024;
constexpr size_t NET_HOST_MAX_WAITING = 8 * 1024 * 1024;

enum class NetChannel : uint8_t
{
    control = 0,
    input = 1,    // unreliable, sequenced: pads, test packets
    stream = 2,   // unreliable, sequenced: remote play's frames and audio (net_stream.h)
    files = 3,    // reliable, in order: file transfers (piccolo-share), apart from control so a
                  // lost chunk never holds control's sequence up
    link = 4,     // reliable, in order: netplay LINK mode, the core's netpacket packets (apart from
                  // control for the same reason)
};
// A peer built before a channel asks for fewer (3 before `files`, 4 before
// `link`): ENet clamps both ways, so it still connects, and net_host_send
// refuses the channels it lacks. WebRTC can't tell (net_rtc.h): there, the
// layers above send `link` only to a peer that said it has it.
constexpr uint8_t NET_CHANNEL_COUNT = 5;

// control, files and link: reliable and in order. input and stream:
// unreliable, sequenced. The one place that says it (ENet's flags, WebRTC's
// data channels).
bool net_channel_reliable(NetChannel channel);
// "control", "input"...: logs, and the WebRTC data channels' labels.
const char* net_channel_name(NetChannel channel);

enum class NetEventType
{
    none,
    connected,      // a peer finished connecting (either side)
    disconnected,   // a peer left or timed out; `peer` is free again
    received,       // `data`/`size` on `channel`, from `peer`
    discovered,     // a discovery reply (`discovered`, from `address`)
    room,           // a netplay room's ROOM reply (`room`, from `address`; net_host_discover_rooms)
    beacon,         // a beacon message (`beacon`, from `address`): from a beacon server or a PUNCH from a peer
    signal,         // WebRTC: a blob (`data`/`size`) for the other side of `peer`, to send by signaling
};

// How a peer is connected. The same channels and bytes either way; only
// NetHost knows (Andrés: the flow is the same over RTC or UDP).
enum class NetTransport : uint8_t
{
    enet,   // UDP, our own socket (LAN, beacon hole punching)
    rtc,    // WebRTC data channels (browsers; net_rtc.h)
};

// A peer number as everything above NetHost sees it, and what it is below.
// WebRTC peers have no ENet underneath to say goodbye or measure the round
// trip, so NetHost does both itself with small frames of its own on the
// input channel (net_host.cpp: "NetHost's own frames"). ENet peers don't
// need them.
constexpr double   NET_HOST_PING_SECONDS = 0.5;    // a ping to each WebRTC peer this often
constexpr uint32_t NET_HOST_PING_WINDOW = 8;       // loss: pongs missing out of the last this many pings
constexpr double   NET_HOST_BYE_SECONDS = 0.1;     // a closing WebRTC peer: closed this long after its bye

struct NetHostSlot
{
    bool         used = false;
    NetTransport transport = NetTransport::enet;
    uint32_t     index = 0;   // the backend's peer number
    // WebRTC only (NetHost's own frames):
    double       closing_at = -1.0;     // bye sent: closed then (-1 = not closing)
    double       next_ping = 0.0;
    uint32_t     ping_seq = 0;          // the last ping's number
    uint32_t     window_pings = 0;      // pings and pongs in the current loss window
    uint32_t     window_pongs = 0;
    uint32_t     pongs = 0;             // pongs ever (0 = no round trip known yet)
    float        round_trip_ms = 0.0f;  // smoothed like ENet's (1/8 per sample)
    float        jitter_ms = 0.0f;      // its mean deviation (1/4 per sample)
    float        loss = 0.0f;           // of the last full window, 0..1
    // net_host_peer_set_timeout: the peer closed once nothing came from it
    // for `timeout_seconds` (0 = never: ENet's own, or the browser's or
    // libdatachannel's 10-15 s). WebRTC: a ping this often too.
    double       ping_seconds = NET_HOST_PING_SECONDS;
    double       timeout_seconds = 0.0;
    double       heard_at = -1.0;       // the last time anything came from it, either transport (-1 = not yet)
    bool         timed_out = false;     // closed by that timeout
    bool         heard_bye = false;     // it said bye
    bool         said_bye = false;      // we did (net_host_disconnect)
    bool         cancelled = false;     // closed while ENet was still connecting: its `disconnected` waits for the next poll
};

struct NetEvent
{
    NetEventType type = NetEventType::none;
    uint32_t     peer = NET_NO_PEER;   // index, stable while connected
    NetAddress   address;              // the peer's or the replying host's
    NetChannel   channel = NetChannel::control;
    const uint8_t* data = nullptr;     // received: valid until the next net_host_poll
    size_t       size = 0;
    // disconnected: the peer went silent (ENet's or our WebRTC timeout, or a
    // WebRTC channel lost without a bye), not closed on purpose by either side.
    bool         timed_out = false;
    NetDiscoveryReply discovered;
    NetDiscoveryRoom  room;
    BeaconMessage  beacon;
};

struct NetHost
{
    _ENetHost*  enet = nullptr;
    bool        listener = false;
    std::string name;                  // answered to discovery requests (listener)
    uint8_t     discovery_kind = 0;    // and these with it (net_host_set_discovery_info)
    uint32_t    discovery_offers = 0;
    bool        discovery_signed = false;
    uint8_t     discovery_key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // net_host_set_discovery_key
    bool        discovery_key_id_known = false;
    _ENetPacket* held_packet = nullptr;   // the last `received` packet, freed at the next poll
    uint32_t    discovery_nonce = 0;   // of our last request (client)
    NetDiscoveryReply discovered[NET_MAX_DISCOVERED];
    NetAddress  discovered_from[NET_MAX_DISCOVERED];
    uint32_t    discovered_count = 0;
    uint32_t    discovery_requests_answered = 0;
    NetDiscoveryRate discovery_rate;   // listener: replies per address and per second (net_discovery.h)
    NetDiscoverySocket* discovery_socket = nullptr;   // listener: net_host_listen_discovery's (nullptr: none)
    // Netplay rooms on the LAN (net_discovery.h). A listener answers ROOMS
    // with `room` while `room_open` (net_host_set_room); a client keeps the
    // ROOM replies to its last request, as `discovered` above.
    bool        room_open = false;
    NetDiscoveryRoom room;
    uint32_t    rooms_requests_answered = 0;
    // A listener that strangers from the internet are sent to (a public room):
    // only the local network's requests get an answer, which says our name.
    bool        discovery_local_only = false;
    bool        loopback_is_remote = false;   // tests set it: loopback counts as the internet (net_host_is_local)
    uint32_t    rooms_nonce = 0;           // of our last ROOMS request (client)
    double      rooms_asked_at = 0.0;      // net_seconds() when it went (the PING)
    NetDiscoveryRoom rooms_found[NET_MAX_DISCOVERED];
    NetAddress  rooms_from[NET_MAX_DISCOVERED];
    uint32_t    rooms_count = 0;
    BeaconMessage beacon_queue[NET_MAX_BEACON_QUEUED];
    NetAddress  beacon_from[NET_MAX_BEACON_QUEUED];
    uint32_t    beacon_count = 0;
    NetHostSlot slots[NET_MAX_PEERS];
    uint32_t    enet_slot[NET_MAX_PEERS];   // ENet peer -> slot (NET_NO_PEER)
    uint32_t    rtc_slot[NET_MAX_PEERS];    // WebRTC peer -> slot (NET_NO_PEER)
    NetRtc*     rtc = nullptr;              // WebRTC, once net_host_enable_rtc
    uint32_t    channels_refused_logged = 0;    // bit per NetChannel: a peer without it (logged once each)
    uint32_t    rtc_byes_received = 0;      // WebRTC peers that said goodbye (counted for the tests)
};

// ENet's global setup (WSAStartup on Windows). Counted: each successful
// net_init() needs one net_shutdown().
bool net_init();
void net_shutdown();

// Seconds on a steady clock (for network timers).
double net_seconds();

// `port` 0 = any free port (tests). `name` is cut to NET_DISCOVERY_MAX_NAME bytes.
bool net_host_create_listener(NetHost* host, uint16_t port, const char* name);
bool net_host_create_client(NetHost* host);
// Disconnects every peer at once (no goodbye round trip) and frees everything.
void net_host_destroy(NetHost* host);

// The port the host is bound to (0 for a client before its first send).
uint16_t net_host_port(const NetHost* host);

// A listener: answers discovery requests that arrive on `port` too
// (NET_DISCOVERY_PORT; 0 = any free port, for tests), on a socket of its own
// opened with the address shared, so every listener on the machine hears a
// broadcast. Answers go out from the game port, as those to requests sent
// there. False (logged) if it can't be opened: the listener works on without
// it (devices that know its address still find it).
bool net_host_listen_discovery(NetHost* host, uint16_t port);
// The port discovery listens on (0: net_host_listen_discovery didn't open one).
uint16_t net_host_discovery_port(const NetHost* host);

// One event per call; call until it returns false, once per frame. Sends what
// is queued too. Never blocks.
bool net_host_poll(NetHost* host, NetEvent* event);

// For a thread that polls on its own (net_share_link, net_service): waits
// until a datagram arrives on the host's socket (or its discovery socket) or
// `milliseconds` pass, whichever is first.
// Without a socket (the browser) it only sleeps. WebRTC peers don't wake it:
// their packets come through libdatachannel's threads.
void net_host_wait(NetHost* host, uint32_t milliseconds);

// Client: ask every listener on the LAN (IPv4 broadcast, to 255.255.255.255:`port`
// and on each of this device's networks), or one address. Replies come back as `discovered` events.
bool net_host_discover(NetHost* host, uint16_t port);
// To the discovery port every listener answers on (NET_DISCOVERY_PORT), and
// to NET_PICCOLINO_PORT for piccolino; one request (the same nonce).
bool net_host_discover_devices(NetHost* host);
// A listener: what it answers besides its name (net_discovery.h).
void net_host_set_discovery_info(NetHost* host, uint8_t kind, uint32_t offers, bool signed_build);
// A listener: its public key (NET_KEY_SIZE bytes), of which discovery answers
// carry the first NET_DISCOVERY_KEY_ID_SIZE (version 3). Without it the
// answers say no key.
void net_host_set_discovery_key(NetHost* host, const uint8_t* public_key);
bool net_host_discover_at(NetHost* host, NetAddress address);
// A listener: the netplay room it answers ROOMS requests with (its nonce,
// port and key id are filled in for each answer), or none (nullptr: ROOMS
// goes unanswered). Every listener on the machine hears a broadcast, as for
// REQUEST.
void net_host_set_room(NetHost* host, const NetDiscoveryRoom* room);
// Client: asks the LAN for netplay rooms (a ROOMS broadcast to
// NET_DISCOVERY_PORT), or one address. ROOM replies come back as `room`
// events, with the time since this request as their round trip. A new
// request makes replies to an older one stale.
bool net_host_discover_rooms(NetHost* host);
bool net_host_discover_rooms_at(NetHost* host, NetAddress address);
// The last request again, to one address: the host of a room already found
// (a broadcast is often lost on Wi-Fi, a datagram to one device hardly ever).
bool net_host_discover_rooms_also(NetHost* host, NetAddress address);

// One datagram of our own (a beacon message) on the host's socket, outside
// ENet: what NAT traversal needs (the beacon must see the socket ENet uses).
bool net_host_send_datagram(NetHost* host, NetAddress to, const uint8_t* data, size_t size);

// Starts connecting; `connected` (or `disconnected`) follows from net_host_poll.
// A host with several addresses may answer from another one: the connection
// goes on there (net_host.cpp, follow_answer).
bool net_host_connect(NetHost* host, NetAddress address, uint32_t* peer);
bool net_host_send(NetHost* host, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size);
// How a connection is doing, as ENet measures it on its own (it pings an
// idle peer every 500 ms): the round trip (smoothed), how much it varies
// (jitter) and the share of reliable packets it had to send again. Round
// trip, there and back, not one way.
struct NetLinkStats
{
    uint32_t round_trip_ms = 0;
    uint32_t jitter_ms = 0;
    float    loss = 0.0f;   // 0..1
};

// Bytes of reliable data for this peer still on their way: sent and not yet
// acknowledged, plus queued and not sent yet (control and files). What a
// sender paces against (piccolo-share sends a chunk only below ~128 KiB):
// ENet shares one window between a peer's reliable channels, so this is what
// keeps control from waiting behind file data. 0 if `peer` isn't connected.
size_t net_host_peer_pending(const NetHost* host, uint32_t peer);

// What the stream channel still holds to send to `peer`: through WebRTC, the
// data channel's buffer (unreliable, but SCTP's congestion window still
// holds it back: it grows when the link can't carry the stream). 0 on ENet.
size_t net_host_peer_stream_pending(const NetHost* host, uint32_t peer);

// False if `peer` isn't connected.
bool net_host_peer_stats(const NetHost* host, uint32_t peer, NetLinkStats* stats);
bool net_host_peer_address(const NetHost* host, uint32_t peer, NetAddress* address);
// Peer numbers not taken: every connection counts, secured or not (a peer
// that is still in its handshake holds its number).
uint32_t net_host_free_slots(const NetHost* host);

// How fast a quiet peer that stops answering is given up (ENet's own
// defaults: a ping every 500 ms, gone after 5 to 30 s). `ping_ms`: a ping
// after this much silence; `timeout_ms`: a reliable packet (a ping too) not
// acknowledged for this long ends the connection (`disconnected`). A
// connection still being made fails in that time too. 0 = ENet's default.
// A WebRTC peer (light paired links in a browser, Andrés 2026-12-17): NetHost's
// own pings every `ping_ms` (0 = NET_HOST_PING_SECONDS), and the peer closed
// (`disconnected`) once nothing at all came from it for `timeout_ms` (0 = no
// such limit: the backend's own). False if `peer` isn't connected.
bool net_host_peer_set_timeout(NetHost* host, uint32_t peer, uint32_t ping_ms, uint32_t timeout_ms);
// How long nothing has come from `peer`, in ms: on ENet, since it last
// acknowledged anything (an idle peer is pinged, so a live one answers at
// least every ping interval); on WebRTC, since anything at all came (a pong
// too). What a session that holds through a silence (net_timing.h,
// NET_SESSION_*) shows. 0 if `peer` isn't connected or nothing was heard yet.
uint32_t net_host_peer_silent_ms(const NetHost* host, uint32_t peer);

// Polite: queued data is sent first, then `disconnected` follows.
void net_host_disconnect(NetHost* host, uint32_t peer);
NetTransport net_host_peer_transport(const NetHost* host, uint32_t peer);
// `address` is on the local network (net_address_is_local). Only for what came
// over UDP: a WebRTC peer has no address here.
bool net_host_is_local(const NetHost* host, NetAddress address);

// --- WebRTC (net_rtc.h): the same peers, through data channels -----------
// Signaling is the caller's: `signal` events carry blobs for the other side,
// and what it sends back goes in through net_host_rtc_signal.

// False if this build has no WebRTC. `stun` = "stun:host:port" or nullptr.
bool net_host_enable_rtc(NetHost* host, const char* stun);
// The side that offers (client): its offer comes out as a `signal` event.
bool net_host_rtc_connect(NetHost* host, uint32_t* peer);
// The side that answers (host), for an offer that came by signaling (feed it
// in with net_host_rtc_signal next).
bool net_host_rtc_accept(NetHost* host, uint32_t* peer);
bool net_host_rtc_signal(NetHost* host, uint32_t peer, const uint8_t* data, size_t size);
