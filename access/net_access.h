#pragma once

// The host side of access control: who may use this device over the
// network. On top of net_session.h (encrypted connections) and net_trust.h
// (the paired devices on disk), running net_pairing.h's flow.
//
// Every client says who it is first (hello). A paired device (its key is in
// the list) is then welcomed with what it may use here and reported
// `authorized`. Any other is told it isn't paired; it may ask to pair
// (pair_ask): this side makes a 9-digit code and reports `pairing_requested`
// with it and the capabilities to grant ticked by default (what the device
// uses ∩ what we offer; FILE TRANSFER and SETTINGS not for an unsigned build).
// The frontend shows the code and the ticks (net_access_set_pairing_grants
// while the user changes them); the other device's user types the code there,
// and success is reported `paired`.
// Across the internet (or to whoever types it on the LAN) the frontend shows
// a code first (net_access_show_code): any device that asks while it's shown
// pairs with that code and its grants, without a request.
// Only authorized peers' messages reach the frontend, and only the ones their
// capabilities cover, on every channel (net_pairing.h: the message type says
// the capability it needs; input takes pad packets, files share chunks,
// stream nothing from a client): the stored grant ∩ what we offer ∩ what the device uses. A paired
// device's name, kind and build follow it at every connection, and it says
// what it grants us (grant), stored as `granted`.
//
// A wrong code (the other side found our confirm wrong) comes back as a new
// pair_ask: a request gets a new code (reported `pairing_requested` again,
// `retry`); a shown code stays. A connection gets NET_PAIRING_MAX_FAILURES
// attempts, and the shown code NET_PAIR_SHOWN_CODE_MAX_FAILURES in total
// (then it ends: `code_ended`).
//
// Guest links (net_guest.h): while a link is open (net_access_guest_open), a
// device we don't know may prove it has the link's token instead of pairing
// (guest_hello). It becomes a guest: never saved, reported `guest_joined`
// and its messages with `guest` set and no device. The link has two caps,
// PLAYERS and SPECTATORS (together at most NET_GUEST_MAX_SEATS; Andrés,
// 2026-12-18): a guest comes in as a PLAYER while a player seat is free, then
// as a SPECTATOR, else it's told FULL. Each guest keeps the role it came in
// with. A guest may only start / stop the stream and ask for keyframes, plus
// send its pad when it's a PLAYER; the host only sends it what runs and the
// stream. A wrong or old token is closed without a word.
//
// Netplay rooms (net_guest.h, "Netplay rooms"; Andrés, 2026-12-28): with a
// room set (net_access_guest_set_netplay) the guest session is a netplay
// room instead of PLAYERS and SPECTATORS. A guest's hello is answered only
// once it says its app (netplay app, right behind the hello): piccolo only;
// any other app (or none within NET_ACCESS_GUEST_HELLO_SECONDS) is told bye
// netplay_app and closed (`netplay_refused`). A piccolo gets the lowest free
// seat 1..seats with the welcome and the room (`guest_joined` with
// `netplay_seat`), or guest_full when every seat is taken. Its game says its
// core: the same core passes (`netplay_core_ok`), another is bye netplay_core
// and the close (`netplay_refused`). Only a seated guest whose
// check passed sends and gets NetChannel::link (frames, its seat written into
// `from`), or the same frames unreliable on input; its game stopping (`netplay_stopped`) ends that until it says a
// core again. Every seated guest hears who is in the room (players,
// net_guest.h) after its room and whenever that changes. The host's own name
// there is never more than its guests may already know: the LAN room's host
// name (net_access_guest_set_lan_room), and while a public room is open only
// the name the beacon gave that room, or none ("Public rooms", below). What a
// guest says of its game (netplay app, netplay ask) is `guest_game`, to show.
// A kick, a ban, a refusal or the close frees the seat at once
// (the seat in `closed` is the one it held: key by `peer`, the seat may
// already be someone else's). Netplay guests are at WATCH (they run their
// own console: no pad here). Paired devices never use link.
//
// LAN asks (Andrés, 2026-12-28: on the LAN the host accepts each guest, no
// pairing, no PIN). A netplay room listed on the LAN (net_access_guest_set_lan_room)
// answers ROOMS requests (net_discovery.h) with its host name, game, core and
// free seats, kept up to date at every poll. A guest that found it there
// connects straight to us and says netplay ask instead of the hello
// (net_guest.h): it is `asking` (reported `guest_asking`, with its name and game),
// held until net_access_guest_answer, at most NET_ACCESS_ASK_SECONDS, and at
// most NET_ACCESS_MAX_ASKING at once. Accepted, it is admitted as a link's
// guest is (a seat, or guest_full); refused, or waiting too long, it is told
// bye ask_refused and closed (`guest_ask_ended`, also when it leaves
// first). A banned key, one refused less than NET_ACCESS_REFUSED_SECONDS
// ago, an ask past NET_ACCESS_MAX_ASKING, or another app than
// piccolo is refused at once (bye ask_refused; an app: bye netplay_app and
// `netplay_refused`, as for a link's guest); an ask with no room listed gets
// bye ended (the room is gone). Asking guests count as no session and no
// waiting peer: their own cap holds them.
//
// Public rooms (Andrés, 2026-12-28; the beacon's PROTOCOL.md, "Public rooms"):
// net_access_public_open lists the guest session on the beacon, through a
// link of its own (net_guest_public_link_make) that anybody can read there. It
// may be open beside the private link or without it; the seats, KICK, BAN, the
// netplay room and the session's end are one for both. The token a guest
// proves in its hello says which way it came, never the transport: with the
// private link's it joins at once; with the public one's it is held `asking`
// as a LAN ask is, with the same answers, waits and refusals (net_access_guest_answer,
// NET_ACCESS_ASK_SECONDS, NET_ACCESS_REFUSED_SECONDS), and its events say
// `guest_public`. A banned one gets the kicked bye, as by the private link.
// Everybody who comes in while it is open gets a made-up name like the room's
// own ("Lively Lynx"), by the private link and the local network too: the room
// decides (Andrés, 2026-12-30 and 2027-01-01: the real NICKNAME on the local
// network and in private rooms, made-up names in public ones).
// While it is open, an unpaired connection from outside the local network is a
// stranger: it never learns this device's name (pairing_needed says pairing is
// closed and carries the public room's name, or none; discovery and ROOMS
// requests from outside get no answer), it can't pair nor ask as the LAN does,
// and nothing it says about pairing raises a dialog. Only the device that came
// through the shown code's meeting on the beacon goes on as always. WebRTC
// always counts as outside, whatever the network: there is no address to look at.
// Once the public room closes, those that came through it stay strangers while
// they play: the players of the room keep the name they had for the host.
// So does a typed public address, with a shown code too: nothing tells it
// from a stranger's.
//
// Paired links (net_paired_links.h; Andrés, 2026-12-17: "light", they show
// "connected" on the other side and nothing more, and take no place): a
// paired device that says link_hello instead of hello is a link. It is
// welcomed (and told a change of grants, or FORGET) like any paired
// connection, but nothing about it reaches the frontend: no `authorized`, no
// `closed`, no message; it isn't `authorized` in the peer table (state
// `link`), net_access_send refuses it and net_access_peer_caps says 0, so
// DEVICES, FILE TRANSFER and the players never see it. Only its unpair
// (FORGET) comes through, as `unpaired`; its grant is saved, with no event.
// At most NET_MAX_LINKS at once (one more is told `full` and closed) and one
// per device (a newer link from the same key replaces the older). Both ends
// ping it every NET_LINK_PING_MS (net_timing.h). A device's real sessions
// (and a guest's) don't follow its link (Andrés, 2026-12-17): each holds
// through a silence on its own timers (NET_SESSION_*: pinged every 0.5 s,
// let go after 60 s without a word; net_access_peer_silent_ms says how long
// it has been quiet, so the frontend can give its pads neutral input).

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_beacon.h"
#include "net_guest.h"
#include "net_signal.h"
#include "net_pairing.h"
#include "net_session.h"
#include "net_trust.h"

constexpr double   NET_ACCESS_PAIRING_STEP_SECONDS = 30.0;   // a peer may sit in a pairing step this long
constexpr double   NET_ACCESS_REQUEST_SECONDS = NET_PAIR_WAIT_SECONDS;   // a request or a shown code waits this long (net_pairing.h)
constexpr NetCaps  NET_CAPS_UNSIGNED_OFF = NET_CAP_SHARE | NET_CAP_SETTINGS;   // not ticked for an unsigned build
// A device that isn't paired does not take a place from one that is (Andrés:
// "si no están emparejados no deberíamos ponerlo en un slot"). "Waiting" = a
// peer that is unpaired, requested or pairing (a guest too, until it joins). At
// most this many at once: a third is closed as it arrives; and waiting peers
// never hold the transport's last free place: when none is left, the oldest
// waiting one is closed.
constexpr uint32_t NET_MAX_WAITING_PEERS = 2;
// While a guest link is open, friends arrive together, and each waits until
// its hello is read: this many at once. Those past NET_MAX_WAITING_PEERS come
// in as guests only (pairing is closed for them).
constexpr uint32_t NET_MAX_WAITING_GUESTS = 6;
// Real sessions at once (Andrés: 8 places): authorized paired devices and
// guests; a paired device's hello past it, or a pairing that ends past it,
// is told `full` (SESSION FULL there) and closed. Paired links don't
// count (they have NET_MAX_LINKS of their own). With waiting peers that is
// 8 + 16 + 2 (6 with a guest link open) of the transport's NET_MAX_PEERS = 32,
// the rest for handshakes.
constexpr uint32_t NET_MAX_SESSIONS = 8;
constexpr uint32_t NET_MAX_LINKS = 16;
constexpr double   NET_ACCESS_GUEST_HELLO_SECONDS = 10.0;    // a device that can't pair has this long to say guest_hello
constexpr double   NET_ACCESS_ASK_SECONDS = 30.0;            // a LAN ask waits this long for the host's answer
constexpr uint32_t NET_ACCESS_MAX_ASKING = 2;                // LAN asks waiting at once, and as many from the public room
// (each way has its own two, so strangers from the list can't keep the LAN's out)
constexpr uint32_t NET_ACCESS_MAX_ASKING_TOTAL = 2 * NET_ACCESS_MAX_ASKING;
constexpr double   NET_ACCESS_REFUSED_SECONDS = 30.0;        // a refused guest's next asks aren't shown for this long

enum class NetAccessPeerState
{
    none,
    hello_wait,   // secured, a paired key: waiting for its hello
    unpaired,     // secured, not trusted; may send pair_ask (or guest_hello)
    requested,    // pair_ask taken: our code shown, waiting for pair_request
    pairing,      // pair_response sent, waiting for pair_confirm (or a new pair_ask: wrong code)
    authorized,
    guest,        // proved the guest link's token: a guest (no device)
    link,         // a paired link (link_hello): welcomed, invisible to the frontend
    asking,       // a LAN ask (netplay ask), or the public room's guest: waiting for net_access_guest_answer
                  // (no device, no seat yet)
};

// What the host's user said to a LAN ask (net_access_guest_answer); the
// next poll acts on it.
enum class NetAccessAnswer : uint8_t
{
    none,
    accept,
    refuse,
    ended,   // not the user's: the public room it came through was closed (net_access_public_close)
};

struct NetAccessPeer
{
    NetAccessPeerState state = NetAccessPeerState::none;
    double   since = 0.0;   // net_seconds() when this state began
    uint8_t  key[NET_KEY_SIZE] = {};
    uint8_t  handshake_hash[NET_HASH_SIZE] = {};
    NetDeviceInfo info;                             // what it said in hello
    bool     has_info = false;
    bool     signed_build = false;                  // its build proof checked out (verify_build)
    char     code[NET_PAIR_CODE_DIGITS + 1] = {};   // requested / pairing: the code it must type
    bool     shown_code = false;                    // that code is the shown one (net_access_show_code)
    NetCaps  grants = 0;                            // requested / pairing: what it will get here
    uint32_t failures = 0;                          // wrong codes on this connection
    uint8_t  isk[NET_CPACE_ISK_SIZE] = {};
    int32_t  device = -1;   // index in paired.trust.devices once authorized
    bool     forgotten = false;   // its device was removed while connected: `closed` still reported
    bool     guest_only = false;  // unpaired while pairing is closed: only guest_hello may follow
    char     guest_name[NET_GUEST_MAX_NAME + 1] = {};   // a guest: what its app calls itself (unverified)
    bool     remote = false;      // not from the local network (net_host_is_local; WebRTC never is)
    bool     code_meeting = false;    // remote, and it came through the meeting of the code we were showing
    bool     guest_leaving = false;   // kicked or the session ended: closing, no seat, nothing from it
    bool     guest_public = false;    // it proved the public room's token, not the private link's
    NetGuestLevel guest_level = NetGuestLevel::watch;   // a guest: the role it came in with (PLAYER or SPECTATOR)
    bool     guest_app_wait = false;  // netplay room: its hello checked out, waiting for its app (still unpaired)
    bool     has_guest_app = false;   // it said its app (netplay app)
    NetAppKind guest_app = NetAppKind::piccolo;
    NetGuestGame guest_game;          // the game it said it has (netplay app or ask), empty if none
    uint8_t  netplay_seat = 0;        // netplay room: its seat (netpacket client id), 0 = none
    bool     netplay_core_ok = false; // its game's core passed the check: link traffic flows
    bool     netplay_unverified = false;   // passed without being the same build (the app warns)
    // net_access_close_peer: its last messages are still leaving. Nothing more
    // from it counts, it no longer waits, and its slot is as good as free.
    bool     closing = false;
    bool     link = false;            // a paired link (said link_hello): its `closed` isn't reported either
    NetAccessAnswer ask_answer = NetAccessAnswer::none;   // asking: what the user said, for the next poll
};

enum class NetAccessEventType
{
    none,
    authorized,       // a paired device connected: `peer`, `device`, `caps`, `info`, `signed_build`
    paired,           // a new device paired and is now authorized: `peer`, `device`, `caps`, `info`, `signed_build`
    message,          // from an authorized `peer`, covered by its capabilities: `data`/`size` on `channel`
    closed,           // `peer` left (`device` if it was authorized, else -1: also a request that went)
    pairing_requested,// `peer` asks to pair: show `code`; `info`, `signed_build`, `caps` = the default ticks;
                      // `retry` after a wrong code (a new code)
    pairing_failed,   // `peer`'s attempts ran out (or it broke the protocol): it's closed
    unpaired,         // a connected device unpaired itself: forgotten here too (`info.name`); `closed` follows
    granted,          // a paired device says what we may use on it: `device`, `caps` (stored as granted)
    code_expired,     // the shown code's time ran out (net_access_show_code): it's gone
    code_ended,       // the shown code got NET_PAIR_SHOWN_CODE_MAX_FAILURES wrong guesses: it's gone (the host's
                      // user should be told it was ended for too many wrong attempts, and may show a new one)
    guest_joined,     // a guest took a seat: `peer`, `info.name`, `guest_level`, `guest_game` (closed, `guest`,
                      // when it goes)
    guest_full,       // a guest came with the link but every seat was taken: `info.name` (it's closed)
    request_expired,  // `peer`'s request (pairing_requested) waited NET_ACCESS_REQUEST_SECONDS: it's being
                      // closed (its `closed` follows), so the frontend says PAIRING TIMED OUT
    // Netplay rooms (net_access_guest_set_netplay). A seated guest's
    // guest_joined carries `netplay_seat`, its closed the seat it held.
    netplay_core_ok,  // `peer`'s game runs our core: `netplay_seat`, `netplay_check` (any but same_build:
                      // warn), `netplay_core` (what it said). Link traffic flows to and from it now.
    netplay_stopped,  // `peer`'s game stopped (`netplay_seat`): no link traffic until its next core
    netplay_refused,  // a guest refused: `guest_bye` (netplay_app: `info.name`, it never joined;
                      // netplay_core: `peer`, `netplay_seat`, `netplay_check`, `netplay_core`; its closed follows)
    // LAN asks (net_access_guest_set_lan_room). Accepted, the ask goes on as
    // guest_joined (or guest_full) for the same `peer`.
    // Public rooms: a guest that came through one asks the same way (`guest_public`).
    guest_asking,     // `peer` found the room on the local network or on the public list (`guest_public`) and
                      // asks to join: `info.name`, `key`, `guest_game`
    guest_ask_ended,  // `peer`'s ask is over without a seat: `guest_bye` ask_refused (refused, or it waited
                      // NET_ACCESS_ASK_SECONDS), ended (net_access_public_close) or none (it left, or broke the
                      // protocol); `info.name`
};

struct NetAccessEvent
{
    NetAccessEventType type = NetAccessEventType::none;
    uint32_t       peer = NET_NO_PEER;
    int32_t        device = -1;   // index in paired.trust.devices, valid only at the moment the event was made: the list may change
                                  // before a frontend (another thread) reads it. Use `key` and look the device up again.
    uint8_t        key[NET_KEY_SIZE] = {};   // the device's key (authorized / paired / message / granted / closed of a paired
                                             // device); zero when the event has no device (net_trust_find)
    NetAddress     address;
    NetChannel     channel = NetChannel::control;
    const uint8_t* data = nullptr;   // message: valid until the next poll
    size_t         size = 0;
    NetCaps        caps = 0;   // authorized / paired / message: what it may use here; granted: what it grants us
    NetDeviceInfo  info;       // authorized / paired / pairing_requested; unpaired / guests: only the name
    bool           signed_build = false;
    char           code[NET_PAIR_CODE_DIGITS + 1] = {};   // pairing_requested
    bool           retry = false;                          // pairing_requested: the last code was wrong
    bool           guest = false;                          // message / closed / guest_joined: from a guest
    // guest_asking, guest_ask_ended, guest_joined, guest_full, netplay_refused
    // netplay_app, a guest's closed: it came through the public room.
    bool           guest_public = false;
    NetGuestLevel  guest_level = NetGuestLevel::watch;     // guest_joined, a guest's message
    // guest_asking, guest_joined: the game it said it has, empty if none. A
    // guest of a STREAM session says it after it is in (or asks): it's in its
    // NetAccessPeer from then on.
    NetGuestGame   guest_game;
    uint32_t       replaced = NET_NO_PEER;                 // authorized: the same device's older session, closed
                                                           // now (it came back before that one timed out; no
                                                           // `closed` follows for it): its pads and places go
                                                           // to this one
    // Netplay rooms. A message on NetChannel::link, or an unreliable frame on
    // input (NET_GUEST_NETPLAY_FAST_TYPE): `data` is the frame with `from`
    // already its sender's seat (`netplay_seat`).
    uint8_t        netplay_seat = 0;
    NetGuestCoreCheck netplay_check = NetGuestCoreCheck::same_build;
    NetGuestCore   netplay_core;
    NetGuestBye    guest_bye = NetGuestBye::none;          // netplay_refused
};

// A guest whose ask the user refused: until `until` (net_seconds) its
// asks are refused at once, so it can't keep the card up over the game.
struct NetGuestRefused
{
    uint8_t key[NET_KEY_SIZE] = {};
    double  until = 0.0;
};

struct NetAccess
{
    NetSession    session;
    NetTrustCopy  paired;            // our copy of the paired devices (net_trust.h: shared with the client side)
    NetDeviceInfo info;              // ours: name (as discovery shows it), kind, offers, uses, build proof
    std::string   name;              // info.name
    NetVerifyBuildFn verify_build = nullptr;
    void*         verify_user = nullptr;
    uint8_t       host_key[NET_KEY_SIZE] = {};
    bool          accept_pairing = true;   // false: every unpaired connection is closed at once
    // The shown code (net_access_show_code): it waits on the beacon in its slot's room.
    bool          showing = false;
    char          shown_code[NET_PAIR_CODE_DIGITS + 1] = {};
    NetCaps       shown_grants = 0;
    double        shown_since = 0.0;
    uint32_t      shown_attempts = 0;      // guesses answered against the shown code, on every connection
    char          invite_slot[NET_PAIR_SLOT_DIGITS + 1] = {};
    std::vector<uint8_t> refused_keys;     // refused this run (NET_KEY_SIZE each): asked no more
    uint32_t      dropped_by_access = 0;   // messages a device's capabilities didn't cover
    NetAccessPeer peers[NET_MAX_PEERS];
    std::vector<uint8_t> out;        // messages we write (sized at creation)
    NetBeaconHost beacon;            // across the internet (off until net_access_set_beacon)
    NetSignal     signal;            // WebRTC signaling, for browsers (off until net_access_set_signal)
    // Guest links (net_guest.h).
    bool          guest_open = false;
    NetGuestLink  guest_link;
    // The public room (net_access_public_open), beside the link or without it.
    bool          public_open = false;
    NetGuestLink  public_link;
    BeaconRoomInfo public_info;           // what the list says of it, its seats as last published
    bool          public_stale = false;   // the app changed it since
    uint32_t      guest_players = 0;      // PLAYERS: guests that may send their pad
    uint32_t      guest_spectators = 0;   // SPECTATORS: guests that only watch
    std::vector<uint8_t> guest_banned;   // keys banned this session (NET_KEY_SIZE each): refused
    std::vector<NetGuestRefused> guest_refused;   // asks refused a moment ago
    uint32_t      guest_failures = 0;    // connections that never got through while a link was open
    uint32_t      guest_full_count = 0;  // guests turned away: no seat
    // Netplay rooms (net_access_guest_set_netplay).
    bool          netplay = false;
    NetGuestNetplayRoom netplay_room;
    NetGuestPlayers netplay_players;     // who is in it, as its guests last heard
    // The room listed on the LAN (net_access_guest_set_lan_room).
    bool          lan_room = false;
    std::string   lan_host_name;
    std::string   lan_game;
    std::vector<uint8_t> netplay_in;     // a guest's link frame with its `from` rewritten (sized at creation)
};

// `info`: this device (its name is what discovery shows). `trust_path`: the
// paired devices file (net_trust.h: loaded now; changes saved at once).
bool net_access_create(NetAccess* access, uint16_t port, const NetDeviceInfo* info, const NetKeypair* identity,
                       const char* trust_path);
void net_access_destroy(NetAccess* access);
void net_access_set_verify_build(NetAccess* access, NetVerifyBuildFn verify, void* user);

// One event per call; call until false, once per frame.
bool net_access_poll(NetAccess* access, NetAccessEvent* event);

// What a `pairing_requested` peer will get here (its ticks, as the user
// changes them before the code is typed). Kept to what we offer and it uses.
// False if that peer isn't asking.
bool net_access_set_pairing_grants(NetAccess* access, uint32_t peer, NetCaps grants);
// Refuses a request and closes it; that device isn't asked about again until
// this NetAccess is made again.
void net_access_refuse_pairing(NetAccess* access, uint32_t peer);
// GENERATE PAIRING CODE: makes a code (written to `code`, 10 bytes) and shows
// it until net_access_end_code or NET_ACCESS_REQUEST_SECONDS (code_expired):
// it waits on this network and in its slot's room on the beacon (and the
// signaling server). A device that asks while it's shown pairs with it,
// granted `grants` ∩ what it uses (FILE TRANSFER and SETTINGS off for an
// unsigned build); the code then ends (one code, one device). A new call
// replaces the code.
bool net_access_show_code(NetAccess* access, NetCaps grants, char* code);
void net_access_set_shown_grants(NetAccess* access, NetCaps grants);
void net_access_end_code(NetAccess* access);

// To an authorized peer. A control payload's first byte is its message type,
// NET_MESSAGE_FIRST_APP or above.
bool net_access_send(NetAccess* access, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size);
void net_access_close(NetAccess* access, uint32_t peer);

// Forget a device (saved at once). A connected device is told (unpair: it
// forgets this host too) and its connections are closed; one that isn't
// connected is only forgotten here.
void net_access_remove_device(NetAccess* access, uint32_t device);
// Changes what a device may use here (saved at once); a connected device is
// told (a new welcome).
void net_access_set_grants(NetAccess* access, uint32_t device, NetCaps grants);
// What an authorized peer may use now: grant ∩ our offers ∩ its uses (0 if
// it isn't authorized: a paired link too).
NetCaps net_access_peer_caps(const NetAccess* access, uint32_t peer);
// How the connection to an authorized peer is doing (ping). False if it isn't.
bool net_access_peer_stats(const NetAccess* access, uint32_t peer, NetLinkStats* stats);
// How long nothing has come from a real session's or a guest's `peer`, in ms
// (net_host_peer_silent_ms); 0 for anything else. From NET_SESSION_SILENT_MS
// the device is held (its pads at rest) until it speaks again or
// NET_SESSION_HOLD_MS ends it (`closed`).
uint32_t net_access_peer_silent_ms(const NetAccess* access, uint32_t peer);
// Reliable bytes still on their way to that peer (net_host_peer_pending).
size_t net_access_peer_pending(const NetAccess* access, uint32_t peer);
bool net_access_peer_address(const NetAccess* access, uint32_t peer, NetAddress* address);

// Paired devices may reach this host across the internet through a beacon
// (net_beacon.h): `servers` = its addresses (net_address_resolve), count 0 = off.
void net_access_set_beacon(NetAccess* access, const NetAddress* servers, uint32_t count);
NetBeaconStatus net_access_beacon_status(const NetAccess* access);
// Browsers too (WebRTC): the beacon's signaling `url` (net_signal_url) and its
// STUN (net_signal_stun); "" turns it off. False if this build has no WebRTC.
bool net_access_set_signal(NetAccess* access, const char* url, const char* stun);
NetSignalStatus net_access_signal_status(const NetAccess* access);
// Guest links. Opens `link` (or replaces the open one: the old token stops
// working, connected guests stay) with `players` and `spectators` seats
// (net_access_guest_set_seats' rule). Its meeting id and signaling room join
// the beacon's.
void net_access_guest_open(NetAccess* access, const NetGuestLink* link, uint32_t players, uint32_t spectators);
// Lists the guest session on the beacon (or replaces the listed one, as
// net_access_guest_open does): `owner_key` is net_guest_public_link_make's
// (copied: the caller wipes its own), the seats are the session's, one set
// for both ways in. `info`: the mode, the game, the core (beacon_wire.h); its
// seats and host check are filled in here and kept up to date. Needs the
// signaling (net_access_set_signal). False, and nothing changes, if a text
// isn't one the beacon takes (beacon_room_text_allowed) or a field breaks its rule.
bool net_access_public_open(NetAccess* access, const uint8_t* owner_key, const BeaconRoomInfo* info, uint32_t players,
                            uint32_t spectators);
// The room shows something else now (another game). False as above.
bool net_access_public_set_info(NetAccess* access, const BeaconRoomInfo* info);
// Off the list: whoever is in stays in, the private link stays open; those
// still asking through it are told the room ended. The session goes on until
// net_access_guest_close, which does this too.
void net_access_public_close(NetAccess* access);
// How the public room is doing, to show.
struct NetAccessPublicState
{
    NetSignalPublicStatus status = NetSignalPublicStatus::off;
    char          name[NET_DEVICE_NAME_MAX + 1] = {};   // the name the beacon gave it, "" before the first answer
    bool          refused = false;    // its last answer was a refusal, `refusal` (with `listed`: it still shows
    BeaconRefusal refusal = BeaconRefusal::PUBLIC_FULL;   // what was published before)
};
void net_access_public_state(const NetAccess* access, NetAccessPublicState* state);
// The two caps, together at most NET_GUEST_MAX_SEATS (spectators give way
// first) and at least one seat (a player). Fewer seats never drop anyone or
// change anyone's role: they only turn newcomers away.
void net_access_guest_set_seats(NetAccess* access, uint32_t players, uint32_t spectators);
// The seats now (net_guest.h's NetGuestSeats): each cap and how many guests
// hold one. The one source for every count shown (REMOTE PLAY, the invite
// page's upload).
NetGuestSeats net_access_guest_seats(const NetAccess* access);
// No seat left for a newcomer: both roles are taken up to their caps.
bool net_guest_seats_full(const NetGuestSeats* seats);
// Tells the guest (bye: kicked) and closes it. It may come back with the link
// (Andrés, 2026-12-01: a kick is "out now", BAN is the refusal).
void net_access_guest_kick(NetAccess* access, uint32_t peer);
// BAN: as a kick, and the guest's key is refused for the rest of this guest
// session (until net_access_guest_close; a new link with
// net_access_guest_open keeps it). Coming back it gets the kicked bye
// (NetClientRefusal::guest_kicked): no words of its own. Guests only (a
// paired device is unpaired instead); nothing is saved. A guest's key is a
// throwaway per run of its app: a restarted app gets in again, on purpose
// (Andrés: bans are for netplay and short join sessions, worth little effort).
void net_access_ban_guest(NetAccess* access, uint32_t peer);
// The session ends: every guest is told (bye: ended) and closed, the link and
// its rooms go, the banned list is forgotten.
void net_access_guest_close(NetAccess* access);
uint32_t net_access_guest_count(const NetAccess* access);
// Makes the guest session a netplay room (`room`: mode, seats clamped to
// 1..NET_GUEST_NETPLAY_MAX_SEATS, our core as net_guest_core_set makes it),
// or not (nullptr). For the guests that come from then on: set it with the
// link, before anyone joins (a new core is a new session). It ends with the
// session (net_access_guest_close).
void net_access_guest_set_netplay(NetAccess* access, const NetGuestNetplayRoom* room);
// The host's game starts over in the same room (HARD RESET, RELOAD): its core
// begins a new netpacket session, so every linked guest hears the room again
// (its seat stays) and says its core again, which starts its own over too.
void net_access_guest_netplay_restart(NetAccess* access);
// The guest at `peer` is closed because it stopped taking what we send. Its
// seat is free at once.
void net_access_guest_drop_stalled(NetAccess* access, uint32_t peer);
// Lists the netplay room on the LAN (`host_name`: this device as its guests
// see it; `game`: the card's title), so devices there find it and ask to
// join; nullptr stops. The core's build and the game's CRC-32 and size are
// the netplay room's. Only a netplay room is listed (with none set, ROOMS
// goes unanswered); it ends with the session (net_access_guest_close).
void net_access_guest_set_lan_room(NetAccess* access, const char* host_name, const char* game);
// The host's user answered the ask (LAN or public room) at `peer` (ACCEPT or REFUSE, the
// card's HOLD START). `key`: the asker's, as shown (the network lock was let
// go meanwhile: another may have taken the peer). False when that ask isn't
// there any more. Acted on at the next poll.
bool net_access_guest_answer(NetAccess* access, uint32_t peer, const uint8_t* key, bool accept);
// The ask at `peer`, or nullptr (`guest_name`, `key`, `guest_public`, `since`: when it asked).
const NetAccessPeer* net_access_guest_asking(const NetAccess* access, uint32_t peer);
// The seconds the ask at `peer` still waits (`now`: net_seconds), for the bar
// on its card; 0 if there is none.
double net_access_guest_ask_left(const NetAccess* access, uint32_t peer, double now);
// The seat of the guest at `peer` (0: none, or not a guest).
uint8_t net_access_guest_netplay_seat(const NetAccess* access, uint32_t peer);
// The guest at `peer` may send and get link traffic now (seated, check passed).
bool net_access_guest_netplay_ready(const NetAccess* access, uint32_t peer);
// The seats whose guests may take link traffic now (net_guest_netplay_route's
// `seated`): written to `seats` (NET_GUEST_NETPLAY_MAX_SEATS of room), the count returned.
uint32_t net_access_guest_netplay_seated(const NetAccess* access, uint16_t* seats);
// The peer in `seat` (any seated guest, its check passed or not), or NET_NO_PEER.
uint32_t net_access_guest_netplay_peer(const NetAccess* access, uint16_t seat);
// Real sessions now (authorized and guests: what NET_MAX_SESSIONS counts) and
// paired links.
uint32_t net_access_session_count(const NetAccess* access);
uint32_t net_access_link_count(const NetAccess* access);
// The device with `key` holds a paired link to us now (it's there).
bool net_access_device_linked(const NetAccess* access, const uint8_t* key);
// The open link's room is on the beacon (its signaling answered our JOIN):
// guests coming through WebRTC can find us, and its card can be uploaded.
bool net_access_guest_ready(const NetAccess* access);
// The guest at `peer`, or nullptr.
const NetAccessPeer* net_access_guest(const NetAccess* access, uint32_t peer);
// What a guest at `level` may send on `channel` (the rule above): the rest is
// dropped (dropped_by_access). Never a console start: that is the owner's.
// `room`: the session is a netplay room: its guests run their own console, so
// never the stream's messages. `netplay`: it is seated there and its check
// passed (only then link frames). The netplay messages on control are read
// before this.
bool net_access_guest_may_send(NetGuestLevel level, bool room, bool netplay, NetChannel channel, const uint8_t* data,
                               size_t size);

// The two together, for a status line: can paired devices reach us from
// outside? `registered` when the UDP registration holds or the signaling
// socket is in its rooms (a browser has only the latter); `symmetric_nat`
// when UDP found one (WebRTC may not get through it either); otherwise
// whichever says more (waiting, unreachable).
NetBeaconStatus net_access_internet_status(const NetAccess* access);
