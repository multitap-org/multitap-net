#pragma once

// The client side: connect to another device (the host here), pair by
// typing the code it shows, or be welcomed as a device it already paired.
// On top of net_session.h and net_trust.h (the paired devices, shared with
// this device's host side), running net_pairing.h's flow.
//
// We say who we are first (hello). A host we connect to without pairing must
// be one we paired with: its device key is checked against our list, so a
// machine pretending to be it (with any other key) is refused even if it
// welcomes us. To pair, we ask (pair_ask) and the host shows a code; our user
// types it (net_client_enter_code, after `code_needed`), and the host's key is
// added to the list when the host confirms. What the host lets us use comes
// with its welcome (stored as `granted`); what we let it use here we send
// (grant) at every connection and whenever it changes (net_client_set_grants).
//
// As a guest (net_guest.h, net_client_join_guest) there's no list: the link's
// token is what proves the host is the one it names. For that connection the
// session uses a throwaway key (made once per run, never saved) instead of
// ours, so the host can't tie a guest to this device, and a host that banned
// us refuses the same key if we come back.
//
// A guest says its app right behind its hello (net_guest.h, netplay app), and
// the game it has (net_client_set_guest_game). In a netplay room the host then
// sends the room and our seat (`netplay_room`) right after the welcome
// (`ready`), and who is in it (`netplay_players`) then and whenever that
// changes; when our game runs we say its core
// (net_client_guest_send_core) and the host answers `netplay_core_ok`, or
// closes with its bye (netplay_core / netplay_build in `closed`'s
// guest_bye). Link frames (NetChannel::link) flow from then until
// net_client_guest_send_stopped. A piccoletto (any app but piccolo) is
// refused (guest_netplay_app) before the welcome.
//
// A room found on the LAN (net_room_list.h) is asked instead
// (net_client_ask_room): a direct connection, the same throwaway key, and
// netplay ask in place of the hello. The client then waits (state `waiting`)
// until the host's user answers: the welcome and the room follow as for a
// link, or `refused` guest_refused. With no token the host's MACs can't be
// checked: its key must start with the room's key id instead.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_beacon.h"
#include "net_beacon_lookup.h"
#include "net_guest.h"
#include "net_pairing.h"
#include "net_signal.h"
#include "net_session.h"
#include "net_trust.h"

enum class NetClientState
{
    idle,
    meeting,      // across the internet: asking the beacon, punching (net_beacon.h)
    connecting,   // ENet + Noise handshake
    waiting,      // secured, hello sent, waiting for welcome / pairing_needed
    code_wait,    // pair_ask sent: waiting for our user's code (net_client_enter_code)
    pairing,      // pair_request sent
    confirming,   // pair_confirm sent, waiting for the result
    ready,        // authorized: messages flow
};

enum class NetClientRefusal
{
    none,
    not_paired,       // the host doesn't know us and we didn't ask to pair
    pairing_closed,   // the host isn't pairing now
    wrong_code,       // our user typed the code wrong NET_PAIRING_MAX_FAILURES times
    refused,          // the host's user refused us
    unknown_host,     // it welcomed us but its key isn't one we paired with
    connection,       // the connection failed or dropped
    beacon_unreachable,   // across the internet: no beacon server answered
    host_offline,     // across the internet: the beacon doesn't know the host (not running, internet off there)
    no_route,         // across the internet: the beacon introduced us, but no path got through the NATs
    guest_full,       // guest: every seat is taken; paired: the host has no place now (NetMessage::full)
    guest_link,       // guest: the link doesn't work any more (the session ended, or the host made a new one)
    guest_kicked,     // guest: the host kicked us, or banned us (net_access_ban_guest: refused for the rest of its session)
    guest_netplay_app,     // guest: it's a netplay room, and those take piccolo only
    guest_netplay_core,    // guest: a netplay room, and our game runs another core than the host's (an older host: or version)
    guest_netplay_build,   // guest: a netplay room, an older host, and our game runs another build of its core
    guest_refused,         // guest: a LAN ask (net_client_ask_room) or a public room's guest the host refused,
                           // or let wait too long
    guest_other_host,      // guest: a public room, and the device that answered isn't the listed host
};

// A stable key per refusal ("net_refused_not_paired"; "" for none): the key
// both apps give its words in their strings table (localization_find), so
// piccolo and piccoletto say the same thing, translated. The key never changes
// once shipped; a new refusal gets a new key.
const char* net_client_refusal_key(NetClientRefusal refusal);
// The English words for that key (what the apps' tables carry as the English
// text): for logs and for an app without a table. "" for none.
const char* net_client_refusal_english(NetClientRefusal refusal);

enum class NetClientEventType
{
    none,
    ready,        // authorized (`newly_paired` if it just happened); `device` in our list; `caps`, `host`, `host_signed`
    caps,         // the host changed what we may use there (`caps`)
    code_needed,  // pairing: show TYPE THE CODE SHOWN ON <host.name> (`retry`: the last one was wrong)
    refused,      // `refusal`; the connection is closed
    message,      // from the host: `data`/`size` on `channel`
    closed,       // the host went away after ready
    unpaired,     // the host unpaired us: it's gone from our list too (`closed` follows when it closes)
    netplay_room,     // guest, after `ready`: a netplay room (`netplay_room`), our seat `netplay_seat`
    netplay_core_ok,  // guest: the host took our core (`netplay_unverified`: not the same build, warn)
    netplay_players,  // guest: who is in the netplay room changed (the client's netplay_players has them)
};
// (A guest's `ready` and `caps` carry `guest` and `guest_level`; its `closed`
// says why in `guest_bye` when the host said.)

struct NetClientEvent
{
    NetClientEventType type = NetClientEventType::none;
    NetClientRefusal   refusal = NetClientRefusal::none;
    bool           newly_paired = false;
    bool           retry = false;    // code_needed
    int32_t        device = -1;
    NetCaps        caps = 0;         // what the host lets us use (to show; it enforces)
    NetDeviceInfo  host;             // ready / code_needed: what the host said about itself
    bool           host_signed = false;
    // ready / code_needed: the host's device key (from the handshake), so a
    // frontend holds the host by its key, as the paired list does (names
    // repeat). Zero for every other event.
    uint8_t        host_key[NET_KEY_SIZE] = {};
    NetChannel     channel = NetChannel::control;
    const uint8_t* data = nullptr;   // message: valid until the next poll
    size_t         size = 0;
    bool           guest = false;
    NetGuestLevel  guest_level = NetGuestLevel::watch;
    NetGuestBye    guest_bye = NetGuestBye::none;
    // closed / refused: the connection went silent (the host gone or out of
    // reach), not closed or refused by the host on purpose.
    bool           timed_out = false;
    NetGuestNetplayRoom netplay_room;   // netplay_room
    uint8_t        netplay_seat = 0;    // netplay_room
    bool           netplay_unverified = false;   // netplay_core_ok
};

// What a *_named call starts once its beacon's addresses are known.
enum class NetClientNamedGoal : uint8_t
{
    connect,   // net_client_connect_beacon
    pair,      // net_client_pair_beacon
    guest,     // net_client_join_guest
};

// net_client_unpair_when_reachable's connection.
enum class NetClientUnpair : uint8_t
{
    none,
    connecting,   // to the host being forgotten, to tell it
    closing,      // told (or the address answered as another device): its close is FORGET's too
};

// How the last FORGET ended (net_client_unpair, net_client_unpair_when_reachable).
enum class NetClientForget : uint8_t
{
    none,        // no FORGET yet (or one still running)
    told,        // the host was told: it forgot us too
    here_only,   // it couldn't be told (not reachable, refused, another device answered): only our list
};

struct NetClient
{
    NetSession     session;
    NetTrustCopy   paired;               // our copy of the paired devices (net_trust.h: shared with the host side)
    NetDeviceInfo  info;                 // ours: name (as the host will show it), kind, offers, uses, build proof
    std::string    name;                 // info.name
    NetVerifyBuildFn verify_build = nullptr;
    void*          verify_user = nullptr;
    uint8_t        our_key[NET_KEY_SIZE] = {};
    NetClientState state = NetClientState::idle;
    uint32_t       peer = NET_NO_PEER;
    bool           pair = false;         // this connection may pair (net_client_connect / net_client_pair_beacon)
    bool           has_code = false;     // a code typed before connecting (net_client_pair_beacon)
    uint32_t       failures = 0;         // codes our user typed wrong on this connection
    // Presence (net_client_ask_presence): per host in our list, registered on
    // the beacon at the last answer (1) or not (0); empty = never asked.
    std::vector<uint8_t> online;
    std::vector<uint8_t> online_pending;   // this round's answers, OR'ed over the servers
    uint64_t       presence_base = 0;     // the round's first nonce (one per 8 hosts)
    bool           presence_answered = false;   // a beacon answered once (an old one never does: unknown)
    uint32_t       lists_revision = 0;    // moves on whenever `paired`, `online` or presence_answered may have changed
    NetAddress     presence_servers[NET_BEACON_MAX_SERVERS];   // the round's beacon: answers count only from it
    uint32_t       presence_server_count = 0;
    // net_client_presence_step: the beacon's name, its lookup, and when each comes again.
    std::string    presence_beacon;
    NetBeaconLookup presence_lookup;
    double         presence_lookup_next = 0.0;
    double         presence_next = 0.0;
    bool           welcome_pending = false;   // paired (pair_result ok): `ready` waits for the welcome
    char           code[NET_PAIR_CODE_DIGITS + 1] = {};
    uint8_t        host_key[NET_KEY_SIZE] = {};
    uint8_t        handshake_hash[NET_HASH_SIZE] = {};
    NetDeviceInfo  host;                 // what the host said (welcome / pairing_needed)
    bool           host_signed = false;
    NetCpace       cpace;                // between pair_request and pair_response
    uint8_t        isk[NET_CPACE_ISK_SIZE] = {};
    int32_t        device = -1;
    NetCaps        caps = 0;             // what the host lets us use
    std::vector<uint8_t> out;
    NetBeaconClient beacon;
    bool           via_beacon = false;   // this connection went through the beacon
    bool           closing = false;      // net_client_close asked for this connection's end: nothing else is tried
    // WebRTC through the beacon's signaling (net_signal.h): the hosts that
    // are browsers, or when UDP didn't get through.
    NetSignal      signal;
    std::string    signal_url;           // "" = no signaling (net_client_set_signal)
    std::string    signal_stun;
    bool           via_signal = false;   // this connection is WebRTC, signaled by the beacon
    bool           udp_host_offline = false;   // the beacon said so over UDP before WebRTC was tried
    uint8_t        meet_key[NET_KEY_SIZE] = {};   // the host being met through the beacon
    bool           meet_pairing = false; // met in its pairing room (net_client_pair_beacon)
    bool           expect_key = false;   // the host must turn out to have meet_key
    // Guest links.
    bool           guest = false;        // this connection is a guest link's
    NetGuestLink   guest_link;
    bool           has_host_check = false;   // a public room's guest (net_client_join_public)
    uint8_t        host_check[NET_GUEST_HOST_CHECK_SIZE] = {};
    NetKeypair     guest_identity;       // throwaway, made at the first guest join of this run
    bool           has_guest_identity = false;
    NetKeypair     home_identity;        // ours, put back when the guest connection ends
    NetGuestLevel  guest_level = NetGuestLevel::watch;
    NetGuestBye    guest_bye = NetGuestBye::none;   // what the host said before closing
    bool           netplay = false;      // the host said its netplay room (netplay_room)
    NetGuestNetplayRoom netplay_room;
    uint8_t        netplay_seat = 0;
    bool           netplay_core_ok = false;   // the host took our core: link frames flow
    bool           netplay_unverified = false;
    NetGuestPlayers netplay_players;     // who is in the room, the host first; empty until it says so
    bool           has_guest_game = false;    // the game a guest connection says (net_client_set_guest_game)
    NetGuestGame   guest_game;
    bool           guest_asking = false;  // this guest connection is a LAN ask (net_client_ask_room)
    uint8_t        ask_key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // the room's: the host's key must start with it
    // FORGET of a host that isn't connected but answers (net_client_unpair_when_reachable).
    NetClientUnpair unpair_phase = NetClientUnpair::none;
    // The last FORGET's end, and how many have ended (an app shows "REMOVE
    // THIS DEVICE ON IT TOO" when one ends here_only).
    NetClientForget forget_result = NetClientForget::none;
    uint32_t       forget_count = 0;
    uint8_t        unpair_key[NET_KEY_SIZE] = {};
    // The *_named calls: state `meeting` while `lookup` runs for them.
    NetBeaconLookup lookup;
    bool           named_wanted = false;   // a *_named call waits for the lookup
    std::string    named_beacon;
    NetClientNamedGoal named_goal = NetClientNamedGoal::connect;
    uint8_t        named_key[NET_KEY_SIZE] = {};   // connect: the host, by key (the list may change during the lookup)
    bool           named_gone = false;   // connect: that host was forgotten meanwhile
    char           named_code[NET_PAIR_CODE_DIGITS + 1] = {};
    NetGuestLink   named_guest;
    bool           named_has_check = false;
    uint8_t        named_check[NET_GUEST_HOST_CHECK_SIZE] = {};
    // How this connection reached the host, for its record (net_trust.h:
    // address, beacon): net_client_connect's address, or a *_named call's beacon.
    NetAddress     direct_address;
    std::string    reach_beacon;
    // net_client_set_name while a connection runs: its `name`, taken when the
    // next one starts.
    NetDeviceInfo  next_name;
    bool           has_next_name = false;
    // net_client_set_timeout: how fast a direct connection gives up on a
    // host that stops answering (0 = ENet's defaults).
    uint32_t       timeout_ping_ms = 0;
    uint32_t       timeout_ms = 0;
    bool           link = false;         // a paired link (net_client_set_link): link_hello, no grant
};

// `info`: this device (its name is what the host shows). `trust_path`: the
// paired devices file (net_trust.h).
bool net_client_create(NetClient* client, const NetKeypair* identity, const NetDeviceInfo* info,
                       const char* trust_path);
void net_client_destroy(NetClient* client);
void net_client_set_verify_build(NetClient* client, NetVerifyBuildFn verify, void* user);
// This device's name changed (SETTINGS): the hosts see it from the next
// connection on (now if none runs; a connection that runs keeps the name its
// hello carried: pairing binds it). Cut and cleaned as net_device_info_set_name.
void net_client_set_name(NetClient* client, const char* name);

// How fast the connections give up on a host that stops answering, from the
// next one on (net_host_peer_set_timeout): a ping after `ping_ms` of
// silence, gone (`closed`, or `refused` connection while connecting) after
// `timeout_ms` unanswered. A direct one (net_client_connect) from its start,
// one through the beacon (UDP or WebRTC) once it's secured. 0, 0 = the
// defaults: ENet's 5 to 30 s (WebRTC's own 10-15 s) while connecting, a
// session's once ready (below). A paired link that only says who is there
// (net_paired_links.h) wants it short.
void net_client_set_timeout(NetClient* client, uint32_t ping_ms, uint32_t timeout_ms);
// A connection that isn't a link and has no timers of its own (above) is a
// session: once `ready` it holds through a silence (net_timing.h): pinged
// every NET_SESSION_PING_MS, closed (`closed`, timed_out) only after
// NET_SESSION_HOLD_MS without a word from the host. How long nothing has come
// from the host, in ms (net_host_peer_silent_ms); from NET_SESSION_SILENT_MS
// the app shows it's trying (piccoletto: CONNECTING held, a countdown). 0
// when not ready.
uint32_t net_client_silent_ms(const NetClient* client);
// This client is a paired link (net_paired_links.h): its hello says so
// (link_hello), so the host counts it apart and shows it nowhere, and it
// sends no grant (it only listens). From the next connection on.
void net_client_set_link(NetClient* client, bool link);

// Connects to the host at `address`. `pair` false: it must know us (`ready`
// or `refused` not_paired). `pair` true: if it doesn't know us we ask, and
// `code_needed` says to show where the code is; then net_client_enter_code.
bool net_client_connect(NetClient* client, NetAddress address, bool pair);
// The code our user typed (as the host shows it). False unless we're
// waiting for one or it isn't 9 digits. `ready` (newly_paired) or a new
// `code_needed` (retry: it was wrong; the host shows a new one) follows.
bool net_client_enter_code(NetClient* client, const char* code);
// What the device at `device` in our list may use here (saved at once; told
// at once if we're connected to it, else at the next connection).
void net_client_set_grants(NetClient* client, uint32_t device, NetCaps grants);
// Across the internet: to the host at `device` in our paired list, through a
// beacon (`servers`: its addresses, net_address_resolve). `ready` or `refused`
// follows as with net_client_connect.
// The same flow whatever the transport (Andrés): UDP first (hole punching);
// if that fails (or `count` is 0, as in a browser) and signaling is set,
// WebRTC through the beacon's signaling. The refusals are the same either way.
bool net_client_connect_beacon(NetClient* client, const NetAddress* servers, uint32_t count, uint32_t device);
// Pairs across the internet with the host showing `code` (GENERATE PAIRING
// CODE there): we meet it in the pairing room of the code's slot on the
// beacon, then pair with that code. UDP when `count` > 0, else WebRTC through
// the signaling (a browser). A wrong code: `code_needed` (retry).
bool net_client_pair_beacon(NetClient* client, const NetAddress* servers, uint32_t count, const char* code);
// Joins the session of a guest link (net_guest_link_parse) through a beacon:
// UDP first, else WebRTC through the signaling (net_client_set_signal), as
// net_client_connect_beacon. `ready` (guest) or `refused` follows.
bool net_client_join_guest(NetClient* client, const NetGuestLink* link, const NetAddress* servers, uint32_t count);

// Joins a public room (net_public_list.h): as net_client_join_guest, but its
// token proves nothing, so the device met must be the one of `host_check`
// (net_guest_host_check; the list says it). Another one answering over UDP
// (anybody can register the room's meeting id) is hung up on and the join
// goes on through WebRTC; there it is `refused` guest_other_host. The host
// asks its user about every guest of a public room: `ready` may take
// NET_ACCESS_ASK_SECONDS, or `refused` guest_refused comes.
bool net_client_join_public(NetClient* client, const NetGuestLink* link, const uint8_t* host_check,
                            const NetAddress* servers, uint32_t count);

// The game this device has for the room it is about to join or ask for
// (net_guest_game_set), or none (nullptr): what the next guest connection says
// by a link, a public room or a LAN ask, so the host's user sees it. Call it
// before those; it stays until changed.
void net_client_set_guest_game(NetClient* client, const NetGuestGame* game);

// Asks to join the netplay room a ROOM reply named (net_room_list.h): a
// direct connection to `address` (where its host listens) as a guest, with
// our throwaway key; the host's key must start with `key_id` (else `refused`
// unknown_host). `ready` (guest) once its user accepts, or `refused`
// (guest_refused when it refused or let us wait too long). False if the
// client isn't idle.
bool net_client_ask_room(NetClient* client, NetAddress address, const uint8_t* key_id);

// The beacon's calls above by the beacon's name ("name" or "name:port", the frontend's
// setting or the one a host was paired through), looked up on the client's
// own thread so the caller never waits for DNS (both apps had their own lookup
// thread). The signaling is set from the name too (net_client_set_signal with
// net_signal_url / net_signal_stun). The client is `meeting` from the call on;
// net_client_close drops the lookup's result. A lookup that fails still tries
// WebRTC through the signaling; if nothing can start, `refused`
// beacon_unreachable. In a browser there is no lookup (no UDP): WebRTC at once.
// False if the client isn't idle, `beacon` is empty or the rest is wrong (as
// the calls above).
bool net_client_connect_beacon_named(NetClient* client, const char* beacon, uint32_t device);
bool net_client_pair_beacon_named(NetClient* client, const char* beacon, const char* code);
bool net_client_join_guest_named(NetClient* client, const char* beacon, const NetGuestLink* link);
bool net_client_join_public_named(NetClient* client, const char* beacon, const NetGuestLink* link,
                                  const uint8_t* host_check);

// Asks the beacon which of our paired hosts are registered now (online
// across the internet): `online` follows as the answers come in (polled with
// net_client_poll). Any time, connected or not.
void net_client_ask_presence(NetClient* client, const NetAddress* servers, uint32_t count);

// The same by the beacon's name, called over and over (`now`: net_seconds):
// looks `beacon` up without waiting, again every
// NET_CLIENT_PRESENCE_LOOKUP_SECONDS until it resolves, then asks every
// `every` seconds. Another name, or "" (nobody is asked), forgets what was online.
constexpr double NET_CLIENT_PRESENCE_LOOKUP_SECONDS = 10.0;
void net_client_presence_step(NetClient* client, const char* beacon, double now, double every);

// The beacon's signaling (net_signal_url / net_signal_stun); "" = none.
void net_client_set_signal(NetClient* client, const char* url, const char* stun);
bool net_client_poll(NetClient* client, NetClientEvent* event);
// Only when ready. A control payload starts with its type (NET_MESSAGE_FIRST_APP or above).
// NetChannel::link only as a guest the host's netplay room took the core of
// (`netplay_core_ok`): frames (net_guest_write_netplay_frame), and the
// unreliable ones on input (net_guest_write_netplay_fast).
bool net_client_send(NetClient* client, NetChannel channel, const uint8_t* data, size_t size);
// A guest in a netplay room (after `netplay_room`): our game runs `core`
// (net_guest_core_set), again when it runs another; `netplay_core_ok` or the
// host's bye follows. False otherwise.
bool net_client_guest_send_core(NetClient* client, const NetGuestCore* core);
// Our game stopped: no link frames until the next core. False unless a
// netplay room's guest.
bool net_client_guest_send_stopped(NetClient* client);
void net_client_close(NetClient* client);

// How the connection to the host is doing (ping). False unless ready.
bool net_client_stats(const NetClient* client, NetLinkStats* stats);
// Reliable bytes still on their way to the host (net_host_peer_pending); 0 unless ready.
size_t net_client_pending(const NetClient* client);

// Unpairs from the host at `device` in our list (saved at once). If we're
// connected to it now it's told (it forgets us too) and the connection
// closes; if not, it's only forgotten here. False if there's no such host.
bool net_client_unpair(NetClient* client, uint32_t device);

// FORGET that tells the host whenever it can (a one-sided forget leaves the
// other list wrong, and pairing again then fails with unknown_host). Connected
// to it now: told at once (net_client_unpair). Not connected, the client idle
// and `address` given (where it answers now: a LAN discovery reply, null if
// none): we connect there as a paired device, tell it, and forget it; if it
// can't be told (no answer, refused, another device at that address) it's
// forgotten here only. Otherwise only here. That connection's events never
// reach the caller (its end shows as the list without the host:
// paired.generation moves on); while it runs the client is busy
// (net_client_unpairing; net_client_connect fails). False if there's no such
// host.
bool net_client_unpair_when_reachable(NetClient* client, uint32_t device, const NetAddress* address);
// Its end: forget_result and forget_count (told, or here only).
// net_client_unpair_when_reachable's connection is running.
bool net_client_unpairing(const NetClient* client);
