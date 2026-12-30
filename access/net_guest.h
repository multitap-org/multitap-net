#pragma once

// Guest links (Andrés, 2026-11-22): a piccolo
// streaming a game makes a link anyone can open to join it at once, with no
// pairing and nothing saved on either side. As pure functions: the link, what
// both sides derive from it, the messages that prove it, the card's body.
// net_access.h (host) and net_client.h (guest) run the flow.
//
// The link: https://<beacon>/join/<room>#<token>
// - token: 26 base32 characters (130 random bits), after the '#': browsers
//   never send it, so no server sees it. It is the key.
// - From the token (BLAKE2b; the beacon's PROTOCOL.md "Guest links" has the
//   same, with the same test vectors):
//     card key   = BLAKE2b-256("multitap guest card v1" || token)
//     room       = 13 base32 characters of BLAKE2b-256("multitap guest room v1" || card key)
//     meeting id = BLAKE2b-128("multitap guest v1" || room): UDP MEET and the signaling room
//     signal key = BLAKE2b-256("multitap guest signal v1" || token): seals the signaling blobs
//     mac key    = BLAKE2b-256("multitap guest mac v1" || token): the proofs below
//   The beacon sees the room and, when the card is uploaded, the card key;
//   neither gives a way in.
//
// The handshake (agreed with piccolo-network): the guest connects as any
// client does (Noise XX), with a throwaway key made for this connection. Right
// after the handshake it proves it has the token, bound to this connection:
//   guest -> host  guest_hello    MAC("guest client" || handshake hash) + its app's name
//   host -> guest  guest_welcome  MAC("guest host" || handshake hash) + level
//              or  guest_full     MAC("guest host" || handshake hash): no free seat
//   host -> guest  guest_bye      reason (kicked / ended), then it closes
// The host checks the guest's MAC in constant time before giving it anything;
// a wrong or old token is closed quietly (no reply, no dialog). The guest
// checks the host's MAC before it believes anything: the token is the only
// thing that tells it this is the host the link names. The welcome comes
// again when the host changes the level.
//
// Netplay (NETPLAY in the apps; Andrés, 2026-12-28; below "Netplay rooms"):
// right after its hello a guest says which app it is and the game it has
// (netplay app), and a netplay room answers with the room, the guest's seat
// and who is in it.
//
// Other forms of the same link (the join page passes them on):
//   piccoletto://join/<room>?t=<token>[&b=<beacon>]     (Android's intent)
//   piccolo://join/<room>#<token>
//   ...#join=<room>.<token>[&b=<beacon>]                (piccoletto web's hash)

#include <cstddef>
#include <cstdint>
#include <vector>

#include "beacon_wire.h"
#include "net_noise.h"
#include "net_trust.h"

constexpr size_t NET_GUEST_TOKEN_SIZE = 26;      // base32 characters
constexpr size_t NET_GUEST_ROOM_SIZE = 13;       // base32 characters
constexpr size_t NET_GUEST_KEY_SIZE = 32;
constexpr size_t NET_GUEST_MAC_SIZE = 32;
constexpr size_t NET_GUEST_MAX_BEACON = 128;     // a beacon's host name in a link
constexpr size_t NET_GUEST_MAX_TITLE = 64;       // the card's title, bytes of UTF-8
constexpr size_t NET_GUEST_MAX_NAME = 32;        // a guest's app name, as the host shows it
constexpr size_t NET_GUEST_MAX_LINK = 256;
constexpr uint32_t NET_GUEST_MAX_SEATS = 8;      // NET_MAX_SESSIONS (net_access.h)
// The card upload's limits (the beacon refuses more).
constexpr size_t NET_GUEST_CARD_MAX_PNG = 256 * 1024;
constexpr uint32_t NET_GUEST_CARD_MAX_WIDTH = 1280;
constexpr uint32_t NET_GUEST_CARD_MAX_HEIGHT = 960;

enum class NetGuestMessage : uint8_t
{
    hello = 10,
    welcome = 11,
    full = 12,
    bye = 13,
    // Netplay (below): a second byte says which (NetGuestNetplay). One number
    // for all of them: 15 is the last free one under NET_MESSAGE_FIRST_APP.
    netplay = 14,
};

// What a guest may do: watch (the stream), or also play (a pad on a free port).
enum class NetGuestLevel : uint8_t
{
    watch = 0,
    play = 1,
};

enum class NetGuestBye : uint8_t
{
    none = 0,
    kicked = 1,     // KICK, or BAN (net_access_ban_guest): also what a banned guest gets coming back
    ended = 2,      // the session ended (END, the game closed, piccolo quit)
    // Netplay rooms (below). Today's apps read none of these (their reader
    // stops at `ended`): they see the close only.
    netplay_app = 3,     // a netplay room takes piccolo only (this guest is another app, or never said)
    netplay_core = 4,    // the guest's game runs another core (library_name), or another version of it
    netplay_build = 5,   // the same core and version, but another build of it
    ask_refused = 6,     // a LAN ask (netplay ask, below): the host refused it, it waited too long, or the
                         // guest is banned
};

struct NetGuestLink
{
    char     token[NET_GUEST_TOKEN_SIZE + 1] = {};
    char     room[NET_GUEST_ROOM_SIZE + 1] = {};
    uint8_t  card_key[NET_GUEST_KEY_SIZE] = {};
    BeaconId meeting = {};
    uint8_t  signal_key[NET_GUEST_KEY_SIZE] = {};
    uint8_t  mac_key[NET_GUEST_KEY_SIZE] = {};
};

// A new random link. False if there's no randomness.
bool net_guest_link_make(NetGuestLink* link);
// Everything from a token. False unless it's 26 base32 characters.
bool net_guest_link_from_token(const char* token, NetGuestLink* link);
void net_guest_link_wipe(NetGuestLink* link);

// A public room's link (the beacon's PROTOCOL.md, "Public rooms"): its token is
// on the beacon's list for anybody, so nothing derived from it proves who the
// host is. It starts one step earlier, at the owner key, which the host makes
// for this room and gives to the beacon only (PUBLISH):
//   owner key  = 32 random bytes
//   token      = 26 base32 characters of BLAKE2b-256("multitap public room v1" || owner key)
// and from the token on it is a guest link like any other. Never the private
// link's token: that one stays between the host and its guests.
constexpr size_t NET_GUEST_OWNER_KEY_SIZE = BEACON_OWNER_KEY_SIZE;
// A new owner key (to `owner_key`, the caller wipes it) and its link. False if
// there's no randomness.
bool net_guest_public_link_make(uint8_t* owner_key, NetGuestLink* link);
void net_guest_public_link_from_owner(const uint8_t* owner_key, NetGuestLink* link);

// Which device a public room's host is, in its room info:
//   host check = BLAKE2b-256("multitap public host v1" || meeting id || host's static public key)
// A guest compares it with the key it met in the handshake
// (net_client_join_public): anybody with the token can answer as the host.
constexpr size_t NET_GUEST_HOST_CHECK_SIZE = 32;
void net_guest_host_check(const BeaconId* meeting, const uint8_t* host_public_key, uint8_t* check);

// "https://<beacon>/join/<room>#<token>". Returns the length, 0 if it doesn't fit.
size_t net_guest_link_url(const NetGuestLink* link, const char* beacon, char* out, size_t capacity);

// A netplay room's link: the same, with "&m=<mode>&c=<core>" after the token
// (mode: "link", "rollback" or "cable"), so
// the beacon's join page offers piccolo (and piccolo in the browser with that
// core) instead of piccoletto. Like the token, it never reaches a server.
// `core`: the core's file name without "_libretro" and its extension
// ("lotusgba"), 1 to NET_GUEST_MAX_CORE_ID of a-z, 0-9, '_' and '-'. Returns
// the length, 0 if it doesn't fit or `core` isn't one.
constexpr size_t NET_GUEST_MAX_CORE_ID = 32;
enum class NetGuestNetplayMode : uint8_t;
size_t net_guest_link_url_netplay(const NetGuestLink* link, const char* beacon, NetGuestNetplayMode mode,
                                  const char* core, char* out, size_t capacity);

// Any form of the link (above), in either case (typed from piccolo's
// capitals: read in lowercase). `beacon` gets the beacon's host name when the
// link names one ("" when it doesn't: the default). False unless the room
// matches the token.
bool net_guest_link_parse(const char* text, NetGuestLink* link, char* beacon, size_t beacon_capacity);

// Whether `text` is a guest link at all (any form), without checking it.
bool net_guest_link_looks_like(const char* text);

// The proof for this connection (`handshake_hash`: NET_HASH_SIZE bytes).
void net_guest_mac(const NetGuestLink* link, bool from_host, const uint8_t* handshake_hash, uint8_t* mac);

// Messages. Writers return the size (0 if it doesn't fit); readers are false
// unless the payload is exactly that message.
size_t net_guest_write_hello(uint8_t* out, size_t capacity, const uint8_t* mac, const char* name);
bool   net_guest_read_hello(const uint8_t* data, size_t size, uint8_t* mac, char* name);
size_t net_guest_write_welcome(uint8_t* out, size_t capacity, const uint8_t* mac, NetGuestLevel level);
bool   net_guest_read_welcome(const uint8_t* data, size_t size, uint8_t* mac, NetGuestLevel* level);
size_t net_guest_write_full(uint8_t* out, size_t capacity, const uint8_t* mac);
bool   net_guest_read_full(const uint8_t* data, size_t size, uint8_t* mac);
size_t net_guest_write_bye(uint8_t* out, size_t capacity, NetGuestBye reason);
bool   net_guest_read_bye(const uint8_t* data, size_t size, NetGuestBye* reason);
constexpr size_t NET_GUEST_MAX_MESSAGE = 1 + NET_GUEST_MAC_SIZE + 1 + NET_GUEST_MAX_NAME;

// host -> guest, an application message in the stream range (a guest gets
// those): the port its pad plays on, or NET_GUEST_NO_PORT (watching: not
// joined yet, or no port free). Sent at join and whenever it changes.
constexpr uint8_t NET_GUEST_PORT_MESSAGE = 78;
constexpr uint8_t NET_GUEST_NO_PORT = 0xff;
size_t net_guest_write_port(uint8_t* out, size_t capacity, uint8_t port);
bool   net_guest_read_port(const uint8_t* data, size_t size, uint8_t* port);

// ---------------------------------------------------------------------------
// Netplay rooms (Andrés, 2026-12-28)
// ---------------------------------------------------------------------------
//
// LINK mode: the cores' netpacket (libretro) between piccolos, each running
// its own console. The host is netpacket client 0; each guest gets a seat,
// its client id 1..seats, and the host relays between guests (a star).
//
// ROLLBACK mode (Andrés, 2026-12-29): the same core and game on every device,
// only the pads cross. The same seats, core check and frames; a seat is a
// player, and the packets are net_rollback.h's instead of the core's.
//
// LINK CABLE mode (Andrés, 2026-12-29): ROLLBACK over two consoles joined by a
// cable, which every device runs both of. The same core, but each player's own
// game, save and state: the other one's console goes to both at the start
// (net_rollback.h). Every device needs both games; no message carries one.
//
// In every mode each side says its game: the room the host's, so a guest can
// pick the same one or one that goes with it, and the guest its own as it
// comes, so the host's user sees it when it asks. Only to show: nothing here
// refuses another game.
//
// The messages, all on control, all NetGuestMessage::netplay (14) and a
// second byte (NetGuestNetplay); every one has an exact size:
//   guest -> host  app      [14][1][NetAppKind][game]: sent right after the
//                           hello, in any room (an older host drops it). A
//                           netplay room waits for it before it answers the
//                           hello; any other app is told bye netplay_app and
//                           closed. A guest with no game to say sends it
//                           without [game], 3 bytes: the published piccoletto
//                           always does.
//   host -> guest  room     [14][2][mode][seat][seats][core][game]: right after
//                           the welcome (which stays as it was). A full room
//                           answers with guest_full instead of the welcome, as
//                           any full guest session does.
//   guest -> host  core     [14][3][core]: its game runs (and again when it
//                           runs another). The host checks it against its own
//                           (net_guest_core_check): another core is bye
//                           netplay_core and the close. Another version or
//                           build of the same one is let in with a warning
//                           (Andrés, 2026-12-30): a version often has the
//                           commit it was compiled at, so the same code can
//                           say two. Hosts before that refused those too
//                           (netplay_core / netplay_build).
//   guest -> host  stopped  [14][4]: its game stopped (no link traffic now).
//   host -> guest  core_ok  [14][5][unverified]: the check passed; unverified
//                           = 1 unless it is the same build (the app warns).
//   guest -> host  ask      [14][6][NetAppKind][name length][name][game]: a LAN ask
//                           (2026-12-29), instead of the hello: a guest that
//                           found the room on the local network (ROOM,
//                           net_discovery.h) has no token, so it asks. The host
//                           holds it (NET_ACCESS_ASK_SECONDS at most) until its
//                           user accepts: then the welcome and the room, as for
//                           a link's guest; or bye ask_refused. The welcome's
//                           and guest_full's MACs can't be checked without the
//                           token: an asking guest checks instead that the
//                           host's key starts with the ROOM's key id.
//   host -> guest  players  [14][7][count] + count times [seat][ready][name
//                           length][name]: who is in the room, the host first
//                           (seat 0, always ready), then the seats taken from
//                           the lowest. To every seated guest right after its
//                           room, and to all of them whenever a seat is taken,
//                           freed or changes ready (its core passed the check:
//                           link traffic flows). A guest's name is the one it
//                           gave (a public room's: made up by the host). The host's is the one its guests may already
//                           know, "" if there's none (net_access.h, "Netplay
//                           rooms").
// [core] = [name length][library_name][version length][version][build length]
// [build], printable ASCII (build: hex digits, may be empty: a core installed
// by hand has no build id).
// [game] = [crc32 u32][size u64][name length][name] (net_guest_game_set).
//
// On NetChannel::link, once the check passed: frames [u16 from][u16 to] +
// the packet (little-endian). `to` NET_GUEST_NETPLAY_BROADCAST is
// everybody else (RETRO_NETPACKET_BROADCAST). The host writes the sender's
// own seat into `from` of anything a guest sends: it is never trusted.
// Everything on link is reliable. A packet that is only worth something now
// (ROLLBACK's inputs, each repeating what wasn't acknowledged) goes on
// NetChannel::input instead: [NET_GUEST_NETPLAY_FAST_TYPE] + the same frame, at
// most NET_GUEST_NETPLAY_MAX_FAST bytes of packet (under a network's MTU). It
// may be lost or overtaken; the seats, the check and `from` are link's.

enum class NetGuestNetplay : uint8_t
{
    app = 1,
    room = 2,
    core = 3,
    stopped = 4,
    core_ok = 5,
    ask = 6,
    players = 7,
};

enum class NetGuestNetplayMode : uint8_t
{
    link = 1,       // netpacket between the cores
    rollback = 2,   // the same game everywhere, only the pads cross (net_rollback.h)
    link_cable = 3, // each player's own game, the linked consoles on every device, only the pads cross
};

constexpr size_t   NET_GUEST_MAX_CORE_NAME = 64;      // library_name
constexpr size_t   NET_GUEST_MAX_CORE_VERSION = 64;   // library_version
constexpr size_t   NET_GUEST_MAX_CORE_BUILD = 64;     // the build id, hex digits
constexpr uint32_t NET_GUEST_NETPLAY_SEATS = 3;       // a room's seats by default
constexpr uint32_t NET_GUEST_NETPLAY_MAX_SEATS = NET_GUEST_MAX_SEATS;
constexpr uint16_t NET_GUEST_NETPLAY_HOST = 0;        // the host's netpacket client id
constexpr uint16_t NET_GUEST_NETPLAY_BROADCAST = 0xffff;
constexpr size_t   NET_GUEST_NETPLAY_FRAME_HEADER = 4;
constexpr size_t   NET_GUEST_NETPLAY_MAX_PACKET = 60 * 1024;   // a frame stays under one message (NET_LINK_MAX_PAYLOAD)
constexpr size_t   NET_GUEST_NETPLAY_GAME_HEADER = 4 + 8 + 1;   // a game's CRC-32, size and name length
constexpr size_t   NET_GUEST_NETPLAY_MAX_GAME = NET_GUEST_NETPLAY_GAME_HEADER + NET_GUEST_MAX_TITLE;
// The longest room (and core). app, ask and players have their own below.
constexpr size_t   NET_GUEST_NETPLAY_MAX_MESSAGE = 2 + 3 + 3 + NET_GUEST_MAX_CORE_NAME + NET_GUEST_MAX_CORE_VERSION +
                                                   NET_GUEST_MAX_CORE_BUILD + NET_GUEST_NETPLAY_MAX_GAME;
// The unreliable frames, on NetChannel::input: their type there (1, 2 and 4 are
// pads and pointers, net_input.h; 3 the speed test's) and their limits.
constexpr uint8_t  NET_GUEST_NETPLAY_FAST_TYPE = 5;
constexpr size_t   NET_GUEST_NETPLAY_FAST_HEADER = 1 + NET_GUEST_NETPLAY_FRAME_HEADER;
constexpr size_t   NET_GUEST_NETPLAY_MAX_FAST = 1100;

// A core as both sides say it.
struct NetGuestCore
{
    char library_name[NET_GUEST_MAX_CORE_NAME + 1] = {};
    char version[NET_GUEST_MAX_CORE_VERSION + 1] = {};
    char build[NET_GUEST_MAX_CORE_BUILD + 1] = {};   // "" = unknown (a core installed by hand)
};

// A game as both sides of a room say it: its content's CRC-32 and size (what a
// zip and the games' databases already have), and its name to show. All empty:
// none said.
struct NetGuestGame
{
    uint32_t crc = 0;
    uint64_t size = 0;   // 0 = no content (a core that runs without a game)
    char     name[NET_GUEST_MAX_TITLE + 1] = {};
};

// Fills a game, its name cut to NET_GUEST_MAX_TITLE bytes at a UTF-8 boundary,
// without control characters.
void net_guest_game_set(NetGuestGame* game, uint32_t crc, uint64_t size, const char* name);
// The same content (the names are only shown: a file can be called anything).
bool net_guest_game_same(const NetGuestGame* a, const NetGuestGame* b);

// A netplay room, as the host sets it (net_access_guest_set_netplay) and the
// guest learns it.
struct NetGuestNetplayRoom
{
    NetGuestNetplayMode mode = NetGuestNetplayMode::link;
    uint8_t      seats = NET_GUEST_NETPLAY_SEATS;   // 1..NET_GUEST_NETPLAY_MAX_SEATS
    NetGuestCore core;                              // the host's
    NetGuestGame game;                              // the host's
};

// Who is in a netplay room, as its guests hear it (players).
struct NetGuestPlayer
{
    uint8_t seat = 0;       // 0 = the host
    bool    ready = false;  // its core passed the check: link traffic flows (the host: always)
    char    name[NET_GUEST_MAX_NAME + 1] = {};
};
struct NetGuestPlayers
{
    uint32_t       count = 0;
    NetGuestPlayer players[NET_GUEST_NETPLAY_MAX_SEATS + 1];   // the host, then the seats taken, from the lowest
};

// Fills a core, each text cut to its limit. False if a text doesn't fit, has
// a character outside printable ASCII, or the build isn't hex digits.
bool net_guest_core_set(NetGuestCore* core, const char* library_name, const char* version, const char* build);

enum class NetGuestCoreCheck : uint8_t
{
    same_build,    // the same build: OK
    unverified,    // a build id is empty, name and version match: OK, the app warns
    other_core,    // another library_name: refused (bye netplay_core)
    other_version, // the same core, another version, a build id empty: OK, the app warns
    other_build,   // the same core, both build ids known and different: OK, the app warns
};
NetGuestCoreCheck net_guest_core_check(const NetGuestCore* host, const NetGuestCore* guest);
bool net_guest_core_check_ok(NetGuestCoreCheck check);

// `game` nullptr writes the form without it, which reads as an empty game.
size_t net_guest_write_netplay_app(uint8_t* out, size_t capacity, NetAppKind kind, const NetGuestGame* game);
bool   net_guest_read_netplay_app(const uint8_t* data, size_t size, NetAppKind* kind, NetGuestGame* game);
constexpr size_t NET_GUEST_NETPLAY_MAX_APP = 3 + NET_GUEST_NETPLAY_MAX_GAME;
// A mode as a number on the wire (a room's, or the LAN's ROOM): false for one we don't know.
bool   net_guest_netplay_mode(uint8_t number, NetGuestNetplayMode* mode);
size_t net_guest_write_netplay_room(uint8_t* out, size_t capacity, const NetGuestNetplayRoom* room, uint8_t seat);
bool   net_guest_read_netplay_room(const uint8_t* data, size_t size, NetGuestNetplayRoom* room, uint8_t* seat);
size_t net_guest_write_netplay_core(uint8_t* out, size_t capacity, const NetGuestCore* core);
bool   net_guest_read_netplay_core(const uint8_t* data, size_t size, NetGuestCore* core);
size_t net_guest_write_netplay_stopped(uint8_t* out, size_t capacity);
bool   net_guest_read_netplay_stopped(const uint8_t* data, size_t size);
size_t net_guest_write_netplay_core_ok(uint8_t* out, size_t capacity, bool unverified);
bool   net_guest_read_netplay_core_ok(const uint8_t* data, size_t size, bool* unverified);
// The name as the hello's: cut to NET_GUEST_MAX_NAME bytes at a UTF-8
// boundary, control characters dropped (on both sides). `game` nullptr writes
// an empty one: an ask always has its game.
size_t net_guest_write_netplay_ask(uint8_t* out, size_t capacity, NetAppKind kind, const char* name,
                                   const NetGuestGame* game);
bool   net_guest_read_netplay_ask(const uint8_t* data, size_t size, NetAppKind* kind, char* name, NetGuestGame* game);
constexpr size_t NET_GUEST_NETPLAY_MAX_ASK = 4 + NET_GUEST_MAX_NAME + NET_GUEST_NETPLAY_MAX_GAME;
// The names as the ask's. The writer returns 0 and the reader refuses unless
// the host is first and the seats go up, none past the last one.
size_t net_guest_write_netplay_players(uint8_t* out, size_t capacity, const NetGuestPlayers* players);
bool   net_guest_read_netplay_players(const uint8_t* data, size_t size, NetGuestPlayers* players);
constexpr size_t NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE =
    3 + (NET_GUEST_NETPLAY_MAX_SEATS + 1) * (3 + NET_GUEST_MAX_NAME);
// Which netplay message it is (NetGuestNetplay as a byte), 0 if it isn't one.
uint8_t net_guest_netplay_kind(const uint8_t* data, size_t size);

// A frame on NetChannel::link. The reader is false for less than a header or
// a packet over NET_GUEST_NETPLAY_MAX_PACKET; `packet` points into `data`.
size_t net_guest_write_netplay_frame(uint8_t* out, size_t capacity, uint16_t from, uint16_t to, const uint8_t* packet,
                                     size_t packet_size);
bool   net_guest_read_netplay_frame(const uint8_t* data, size_t size, uint16_t* from, uint16_t* to,
                                    const uint8_t** packet, size_t* packet_size);

// The same frame for NetChannel::input, its type in front. The reader is false
// for another type (a pad), a short one, or a packet over
// NET_GUEST_NETPLAY_MAX_FAST.
size_t net_guest_write_netplay_fast(uint8_t* out, size_t capacity, uint16_t from, uint16_t to, const uint8_t* packet,
                                    size_t packet_size);
bool   net_guest_read_netplay_fast(const uint8_t* data, size_t size, uint16_t* from, uint16_t* to,
                                   const uint8_t** packet, size_t* packet_size);

// Where a frame goes, on the host (a pure function: the relay asks, then
// sends). `from`: the sender's seat (NET_GUEST_NETPLAY_HOST for the host's own
// core). `seated`: the seats of the guests that may take link traffic now
// (seated, check passed), `count` of them. Broadcast: the host's core unless
// it sent it, and every seated guest but the sender. To 0: the host's core
// (from a guest). To N: the guest in seat N, if there is one and it isn't the
// sender. Anything else goes nowhere.
struct NetGuestNetplayRoute
{
    bool     local = false;                          // to the host's own core
    uint32_t count = 0;
    uint16_t seats[NET_GUEST_NETPLAY_MAX_SEATS] = {};   // to these guests
};
void net_guest_netplay_route(uint16_t from, uint16_t to, const uint16_t* seated, uint32_t count,
                             NetGuestNetplayRoute* route);

// A game's file name as a card title: "Teenage Mutant Ninja Turtles IV (USA)
// [!]" -> "Teenage Mutant Ninja Turtles IV" (groups in () and [] dropped,
// spaces tidied, cut to NET_GUEST_MAX_TITLE bytes at a UTF-8 boundary, no
// control characters). A name that is nothing but groups keeps their words:
// "[BIOS] (World)" -> "BIOS World". Only a name with no text at all gives
// "": the caller says what it runs then (the core's name). `out` holds
// NET_GUEST_MAX_TITLE + 1 bytes.
void net_guest_title_clean(const char* name, char* out);

// The beacon's card upload body: card key, title, PNG (PROTOCOL.md); no PNG
// (`png_size` 0) is a card with only its title. False if the title or the
// PNG is out of bounds.
bool net_guest_card_body(const NetGuestLink* link, const char* title, const uint8_t* png, size_t png_size,
                         std::vector<uint8_t>* out);

// How many are in a guest session, for the join page (Andrés, 2026-12-18:
// numbers only, never names): players and spectators, in and seats.
struct NetGuestSeats
{
    uint8_t players = 0;
    uint8_t player_seats = 0;
    uint8_t spectators = 0;
    uint8_t spectator_seats = 0;
};
constexpr uint8_t NET_GUEST_SEATS_LIMIT = 16;   // per role, what the beacon takes (more than NET_GUEST_MAX_SEATS: room to grow)
constexpr size_t  NET_GUEST_SEATS_BODY = NET_GUEST_KEY_SIZE + 4;

// The beacon's seats upload body (POST /join/<room>/seats, PROTOCOL.md):
// card key, players in, player seats, spectators in, spectator seats. False
// if a count is out of bounds (more in than seats, more than
// NET_GUEST_SEATS_LIMIT, or no seat at all).
bool net_guest_seats_body(const NetGuestLink* link, const NetGuestSeats* seats, std::vector<uint8_t>* out);
