#pragma once

// ROLLBACK netplay's messages (Andrés, 2026-12-29): the same core and game on
// every device, only the pads cross; the host's state goes out when a guest
// joins, or when the games drifted apart. They are the packets of a netplay
// room's frames (net_guest.h, "Netplay rooms"): seat 0 is the host, player 1;
// a guest in seat N is player N + 1. As pure functions; who sends what and
// when is the app's (piccolo's net/rollback_play.h).
//
// Reliable (NetChannel::link), in the order of a join:
//   guest -> host  ready    its game runs: which one, and the version of these
//                           messages it speaks
//   host -> guest  setup    how the core is set there: the ports' devices, the options
//   host -> guest  start    a new round (epoch): the players, whether anything
//                           is guessed, the size of the state that follows
//   host -> guest  chunk    the state, in pieces
//   guest -> host  got      how much of the state it has: the host keeps only
//                           NET_ROLLBACK_WINDOW bytes on their way, so a slow
//                           link's queue stays short
//   guest -> host  loaded   the state is in its core: both play from frame 0
//   then:
//   guest -> host  hash     the desync check of a frame; the host compares it
//                           with its own, and starts a new round if they differ
//   host -> guest  event    the host's game paused, or runs again
//   either way     end      no more, and why
// Unreliable (net_guest_write_netplay_fast):
//   either way     inputs   the sender's pads from the first frame the other
//                           hasn't acknowledged, what it has of the others',
//                           and the time sync's and the round trip's numbers.
//                           Each side picks how far it guesses and how long its
//                           own pads wait by itself (libretro_rollback.h): it
//                           only says the first, for the other's choice of the second
//
// LINK CABLE plays two linked consoles, each player's own game in its own state
// (Andrés, 2026-12-29). Every device runs both, so the guest's console goes to
// the host before the first round, and what a round sends is the two linked:
//   guest -> host  ready    its game: the host looks for it among its own
//   host -> guest  event    searching: it still does (every few seconds)
//   host -> guest  end      game_missing: it doesn't have it
//   host -> guest  setup    it does: how the host's console is set
//   guest -> host  setup    how the guest's is
//   guest -> host  console  the size of the guest's console, whose chunks (and
//                           the host's got) follow as a state's do, of epoch 0
//   then the host's setup, start and chunks as above. A setup is always its
//   sender's own console's: neither plays with the other's options.
//
// `epoch` counts the rounds (1..): a message of another round is late, and is
// dropped by whoever reads it.
//
// Every reader takes exactly its message: false for anything cut, longer, or
// with a number out of bounds, and then its output isn't to be used.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_guest.h"

constexpr uint8_t  NET_ROLLBACK_VERSION = 1;         // moves on when a message changes: both must speak the same
constexpr uint32_t NET_ROLLBACK_MAX_PLAYERS = 4;
constexpr uint32_t NET_ROLLBACK_MAX_INPUTS = 64;     // frames of input in a packet
constexpr uint32_t NET_ROLLBACK_HASH_EVERY = 60;     // frames between two desync checks
constexpr size_t   NET_ROLLBACK_MAX_STATE = 64 * 1024 * 1024;   // the state sent, before and after packing
constexpr size_t   NET_ROLLBACK_CHUNK = 16 * 1024;   // bytes of state in a chunk
constexpr size_t   NET_ROLLBACK_WINDOW = 10 * NET_ROLLBACK_CHUNK;
constexpr uint32_t NET_ROLLBACK_MAX_PORTS = 8;
constexpr uint32_t NET_ROLLBACK_MAX_OPTIONS = 512;

enum class NetRollbackMessage : uint8_t
{
    none = 0,
    ready = 1,
    setup = 2,
    start = 3,
    chunk = 4,
    loaded = 5,
    hash = 6,
    event = 7,
    end = 8,
    inputs = 9,
    got = 10,
    console = 11,
};

// Which message a packet is (none: empty, or one we don't know).
NetRollbackMessage net_rollback_kind(const uint8_t* data, size_t size);

struct NetRollbackReady
{
    uint8_t      version = NET_ROLLBACK_VERSION;
    NetGuestGame game;   // its name isn't sent
};

struct NetRollbackOption
{
    std::string key;
    std::string value;
};

struct NetRollbackSetup
{
    uint32_t port_count = 0;
    uint32_t port_devices[NET_ROLLBACK_MAX_PORTS] = {};   // RETRO_DEVICE_*
    std::vector<NetRollbackOption> options;               // the core's options, all of them
};

struct NetRollbackStart
{
    uint32_t epoch = 1;
    uint8_t  players = 2;       // 2..NET_ROLLBACK_MAX_PLAYERS, on ports 0..players-1
    uint8_t  player = 1;        // the receiver's (0 is the host)
    bool     delay_mode = false;   // nothing is guessed in this round: a frame waits for every input
    uint32_t state_size = 0;    // the state
    uint32_t packed_size = 0;   // the bytes its chunks add up to (state_delta over zeros)
};

enum class NetRollbackEvent : uint8_t
{
    pause = 1,
    resume = 2,
    searching = 3,   // LINK CABLE: the host looks for the guest's game
};

enum class NetRollbackEnd : uint8_t
{
    left = 1,          // its player closed the game or the room
    version = 2,       // it speaks another version of these messages
    other_game = 3,    // another game's content
    state_refused = 4, // the core didn't take the state
    out_of_sync = 5,   // the games kept drifting apart
    no_answer = 6,     // the other side stopped answering
    game_missing = 7,  // LINK CABLE: the host doesn't have the guest's game
    cable_failed = 8,  // LINK CABLE: the other player's console didn't start on one of the devices
};

struct NetRollbackInput
{
    uint16_t buttons = 0;        // bit N = RETRO_DEVICE_ID_JOYPAD_N
    int16_t  analog[2][2] = {};  // [left/right][x/y]
    uint8_t  events = 0;         // what the host did to the console that frame (ROLLBACK_EVENT_*, libretro_rollback.h)
};

struct NetRollbackInputs
{
    uint32_t epoch = 0;
    uint8_t  player = 0;         // whose inputs these are
    uint32_t frame = 0;          // the frame the sender is at
    int16_t  advantage = 0;      // how far ahead of the receiver it sees itself, in frames
    uint8_t  depth = 0;          // frames the sender guesses at most (0: it waits for every input)
    uint32_t clock_ms = 0;       // the sender's clock, any origin
    uint32_t echo_ms = 0;        // the receiver's clock_ms last heard, 0 = none
    uint16_t echo_held_ms = 0;   // how long ago that was
    uint8_t  players = 2;        // how many `acks`
    uint32_t acks[NET_ROLLBACK_MAX_PLAYERS] = {};   // per player: the first frame the sender has no input of
    uint32_t first = 0;          // the frame of inputs[0]
    uint32_t count = 0;          // 0..NET_ROLLBACK_MAX_INPUTS
    NetRollbackInput inputs[NET_ROLLBACK_MAX_INPUTS];
};

// Writers: the size, 0 if it doesn't fit.
size_t net_rollback_write_ready(uint8_t* out, size_t capacity, const NetRollbackReady* ready);
bool   net_rollback_read_ready(const uint8_t* data, size_t size, NetRollbackReady* ready);
size_t net_rollback_write_setup(uint8_t* out, size_t capacity, const NetRollbackSetup* setup);
bool   net_rollback_read_setup(const uint8_t* data, size_t size, NetRollbackSetup* setup);
size_t net_rollback_write_start(uint8_t* out, size_t capacity, const NetRollbackStart* start);
bool   net_rollback_read_start(const uint8_t* data, size_t size, NetRollbackStart* start);
// The guest's console (LINK CABLE): what its chunks of epoch 0 add up to, as a
// start of epoch 0 for net_rollback_receive_begin.
size_t net_rollback_write_console(uint8_t* out, size_t capacity, uint32_t state_size, uint32_t packed_size);
bool   net_rollback_read_console(const uint8_t* data, size_t size, NetRollbackStart* start);
size_t net_rollback_write_chunk(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t offset, const uint8_t* bytes,
                                size_t count);
// `bytes` points into `data`.
bool   net_rollback_read_chunk(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* offset,
                               const uint8_t** bytes, size_t* count);
size_t net_rollback_write_got(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t bytes);
bool   net_rollback_read_got(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* bytes);
size_t net_rollback_write_loaded(uint8_t* out, size_t capacity, uint32_t epoch);
bool   net_rollback_read_loaded(const uint8_t* data, size_t size, uint32_t* epoch);
size_t net_rollback_write_hash(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t frame, uint64_t hash);
bool   net_rollback_read_hash(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* frame, uint64_t* hash);
size_t net_rollback_write_event(uint8_t* out, size_t capacity, NetRollbackEvent event);
bool   net_rollback_read_event(const uint8_t* data, size_t size, NetRollbackEvent* event);
size_t net_rollback_write_end(uint8_t* out, size_t capacity, NetRollbackEnd reason);
bool   net_rollback_read_end(const uint8_t* data, size_t size, NetRollbackEnd* reason);
size_t net_rollback_write_inputs(uint8_t* out, size_t capacity, const NetRollbackInputs* inputs);
bool   net_rollback_read_inputs(const uint8_t* data, size_t size, NetRollbackInputs* inputs);

// The state as it arrives: chunks in order (the channel keeps it), each where
// the last one ended.
struct NetRollbackReceive
{
    bool     active = false;
    uint32_t epoch = 0;
    size_t   received = 0;
    std::vector<uint8_t> packed;   // packed_size bytes from the start on
};

// A round's start: ready for its chunks (whatever was arriving is dropped).
void net_rollback_receive_begin(NetRollbackReceive* receive, const NetRollbackStart* start);

enum class NetRollbackReceived
{
    more,      // taken, or of another round (ignored)
    done,      // the last one: `packed` is whole
    refused,   // out of place or past the end: the sender is broken
};
NetRollbackReceived net_rollback_receive_chunk(NetRollbackReceive* receive, uint32_t epoch, uint32_t offset,
                                               const uint8_t* bytes, size_t count);
