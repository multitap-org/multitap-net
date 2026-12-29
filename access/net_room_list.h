#pragma once

// The netplay rooms open on the LAN, as a guest's list shows them (NETPLAY >
// JOIN A ROOM > LOCAL NETWORK; Andrés, 2026-12-28): every
// NET_ROOM_LIST_ASK_SECONDS (sooner while no room is found) the LAN is asked
// (net_host_discover_rooms: ROOMS, net_discovery.h), and each host found is
// asked directly too: a broadcast is often lost on Wi-Fi, and its room came
// and went in the list (Andrés, 2026-12-29). Each ROOM reply is kept by the
// host's listening address and refreshed, and a room not heard from for
// NET_ROOM_LIST_GONE_SECONDS is dropped. One host is one room, by its key id
// and port, though it may answer from two addresses (the LAN's and
// Tailscale's): the first is kept while it answers from it. This device's own
// room (it may host one too) is dropped by key id.
// A room's PING is its last request's round trip.
//
// Which rooms a list shows (LINK mode, a core this device has) is the app's
// choice: this keeps every room that answered. Not thread-safe: its owner
// polls it, with a client NetHost of its own (net_host_create_client).

#include <cstdint>

#include "net_host.h"

constexpr uint32_t NET_ROOM_LIST_MAX = 16;
constexpr double   NET_ROOM_LIST_ASK_SECONDS = 2.0;     // how often the LAN is asked
constexpr double   NET_ROOM_LIST_FIRST_SECONDS = 0.5;   // ...while no room is found
constexpr double   NET_ROOM_LIST_GONE_SECONDS = 10.0;   // a room not heard from for this long is gone

struct NetFoundRoom
{
    NetDiscoveryRoom room;      // as it answered last (its round trip too)
    NetAddress       address;   // where its host listens (the reply's IP, the port it announces)
    double           seen_at = 0.0;           // its last reply, from any of its addresses
    double           address_seen_at = 0.0;   // ...and from `address`
};

struct NetRoomList
{
    NetFoundRoom found[NET_ROOM_LIST_MAX];
    uint32_t     count = 0;
    double       next_ask = 0.0;
    uint8_t      own_key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // this device's (its own room is dropped)
    bool         own_known = false;
    bool         own_said = false;    // the own room's answer was logged
    uint32_t     revision = 0;   // moves on whenever `found` changes (a room refreshed too)
};

// This device's public key: its own room is never listed.
void net_room_list_set_own_key(NetRoomList* list, const uint8_t* public_key);
// One step with `host` (a client NetHost): asks the LAN when it's due, keeps
// the replies it polls, drops the rooms gone. Its other events are dropped.
// True when it asked this time.
bool net_room_list_update(NetRoomList* list, NetHost* host, double now);
// REFRESH: the next update asks at once.
void net_room_list_ask_now(NetRoomList* list);
// One ROOM reply (a `room` event), kept or refreshed. False if it isn't kept
// (our own, another event, or the list is full).
bool net_room_list_take(NetRoomList* list, const NetEvent* event, double now);
// Drops the rooms not heard from for NET_ROOM_LIST_GONE_SECONDS.
void net_room_list_expire(NetRoomList* list, double now);
// The index of the room whose host listens at `address` (the pick in a list,
// held by address, not by row), or -1.
int32_t net_room_list_find_address(const NetRoomList* list, const NetAddress* address);
