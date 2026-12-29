#pragma once

// The public rooms a beacon lists (its PROTOCOL.md, "Public rooms"): the answer
// to GET net_public_list_url, read into a small list to show. This library
// does no HTTP: the app fetches the bytes its own way (a browser with fetch),
// at most NET_PUBLIC_LIST_MAX_BYTES of them and NET_PUBLIC_LIST_SECONDS apart,
// and hands them to net_public_list_refresh.
//
// Everything in it comes from strangers. A record is only taken if its fields
// and texts keep the beacon's rules (beacon_wire.h) and its room and meeting id
// are its token's; the rest are skipped. Fixed size: a list that says
// more takes no more memory.
//
// Joining one: net_guest_link_from_token(room->token), then
// net_client_join_public_named(client, beacon, &link, room->info.host_check).

#include <cstddef>
#include <cstdint>
#include <string>

#include "beacon_wire.h"
#include "net_noise.h"

constexpr uint32_t NET_PUBLIC_LIST_MAX = 64;       // what a beacon lists at most (--max-public-rooms)
constexpr size_t   NET_PUBLIC_LIST_MAX_BYTES = BEACON_ROOM_LIST_MAX_SIZE;
constexpr double   NET_PUBLIC_LIST_SECONDS = 10.0;   // ask no more often than this

struct NetPublicList
{
    // In the order to show them: by name, then by meeting id. A room keeps its
    // name while it is open, so rows only move when a room comes or goes.
    BeaconRoomRecord rooms[NET_PUBLIC_LIST_MAX];
    uint32_t count = 0;
    bool     loaded = false;     // a list came once: with `count` 0, there are no rooms
    bool     failed = false;     // the last refresh failed: these are the rooms from before it
    uint32_t revision = 0;       // moves on with every list taken
    bool     has_own_key = false;
    uint8_t  own_key[NET_KEY_SIZE] = {};
};

// Where a beacon has its list ("beacon.get-piccolo.app" ->
// "https://beacon.get-piccolo.app/netplay/rooms"; a signaling URL gives the same server's).
std::string net_public_list_url(const char* beacon);

// This device's public key: its own rooms aren't listed.
void net_public_list_set_own_key(NetPublicList* list, const uint8_t* public_key);

// Takes the bytes of an answer. False, and the rooms stay as they were, if
// they aren't a list (`data` nullptr: the request failed).
bool net_public_list_refresh(NetPublicList* list, const uint8_t* data, size_t size);

// The room with `meeting`, or nullptr (it was closed): what a row chosen
// before a refresh is now.
const BeaconRoomRecord* net_public_list_find(const NetPublicList* list, const BeaconId* meeting);
