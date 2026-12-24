#pragma once

// The devices found on the LAN, as a list both apps show (piccolo's link and
// piccoletto each kept their own). Every NET_DISCOVERY_LIST_ASK_SECONDS the LAN
// is asked (net_host_discover_devices); each reply is kept by its listening
// address and refreshed, and a device not heard from for
// NET_DISCOVERY_LIST_GONE_SECONDS is dropped. This device's own listener
// answers too: its reply is dropped by key id.
//
// A paired device is recognised by its key id (discovery version 3: the first
// bytes of its public key), never by name (every install may be called
// PICCOLO) and never by its last address (DHCP gives it another one; another
// device may get the old one). The mark is only for the
// lists (8 bytes, unauthenticated); the connection's key check decides.
// Whether the paired ones are shown is each list's own choice.
//
// Not thread-safe: its owner polls it (the link under its lock).

#include <cstdint>
#include <string>

#include "net_host.h"
#include "net_trust.h"

constexpr uint32_t NET_DISCOVERY_LIST_MAX = 16;
constexpr double   NET_DISCOVERY_LIST_ASK_SECONDS = 3.0;    // how often the LAN is asked
constexpr double   NET_DISCOVERY_LIST_GONE_SECONDS = 10.0;  // a device not heard from for this long is gone

struct NetFoundDevice
{
    std::string   name;
    NetAddress    address;          // where it listens (the reply's IP, the port it announces)
    NetAppKind    kind = NetAppKind::piccolo;
    NetCaps       offers = 0;       // what it serves (discovery v2; 0 from an old device)
    bool          offers_known = false;
    bool          signed_build = false;   // what it says (checked once connected)
    uint8_t       key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // the first bytes of its public key (discovery v3)
    bool          key_id_known = false;   // false from an older device: never shown as paired
    bool          paired = false;   // key_id_known and a paired device's key starts with it (net_discovery_list_mark_paired)
    double        seen_at = 0.0;
};

struct NetDiscoveryList
{
    NetFoundDevice found[NET_DISCOVERY_LIST_MAX];
    uint32_t       count = 0;
    double         next_ask = 0.0;
    uint8_t        own_key_id[NET_DISCOVERY_KEY_ID_SIZE] = {};   // this device's (its own reply is dropped)
    bool           own_known = false;
    uint32_t       revision = 0;   // moves on whenever `found` changes (a device refreshed too)
};

// This device's public key: its own listener's reply is never listed.
void net_discovery_list_set_own_key(NetDiscoveryList* list, const uint8_t* public_key);
// One step with `discovery` (a client NetHost: net_host_create_client): asks
// the LAN when it's due, keeps the replies it polls, drops the devices gone.
// True when it asked this time (a caller may ask more addresses then:
// net_host_discover_at). Other events of that host are dropped.
bool net_discovery_list_update(NetDiscoveryList* list, NetHost* discovery, double now);
// One discovery reply (a `discovered` event), kept or refreshed. False if it
// isn't kept (our own, or the list is full).
bool net_discovery_list_take(NetDiscoveryList* list, const NetEvent* event, double now);
// Drops the devices not heard from for NET_DISCOVERY_LIST_GONE_SECONDS.
void net_discovery_list_expire(NetDiscoveryList* list, double now);
// Marks `paired` from `trust` (by key id). Call after the list or the paired
// devices changed (the link does it for each status).
void net_discovery_list_mark_paired(NetDiscoveryList* list, const NetTrust* trust);
// The index of the device at `address` (the pick in a list, held by address,
// not by row), or -1.
int32_t net_discovery_list_find_address(const NetDiscoveryList* list, const NetAddress* address);
// The index of the device whose key id is the start of `public_key` (a paired
// device's current LAN address, whatever DHCP gave it), or -1.
int32_t net_discovery_list_find_key(const NetDiscoveryList* list, const uint8_t* public_key);
