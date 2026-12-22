#pragma once

// A beacon's name looked up without waiting: DNS may take seconds and a
// getaddrinfo that runs can't be cancelled, so it goes on a detached thread
// and nobody ever waits for it, not even whoever goes away meanwhile. One
// owner, on one thread (or under its own lock).

#include <cstdint>
#include <string>

#include "net_address.h"
#include "net_beacon.h"

struct NetBeaconLookupMail;   // net_beacon_lookup.cpp

struct NetBeaconLookup
{
    NetBeaconLookupMail* mail = nullptr;   // the lookup asked for and not taken yet
};

struct NetBeaconAddresses
{
    std::string name;       // what was looked up
    NetAddress  servers[NET_BEACON_MAX_SERVERS];
    uint32_t    count = 0;  // 0: the name didn't resolve
};

// Looks `name` up ("name" or "name:port"); one still pending is let go. An
// empty name, and any in a browser (no UDP there), has no addresses at once.
void net_beacon_lookup_start(NetBeaconLookup* lookup, const char* name);

// Asked for, and its answer not taken yet.
bool net_beacon_lookup_pending(const NetBeaconLookup* lookup);

// True once, when the answer is there: it's in `*found`.
bool net_beacon_lookup_take(NetBeaconLookup* lookup, NetBeaconAddresses* found);

// Lets go of the pending one, if any. Its owner calls this before it goes away.
void net_beacon_lookup_abandon(NetBeaconLookup* lookup);
