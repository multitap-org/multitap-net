// Paired devices on the host side of NetAccess: our copy of the list and changes
// under the file lock, a paired device's hello, its unpair and grant messages,
// removing a device and setting its grants. The rest of NetAccess: net_access.cpp
// (core), net_access_pairing.cpp, net_access_guest.cpp.

#include "net_access.h"

#include <cstring>

#include "host_log.h"
#include "net_access_internal.h"

// --- the paired devices: our copy, and changes under the file lock ----------

void net_access_load_trust(NetAccess* access)
{
    // An unreadable file keeps our copy (net_trust_load) and forbids saving
    // it back until a load works: the next net_access_edit_begin tries again.
    access->trust_readable = net_trust_load_copy(&access->trust, access->trust_path.c_str(), &access->trust_generation);
}

// After the list was loaded again: each authorized peer (or paired link)
// finds its device by key; one whose device is gone was unpaired on the other
// side (forgotten).
static void remap_peers(NetAccess* access)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state != NetAccessPeerState::authorized && peer->state != NetAccessPeerState::hello_wait &&
            peer->state != NetAccessPeerState::link)
        {
            continue;
        }
        int32_t device = net_trust_find(&access->trust, peer->key);
        if (device < 0)
        {
            host_log(LogLevel::info, "Network: a connected device was forgotten on this device's other side: closed");
            net_session_close(&access->session, i);
            peer->state = NetAccessPeerState::none;
            peer->device = -1;
            peer->forgotten = true;
            continue;
        }
        peer->device = device;
    }
}

// Another side (net_client.h) saved: our copy again, peers moved to their
// devices' new places (a device forgotten there closes here).
void net_access_refresh_trust(NetAccess* access)
{
    if (access->trust_generation == net_trust_generation())
    {
        return;
    }
    net_trust_file_lock();
    net_access_load_trust(access);
    net_trust_file_unlock();
    remap_peers(access);
    net_access_beacon_refresh_ids(access);
}

// A change: lock, a fresh copy, then net_access_edit_end saves it and unlocks.
void net_access_edit_begin(NetAccess* access)
{
    net_trust_file_lock();
    net_access_load_trust(access);
    remap_peers(access);
}

void net_access_edit_end(NetAccess* access)
{
    net_trust_save_copy(&access->trust, access->trust_path.c_str(), access->trust_readable, &access->trust_generation);
    net_trust_file_unlock();
    net_access_beacon_refresh_ids(access);
}

// --- a paired device's hello ------------------------------------------------

// A paired link (link_hello) is welcomed like any paired device, quietly
// (net_access.h): one per device, the newest wins (the older is its last try,
// or a link the device let go of); at most NET_MAX_LINKS. Its pings are as
// short as the other end's, so a device that vanished is seen here too.
static void take_link(NetAccess* access, uint32_t index)
{
    NetAccessPeer* peer = &access->peers[index];
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* other = &access->peers[i];
        if (i != index && other->state == NetAccessPeerState::link && std::memcmp(other->key, peer->key, NET_KEY_SIZE) == 0)
        {
            net_session_close(&access->session, i);
            other->state = NetAccessPeerState::none;   // still `link`: its `closed` isn't reported
        }
    }
    if (net_access_link_count(access) >= NET_MAX_LINKS)
    {
        // Told (full), so the phone waits before it tries again
        // (net_paired_links.cpp) instead of using up its address's tries.
        host_log(LogLevel::info, "Network: %u paired links are up already: \"%s\"'s is closed",
                 static_cast<unsigned>(NET_MAX_LINKS), peer->info.name);
        net_access_send_full(access, index);
        peer->state = NetAccessPeerState::none;
        peer->link = true;
        return;
    }
    peer->state = NetAccessPeerState::link;
    peer->link = true;
    if (net_host_peer_transport(&access->session.host, index) == NetTransport::rtc)
    {
        net_session_set_timeout(&access->session, index, NET_LINK_REMOTE_PING_MS, NET_LINK_REMOTE_TIMEOUT_MS);
    }
    else
    {
        net_session_set_timeout(&access->session, index, NET_LINK_PING_MS, NET_LINK_TIMEOUT_MS);
    }
    net_access_send_welcome(access, index);
}

// hello from a paired device: welcome it with what it may use, and keep its
// name, kind and build up to date. A real session only while fewer than
// NET_MAX_SESSIONS are in; a paired link (`link`) doesn't count (take_link).
void net_access_on_paired_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size, bool link,
                                NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    bool read = link ? net_message_read_link_hello(data, size, &peer->info)
                     : net_message_read_hello(data, size, &peer->info);
    if (!read)
    {
        host_log(LogLevel::warning, "Network: a paired device's hello didn't read: closed");
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        return;
    }
    peer->has_info = true;
    peer->signed_build = net_pair_build_signed(access->verify_build, access->verify_user, &peer->info);
    net_access_refresh_trust(access);
    if (peer->state != NetAccessPeerState::hello_wait)
    {
        return;   // forgotten meanwhile (remap_peers closed it)
    }
    const NetTrustedDevice* known = &access->trust.devices[static_cast<size_t>(peer->device)];
    if (known->name != peer->info.name || known->kind != peer->info.kind || known->signed_build != peer->signed_build)
    {
        net_access_edit_begin(access);
        if (peer->state == NetAccessPeerState::hello_wait)
        {
            NetTrustedDevice* device = &access->trust.devices[static_cast<size_t>(peer->device)];
            net_trust_rename(&access->trust, static_cast<uint32_t>(peer->device), peer->info.name);
            device->kind = peer->info.kind;
            device->signed_build = peer->signed_build;
        }
        net_access_edit_end(access);
    }
    if (peer->state != NetAccessPeerState::hello_wait)
    {
        return;
    }
    if (link)
    {
        take_link(access, index);
        return;
    }
    // The same device's older session (one it lost and came back from,
    // before that one's hold ran out) is closed: one session per device,
    // the newest wins, as with links. Its place is this one's.
    uint32_t replaced = NET_NO_PEER;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* other = &access->peers[i];
        if (i != index && other->state == NetAccessPeerState::authorized &&
            std::memcmp(other->key, peer->key, NET_KEY_SIZE) == 0)
        {
            host_log(LogLevel::info, "Network: \"%s\" is back: its older session is closed", peer->info.name);
            net_session_close(&access->session, i);
            other->state = NetAccessPeerState::none;   // its `closed` isn't reported: `replaced` says it
            replaced = replaced == NET_NO_PEER ? i : replaced;
        }
    }
    if (net_access_session_count(access) >= NET_MAX_SESSIONS)
    {
        // No place: it's told the session is full (NetClientRefusal::guest_full,
        // the guests' SESSION FULL).
        host_log(LogLevel::info, "Network: %u sessions are in already: \"%s\" is closed",
                 static_cast<unsigned>(NET_MAX_SESSIONS), peer->info.name);
        net_access_send_full(access, index);
        peer->state = NetAccessPeerState::none;
        return;
    }
    peer->state = NetAccessPeerState::authorized;
    net_access_session_timers(access, index);   // it holds through a silence (NET_SESSION_*)
    net_access_send_welcome(access, index);
    event->type = NetAccessEventType::authorized;
    event->replaced = replaced;
    event->device = peer->device;
    std::memcpy(event->key, peer->key, NET_KEY_SIZE);
    event->caps = net_access_effective_caps(access, peer);
    event->info = peer->info;
    event->signed_build = peer->signed_build;
    *filled = true;
}

// --- its messages: unpair, grant --------------------------------------------

// What a paired device lets us use there (grant), from a session or its link.
// Saved only when it changed (review 2026-11-29, access A8): every grant is a
// load and a save under the file lock, and a device could send them as fast
// as it likes.
static void store_grant(NetAccess* access, const NetAccessPeer* peer, NetCaps granted)
{
    NetAccessPeerState state = peer->state;
    bool changed = (state == NetAccessPeerState::authorized || state == NetAccessPeerState::link) && peer->device >= 0 &&
                   static_cast<size_t>(peer->device) < access->trust.devices.size() &&
                   access->trust.devices[static_cast<size_t>(peer->device)].granted != granted;
    if (!changed)
    {
        return;
    }
    net_access_edit_begin(access);
    if (peer->state == state && peer->device >= 0 && static_cast<size_t>(peer->device) < access->trust.devices.size())
    {
        access->trust.devices[static_cast<size_t>(peer->device)].granted = granted;
    }
    net_access_edit_end(access);
}

// Forgets a paired device (saved at once). Its connections stop reaching
// the frontend (their `closed` still does). Each is told (unpair) and
// closed, except `unpaired_by`: the peer that unpaired itself, which closes
// on its own (NET_NO_PEER: none did).
static void forget_device(NetAccess* access, const uint8_t* key, uint32_t unpaired_by)
{
    net_access_edit_begin(access);
    int32_t found = net_trust_find(&access->trust, key);
    if (found < 0)
    {
        net_trust_file_unlock();
        return;
    }
    uint32_t device = static_cast<uint32_t>(found);
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state != NetAccessPeerState::authorized && peer->state != NetAccessPeerState::hello_wait &&
            peer->state != NetAccessPeerState::link)
        {
            continue;
        }
        if (peer->device == static_cast<int32_t>(device))
        {
            if (i != unpaired_by)
            {
                // Told first: the close waits for what's queued (disconnect_later).
                uint8_t unpair[1];
                net_session_send(&access->session, i, NetChannel::control, unpair,
                                 net_message_write_unpair(unpair, sizeof(unpair)));
                net_session_close(&access->session, i);
            }
            peer->state = NetAccessPeerState::none;   // nothing more from it reaches the frontend
            peer->device = -1;
            peer->forgotten = true;                   // but its `closed` does (its pads go)
        }
        else if (peer->device > static_cast<int32_t>(device))
        {
            peer->device--;   // indexes after it move down
        }
    }
    net_trust_remove(&access->trust, device);
    net_access_edit_end(access);
}

// A control message from an authorized peer. True if `event` was filled.
bool net_access_on_authorized_control(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                      NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    const uint8_t* data = session_event->data;
    size_t size = session_event->size;
    uint8_t type = net_message_type(data, size);
    if (net_message_read_unpair(data, size))
    {
        // The device forgot us: forget it. It closes the connection;
        // its `closed` comes later (forgotten).
        event->type = NetAccessEventType::unpaired;
        event->peer = index;
        event->device = -1;
        event->address = session_event->address;
        event->info = peer->info;
        forget_device(access, peer->key, index);
        return true;
    }
    NetCaps granted = 0;
    if (net_message_read_grant(data, size, &granted))
    {
        store_grant(access, peer, granted);
        if (peer->state != NetAccessPeerState::authorized)
        {
            return false;
        }
        event->type = NetAccessEventType::granted;
        event->peer = index;
        event->device = peer->device;
        std::memcpy(event->key, peer->key, NET_KEY_SIZE);
        event->caps = granted;
        event->address = session_event->address;
        return true;
    }
    // Other control messages of this layer aren't the application's, and an
    // application message needs its capability.
    if (type < NET_MESSAGE_FIRST_APP || !net_caps_allow(net_access_effective_caps(access, peer), type))
    {
        if (type >= NET_MESSAGE_FIRST_APP)
        {
            access->dropped_by_access++;
        }
        return false;
    }
    return false;   // the caller reports it as a message
}

// A message on a paired link: only its unpair (FORGET on the device) counts,
// as from any paired connection; the rest is dropped (a link only listens).
bool net_access_on_link_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    NetCaps granted = 0;
    if (session_event->channel == NetChannel::control &&
        net_message_read_grant(session_event->data, session_event->size, &granted))
    {
        // Kept up to date (saved when it changed) with no event: the
        // frontend never sees a link, and reads it from the paired list.
        store_grant(access, peer, granted);
        return false;
    }
    if (session_event->channel != NetChannel::control ||
        !net_message_read_unpair(session_event->data, session_event->size))
    {
        access->dropped_by_access++;
        return false;
    }
    event->type = NetAccessEventType::unpaired;
    event->peer = index;
    event->device = -1;
    event->address = session_event->address;
    event->info = peer->info;
    forget_device(access, peer->key, index);
    return true;
}

// --- removing a device, setting its grants ----------------------------------

void net_access_remove_device(NetAccess* access, uint32_t device)
{
    if (device >= access->trust.devices.size())
    {
        return;
    }
    uint8_t key[NET_KEY_SIZE];
    std::memcpy(key, access->trust.devices[device].key, NET_KEY_SIZE);
    forget_device(access, key, NET_NO_PEER);
}

void net_access_set_grants(NetAccess* access, uint32_t device, NetCaps grants)
{
    if (device >= access->trust.devices.size())
    {
        return;
    }
    uint8_t key[NET_KEY_SIZE];
    std::memcpy(key, access->trust.devices[device].key, NET_KEY_SIZE);
    net_access_edit_begin(access);
    int32_t found = net_trust_find(&access->trust, key);
    if (found >= 0)
    {
        access->trust.devices[static_cast<size_t>(found)].grants = grants & NET_CAPS_ALL;
    }
    net_access_edit_end(access);
    // A connected device gets a new welcome (to show what it can use), on its
    // paired link too.
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (found >= 0 &&
            (access->peers[i].state == NetAccessPeerState::authorized ||
             access->peers[i].state == NetAccessPeerState::link) &&
            access->peers[i].device == found)
        {
            net_access_send_welcome(access, i);
        }
    }
}
