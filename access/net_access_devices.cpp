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

// After the list was loaded again: each authorized peer finds its device by
// key; one whose device is gone was unpaired on the other side (forgotten).
static void remap_peers(NetAccess* access)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state != NetAccessPeerState::authorized && peer->state != NetAccessPeerState::hello_wait)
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

// hello from a paired device: welcome it with what it may use, and keep its
// name, kind and build up to date.
void net_access_on_paired_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                                NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    if (!net_message_read_hello(data, size, &peer->info))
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
    peer->state = NetAccessPeerState::authorized;
    net_access_send_welcome(access, index);
    event->type = NetAccessEventType::authorized;
    event->device = peer->device;
    std::memcpy(event->key, peer->key, NET_KEY_SIZE);
    event->caps = net_access_effective_caps(access, peer);
    event->info = peer->info;
    event->signed_build = peer->signed_build;
    *filled = true;
}

// --- its messages: unpair, grant --------------------------------------------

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
        if (peer->state != NetAccessPeerState::authorized && peer->state != NetAccessPeerState::hello_wait)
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
        // Saved only when it changed (review 2026-11-29, access A8): every
        // grant is a load and a save under the file lock, and a device could
        // send them as fast as it likes.
        bool changed = peer->state == NetAccessPeerState::authorized && peer->device >= 0 &&
                       static_cast<size_t>(peer->device) < access->trust.devices.size() &&
                       access->trust.devices[static_cast<size_t>(peer->device)].granted != granted;
        if (changed)
        {
            net_access_edit_begin(access);
            if (peer->state == NetAccessPeerState::authorized)
            {
                access->trust.devices[static_cast<size_t>(peer->device)].granted = granted;
            }
            net_access_edit_end(access);
        }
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
    // A connected device gets a new welcome (to show what it can use).
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (found >= 0 && access->peers[i].state == NetAccessPeerState::authorized &&
            access->peers[i].device == found)
        {
            net_access_send_welcome(access, i);
        }
    }
}
