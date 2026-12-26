// Guests on the host side of NetAccess: their hello, what they may send, seats
// (PLAYERS and SPECTATORS), kick, close. The rest of NetAccess: net_access.cpp (core),
// net_access_devices.cpp, net_access_pairing.cpp.

#include "net_access.h"

#include <cstdio>

#include "host_log.h"
#include "monocypher.h"
#include "net_access_internal.h"

// --- guests connected -------------------------------------------------------

uint32_t net_access_guest_count(const NetAccess* access)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (access->peers[i].state == NetAccessPeerState::guest && !access->peers[i].guest_leaving)
        {
            count++;
        }
    }
    return count;
}

NetGuestSeats net_access_guest_seats(const NetAccess* access)
{
    NetGuestSeats seats;
    seats.player_seats = static_cast<uint8_t>(access->guest_players);
    seats.spectator_seats = static_cast<uint8_t>(access->guest_spectators);
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* peer = &access->peers[i];
        if (peer->state != NetAccessPeerState::guest || peer->guest_leaving)
        {
            continue;
        }
        if (peer->guest_level == NetGuestLevel::play)
        {
            seats.players++;
        }
        else
        {
            seats.spectators++;
        }
    }
    return seats;
}

bool net_guest_seats_full(const NetGuestSeats* seats)
{
    return seats->players >= seats->player_seats && seats->spectators >= seats->spectator_seats;
}

static void send_guest_bye(NetAccess* access, uint32_t index, NetGuestBye reason)
{
    uint8_t bye[2];
    net_session_send(&access->session, index, NetChannel::control, bye, net_guest_write_bye(bye, sizeof(bye), reason));
}

static void send_guest_welcome(NetAccess* access, uint32_t index)
{
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(&access->guest_link, true, access->peers[index].handshake_hash, mac);
    net_access_send_control(access, index,
                            net_guest_write_welcome(access->out.data(), access->out.size(), mac,
                                                    access->peers[index].guest_level));
}

// --- a guest's hello and messages -------------------------------------------

// guest_hello from a device we don't know: the link's token, for this very
// connection. Anything wrong is closed without a word (no dialog, no reply).
void net_access_on_guest_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                               NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    uint8_t mac[NET_GUEST_MAC_SIZE];
    char name[NET_GUEST_MAX_NAME + 1];
    uint8_t expected[NET_GUEST_MAC_SIZE];
    bool ok = access->guest_open && net_guest_read_hello(data, size, mac, name);
    if (ok)
    {
        net_guest_mac(&access->guest_link, false, peer->handshake_hash, expected);
        ok = crypto_verify32(mac, expected) == 0;
    }
    if (!ok)
    {
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        return;
    }
    if (net_access_key_listed(&access->guest_banned, peer->key))
    {
        // Banned this session: the kicked bye (no words of its own).
        send_guest_bye(access, index, NetGuestBye::kicked);
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        return;
    }
    NetGuestSeats seats = net_access_guest_seats(access);
    if (net_guest_seats_full(&seats) || net_access_session_count(access) >= NET_MAX_SESSIONS)
    {
        // No seat, or no place: every real session (paired devices and
        // guests together) is taken (NET_MAX_SESSIONS).
        uint8_t host_mac[NET_GUEST_MAC_SIZE];
        net_guest_mac(&access->guest_link, true, peer->handshake_hash, host_mac);
        net_access_send_control(access, index, net_guest_write_full(access->out.data(), access->out.size(), host_mac));
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        access->guest_full_count++;
        host_log(LogLevel::info, "Network: guest \"%s\" came with the link, but every seat is taken", name);
        event->type = NetAccessEventType::guest_full;
        net_device_info_set_name(&event->info, name);
        *filled = true;
        return;
    }
    // A PLAYER while a player seat is free, then a SPECTATOR.
    peer->guest_level = seats.players < seats.player_seats ? NetGuestLevel::play : NetGuestLevel::watch;
    peer->state = NetAccessPeerState::guest;
    net_access_session_timers(access, index);   // it holds through a silence (NET_SESSION_*)
    peer->guest_only = false;
    peer->since = net_seconds();
    std::snprintf(peer->guest_name, sizeof(peer->guest_name), "%s", name);
    send_guest_welcome(access, index);
    host_log(LogLevel::info, "Network: guest \"%s\" joined as a %s (players %u of %u, spectators %u of %u)", name,
             peer->guest_level == NetGuestLevel::play ? "player" : "spectator",
             static_cast<unsigned>(seats.players + (peer->guest_level == NetGuestLevel::play ? 1 : 0)),
             static_cast<unsigned>(seats.player_seats),
             static_cast<unsigned>(seats.spectators + (peer->guest_level == NetGuestLevel::play ? 0 : 1)),
             static_cast<unsigned>(seats.spectator_seats));
    event->type = NetAccessEventType::guest_joined;
    event->guest = true;
    event->guest_level = peer->guest_level;
    event->caps = NET_CAP_STREAM;
    net_device_info_set_name(&event->info, name);
    *filled = true;
}

// What a guest may send: the stream's start, stop and keyframe requests on the
// control channel, and its pad on the input channel when the link says PLAY.
// Nothing that changes the host for everyone (headless, tuning, actions).
bool net_access_guest_may_send(NetGuestLevel level, NetChannel channel, const uint8_t* data, size_t size)
{
    if (channel == NetChannel::input)
    {
        // A pad packet (a type below NET_MESSAGE_FIRST_APP): an application
        // message here (share requests ...) is not a pad.
        return level == NetGuestLevel::play && net_message_type(data, size) < NET_MESSAGE_FIRST_APP;
    }
    if (channel != NetChannel::control)
    {
        return false;
    }
    // Never NET_STREAM_CONSOLE_START (81): only the host and the owner's
    // paired devices start a console (Andrés, 2026-12-16).
    uint8_t type = net_message_type(data, size);
    return type == 70 || type == 71 || type == 72 || type == 83;   // NET_STREAM_START, STOP, KEYFRAME_REQUEST, USER_NAME (net_stream.h)
}

// on_message for a guest: every path returns.
bool net_access_on_guest_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                 NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    if (peer->guest_leaving ||
        !net_access_guest_may_send(peer->guest_level, session_event->channel, session_event->data, session_event->size))
    {
        access->dropped_by_access++;
        return false;
    }
    event->type = NetAccessEventType::message;
    event->caps = NET_CAP_STREAM;
    event->guest = true;
    event->guest_level = peer->guest_level;
    event->peer = index;
    event->device = -1;
    event->address = session_event->address;
    event->channel = session_event->channel;
    event->data = session_event->data;
    event->size = session_event->size;
    return true;
}

// --- the link: seats, level, kick, close ------------------------------------

void net_access_guest_set_seats(NetAccess* access, uint32_t players, uint32_t spectators)
{
    if (players > NET_GUEST_MAX_SEATS)
    {
        players = NET_GUEST_MAX_SEATS;
    }
    if (players + spectators > NET_GUEST_MAX_SEATS)
    {
        spectators = NET_GUEST_MAX_SEATS - players;
    }
    if (players + spectators == 0)
    {
        players = 1;
    }
    access->guest_players = players;
    access->guest_spectators = spectators;
}

void net_access_guest_open(NetAccess* access, const NetGuestLink* link, uint32_t players, uint32_t spectators)
{
    access->guest_link = *link;
    net_access_guest_set_seats(access, players, spectators);
    access->guest_open = true;
    net_signal_host_set_guest_room(&access->signal, &access->guest_link.meeting, access->guest_link.signal_key);
    net_access_beacon_refresh_ids(access);
}

// With a guest at `peer`: tells it it was kicked and closes it.
static void guest_kick(NetAccess* access, uint32_t peer)
{
    send_guest_bye(access, peer, NetGuestBye::kicked);
    net_session_close(&access->session, peer);
    access->peers[peer].guest_leaving = true;
}

static bool guest_present(const NetAccess* access, uint32_t peer)
{
    return peer < NET_MAX_PEERS && access->peers[peer].state == NetAccessPeerState::guest &&
           !access->peers[peer].guest_leaving;
}

void net_access_guest_kick(NetAccess* access, uint32_t peer)
{
    if (!guest_present(access, peer))
    {
        return;
    }
    host_log(LogLevel::info, "Network: guest \"%s\" kicked", access->peers[peer].guest_name);
    guest_kick(access, peer);
}

void net_access_ban_guest(NetAccess* access, uint32_t peer)
{
    if (!guest_present(access, peer))
    {
        return;
    }
    if (!net_access_key_listed(&access->guest_banned, access->peers[peer].key))
    {
        access->guest_banned.insert(access->guest_banned.end(), access->peers[peer].key,
                                    access->peers[peer].key + NET_KEY_SIZE);
    }
    host_log(LogLevel::info, "Network: guest \"%s\" banned for this session", access->peers[peer].guest_name);
    guest_kick(access, peer);
}

void net_access_guest_close(NetAccess* access)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state == NetAccessPeerState::guest && !peer->guest_leaving)
        {
            send_guest_bye(access, i, NetGuestBye::ended);
            net_session_close(&access->session, i);
            peer->guest_leaving = true;
        }
        else if (peer->guest_only)
        {
            net_session_close(&access->session, i);
        }
    }
    bool was = access->guest_open;
    access->guest_open = false;
    net_guest_link_wipe(&access->guest_link);
    access->guest_banned.clear();
    if (was)
    {
        net_signal_host_set_guest_room(&access->signal, nullptr, nullptr);
        net_access_beacon_refresh_ids(access);
    }
}

const NetAccessPeer* net_access_guest(const NetAccess* access, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS || access->peers[peer].state != NetAccessPeerState::guest ||
        access->peers[peer].guest_leaving)
    {
        return nullptr;
    }
    return &access->peers[peer];
}

bool net_access_guest_ready(const NetAccess* access)
{
    return access->guest_open && net_signal_guest_room_joined(&access->signal);
}
