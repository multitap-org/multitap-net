// Guests on the host side of NetAccess: their hello, what they may send, seats
// (PLAYERS and SPECTATORS, or a netplay room's), kick, close. The rest of NetAccess: net_access.cpp (core),
// net_access_devices.cpp, net_access_pairing.cpp.

#include "net_access.h"

#include <cstdio>
#include <cstring>

#include "beacon_room_names.h"
#include "host_log.h"
#include "host_utf8.h"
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

static bool guest_in(const NetAccessPeer* peer)
{
    return peer->state == NetAccessPeerState::guest && !peer->guest_leaving;
}

NetGuestSeats net_access_guest_seats(const NetAccess* access)
{
    NetGuestSeats seats;
    if (access->netplay)
    {
        // A netplay room has its seats and nothing else: they count as
        // players (the join page's numbers), whatever the guests' level.
        seats.player_seats = access->netplay_room.seats;
        for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
        {
            if (guest_in(&access->peers[i]) && access->peers[i].netplay_seat != 0)
            {
                seats.players++;
            }
        }
        return seats;
    }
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

// The link a guest came with: the one it checks our proofs with.
static const NetGuestLink* guest_link_of(const NetAccess* access, const NetAccessPeer* peer)
{
    return peer->guest_public ? &access->public_link : &access->guest_link;
}

static void send_guest_welcome(NetAccess* access, uint32_t index)
{
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(guest_link_of(access, &access->peers[index]), true, access->peers[index].handshake_hash, mac);
    net_access_send_control(access, index,
                            net_guest_write_welcome(access->out.data(), access->out.size(), mac,
                                                    access->peers[index].guest_level));
}

static_assert(NET_GUEST_NETPLAY_MAX_MESSAGE <= NET_PAIR_MAX_MESSAGE &&
                  NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE <= NET_PAIR_MAX_MESSAGE,
              "access->out holds every netplay message");
static_assert(NET_GUEST_NETPLAY_FRAME_HEADER + NET_GUEST_NETPLAY_MAX_PACKET <= NET_LINK_MAX_PAYLOAD,
              "a link frame fits one message");

// The lowest seat no guest holds (a leaving one's is free already), 0 if none.
static uint8_t free_netplay_seat(const NetAccess* access)
{
    for (uint32_t seat = 1; seat <= access->netplay_room.seats; seat++)
    {
        bool taken = false;
        for (uint32_t i = 0; i < NET_MAX_PEERS && !taken; i++)
        {
            taken = guest_in(&access->peers[i]) && access->peers[i].netplay_seat == seat;
        }
        if (!taken)
        {
            return static_cast<uint8_t>(seat);
        }
    }
    return 0;
}

// A peer that broke the guest protocol: closed like a bad hello. A joined
// guest is leaving (its `closed` is still reported); one that hadn't joined
// is forgotten.
static void guest_protocol_error(NetAccess* access, uint32_t index, const char* what)
{
    NetAccessPeer* peer = &access->peers[index];
    host_log(LogLevel::warning, "Network: guest \"%s\" sent %s: closed", peer->guest_name, what);
    net_session_close(&access->session, index);
    if (peer->state == NetAccessPeerState::guest)
    {
        peer->guest_leaving = true;
    }
    else
    {
        peer->state = NetAccessPeerState::none;
    }
}

// --- a guest's hello and messages -------------------------------------------

static void guest_admit(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled);
static void ask_begin(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled);

// Whether `mac` is a guest's proof that it has `link`, on its connection.
static bool guest_proved(const NetGuestLink* link, const NetAccessPeer* peer, const uint8_t* mac)
{
    uint8_t expected[NET_GUEST_MAC_SIZE];
    net_guest_mac(link, false, peer->handshake_hash, expected);
    return crypto_verify32(mac, expected) == 0;
}

// A guest that is through the checks of its hello: in at once with the private
// link; from the public room, the host's user says.
static void guest_enter(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled)
{
    if (access->peers[index].guest_public)
    {
        ask_begin(access, index, event, filled);
        return;
    }
    guest_admit(access, index, event, filled);
}

static bool name_in_room(const NetAccess* access, uint32_t index, const char* name)
{
    if (std::strcmp(access->signal.listing.name, name) == 0)
    {
        return true;   // the host's
    }
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* other = &access->peers[i];
        bool there = guest_in(other) || other->state == NetAccessPeerState::asking;
        if (i != index && there && std::strcmp(other->guest_name, name) == 0)
        {
            return true;
        }
    }
    return false;
}

// A name for somebody in a public room: made up as the room's, from its key (the
// same one when the same key comes back), and nobody else's in the room.
static void make_up_name(NetAccess* access, uint32_t index)
{
    NetAccessPeer* peer = &access->peers[index];
    uint32_t first = static_cast<uint32_t>(peer->key[0]) | static_cast<uint32_t>(peer->key[1]) << 8;
    char name[BEACON_ROOM_MAX_NAME + 1];
    for (uint32_t i = 0; i <= NET_MAX_PEERS + 1; i++)   // (more names than can be taken)
    {
        beacon_room_name(first + i, name);
        if (!name_in_room(access, index, name))
        {
            break;
        }
    }
    std::snprintf(peer->guest_name, sizeof(peer->guest_name), "%s", name);
}

// The room decides, not the way in: a public one's players all have made-up
// names, a private one's (by its link or the local network) the name they gave.
static void name_guest(NetAccess* access, uint32_t index, const char* name)
{
    NetAccessPeer* peer = &access->peers[index];
    if (access->public_open)
    {
        make_up_name(access, index);
        return;
    }
    std::snprintf(peer->guest_name, sizeof(peer->guest_name), "%s", name);
}

// guest_hello from a device we don't know: the link's token, for this very
// connection. Anything wrong is closed without a word (no dialog, no reply).
void net_access_on_guest_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                               NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    uint8_t mac[NET_GUEST_MAC_SIZE];
    char name[NET_GUEST_MAX_NAME + 1];
    bool ok = net_guest_read_hello(data, size, mac, name);
    if (ok)
    {
        // Which token it proves says which way it came, whatever the transport.
        bool by_link = access->guest_open && guest_proved(&access->guest_link, peer, mac);
        peer->guest_public = !by_link && access->public_open && guest_proved(&access->public_link, peer, mac);
        ok = by_link || peer->guest_public;
    }
    if (!ok)
    {
        net_access_close_peer(access, index);
        return;
    }
    if (net_access_key_listed(&access->guest_banned, peer->key))
    {
        // Banned this session: the kicked bye (no words of its own).
        send_guest_bye(access, index, NetGuestBye::kicked);
        net_access_close_peer(access, index);
        return;
    }
    name_guest(access, index, name);
    if (access->netplay)
    {
        // A netplay room takes piccolo only: the answer waits for its app
        // (netplay app, right behind the hello; check_timers ends the wait).
        peer->guest_app_wait = true;
        peer->guest_only = false;
        peer->since = net_seconds();
        return;
    }
    guest_enter(access, index, event, filled);
}

// A guest whose hello checked out (and, in a netplay room, its app): a seat,
// or guest_full.
static void guest_admit(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    const char* name = peer->guest_name;
    NetGuestSeats seats = net_access_guest_seats(access);
    if (net_guest_seats_full(&seats) || net_access_session_count(access) >= NET_MAX_SESSIONS)
    {
        // No seat, or no place: every real session (paired devices and
        // guests together) is taken (NET_MAX_SESSIONS).
        uint8_t host_mac[NET_GUEST_MAC_SIZE];
        net_guest_mac(guest_link_of(access, peer), true, peer->handshake_hash, host_mac);
        net_access_send_control(access, index, net_guest_write_full(access->out.data(), access->out.size(), host_mac));
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        access->guest_full_count++;
        host_log(LogLevel::info, "Network: guest \"%s\" came with the link, but every seat is taken", name);
        event->type = NetAccessEventType::guest_full;
        event->guest_public = peer->guest_public;
        net_device_info_set_name(&event->info, name);
        *filled = true;
        return;
    }
    // A PLAYER while a player seat is free, then a SPECTATOR. In a netplay
    // room a seat, at WATCH: its console is its own, no pad plays here.
    peer->guest_level = seats.players < seats.player_seats && !access->netplay ? NetGuestLevel::play
                                                                              : NetGuestLevel::watch;
    peer->netplay_seat = access->netplay ? free_netplay_seat(access) : 0;
    peer->state = NetAccessPeerState::guest;
    net_access_session_timers(access, index);   // it holds through a silence (NET_SESSION_*)
    peer->guest_only = false;
    peer->guest_app_wait = false;
    peer->since = net_seconds();
    send_guest_welcome(access, index);
    if (access->netplay)
    {
        net_access_send_control(access, index,
                                net_guest_write_netplay_room(access->out.data(), access->out.size(),
                                                             &access->netplay_room, peer->netplay_seat));
        // Always: the newcomer may stand where someone just left, the list the same.
        net_access_players_refresh(access, true);
        host_log(LogLevel::info, "Network: guest \"%s\" took netplay seat %u of %u", name,
                 static_cast<unsigned>(peer->netplay_seat), static_cast<unsigned>(access->netplay_room.seats));
    }
    host_log(LogLevel::info, "Network: guest \"%s\" joined as a %s (players %u of %u, spectators %u of %u)", name,
             peer->guest_level == NetGuestLevel::play ? "player" : "spectator",
             static_cast<unsigned>(seats.players + (peer->guest_level == NetGuestLevel::play ? 1 : 0)),
             static_cast<unsigned>(seats.player_seats),
             static_cast<unsigned>(seats.spectators + (peer->guest_level == NetGuestLevel::play ? 0 : 1)),
             static_cast<unsigned>(seats.spectator_seats));
    event->type = NetAccessEventType::guest_joined;
    event->guest = true;
    event->guest_public = peer->guest_public;
    event->guest_level = peer->guest_level;
    event->caps = NET_CAP_STREAM;
    event->netplay_seat = peer->netplay_seat;
    event->guest_game = peer->guest_game;
    net_device_info_set_name(&event->info, name);
    *filled = true;
}

// netplay app from a peer whose hello checked out in a netplay room.
void net_access_on_guest_app(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                             NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    NetAppKind kind = NetAppKind::piccolo;
    NetGuestGame game;
    if (!net_guest_read_netplay_app(data, size, &kind, &game))
    {
        guest_protocol_error(access, index, "something else than its app");
        return;
    }
    peer->has_guest_app = true;
    peer->guest_app = kind;
    peer->guest_game = game;
    if (kind != NetAppKind::piccolo && access->netplay)
    {
        host_log(LogLevel::info, "Network: guest \"%s\" (%s) can't join a netplay room: piccolo only", peer->guest_name,
                 net_app_kind_name(kind));
        net_access_netplay_refuse_app(access, index, event);
        *filled = true;
        return;
    }
    guest_enter(access, index, event, filled);
}

// A peer waiting in a netplay room is told it isn't piccolo (bye netplay_app)
// and closed: `netplay_refused` with its name.
void net_access_netplay_refuse_app(NetAccess* access, uint32_t index, NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    send_guest_bye(access, index, NetGuestBye::netplay_app);
    net_session_close(&access->session, index);
    event->type = NetAccessEventType::netplay_refused;
    event->guest = true;
    event->guest_public = peer->guest_public;
    event->guest_bye = NetGuestBye::netplay_app;
    net_device_info_set_name(&event->info, peer->guest_name);
    peer->state = NetAccessPeerState::none;
    peer->guest_app_wait = false;
}

// A netplay message from a joined guest (control, type netplay). True when
// it fills `event`.
static bool on_guest_netplay(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                             NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    uint8_t kind = net_guest_netplay_kind(data, size);
    if (kind == static_cast<uint8_t>(NetGuestNetplay::app))
    {
        NetAppKind app = NetAppKind::piccolo;
        NetGuestGame game;
        if (!net_guest_read_netplay_app(data, size, &app, &game) || peer->has_guest_app)
        {
            guest_protocol_error(access, index, "a bad or second app");
            return false;
        }
        // Outside a netplay room it comes after the welcome: only noted.
        peer->has_guest_app = true;
        peer->guest_app = app;
        peer->guest_game = game;
        return false;
    }
    if (kind == static_cast<uint8_t>(NetGuestNetplay::core))
    {
        NetGuestCore core;
        if (!net_guest_read_netplay_core(data, size, &core))
        {
            guest_protocol_error(access, index, "a bad core");
            return false;
        }
        if (!access->netplay || peer->netplay_seat == 0)
        {
            access->dropped_by_access++;
            return false;
        }
        NetGuestCoreCheck check = net_guest_core_check(&access->netplay_room.core, &core);
        event->peer = index;
        event->guest = true;
        event->netplay_seat = peer->netplay_seat;
        event->netplay_check = check;
        event->netplay_core = core;
        net_device_info_set_name(&event->info, peer->guest_name);
        if (!net_guest_core_check_ok(check))
        {
            // Another core: its seat is free at once.
            NetGuestBye reason = NetGuestBye::netplay_core;
            host_log(LogLevel::info, "Network: guest \"%s\" runs %s %s (build \"%s\"), not ours: closed",
                     peer->guest_name, core.library_name, core.version, core.build);
            send_guest_bye(access, index, reason);
            net_session_close(&access->session, index);
            peer->guest_leaving = true;
            peer->netplay_core_ok = false;
            event->type = NetAccessEventType::netplay_refused;
            event->guest_bye = reason;
            return true;
        }
        peer->netplay_core_ok = true;
        peer->netplay_unverified = check != NetGuestCoreCheck::same_build;
        net_access_send_control(access, index,
                                net_guest_write_netplay_core_ok(access->out.data(), access->out.size(),
                                                                peer->netplay_unverified));
        event->type = NetAccessEventType::netplay_core_ok;
        return true;
    }
    if (kind == static_cast<uint8_t>(NetGuestNetplay::stopped))
    {
        if (!net_guest_read_netplay_stopped(data, size))
        {
            guest_protocol_error(access, index, "a bad stop");
            return false;
        }
        if (!access->netplay || peer->netplay_seat == 0 || !peer->netplay_core_ok)
        {
            return false;
        }
        peer->netplay_core_ok = false;
        peer->netplay_unverified = false;
        event->type = NetAccessEventType::netplay_stopped;
        event->peer = index;
        event->guest = true;
        event->netplay_seat = peer->netplay_seat;
        return true;
    }
    // The host's own (room, core_ok) or one newer than us: dropped.
    access->dropped_by_access++;
    return false;
}

// What a guest may send: the stream's start, stop and keyframe requests on the
// control channel, and its pad on the input channel when the link says PLAY.
// Nothing that changes the host for everyone (headless, tuning, actions).
bool net_access_guest_may_send(NetGuestLevel level, bool room, bool netplay, NetChannel channel, const uint8_t* data,
                               size_t size)
{
    if (channel == NetChannel::link)
    {
        // A frame (net_guest.h): read after this (a bad one closes the
        // guest), its `from` rewritten.
        return netplay;
    }
    if (channel == NetChannel::input)
    {
        if (netplay && net_message_type(data, size) == NET_GUEST_NETPLAY_FAST_TYPE)
        {
            return true;   // an unreliable frame: read and its `from` rewritten as link's
        }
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
    if (type == 83)
    {
        return true;   // NET_STREAM_USER_NAME (net_stream.h)
    }
    // NET_STREAM_START, STOP, KEYFRAME_REQUEST. A netplay room streams nothing.
    return !room && (type == 70 || type == 71 || type == 72);
}

// on_message for a guest: every path returns.
bool net_access_on_guest_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                 NetAccessEvent* event)
{
    if (index >= NET_MAX_PEERS)
    {
        return false;   // (never: on_message checked it, but GCC 16 can't see that from this file)
    }
    NetAccessPeer* peer = &access->peers[index];
    if (peer->guest_leaving)
    {
        access->dropped_by_access++;
        return false;
    }
    if (session_event->channel == NetChannel::control &&
        net_message_type(session_event->data, session_event->size) == static_cast<uint8_t>(NetGuestMessage::netplay))
    {
        return on_guest_netplay(access, index, session_event->data, session_event->size, event);
    }
    if (!net_access_guest_may_send(peer->guest_level, access->netplay, net_access_guest_netplay_ready(access, index),
                                   session_event->channel, session_event->data, session_event->size))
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
    if (session_event->channel == NetChannel::link)
    {
        // Its `from` is its seat, whatever it wrote (never trusted).
        uint16_t from = 0;
        uint16_t to = 0;
        const uint8_t* packet = nullptr;
        size_t packet_size = 0;
        if (!net_guest_read_netplay_frame(session_event->data, session_event->size, &from, &to, &packet, &packet_size))
        {
            guest_protocol_error(access, index, "a bad link frame");
            return false;
        }
        size_t size = net_guest_write_netplay_frame(access->netplay_in.data(), access->netplay_in.size(),
                                                    peer->netplay_seat, to, packet, packet_size);
        event->data = access->netplay_in.data();
        event->size = size;
        event->netplay_seat = peer->netplay_seat;
    }
    else if (session_event->channel == NetChannel::input &&
             net_message_type(session_event->data, session_event->size) == NET_GUEST_NETPLAY_FAST_TYPE)
    {
        // The same for an unreliable one.
        uint16_t from = 0;
        uint16_t to = 0;
        const uint8_t* packet = nullptr;
        size_t packet_size = 0;
        if (!net_guest_read_netplay_fast(session_event->data, session_event->size, &from, &to, &packet, &packet_size))
        {
            guest_protocol_error(access, index, "a bad fast frame");
            return false;
        }
        event->size = net_guest_write_netplay_fast(access->netplay_in.data(), access->netplay_in.size(),
                                                   peer->netplay_seat, to, packet, packet_size);
        event->data = access->netplay_in.data();
        event->netplay_seat = peer->netplay_seat;
    }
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

// --- the public room --------------------------------------------------------

bool net_access_guest_way_open(const NetAccess* access)
{
    return access->guest_open || access->public_open;
}

// Fills in what isn't the app's to say, and lays the info out as it is
// published. False if the beacon wouldn't take it.
static bool public_info_encode(const NetAccess* access, const BeaconId* meeting, const NetGuestSeats* seats,
                               BeaconRoomInfo* info, uint8_t* out)
{
    // More may be in than there are seats now (net_access_guest_set_seats
    // drops nobody): full, for the list.
    info->players_in = seats->players < seats->player_seats ? seats->players : seats->player_seats;
    info->player_seats = seats->player_seats;
    info->spectators_in = seats->spectators < seats->spectator_seats ? seats->spectators : seats->spectator_seats;
    info->spectator_seats = seats->spectator_seats;
    net_guest_host_check(meeting, access->host_key, info->host_check);
    return beacon_room_info_encode(info, out) && beacon_room_info_allowed(info);
}

bool net_access_public_open(NetAccess* access, const uint8_t* owner_key, const BeaconRoomInfo* info, uint32_t players,
                            uint32_t spectators)
{
    NetGuestLink link;
    net_guest_public_link_from_owner(owner_key, &link);
    BeaconRoomInfo checked = *info;
    uint8_t encoded[BEACON_ROOM_INFO_SIZE];
    NetGuestSeats seats;
    seats.player_seats = 1;   // (any that stand: the real ones are filled in below)
    if (!public_info_encode(access, &link.meeting, &seats, &checked, encoded))
    {
        return false;
    }
    net_access_guest_set_seats(access, players, spectators);
    access->public_link = link;
    access->public_info = checked;
    access->public_stale = true;
    access->public_open = true;
    access->session.host.discovery_local_only = true;   // strangers are sent to our port now
    net_signal_host_set_public_room(&access->signal, &link.meeting, link.signal_key, owner_key, encoded);
    net_access_public_refresh(access);
    net_access_beacon_refresh_ids(access);
    return true;
}

bool net_access_public_set_info(NetAccess* access, const BeaconRoomInfo* info)
{
    BeaconRoomInfo checked = *info;
    uint8_t encoded[BEACON_ROOM_INFO_SIZE];
    NetGuestSeats seats = net_access_guest_seats(access);
    if (!access->public_open || !public_info_encode(access, &access->public_link.meeting, &seats, &checked, encoded))
    {
        return false;
    }
    access->public_info = checked;
    access->public_stale = true;
    return true;
}

void net_access_public_refresh(NetAccess* access)
{
    if (!access->public_open)
    {
        return;
    }
    const BeaconRoomInfo* shown = &access->public_info;
    NetGuestSeats seats = net_access_guest_seats(access);
    if (!access->public_stale && shown->players_in == seats.players && shown->player_seats == seats.player_seats &&
        shown->spectators_in == seats.spectators && shown->spectator_seats == seats.spectator_seats)
    {
        return;
    }
    uint8_t encoded[BEACON_ROOM_INFO_SIZE];
    if (public_info_encode(access, &access->public_link.meeting, &seats, &access->public_info, encoded))
    {
        net_signal_host_set_public_info(&access->signal, encoded);
    }
    access->public_stale = false;
}

void net_access_public_close(NetAccess* access)
{
    if (!access->public_open)
    {
        return;
    }
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (!peer->guest_public)
        {
            continue;
        }
        if (peer->state == NetAccessPeerState::asking)
        {
            peer->ask_answer = NetAccessAnswer::ended;   // told at the next poll, which reports it
        }
        else if (peer->guest_app_wait)
        {
            net_access_close_peer(access, i);
        }
    }
    access->public_open = false;
    access->session.host.discovery_local_only = false;
    access->public_info = {};
    net_guest_link_wipe(&access->public_link);
    net_signal_host_set_public_room(&access->signal, nullptr, nullptr, nullptr, nullptr);
    net_access_beacon_refresh_ids(access);
}

void net_access_public_state(const NetAccess* access, NetAccessPublicState* state)
{
    *state = {};
    state->status = net_signal_public_status(&access->signal);
    if (state->status == NetSignalPublicStatus::off)
    {
        return;
    }
    const NetSignalPublic* listing = &access->signal.listing;
    std::snprintf(state->name, sizeof(state->name), "%s", net_name_clean(listing->name).c_str());
    state->refused = listing->refused;
    state->refusal = listing->refusal;
}

// --- kick, ban, close -------------------------------------------------------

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

void net_access_guest_drop_stalled(NetAccess* access, uint32_t peer)
{
    if (!guest_present(access, peer))
    {
        return;
    }
    host_log(LogLevel::warning, "Network: guest \"%s\" doesn't take what we send: closed", access->peers[peer].guest_name);
    net_session_close(&access->session, peer);
    access->peers[peer].guest_leaving = true;
}

void net_access_guest_close(NetAccess* access)
{
    net_access_public_close(access);
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state == NetAccessPeerState::guest && !peer->guest_leaving)
        {
            send_guest_bye(access, i, NetGuestBye::ended);
            net_session_close(&access->session, i);
            peer->guest_leaving = true;
        }
        else if (peer->state == NetAccessPeerState::asking)
        {
            // The room is gone: its asks too (the app drops their rows with the session).
            send_guest_bye(access, i, NetGuestBye::ended);
            net_session_close(&access->session, i);
            peer->state = NetAccessPeerState::none;
            peer->ask_answer = NetAccessAnswer::none;
        }
        else if (peer->guest_only || peer->guest_app_wait)
        {
            net_access_close_peer(access, i);
        }
    }
    bool was = access->guest_open;
    access->guest_open = false;
    access->netplay = false;
    access->netplay_players = {};
    access->lan_room = false;
    access->lan_host_name.clear();
    access->lan_game.clear();
    net_host_set_room(&access->session.host, nullptr);
    net_guest_link_wipe(&access->guest_link);
    access->guest_banned.clear();
    access->guest_refused.clear();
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

// --- netplay rooms ----------------------------------------------------------

void net_access_guest_set_netplay(NetAccess* access, const NetGuestNetplayRoom* room)
{
    if (room == nullptr)
    {
        access->netplay = false;
        access->netplay_room = {};
        return;
    }
    access->netplay_room = *room;
    if (access->netplay_room.seats == 0)
    {
        access->netplay_room.seats = 1;
    }
    if (access->netplay_room.seats > NET_GUEST_NETPLAY_MAX_SEATS)
    {
        access->netplay_room.seats = static_cast<uint8_t>(NET_GUEST_NETPLAY_MAX_SEATS);
    }
    access->netplay = true;
}

void net_access_guest_netplay_restart(NetAccess* access)
{
    bool told = false;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (!net_access_guest_netplay_ready(access, i))
        {
            continue;
        }
        NetAccessPeer* peer = &access->peers[i];
        peer->netplay_core_ok = false;
        peer->netplay_unverified = false;
        told = true;
        net_access_send_control(access, i,
                                net_guest_write_netplay_room(access->out.data(), access->out.size(),
                                                             &access->netplay_room, peer->netplay_seat));
    }
    net_access_players_refresh(access, told);   // right behind the room: nobody is ready any more
}

// The host's name for its guests (net_access.h, "Netplay rooms"), cut to
// NET_GUEST_MAX_NAME: `out` holds one byte more.
static void host_name_for_guests(const NetAccess* access, char* out)
{
    const char* name = access->lan_room ? access->lan_host_name.c_str() : "";
    if (access->public_open)
    {
        name = access->signal.listing.name;   // "" before the beacon's first answer
    }
    else
    {
        // The public room may close with its guests still in: they mustn't
        // learn the device's name then, so everyone keeps the one they had.
        for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
        {
            if (guest_in(&access->peers[i]) && access->peers[i].guest_public)
            {
                name = access->netplay_players.count > 0 ? access->netplay_players.players[0].name : "";
                break;
            }
        }
    }
    size_t length = host_utf8_cut(name, std::strlen(name), NET_GUEST_MAX_NAME);
    std::memcpy(out, name, length);
    out[length] = '\0';
}

static bool same_players(const NetGuestPlayers* a, const NetGuestPlayers* b)
{
    if (a->count != b->count)
    {
        return false;
    }
    for (uint32_t i = 0; i < a->count; i++)
    {
        const NetGuestPlayer* one = &a->players[i];
        const NetGuestPlayer* other = &b->players[i];
        if (one->seat != other->seat || one->ready != other->ready || std::strcmp(one->name, other->name) != 0)
        {
            return false;
        }
    }
    return true;
}

void net_access_players_refresh(NetAccess* access, bool always)
{
    if (!access->netplay)
    {
        access->netplay_players.count = 0;
        return;
    }
    NetGuestPlayers now;
    now.count = 1;
    now.players[0].ready = true;
    host_name_for_guests(access, now.players[0].name);
    for (uint8_t seat = 1; seat <= NET_GUEST_NETPLAY_MAX_SEATS; seat++)
    {
        uint32_t index = net_access_guest_netplay_peer(access, seat);
        if (index >= NET_MAX_PEERS)
        {
            continue;   // free
        }
        NetGuestPlayer* player = &now.players[now.count++];
        player->seat = seat;
        player->ready = access->peers[index].netplay_core_ok;
        std::memcpy(player->name, access->peers[index].guest_name, sizeof(player->name));
    }
    if (!always && same_players(&now, &access->netplay_players))
    {
        return;
    }
    access->netplay_players = now;
    for (uint32_t i = 1; i < now.count; i++)
    {
        net_access_send_control(access, net_access_guest_netplay_peer(access, now.players[i].seat),
                                net_guest_write_netplay_players(access->out.data(), access->out.size(), &now));
    }
}

uint8_t net_access_guest_netplay_seat(const NetAccess* access, uint32_t peer)
{
    if (!guest_present(access, peer))
    {
        return 0;
    }
    return access->peers[peer].netplay_seat;
}

bool net_access_guest_netplay_ready(const NetAccess* access, uint32_t peer)
{
    return access->netplay && guest_present(access, peer) && access->peers[peer].netplay_seat != 0 &&
           access->peers[peer].netplay_core_ok;
}

uint32_t net_access_guest_netplay_seated(const NetAccess* access, uint16_t* seats)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS && count < NET_GUEST_NETPLAY_MAX_SEATS; i++)
    {
        if (net_access_guest_netplay_ready(access, i))
        {
            seats[count++] = access->peers[i].netplay_seat;
        }
    }
    return count;
}

uint32_t net_access_guest_netplay_peer(const NetAccess* access, uint16_t seat)
{
    if (seat == 0)
    {
        return NET_NO_PEER;
    }
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (guest_in(&access->peers[i]) && access->peers[i].netplay_seat == seat)
        {
            return i;
        }
    }
    return NET_NO_PEER;
}

// --- asks: from the LAN, and from the public room ---------------------------

static_assert(NET_GUEST_MAX_CORE_NAME == NET_DISCOVERY_ROOM_MAX_CORE &&
                  NET_GUEST_MAX_CORE_VERSION == NET_DISCOVERY_ROOM_MAX_CORE &&
                  NET_GUEST_MAX_CORE_BUILD == NET_DISCOVERY_ROOM_MAX_CORE,
              "a room's core fits its ROOM reply");
static_assert(NET_GUEST_MAX_TITLE == NET_DISCOVERY_ROOM_MAX_GAME, "a room's title fits its ROOM reply");

// Asks waiting that came the same way (each has NET_ACCESS_MAX_ASKING).
static uint32_t asking_count(const NetAccess* access, bool guest_public)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* peer = &access->peers[i];
        count += peer->state == NetAccessPeerState::asking && peer->guest_public == guest_public ? 1u : 0u;
    }
    return count;
}

// A room is listed while a netplay room is open with its LAN listing set.
static bool lan_listed(const NetAccess* access)
{
    return access->lan_room && net_access_guest_way_open(access) && access->netplay;
}

void net_access_guest_set_lan_room(NetAccess* access, const char* host_name, const char* game)
{
    access->lan_room = host_name != nullptr;
    access->lan_host_name = host_name != nullptr ? host_name : "";
    access->lan_game = game != nullptr ? game : "";
    net_access_lan_refresh(access);
}

void net_access_lan_refresh(NetAccess* access)
{
    if (!lan_listed(access))
    {
        if (access->session.host.room_open)
        {
            net_host_set_room(&access->session.host, nullptr);
        }
        return;
    }
    NetDiscoveryRoom room;
    room.mode = static_cast<uint8_t>(access->netplay_room.mode);
    room.seats = access->netplay_room.seats;
    NetGuestSeats seats = net_access_guest_seats(access);
    room.seats_free = seats.players < seats.player_seats ? static_cast<uint8_t>(seats.player_seats - seats.players) : 0;
    // Cut as their fields hold them (the host name at a UTF-8 boundary, as
    // discovery's; the title was cut so by net_guest_title_clean).
    size_t host_length = host_utf8_cut(access->lan_host_name.c_str(), access->lan_host_name.size(), NET_DISCOVERY_ROOM_MAX_HOST);
    std::memcpy(room.host_name, access->lan_host_name.c_str(), host_length);
    size_t game_length = host_utf8_cut(access->lan_game.c_str(), access->lan_game.size(), NET_DISCOVERY_ROOM_MAX_GAME);
    std::memcpy(room.game, access->lan_game.c_str(), game_length);
    std::snprintf(room.core_name, sizeof(room.core_name), "%s", access->netplay_room.core.library_name);
    std::snprintf(room.core_version, sizeof(room.core_version), "%s", access->netplay_room.core.version);
    std::snprintf(room.core_build, sizeof(room.core_build), "%s", access->netplay_room.core.build);
    room.game_crc = access->netplay_room.game.crc;
    room.game_size = access->netplay_room.game.size;
    net_host_set_room(&access->session.host, &room);
}

// The ask is refused before it was ever shown: told `bye` and closed, nothing reported.
static void refuse_at_once(NetAccess* access, uint32_t index, NetGuestBye bye)
{
    send_guest_bye(access, index, bye);
    net_session_close(&access->session, index);
    access->peers[index].state = NetAccessPeerState::none;
}

// The user just refused this key's ask. The ones whose time passed go.
static void refused_note(NetAccess* access, const uint8_t* key)
{
    double now = net_seconds();
    size_t kept = 0;
    for (size_t i = 0; i < access->guest_refused.size(); i++)
    {
        if (access->guest_refused[i].until > now)
        {
            access->guest_refused[kept++] = access->guest_refused[i];
        }
    }
    access->guest_refused.resize(kept);
    NetGuestRefused refused;
    std::memcpy(refused.key, key, NET_KEY_SIZE);
    refused.until = now + NET_ACCESS_REFUSED_SECONDS;
    access->guest_refused.push_back(refused);
}

static bool refused_lately(const NetAccess* access, const uint8_t* key)
{
    double now = net_seconds();
    for (size_t i = 0; i < access->guest_refused.size(); i++)
    {
        const NetGuestRefused* refused = &access->guest_refused[i];
        if (refused->until > now && std::memcmp(refused->key, key, NET_KEY_SIZE) == 0)
        {
            return true;
        }
    }
    return false;
}

void net_access_on_guest_ask(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                             NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    NetAppKind kind = NetAppKind::piccolo;
    char name[NET_GUEST_MAX_NAME + 1] = {};
    NetGuestGame game;
    if (!net_guest_read_netplay_ask(data, size, &kind, name, &game))
    {
        host_log(LogLevel::warning, "Network: a bad LAN ask: closed");
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
        return;
    }
    name_guest(access, index, name);
    if (!lan_listed(access) || (access->public_open && peer->remote))
    {
        // With a public room open, only the local network asks this way: the
        // host's user must not take a stranger for a device at home.
        host_log(LogLevel::info, "Network: \"%s\" asks to join, but no room is listed on the LAN for it", name);
        refuse_at_once(access, index, NetGuestBye::ended);
        return;
    }
    if (kind != NetAppKind::piccolo)
    {
        host_log(LogLevel::info, "Network: \"%s\" (%s) can't join a netplay room: piccolo only", name, net_app_kind_name(kind));
        net_access_netplay_refuse_app(access, index, event);
        *filled = true;
        return;
    }
    if (net_access_key_listed(&access->guest_banned, peer->key))
    {
        host_log(LogLevel::info, "Network: \"%s\" is banned from this session: its ask is refused", name);
        refuse_at_once(access, index, NetGuestBye::ask_refused);
        return;
    }
    peer->guest_public = false;
    peer->has_guest_app = true;
    peer->guest_app = kind;
    peer->guest_game = game;
    ask_begin(access, index, event, filled);
}

// An ask that may be shown: `asking` from here, unless it was refused a moment
// ago or too many wait already.
static void ask_begin(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    const char* name = peer->guest_name;
    if (refused_lately(access, peer->key))
    {
        host_log(LogLevel::info, "Network: \"%s\" was refused a moment ago: its ask isn't shown again yet", name);
        refuse_at_once(access, index, NetGuestBye::ask_refused);
        return;
    }
    if (asking_count(access, peer->guest_public) >= NET_ACCESS_MAX_ASKING)
    {
        host_log(LogLevel::info, "Network: \"%s\" asks to join, but %u asks already wait: refused", name,
                 static_cast<unsigned>(NET_ACCESS_MAX_ASKING));
        refuse_at_once(access, index, NetGuestBye::ask_refused);
        return;
    }
    peer->state = NetAccessPeerState::asking;
    peer->guest_only = false;
    peer->guest_app_wait = false;
    peer->ask_answer = NetAccessAnswer::none;
    peer->since = net_seconds();
    host_log(LogLevel::info, "Network: \"%s\" found the room on %s and asks to join", name,
             peer->guest_public ? "the public list" : "the LAN");
    event->type = NetAccessEventType::guest_asking;
    event->guest = true;
    event->guest_public = peer->guest_public;
    event->guest_game = peer->guest_game;
    std::memcpy(event->key, peer->key, NET_KEY_SIZE);
    net_device_info_set_name(&event->info, name);
    *filled = true;
}

bool net_access_on_asking_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event)
{
    // A link's guest says its app right behind its hello, so the public
    // room's may be asking already when it comes (a netplay room waited for it).
    NetAccessPeer* peer = &access->peers[index];
    NetAppKind kind = NetAppKind::piccolo;
    NetGuestGame game;
    if (!peer->guest_public || peer->has_guest_app || session_event->channel != NetChannel::control ||
        !net_guest_read_netplay_app(session_event->data, session_event->size, &kind, &game))
    {
        return false;
    }
    peer->has_guest_app = true;
    peer->guest_app = kind;
    peer->guest_game = game;
    return true;
}

void net_access_ask_end(NetAccess* access, uint32_t index, NetGuestBye bye, NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    if (bye != NetGuestBye::none)
    {
        send_guest_bye(access, index, bye);
    }
    net_session_close(&access->session, index);
    peer->state = NetAccessPeerState::none;
    peer->ask_answer = NetAccessAnswer::none;
    event->type = NetAccessEventType::guest_ask_ended;
    event->peer = index;
    event->guest = true;
    event->guest_public = peer->guest_public;
    event->guest_bye = bye;
    net_device_info_set_name(&event->info, peer->guest_name);
}

bool net_access_guest_answer(NetAccess* access, uint32_t peer, const uint8_t* key, bool accept)
{
    const NetAccessPeer* asking = net_access_guest_asking(access, peer);
    if (asking == nullptr || asking->ask_answer == NetAccessAnswer::ended || crypto_verify32(asking->key, key) != 0)
    {
        return false;
    }
    access->peers[peer].ask_answer = accept ? NetAccessAnswer::accept : NetAccessAnswer::refuse;
    return true;
}

bool net_access_take_answers(NetAccess* access, NetAccessEvent* event)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->state != NetAccessPeerState::asking || peer->ask_answer == NetAccessAnswer::none)
        {
            continue;
        }
        if (peer->ask_answer == NetAccessAnswer::ended)
        {
            net_access_ask_end(access, i, NetGuestBye::ended, event);
            return true;
        }
        if (peer->ask_answer == NetAccessAnswer::refuse)
        {
            host_log(LogLevel::info, "Network: \"%s\"'s ask refused", peer->guest_name);
            refused_note(access, peer->key);
            net_access_ask_end(access, i, NetGuestBye::ask_refused, event);
            return true;
        }
        // Accepted: in as a link's guest is (a seat, or guest_full).
        host_log(LogLevel::info, "Network: \"%s\"'s ask accepted", peer->guest_name);
        peer->ask_answer = NetAccessAnswer::none;
        bool filled = false;
        guest_admit(access, i, event, &filled);
        event->peer = i;
        event->address = access->session.peers[i].address;
        return filled;
    }
    return false;
}

const NetAccessPeer* net_access_guest_asking(const NetAccess* access, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS || access->peers[peer].state != NetAccessPeerState::asking)
    {
        return nullptr;
    }
    return &access->peers[peer];
}

double net_access_guest_ask_left(const NetAccess* access, uint32_t peer, double now)
{
    const NetAccessPeer* asking = net_access_guest_asking(access, peer);
    if (asking == nullptr)
    {
        return 0.0;
    }
    double left = asking->since + NET_ACCESS_ASK_SECONDS - now;
    if (left < 0.0)
    {
        return 0.0;   // it ends at the next poll
    }
    // `now` may be the caller's from a little before the ask came.
    return left > NET_ACCESS_ASK_SECONDS ? NET_ACCESS_ASK_SECONDS : left;
}
