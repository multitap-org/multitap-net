// NetClient as a guest: joining by a guest link, the host's guest messages and
// our hello with the link's token. The rest of NetClient: net_client.cpp,
// net_client_meeting.cpp.

#include "net_client.h"

#include <cstring>

#include "host_log.h"
#include "monocypher.h"
#include "net_client_internal.h"

// --- joining ----------------------------------------------------------------

static void netplay_forget(NetClient* client)
{
    client->netplay = false;
    client->netplay_room = {};
    client->netplay_seat = 0;
    client->netplay_core_ok = false;
    client->netplay_unverified = false;
    client->netplay_players = {};
}

// A guest connection is over (or never started): our own key again.
void net_client_guest_done(NetClient* client)
{
    if (!client->guest)
    {
        return;
    }
    client->session.identity = client->home_identity;
    net_keypair_wipe(&client->home_identity);
    net_guest_link_wipe(&client->guest_link);
    client->has_host_check = false;
    std::memset(client->host_check, 0, sizeof(client->host_check));
    client->guest = false;
    client->guest_asking = false;
    std::memset(client->ask_key_id, 0, sizeof(client->ask_key_id));
    netplay_forget(client);
}

// The connection becomes a guest's: the throwaway key (made at the first one
// of this run) in place of ours. False if there's no randomness.
static bool guest_begin(NetClient* client)
{
    net_client_forget_secrets(client);
    client->pair = false;
    if (!client->has_guest_identity)
    {
        if (!net_keypair_generate(&client->guest_identity))
        {
            return false;
        }
        client->has_guest_identity = true;
    }
    client->home_identity = client->session.identity;
    client->session.identity = client->guest_identity;
    client->guest = true;
    client->guest_asking = false;
    client->guest_bye = NetGuestBye::none;
    client->guest_level = NetGuestLevel::watch;
    netplay_forget(client);
    return true;
}

bool net_client_join_guest(NetClient* client, const NetGuestLink* link, const NetAddress* servers, uint32_t count)
{
    if (client->state != NetClientState::idle || !guest_begin(client))
    {
        return false;
    }
    client->guest_link = *link;
    std::memset(client->meet_key, 0, NET_KEY_SIZE);
    client->meet_pairing = false;
    client->expect_key = false;
    if (!net_client_start_meeting(client, servers, count, &link->meeting))
    {
        net_client_guest_done(client);
        return false;
    }
    return true;
}

// --- public rooms -----------------------------------------------------------

bool net_client_join_public(NetClient* client, const NetGuestLink* link, const uint8_t* host_check,
                            const NetAddress* servers, uint32_t count)
{
    // (Without WebRTC to go on to, or with it, the check is the same: it is
    // looked at once the handshake says who answered.)
    if (!net_client_join_guest(client, link, servers, count))
    {
        return false;
    }
    client->has_host_check = true;
    std::memcpy(client->host_check, host_check, sizeof(client->host_check));
    return true;
}

bool net_client_other_public_host(const NetClient* client, const uint8_t* remote_key)
{
    if (!client->guest || !client->has_host_check)
    {
        return false;
    }
    uint8_t met[NET_GUEST_HOST_CHECK_SIZE];
    net_guest_host_check(&client->guest_link.meeting, remote_key, met);
    return crypto_verify32(met, client->host_check) != 0;
}

bool net_client_leave_other_host(NetClient* client, NetClientEvent* event)
{
    if (!client->via_signal)
    {
        // Over UDP anybody can have registered the room's meeting id. The
        // signaling room is the owner key's alone, so the host is there.
        host_log(LogLevel::warning, "Network: another device answered for the public room over UDP");
        net_session_close(&client->session, client->peer);   // its `closed` is no one's: the peer changes below
        net_beacon_client_stop(&client->beacon);
        if (net_client_start_signal(client))
        {
            return false;
        }
        client->peer = NET_NO_PEER;   // closed already
    }
    net_client_refuse(client, NetClientRefusal::guest_other_host, true, event);
    return true;
}

// --- our game ---------------------------------------------------------------

void net_client_set_guest_game(NetClient* client, const NetGuestGame* game)
{
    client->has_guest_game = game != nullptr;
    client->guest_game = game != nullptr ? *game : NetGuestGame{};
}

// --- asking on the LAN ------------------------------------------------------

bool net_client_ask_room(NetClient* client, NetAddress address, const uint8_t* key_id)
{
    if (client->state != NetClientState::idle || !guest_begin(client))
    {
        return false;
    }
    // No link: nothing to prove, and nothing to check the host's MACs with.
    net_guest_link_wipe(&client->guest_link);
    client->guest_asking = true;
    std::memcpy(client->ask_key_id, key_id, sizeof(client->ask_key_id));
    std::memset(client->meet_key, 0, NET_KEY_SIZE);
    client->meet_pairing = false;
    if (!net_session_connect(&client->session, address, &client->peer))
    {
        net_client_guest_done(client);
        return false;
    }
    if (client->timeout_ms != 0 || client->timeout_ping_ms != 0)
    {
        net_session_set_timeout(&client->session, client->peer, client->timeout_ping_ms, client->timeout_ms);
    }
    client->closing = false;
    client->direct_address = address;
    client->reach_beacon.clear();
    client->state = NetClientState::connecting;
    client->via_beacon = false;
    client->expect_key = false;
    return true;
}

// --- the host's guest messages, our hello -----------------------------------

// Whether `mac` is the host's proof for this connection.
static bool guest_host_mac_ok(const NetClient* client, const uint8_t* mac)
{
    if (client->guest_asking)
    {
        // A LAN ask has no token: the host's key was checked against the
        // room's key id instead, when the connection was secured.
        return true;
    }
    uint8_t expected[NET_GUEST_MAC_SIZE];
    net_guest_mac(&client->guest_link, true, client->handshake_hash, expected);
    return crypto_verify32(mac, expected) == 0;
}

// What a bye before the welcome means.
static NetClientRefusal bye_refusal(NetGuestBye bye)
{
    switch (bye)
    {
    case NetGuestBye::kicked:
        return NetClientRefusal::guest_kicked;
    case NetGuestBye::netplay_app:
        return NetClientRefusal::guest_netplay_app;
    case NetGuestBye::netplay_core:
        return NetClientRefusal::guest_netplay_core;
    case NetGuestBye::netplay_build:
        return NetClientRefusal::guest_netplay_build;
    case NetGuestBye::ask_refused:
        return NetClientRefusal::guest_refused;
    case NetGuestBye::none:
    case NetGuestBye::ended:
        break;
    }
    return NetClientRefusal::guest_link;
}

// The host's netplay messages once we're in (room, core_ok, players); anything
// else of that type is ignored (a newer host's).
static void on_guest_netplay(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event)
{
    NetGuestNetplayRoom room;
    uint8_t seat = 0;
    bool unverified = false;
    if (net_guest_read_netplay_room(data, size, &room, &seat))
    {
        client->netplay = true;
        client->netplay_room = room;
        client->netplay_seat = seat;
        client->netplay_core_ok = false;
        event->type = NetClientEventType::netplay_room;
        event->guest = true;
        event->netplay_room = room;
        event->netplay_seat = seat;
        return;
    }
    if (client->netplay && net_guest_read_netplay_core_ok(data, size, &unverified))
    {
        client->netplay_core_ok = true;
        client->netplay_unverified = unverified;
        event->type = NetClientEventType::netplay_core_ok;
        event->guest = true;
        event->netplay_seat = client->netplay_seat;
        event->netplay_unverified = unverified;
        return;
    }
    NetGuestPlayers players;
    if (client->netplay && net_guest_read_netplay_players(data, size, &players))
    {
        client->netplay_players = players;
        event->type = NetClientEventType::netplay_players;
        event->guest = true;
        return;
    }
    host_log(LogLevel::info, "Network: a netplay message %u we don't know: ignored",
             static_cast<unsigned>(net_guest_netplay_kind(data, size)));
}

// A guest's control messages: the host proves the token (welcome, full),
// says goodbye (bye), or sends the application's.
void net_client_on_guest_control(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event)
{
    uint8_t type = net_message_type(data, size);
    uint8_t mac[NET_GUEST_MAC_SIZE];
    NetGuestLevel level = NetGuestLevel::watch;
    NetGuestBye bye = NetGuestBye::none;
    if (net_guest_read_welcome(data, size, mac, &level))
    {
        if (!guest_host_mac_ok(client, mac))
        {
            // Not the host the link names.
            net_client_refuse(client, NetClientRefusal::unknown_host, true, event);
            return;
        }
        client->guest_level = level;
        client->caps = NET_CAP_STREAM;
        event->guest = true;
        event->guest_level = level;
        event->caps = NET_CAP_STREAM;
        if (client->state == NetClientState::waiting)
        {
            client->state = NetClientState::ready;
            event->type = NetClientEventType::ready;
        }
        else
        {
            event->type = NetClientEventType::caps;   // the host changed the level
        }
        return;
    }
    if (client->state == NetClientState::waiting)
    {
        if (net_guest_read_full(data, size, mac) && guest_host_mac_ok(client, mac))
        {
            net_client_refuse(client, NetClientRefusal::guest_full, false, event);   // the host closes
            return;
        }
        if (net_guest_read_bye(data, size, &bye))
        {
            net_client_refuse(client, bye_refusal(bye), false, event);
            return;
        }
        // pairing_needed (it doesn't know our throwaway key): not for a guest.
        return;
    }
    if (client->state != NetClientState::ready)
    {
        return;
    }
    if (net_guest_read_bye(data, size, &bye))
    {
        client->guest_bye = bye;   // `closed` follows when the host closes
        return;
    }
    if (type == static_cast<uint8_t>(NetGuestMessage::netplay))
    {
        on_guest_netplay(client, data, size, event);
        return;
    }
    if (type >= NET_MESSAGE_FIRST_APP)
    {
        event->type = NetClientEventType::message;
        event->channel = NetChannel::control;
        event->data = data;
        event->size = size;
    }
}

// A guest's first message on a secured connection: the token, for this
// connection, before anything else.
void net_client_send_guest_hello(NetClient* client)
{
    if (client->guest_asking)
    {
        // A LAN ask says which app we are in itself, with our name and game.
        uint8_t ask[NET_GUEST_NETPLAY_MAX_ASK];
        net_session_send(&client->session, client->peer, NetChannel::control, ask,
                         net_guest_write_netplay_ask(ask, sizeof(ask), client->info.kind, client->name.c_str(),
                                                     &client->guest_game));
        return;
    }
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(&client->guest_link, false, client->handshake_hash, mac);
    uint8_t hello[NET_GUEST_MAX_MESSAGE];
    // (A public room from the list: strangers, its host makes a name up for us.)
    const char* name = client->has_host_check ? "" : client->name.c_str();
    size_t hello_size = net_guest_write_hello(hello, sizeof(hello), mac, name);
    net_session_send(&client->session, client->peer, NetChannel::control, hello, hello_size);
    // Which app we are and our game, right behind it: a netplay room waits for
    // it (an older host drops it).
    uint8_t app[NET_GUEST_NETPLAY_MAX_APP];
    net_session_send(&client->session, client->peer, NetChannel::control, app,
                     net_guest_write_netplay_app(app, sizeof(app), client->info.kind,
                                                 client->has_guest_game ? &client->guest_game : nullptr));
}

static bool netplay_guest(const NetClient* client)
{
    return client->guest && client->state == NetClientState::ready && client->netplay;
}

bool net_client_guest_send_core(NetClient* client, const NetGuestCore* core)
{
    if (!netplay_guest(client))
    {
        return false;
    }
    uint8_t message[NET_GUEST_NETPLAY_MAX_MESSAGE];
    size_t size = net_guest_write_netplay_core(message, sizeof(message), core);
    client->netplay_core_ok = false;   // until the host takes this one
    return size > 0 && net_session_send(&client->session, client->peer, NetChannel::control, message, size);
}

bool net_client_guest_send_stopped(NetClient* client)
{
    if (!netplay_guest(client))
    {
        return false;
    }
    uint8_t message[2];
    client->netplay_core_ok = false;
    client->netplay_unverified = false;
    return net_session_send(&client->session, client->peer, NetChannel::control, message,
                            net_guest_write_netplay_stopped(message, sizeof(message)));
}
