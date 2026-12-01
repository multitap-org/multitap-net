// NetClient as a guest: joining by a guest link, the host's guest messages and
// our hello with the link's token. The rest of NetClient: net_client.cpp,
// net_client_meeting.cpp.

#include "net_client.h"

#include <cstring>

#include "host_log.h"
#include "monocypher.h"
#include "net_client_internal.h"

// --- joining ----------------------------------------------------------------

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
    client->guest = false;
}

bool net_client_join_guest(NetClient* client, const NetGuestLink* link, const NetAddress* servers, uint32_t count)
{
    if (client->state != NetClientState::idle)
    {
        return false;
    }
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
    client->guest_link = *link;
    client->guest_bye = NetGuestBye::none;
    client->guest_level = NetGuestLevel::watch;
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

// --- the host's guest messages, our hello -----------------------------------

// Whether `mac` is the host's proof for this connection.
static bool guest_host_mac_ok(const NetClient* client, const uint8_t* mac)
{
    uint8_t expected[NET_GUEST_MAC_SIZE];
    net_guest_mac(&client->guest_link, true, client->handshake_hash, expected);
    return crypto_verify32(mac, expected) == 0;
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
            net_client_refuse(client,
                              bye == NetGuestBye::kicked ? NetClientRefusal::guest_kicked : NetClientRefusal::guest_link,
                              false, event);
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
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(&client->guest_link, false, client->handshake_hash, mac);
    uint8_t hello[NET_GUEST_MAX_MESSAGE];
    size_t hello_size = net_guest_write_hello(hello, sizeof(hello), mac, client->name.c_str());
    net_session_send(&client->session, client->peer, NetChannel::control, hello, hello_size);
}
