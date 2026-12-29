#include "net_session.h"

#include <cstring>

#include "host_log.h"

static void buffers_create(NetSession* session)
{
    // Sized once: the largest Noise message either way.
    session->wire.resize(NET_NOISE_MAX_MESSAGE);
    session->payload.resize(NET_NOISE_MAX_MESSAGE);
}

bool net_session_create_listener(NetSession* session, uint16_t port, const char* name, const NetKeypair* identity)
{
    // (handshake_seconds is kept: a test may have set it before creating.)
    session->identity = *identity;
    buffers_create(session);
    return net_host_create_listener(&session->host, port, name);
}

bool net_session_create_client(NetSession* session, const NetKeypair* identity)
{
    session->identity = *identity;
    buffers_create(session);
    return net_host_create_client(&session->host);
}

void net_session_destroy(NetSession* session)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        net_link_wipe(&session->peers[i].link);
        session->peers[i] = {};
    }
    net_keypair_wipe(&session->identity);
    net_host_destroy(&session->host);
}

static NetSessionPeer* peer_get(NetSession* session, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS)
    {
        return nullptr;
    }
    return &session->peers[peer];
}

// The link is dead: drop the connection (ENet's `disconnected` reports it).
static void peer_fail(NetSession* session, uint32_t index, const char* why)
{
    host_log(LogLevel::info, "Network: peer %u closed: %s", static_cast<unsigned>(index), why);
    net_link_wipe(&session->peers[index].link);
    net_host_disconnect(&session->host, index);
}

static bool is_loopback(const NetAddress* address)
{
    static const uint8_t V4_MAPPED[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const uint8_t V6_LOOPBACK[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (std::memcmp(address->ip, V4_MAPPED, sizeof(V4_MAPPED)) == 0)
    {
        return address->ip[12] == 127;
    }
    return std::memcmp(address->ip, V6_LOOPBACK, sizeof(V6_LOOPBACK)) == 0;
}

static bool is_unset(const NetAddress* address)
{
    static const uint8_t ZERO[16] = {};
    return std::memcmp(address->ip, ZERO, sizeof(ZERO)) == 0;
}

// Counts a new connection from `address`; false when that address is over
// NET_SESSION_ATTEMPTS_PER_ADDRESS in the window. The oldest entry makes room.
static bool count_attempt(NetSession* session, const NetAddress* address, double now)
{
    NetSessionAttempts* entry = nullptr;
    NetSessionAttempts* unused = nullptr;
    NetSessionAttempts* oldest = nullptr;
    for (uint32_t i = 0; i < NET_SESSION_RECENT_ADDRESSES && entry == nullptr; i++)
    {
        NetSessionAttempts* candidate = &session->recent[i];
        if (candidate->count == 0)
        {
            unused = unused == nullptr ? candidate : unused;
        }
        else if (std::memcmp(candidate->ip, address->ip, sizeof(candidate->ip)) == 0)
        {
            entry = candidate;
        }
        else if (oldest == nullptr || candidate->window_start < oldest->window_start)
        {
            oldest = candidate;
        }
    }
    if (entry == nullptr)
    {
        entry = unused != nullptr ? unused : oldest;
        entry->count = 0;
    }
    if (entry->count == 0 || now - entry->window_start > NET_SESSION_ATTEMPT_WINDOW_SECONDS)
    {
        std::memcpy(entry->ip, address->ip, sizeof(entry->ip));
        entry->window_start = now;
        entry->count = 0;
    }
    entry->count++;
    return entry->count <= NET_SESSION_ATTEMPTS_PER_ADDRESS;
}

// A connection someone made to us, within the per-address limits? (Ours to
// others, loopback unless a test asks, and WebRTC peers are not limited.)
static bool within_address_limits(NetSession* session, uint32_t index, const NetAddress* address, double now,
                                  const char** why)
{
    if (is_unset(address) || (is_loopback(address) && !session->limit_loopback))
    {
        return true;
    }
    if (!count_attempt(session, address, now))
    {
        *why = "too many connections from one address";
        return false;
    }
    uint32_t handshaking = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetSessionPeer* other = &session->peers[i];
        if (i != index && other->connected && !other->initiator && other->link.state == NetLinkState::handshaking &&
            std::memcmp(other->address.ip, address->ip, sizeof(address->ip)) == 0)
        {
            handshaking++;
        }
    }
    if (handshaking >= NET_SESSION_HANDSHAKES_PER_ADDRESS)
    {
        *why = "too many handshakes from one address";
        return false;
    }
    return true;
}

static void on_connected(NetSession* session, const NetEvent* net)
{
    NetSessionPeer* peer = peer_get(session, net->peer);
    if (peer == nullptr)
    {
        return;
    }
    bool initiator = peer->initiator;   // set by net_session_connect
    *peer = {};
    peer->connected = true;
    peer->initiator = initiator;
    peer->connected_at = net_seconds();
    peer->address = net->address;
    net_link_init(&peer->link, initiator ? NetNoiseRole::initiator : NetNoiseRole::responder, &session->identity);
    const char* why = nullptr;
    if (!initiator && !within_address_limits(session, net->peer, &net->address, peer->connected_at, &why))
    {
        peer_fail(session, net->peer, why);
        return;
    }
    if (initiator)
    {
        size_t size = 0;
        if (!net_link_start(&peer->link, session->wire.data(), session->wire.size(), &size) ||
            !net_host_send(&session->host, net->peer, NetChannel::control, session->wire.data(), size))
        {
            peer_fail(session, net->peer, "handshake could not start");
        }
    }
}

// Returns true when `event` was filled (secured or message).
static bool on_received(NetSession* session, const NetEvent* net, NetSessionEvent* event)
{
    NetSessionPeer* peer = peer_get(session, net->peer);
    // Not connected, or already failed and waiting for ENet's disconnect.
    if (peer == nullptr || !peer->connected || peer->link.state == NetLinkState::failed)
    {
        return false;
    }
    size_t payload_size = 0;
    // Every channel but control carries its nonces (net_link.h).
    if (net->channel != NetChannel::control)
    {
        if (!net_link_open_unreliable(&peer->link, net->channel, net->data, net->size, session->payload.data(),
                                      session->payload.size(), &payload_size))
        {
            return false;   // dropped (counted in the link)
        }
        event->type = NetSessionEventType::message;
        event->peer = net->peer;
        event->address = net->address;
        event->channel = net->channel;
        event->data = session->payload.data();
        event->size = payload_size;
        return true;
    }

    size_t reply_size = 0;
    NetLinkReceive result =
        net_link_receive_control(&peer->link, net->data, net->size, session->wire.data(), session->wire.size(),
                                 &reply_size, session->payload.data(), session->payload.size(), &payload_size);
    if (result == NetLinkReceive::failed)
    {
        peer_fail(session, net->peer, peer->secured_reported ? "a control message didn't authenticate"
                                                             : "handshake failed");
        return false;
    }
    if (result == NetLinkReceive::message)
    {
        event->type = NetSessionEventType::message;
        event->peer = net->peer;
        event->address = net->address;
        event->channel = NetChannel::control;
        event->data = session->payload.data();
        event->size = payload_size;
        return true;
    }
    if (reply_size > 0 && !net_host_send(&session->host, net->peer, NetChannel::control, session->wire.data(), reply_size))
    {
        peer_fail(session, net->peer, "handshake reply could not be sent");
        return false;
    }
    if (peer->link.state == NetLinkState::ready && !peer->secured_reported)
    {
        peer->secured_reported = true;
        event->type = NetSessionEventType::secured;
        event->peer = net->peer;
        event->address = net->address;
        std::memcpy(event->remote_key, peer->link.remote_key, NET_KEY_SIZE);
        std::memcpy(event->handshake_hash, peer->link.handshake_hash, NET_HASH_SIZE);
        return true;
    }
    return false;
}

// Handshakes that take too long are given up: a peer that connects and never
// answers would hold a slot until ENet's own (much longer) timeout.
static void check_deadlines(NetSession* session)
{
    double now = net_seconds();
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetSessionPeer* peer = &session->peers[i];
        if (peer->connected && peer->link.state == NetLinkState::handshaking &&
            now - peer->connected_at > session->handshake_seconds)
        {
            peer_fail(session, i, "handshake timed out");
        }
    }
}

bool net_session_poll(NetSession* session, NetSessionEvent* event)
{
    *event = {};
    check_deadlines(session);
    NetEvent net;
    while (net_host_poll(&session->host, &net))
    {
        switch (net.type)
        {
        case NetEventType::none:
            break;
        case NetEventType::discovered:
            if (net.discovered.key_id_known &&
                std::memcmp(net.discovered.key_id, session->identity.public_key, NET_DISCOVERY_KEY_ID_SIZE) == 0)
            {
                break;   // our own answer (another socket of this device): a device doesn't list itself
            }
            event->type = NetSessionEventType::discovered;
            event->address = net.address;
            event->discovered = net.discovered;
            return true;
        case NetEventType::room:
            break;   // a session's host never asks for rooms (net_room_list does, on a host of its own)
        case NetEventType::beacon:
            event->type = NetSessionEventType::beacon;
            event->address = net.address;
            event->beacon = net.beacon;
            return true;
        case NetEventType::signal:
            event->type = NetSessionEventType::signal;
            event->peer = net.peer;
            event->data = net.data;
            event->size = net.size;
            return true;
        case NetEventType::connected:
            on_connected(session, &net);
            break;
        case NetEventType::received:
            if (on_received(session, &net, event))
            {
                return true;
            }
            break;
        case NetEventType::disconnected:
        {
            NetSessionPeer* peer = peer_get(session, net.peer);
            if (peer != nullptr && (peer->connected || peer->initiator))
            {
                event->type = NetSessionEventType::closed;
                event->peer = net.peer;
                event->address = net.address;
                event->was_secured = peer->secured_reported;
                event->timed_out = net.timed_out;
                net_link_wipe(&peer->link);
                *peer = {};
                return true;
            }
            break;
        }
        }
    }
    return false;
}

bool net_session_connect(NetSession* session, NetAddress address, uint32_t* peer)
{
    if (!net_host_connect(&session->host, address, peer))
    {
        return false;
    }
    NetSessionPeer* slot = peer_get(session, *peer);
    if (slot == nullptr)
    {
        return false;
    }
    *slot = {};
    slot->initiator = true;   // on_connected starts the handshake
    return true;
}

bool net_session_enable_rtc(NetSession* session, const char* stun)
{
    return net_host_enable_rtc(&session->host, stun);
}

static bool rtc_started(NetSession* session, uint32_t peer, bool initiator)
{
    NetSessionPeer* slot = peer_get(session, peer);
    if (slot == nullptr)
    {
        return false;
    }
    *slot = {};
    slot->initiator = initiator;   // on_connected starts the handshake when it's ours
    return true;
}

bool net_session_rtc_connect(NetSession* session, uint32_t* peer)
{
    return net_host_rtc_connect(&session->host, peer) && rtc_started(session, *peer, true);
}

bool net_session_rtc_accept(NetSession* session, uint32_t* peer)
{
    return net_host_rtc_accept(&session->host, peer) && rtc_started(session, *peer, false);
}

bool net_session_rtc_signal(NetSession* session, uint32_t peer, const uint8_t* data, size_t size)
{
    return net_host_rtc_signal(&session->host, peer, data, size);
}

bool net_session_send(NetSession* session, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size)
{
    NetSessionPeer* slot = peer_get(session, peer);
    if (slot == nullptr || !slot->connected || slot->link.state != NetLinkState::ready)
    {
        return false;
    }
    size_t sealed = 0;
    if (!net_link_seal(&slot->link, channel, data, size, session->wire.data(), session->wire.size(), &sealed))
    {
        return false;
    }
    return net_host_send(&session->host, peer, channel, session->wire.data(), sealed);
}

void net_session_close(NetSession* session, uint32_t peer)
{
    net_host_disconnect(&session->host, peer);
}

bool net_session_set_timeout(NetSession* session, uint32_t peer, uint32_t ping_ms, uint32_t timeout_ms)
{
    return net_host_peer_set_timeout(&session->host, peer, ping_ms, timeout_ms);
}
