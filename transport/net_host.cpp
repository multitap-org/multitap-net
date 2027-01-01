// NetHost: ENet, its memory and setup, peer slots, the intercept that picks our own
// datagrams (discovery, the beacon's) out before ENet, polling, discovery requests,
// sending and peer stats. WebRTC peers are in net_host_rtc.cpp; addresses in
// net_address.cpp.

#include "net_host.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <thread>

#include <enet.h>

#include "host_log.h"
#include "host_utf8.h"
#include "net_host_internal.h"
#include "net_memory.h"
#include "net_rtc.h"
#include "net_wire.h"

// --- globals ----------------------------------------------------------------

// ENet's own global setup is process-wide; we count our users of it.
static uint32_t g_init_count = 0;

// ENet's intercept callback gets the ENetHost and nothing else (ENetHost has
// no user-data field), so the NetHost being polled is kept here while
// net_host_poll is inside enet_host_service, the only place ENet calls the
// callback from. Thread-local: two threads may poll two hosts.
static thread_local NetHost* g_polling = nullptr;

// --- helpers ----------------------------------------------------------------

// Seconds on a steady clock (net_rtc's connect timeout).
double net_seconds()
{
    std::chrono::steady_clock::duration since = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration<double>(since).count();
}

static uint32_t random_u32()
{
    // Only a nonce to match replies to requests (not a secret).
    std::random_device device;
    return device();
}

static void name_copy(std::string* out, const char* name)
{
    // net_discovery_write_reply cuts it too; keeping the cut copy here makes
    // what we log the same as what clients see.
    size_t length = host_utf8_cut(name, std::strlen(name), NET_DISCOVERY_MAX_NAME);
    out->assign(name, length);
}

// `data` isn't const only because ENet's buffer type isn't; it is only read.
static bool send_raw(ENetHost* enet, const ENetAddress* to, uint8_t* data, size_t size)
{
    ENetBuffer buffer = {};
    buffer.data = data;
    buffer.dataLength = size;
    return enet_socket_send(enet->socket, to, &buffer, 1) == static_cast<int>(size);
}

// --- discovery requests answered ---------------------------------------------

static bool answers_to(const NetHost* host, const ENetAddress* from)
{
    return !host->discovery_local_only || net_host_is_local(host, net_address_from_enet(from));
}

// May a request of either kind be answered now? They share the limits, and the
// first one dropped is logged.
static bool rate_allows(NetHost* host, const ENetAddress* from)
{
    if (net_discovery_rate_allow(&host->discovery_rate, net_address_from_enet(from), net_seconds()))
    {
        return true;
    }
    if (host->discovery_rate.dropped == 1)
    {
        host_log(LogLevel::info, "Network: too many discovery requests, some go unanswered (logged once)");
    }
    return false;
}

// A listener answers a discovery request from `from` (whichever of its sockets
// it came in on) from its game port, which the reply carries: the asker
// connects there.
static void answer_request(NetHost* host, const ENetAddress* from, uint32_t nonce)
{
    if (!host->listener || host->enet == nullptr)
    {
        return;   // a client ignores other clients' requests
    }
    if (!answers_to(host, from))
    {
        return;
    }
    if (!rate_allows(host, from))
    {
        return;
    }
    NetDiscoveryReply reply;
    reply.nonce = nonce;
    reply.port = host->enet->address.port;
    reply.kind = host->discovery_kind;
    reply.offers = host->discovery_offers;
    reply.signed_build = host->discovery_signed;
    std::memcpy(reply.key_id, host->discovery_key_id, sizeof(reply.key_id));
    reply.key_id_known = host->discovery_key_id_known;
    std::snprintf(reply.name, sizeof(reply.name), "%s", host->name.c_str());
    uint8_t packet[NET_DISCOVERY_MAX_PACKET];
    size_t packet_size = net_discovery_write_reply(packet, sizeof(packet), &reply);
    if (packet_size > 0 && send_raw(host->enet, from, packet, packet_size))
    {
        host->discovery_requests_answered++;
    }
}

// A listener with a room answers a ROOMS request the same way: from its game
// port, under the same rate limits as REQUEST.
static void answer_rooms_request(NetHost* host, const ENetAddress* from, uint32_t nonce)
{
    if (!host->listener || host->enet == nullptr || !host->room_open)
    {
        return;   // no room to tell (a client, or a host without one)
    }
    if (!answers_to(host, from))
    {
        return;
    }
    if (!rate_allows(host, from))
    {
        return;
    }
    NetDiscoveryRoom room = host->room;
    room.nonce = nonce;
    room.port = host->enet->address.port;
    std::memcpy(room.key_id, host->discovery_key_id, sizeof(room.key_id));
    uint8_t packet[NET_DISCOVERY_ROOM_MAX_PACKET];
    size_t packet_size = net_discovery_write_room(packet, sizeof(packet), &room);
    if (packet_size > 0 && send_raw(host->enet, from, packet, packet_size))
    {
        host->rooms_requests_answered++;
        if (host->rooms_requests_answered == 1 || host->rooms_requests_answered % 100 == 0)
        {
            char where[64];
            net_address_to_text(net_address_from_enet(from), where, sizeof(where));
            host_log(LogLevel::info, "Network: told %s about our room on the local network (%llu asked so far)", where,
                     static_cast<unsigned long long>(host->rooms_requests_answered));
        }
    }
}

// --- the intercept: our datagrams before ENet -------------------------------

// A datagram for ENet came from `from`: its connected peer was heard now
// (every kind counts: acks, pings, data). Peers are few (NET_MAX_PEERS).
static void stamp_heard(NetHost* host, const ENetAddress* from)
{
    ENetHost* enet = host->enet;
    for (size_t i = 0; i < enet->peerCount && i < NET_MAX_PEERS; i++)
    {
        const ENetPeer* peer = &enet->peers[i];
        if (peer->state == ENET_PEER_STATE_DISCONNECTED || peer->address.port != from->port ||
            !enet_host_equal(peer->address.host, from->host))
        {
            continue;
        }
        uint32_t slot = host->enet_slot[i];
        if (slot != NET_NO_PEER)
        {
            host->slots[slot].heard_at = net_seconds();
        }
    }
}

// A host with several addresses may answer from another one than we connected
// to: Windows sends to a LAN address through Tailscale when the host shares
// that subnet there, and the host then answers from its Tailscale address
// (Andrés, 2026-12-29: ASK TO JOIN never arrived). ENet drops what doesn't
// come from the peer's address, so our connection moves to the address that
// answers. Only while it is connecting, and only for a VERIFY_CONNECT with
// its connect id (32 random bits, sent to that host alone); who the host is,
// its key says once connected, as ever.
static void follow_answer(ENetHost* enet)
{
    const uint8_t* data = enet->receivedData;
    size_t size = enet->receivedDataLength;
    if (size < sizeof(ENetProtocolHeaderMinimal))
    {
        return;
    }
    uint32_t head = (static_cast<uint32_t>(data[0]) << 8) | data[1];
    uint32_t index = head & ~static_cast<uint32_t>(ENET_PROTOCOL_HEADER_FLAG_MASK | ENET_PROTOCOL_HEADER_SESSION_MASK);
    if (index >= enet->peerCount || (head & static_cast<uint32_t>(ENET_PROTOCOL_HEADER_FLAG_COMPRESSED)) != 0)
    {
        return;
    }
    ENetPeer* peer = &enet->peers[index];
    if (peer->state != ENET_PEER_STATE_CONNECTING ||
        (peer->address.port == enet->receivedAddress.port && enet_host_equal(peer->address.host, enet->receivedAddress.host)))
    {
        return;
    }
    bool sent_time = (head & static_cast<uint32_t>(ENET_PROTOCOL_HEADER_FLAG_SENT_TIME)) != 0;
    size_t at = sent_time ? sizeof(ENetProtocolHeader) : sizeof(ENetProtocolHeaderMinimal);
    // The host acknowledges our CONNECT first, in the same datagram.
    while (at + sizeof(ENetProtocolAcknowledge) <= size &&
           (data[at] & ENET_PROTOCOL_COMMAND_MASK) == ENET_PROTOCOL_COMMAND_ACKNOWLEDGE)
    {
        at += sizeof(ENetProtocolAcknowledge);
    }
    ENetProtocolVerifyConnect verify;
    if (at + sizeof(verify) > size || (data[at] & ENET_PROTOCOL_COMMAND_MASK) != ENET_PROTOCOL_COMMAND_VERIFY_CONNECT)
    {
        return;
    }
    std::memcpy(&verify, data + at, sizeof(verify));
    if (verify.connectID != peer->connectID)   // (both as they travel, as ENet compares them)
    {
        return;
    }
    char asked[64];
    char answers[64];
    net_address_to_text(net_address_from_enet(&peer->address), asked, sizeof(asked));
    net_address_to_text(net_address_from_enet(&enet->receivedAddress), answers, sizeof(answers));
    host_log(LogLevel::info, "Network: the host at %s answers from %s: connecting there", asked, answers);
    peer->address = enet->receivedAddress;
}

// Our datagrams, before ENet looks at them. 1 = ours (handled), 0 = ENet's.
// Anything that isn't exactly one of our packets goes on to ENet, which drops
// what isn't its own (see net_discovery.h for why ours never look like ENet's).
static int ENET_CALLBACK intercept(ENetHost* enet, void* event)
{
    (void)event;
    NetHost* host = g_polling;
    if (host == nullptr || host->enet != enet)
    {
        return 0;
    }
    const uint8_t* data = enet->receivedData;
    size_t size = enet->receivedDataLength;

    uint32_t nonce = 0;
    if (net_discovery_read_request(data, size, &nonce))
    {
        answer_request(host, &enet->receivedAddress, nonce);
        return 1;
    }
    if (net_discovery_read_rooms_request(data, size, &nonce))
    {
        answer_rooms_request(host, &enet->receivedAddress, nonce);
        return 1;
    }

    // A beacon message: exactly one of beacon_wire's fixed layouts ("MTBC"),
    // checked whole by beacon_decode; queued for net_beacon (listener or client).
    BeaconMessage beacon;
    if (beacon_decode(data, size, &beacon))
    {
        if (host->beacon_count < NET_MAX_BEACON_QUEUED)
        {
            host->beacon_queue[host->beacon_count] = beacon;
            host->beacon_from[host->beacon_count] = net_address_from_enet(&enet->receivedAddress);
            host->beacon_count++;
        }
        return 1;
    }

    NetDiscoveryRoom room;
    if (net_discovery_read_room(data, size, &room))
    {
        // Only answers to our own last ROOMS request; a full queue drops the
        // rest (the list asks again).
        if (!host->listener && room.nonce == host->rooms_nonce && host->rooms_count < NET_MAX_DISCOVERED)
        {
            double since = net_seconds() - host->rooms_asked_at;
            room.round_trip_ms = since > 0.0 ? static_cast<uint32_t>(since * 1000.0) : 0;
            host->rooms_found[host->rooms_count] = room;
            host->rooms_from[host->rooms_count] = net_address_from_enet(&enet->receivedAddress);
            host->rooms_count++;
        }
        return 1;
    }

    NetDiscoveryReply reply;
    bool discovery_reply = net_discovery_read_reply(data, size, &reply);
    if (!discovery_reply)
    {
        follow_answer(enet);
        stamp_heard(host, &enet->receivedAddress);   // ENet's: from a peer (an ack, a ping, data)
    }
    if (discovery_reply)
    {
        // Only answers to our own last request; a full queue drops the rest
        // (the client asks again).
        if (!host->listener && reply.nonce == host->discovery_nonce && host->discovered_count < NET_MAX_DISCOVERED)
        {
            host->discovered[host->discovered_count] = reply;
            host->discovered_from[host->discovered_count] = net_address_from_enet(&enet->receivedAddress);
            host->discovered_count++;
        }
        return 1;
    }
    return 0;
}

// --- ENet's memory and setup ------------------------------------------------

// ENet's memory comes from net_memory's reused size classes (no allocation
// per packet once warmed up). ENet wants its own calling convention here.
static void* ENET_CALLBACK enet_memory_alloc(size_t size)
{
    return net_memory_alloc(size);
}

static void ENET_CALLBACK enet_memory_free(void* memory)
{
    net_memory_free(memory);
}

bool net_init()
{
    ENetCallbacks callbacks = {};
    callbacks.malloc = enet_memory_alloc;
    callbacks.free = enet_memory_free;
    if (g_init_count == 0 && enet_initialize_with_callbacks(ENET_VERSION, &callbacks) != 0)
    {
        host_log(LogLevel::error, "Network: ENet could not start");
        return false;
    }
    g_init_count++;
    return true;
}

void net_shutdown()
{
    if (g_init_count == 0)
    {
        host_log(LogLevel::error, "Network: net_shutdown without net_init");
        return;
    }
    g_init_count--;
    if (g_init_count == 0)
    {
        enet_deinitialize();
        net_memory_release();
    }
}

// --- slots ------------------------------------------------------------------

static void slots_reset(NetHost* host)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        host->slots[i] = {};
        host->enet_slot[i] = NET_NO_PEER;
        host->rtc_slot[i] = NET_NO_PEER;
    }
}

uint32_t net_host_slot_take(NetHost* host, NetTransport transport, uint32_t index)
{
    uint32_t* map = transport == NetTransport::enet ? host->enet_slot : host->rtc_slot;
    if (index >= NET_MAX_PEERS)
    {
        return NET_NO_PEER;
    }
    if (map[index] != NET_NO_PEER)
    {
        return map[index];
    }
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (!host->slots[i].used)
        {
            host->slots[i].used = true;
            host->slots[i].transport = transport;
            host->slots[i].index = index;
            map[index] = i;
            return i;
        }
    }
    return NET_NO_PEER;
}

void net_host_slot_free(NetHost* host, uint32_t slot)
{
    if (slot >= NET_MAX_PEERS || !host->slots[slot].used)
    {
        return;
    }
    uint32_t* map = host->slots[slot].transport == NetTransport::enet ? host->enet_slot : host->rtc_slot;
    if (map[host->slots[slot].index] == slot)   // (a cancelled one's ENet peer may be another slot's already)
    {
        map[host->slots[slot].index] = NET_NO_PEER;
    }
    host->slots[slot] = {};
}

uint32_t net_host_free_slots(const NetHost* host)
{
    uint32_t free_slots = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        free_slots += host->slots[i].used ? 0u : 1u;
    }
    return free_slots;
}

static const NetHostSlot* slot_get(const NetHost* host, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS || !host->slots[peer].used)
    {
        return nullptr;
    }
    return &host->slots[peer];
}

bool net_host_is_rtc(const NetHost* host, uint32_t peer)
{
    const NetHostSlot* slot = slot_get(host, peer);
    return slot != nullptr && slot->transport == NetTransport::rtc && host->rtc != nullptr;
}

// --- the discovery port ------------------------------------------------------

// NET_DISCOVERY_PORT's socket. Not ENet's: ENet binds its socket without
// sharing the address, and this one must be shared by every listener on the
// machine.
struct NetDiscoverySocket
{
    ENetSocket socket = ENET_SOCKET_NULL;
    uint16_t   port = 0;
};

// Datagrams read from it per poll at most: a flood can't hold the loop.
static constexpr uint32_t DISCOVERY_READS_PER_POLL = 16;

bool net_host_listen_discovery(NetHost* host, uint16_t port)
{
    if (host->enet == nullptr || !host->listener)
    {
        return false;   // the browser has no UDP; a client answers nothing
    }
    if (host->discovery_socket != nullptr)
    {
        return true;
    }
    ENetSocket socket = enet_socket_create(ENET_SOCKET_TYPE_DATAGRAM);
    if (socket == ENET_SOCKET_NULL)
    {
        host_log(LogLevel::warning, "Network: can't open a socket for discovery");
        return false;
    }
    // Shared before it's bound: every piccolo on this machine binds the same
    // port, and each must hear the broadcasts. SO_REUSEADDR is enough on
    // Windows; Linux and Android want SO_REUSEPORT as well (with it, a
    // broadcast reaches every socket; a unicast reaches one, and unicasts go
    // to the game port anyway).
    enet_socket_set_option(socket, ENET_SOCKOPT_REUSEADDR, 1);
#if defined(SO_REUSEPORT)
    int share = 1;
    setsockopt(socket, SOL_SOCKET, SO_REUSEPORT, &share, sizeof(share));
#endif
    enet_socket_set_option(socket, ENET_SOCKOPT_IPV6_V6ONLY, 0);   // IPv4's broadcasts on the dual-stack socket
    enet_socket_set_option(socket, ENET_SOCKOPT_NONBLOCK, 1);
    ENetAddress address = {};
    address.host = ENET_HOST_ANY;
    address.port = port;
    ENetAddress bound = {};
    if (enet_socket_bind(socket, &address) < 0 || enet_socket_get_address(socket, &bound) < 0)
    {
        enet_socket_destroy(socket);
        host_log(LogLevel::warning, "Network: can't listen for discovery on UDP port %u: devices on this network won't "
                 "find this one by asking (those that know its address still do)", static_cast<unsigned>(port));
        return false;
    }
    host->discovery_socket = new NetDiscoverySocket();
    host->discovery_socket->socket = socket;
    host->discovery_socket->port = bound.port;
    host_log(LogLevel::info, "Network: answering discovery on UDP port %u", static_cast<unsigned>(bound.port));
    return true;
}

uint16_t net_host_discovery_port(const NetHost* host)
{
    return host->discovery_socket != nullptr ? host->discovery_socket->port : 0;
}

static void discovery_socket_close(NetHost* host)
{
    if (host->discovery_socket == nullptr)
    {
        return;
    }
    enet_socket_destroy(host->discovery_socket->socket);
    delete host->discovery_socket;
    host->discovery_socket = nullptr;
}

// What waits on the discovery socket: requests are answered, anything else is
// dropped (whoever sent it to this port, it isn't ours).
static void discovery_socket_read(NetHost* host)
{
    if (host->discovery_socket == nullptr)
    {
        return;
    }
    for (uint32_t i = 0; i < DISCOVERY_READS_PER_POLL; i++)
    {
        uint8_t data[NET_DISCOVERY_MAX_PACKET];
        ENetBuffer buffer = {};
        buffer.data = data;
        buffer.dataLength = sizeof(data);
        ENetAddress from = {};
        int received = enet_socket_receive(host->discovery_socket->socket, &from, &buffer, 1);
        if (received == -2)
        {
            continue;   // larger than any request: read and dropped
        }
        if (received <= 0)
        {
            return;     // nothing waiting (or an error: the next poll reads again)
        }
        uint32_t nonce = 0;
        if (net_discovery_read_request(data, static_cast<size_t>(received), &nonce))
        {
            answer_request(host, &from, nonce);
        }
        else if (net_discovery_read_rooms_request(data, static_cast<size_t>(received), &nonce))
        {
            answer_rooms_request(host, &from, nonce);
        }
    }
}

// --- create and destroy -----------------------------------------------------

// Windows: a datagram sent to a port nobody holds any more (a phone gone, a
// handshake that will never finish) comes back as an ICMP "port unreachable",
// and Windows then fails the socket's next read with WSAECONNRESET. ENet takes
// that as "nothing to read" and stops reading for the round, so every packet
// to a vanished peer slows everyone else's (seen in multitap_net_access's
// waiting limits on Windows CI). Off: the read just goes on. Elsewhere UDP
// sockets that aren't connected never see it.
static void ignore_port_unreachable(ENetSocket socket)
{
#if defined(_WIN32)
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
    BOOL report = FALSE;
    DWORD returned = 0;
    WSAIoctl(socket, SIO_UDP_CONNRESET, &report, sizeof(report), nullptr, 0, &returned, nullptr, nullptr);
#else
    (void)socket;
#endif
}

static bool host_create(NetHost* host, const ENetAddress* bind_address)
{
    slots_reset(host);
    if (net_rtc_only())
    {
        return true;   // the browser: no UDP, WebRTC peers only (no discovery, no ENet)
    }
    ENetAddress any_address = {};
    any_address.host = ENET_HOST_ANY;
    any_address.port = 0;
    host->enet = enet_host_create(bind_address != nullptr ? bind_address : &any_address, NET_MAX_PEERS, NET_CHANNEL_COUNT, 0, 0);
    if (host->enet == nullptr)
    {
        return false;
    }
    ignore_port_unreachable(host->enet->socket);
    host->enet->intercept = intercept;
    host->enet->maximumPacketSize = NET_HOST_MAX_PACKET;
    host->enet->maximumWaitingData = NET_HOST_MAX_WAITING;
    return true;
}

bool net_host_create_client(NetHost* host)
{
    *host = {};
    if (!host_create(host, nullptr))
    {
        host_log(LogLevel::error, "Network: can't open a UDP socket");
        return false;
    }
    return true;
}

// Every connected ENet peer hears that we go, as WebRTC's do
// (net_host_rtc_bye_all). enet_host_destroy only closes the socket, and the
// other side would hold us for NET_SESSION_HOLD_MS. The disconnect is sent
// once, not waited for: if it's lost, the silence ends the connection as
// before.
// It also throws away what the other side has received and not read yet, so
// a last message (a guest link's bye) that arrives together with it is lost.
// A peer that is already being closed (net_host_disconnect, after such a
// message) therefore gets up to NET_HOST_DESTROY_GRACE_MS to confirm it.
static bool enet_peer_closing(const ENetHost* enet)
{
    for (size_t i = 0; i < enet->peerCount; i++)
    {
        if (enet->peers[i].state == ENET_PEER_STATE_DISCONNECT_LATER)
        {
            return true;
        }
    }
    return false;
}

static void enet_bye_all(ENetHost* enet)
{
    enet_host_flush(enet);
    double until = net_seconds() + static_cast<double>(NET_HOST_DESTROY_GRACE_MS) / 1000.0;
    while (enet_peer_closing(enet) && net_seconds() < until)
    {
        ENetEvent event = {};
        int result = enet_host_service(enet, &event, 2);
        if (result < 0)
        {
            break;
        }
        if (result > 0 && event.type == ENET_EVENT_TYPE_RECEIVE)
        {
            enet_packet_destroy(event.packet);   // nobody reads it any more
        }
    }
    for (size_t i = 0; i < enet->peerCount; i++)
    {
        ENetPeer* peer = &enet->peers[i];
        if (peer->state == ENET_PEER_STATE_CONNECTED || peer->state == ENET_PEER_STATE_DISCONNECT_LATER)
        {
            enet_peer_disconnect_now(peer, 0);
        }
    }
}

void net_host_destroy(NetHost* host)
{
    discovery_socket_close(host);
    net_host_rtc_bye_all(host);
    net_rtc_destroy(host->rtc);
    host->rtc = nullptr;
    if (host->held_packet != nullptr)
    {
        enet_packet_destroy(host->held_packet);
        host->held_packet = nullptr;
    }
    if (host->enet != nullptr)
    {
        enet_bye_all(host->enet);
        enet_host_destroy(host->enet);
        host->enet = nullptr;
    }
}

uint16_t net_host_port(const NetHost* host)
{
    if (host->enet == nullptr)
    {
        return 0;
    }
    return host->enet->address.port;
}

bool net_host_create_listener(NetHost* host, uint16_t port, const char* name)
{
    *host = {};
    ENetAddress address = {};
    address.host = ENET_HOST_ANY;
    address.port = port;
    if (!host_create(host, &address))
    {
        host_log(LogLevel::error, "Network: can't listen on UDP port %u (in use?)", static_cast<unsigned>(port));
        return false;
    }
    host->listener = true;
    name_copy(&host->name, name);
    if (host->enet == nullptr)
    {
        host_log(LogLevel::info, "Network: listening through WebRTC only as \"%s\"", host->name.c_str());
        return true;
    }
    host_log(LogLevel::info, "Network: listening on UDP port %u as \"%s\"", static_cast<unsigned>(net_host_port(host)),
             host->name.c_str());
    return true;
}

// --- poll -------------------------------------------------------------------

static uint32_t enet_index(const NetHost* host, const ENetPeer* peer)
{
    return static_cast<uint32_t>(peer - host->enet->peers);
}

static bool take_discovered(NetHost* host, NetEvent* event)
{
    if (host->discovered_count == 0)
    {
        return false;
    }
    event->type = NetEventType::discovered;
    event->discovered = host->discovered[0];
    event->address = host->discovered_from[0];
    // Keep arrival order; at most NET_MAX_DISCOVERED entries.
    for (uint32_t i = 1; i < host->discovered_count; i++)
    {
        host->discovered[i - 1] = host->discovered[i];
        host->discovered_from[i - 1] = host->discovered_from[i];
    }
    host->discovered_count--;
    return true;
}

static bool take_room(NetHost* host, NetEvent* event)
{
    if (host->rooms_count == 0)
    {
        return false;
    }
    event->type = NetEventType::room;
    event->room = host->rooms_found[0];
    event->address = host->rooms_from[0];
    for (uint32_t i = 1; i < host->rooms_count; i++)
    {
        host->rooms_found[i - 1] = host->rooms_found[i];
        host->rooms_from[i - 1] = host->rooms_from[i];
    }
    host->rooms_count--;
    return true;
}

static bool take_beacon(NetHost* host, NetEvent* event)
{
    if (host->beacon_count == 0)
    {
        return false;
    }
    event->type = NetEventType::beacon;
    event->beacon = host->beacon_queue[0];
    event->address = host->beacon_from[0];
    for (uint32_t i = 1; i < host->beacon_count; i++)
    {
        host->beacon_queue[i - 1] = host->beacon_queue[i];
        host->beacon_from[i - 1] = host->beacon_from[i];
    }
    host->beacon_count--;
    return true;
}

// Our own timeout on ENet peers (net_timing.h): one connected (or closing)
// whose silence, counted from its last datagram, reached its timeout is let
// go now: `disconnected`, timed out unless we were closing it.
// And one closed before it was connected: ENet says nothing of those.
static bool take_enet_gone(NetHost* host, NetEvent* event)
{
    double now = net_seconds();
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetHostSlot* slot = &host->slots[i];
        if (slot->cancelled)
        {
            event->peer = i;
            event->type = NetEventType::disconnected;
            net_host_slot_free(host, i);
            return true;
        }
        if (!slot->used || slot->transport != NetTransport::enet || slot->timeout_seconds <= 0.0 ||
            slot->heard_at < 0.0 || now - slot->heard_at < slot->timeout_seconds || slot->index >= host->enet->peerCount)
        {
            continue;
        }
        ENetPeer* enet_peer = &host->enet->peers[slot->index];
        if (enet_peer->state != ENET_PEER_STATE_CONNECTED && enet_peer->state != ENET_PEER_STATE_DISCONNECT_LATER &&
            enet_peer->state != ENET_PEER_STATE_DISCONNECTING)
        {
            continue;   // (still connecting: ENet's own timeout)
        }
        event->peer = i;
        event->address = net_address_from_enet(&enet_peer->address);
        event->type = NetEventType::disconnected;
        event->timed_out = !slot->said_bye;
        enet_peer_reset(enet_peer);   // no ENet event follows
        net_host_slot_free(host, i);
        return true;
    }
    return false;
}

bool net_host_poll(NetHost* host, NetEvent* event)
{
    *event = {};
    if (host->held_packet != nullptr)
    {
        enet_packet_destroy(host->held_packet);
        host->held_packet = nullptr;
    }
    if (host->enet == nullptr)
    {
        return net_host_poll_rtc(host, event);
    }
    discovery_socket_read(host);
    if (take_discovered(host, event) || take_room(host, event) || take_beacon(host, event))
    {
        return true;
    }

    if (take_enet_gone(host, event))
    {
        return true;
    }

    ENetEvent enet_event = {};
    g_polling = host;
    int result = enet_host_service(host->enet, &enet_event, 0);
    g_polling = nullptr;
    if (result < 0)
    {
        host_log(LogLevel::warning, "Network: socket error while polling");
        return false;
    }
    if (result == 0)
    {
        // The intercept may have queued replies during this call.
        return take_discovered(host, event) || take_room(host, event) || take_beacon(host, event) ||
               net_host_poll_rtc(host, event);
    }

    uint32_t index = enet_index(host, enet_event.peer);
    event->address = net_address_from_enet(&enet_event.peer->address);
    switch (enet_event.type)
    {
    case ENET_EVENT_TYPE_CONNECT:
        event->peer = net_host_slot_take(host, NetTransport::enet, index);
        if (event->peer == NET_NO_PEER)
        {
            enet_peer_reset(enet_event.peer);   // every slot taken (by WebRTC peers too)
            return net_host_poll_rtc(host, event);
        }
        event->type = NetEventType::connected;
        host->slots[event->peer].heard_at = net_seconds();
        break;
    case ENET_EVENT_TYPE_DISCONNECT:
    case ENET_EVENT_TYPE_DISCONNECT_TIMEOUT:   // zpl-c's ENet tells a timeout apart (we never flush:
                                               // enet_host_flush would report one as a plain disconnect)
        event->peer = host->enet_slot[index];
        if (event->peer == NET_NO_PEER)
        {
            return net_host_poll_rtc(host, event);
        }
        net_host_slot_free(host, event->peer);
        event->type = NetEventType::disconnected;
        event->timed_out = enet_event.type == ENET_EVENT_TYPE_DISCONNECT_TIMEOUT;
        break;
    case ENET_EVENT_TYPE_RECEIVE:
        event->peer = host->enet_slot[index];
        if (event->peer == NET_NO_PEER)
        {
            enet_packet_destroy(enet_event.packet);
            return net_host_poll_rtc(host, event);
        }
        event->type = NetEventType::received;
        event->channel = static_cast<NetChannel>(enet_event.channelID);
        event->data = enet_event.packet->data;
        event->size = enet_event.packet->dataLength;
        host->held_packet = enet_event.packet;
        break;
    case ENET_EVENT_TYPE_NONE:
        return net_host_poll_rtc(host, event);
    }
    return true;
}

void net_host_wait(NetHost* host, uint32_t milliseconds)
{
    if (host->enet == nullptr)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
        return;
    }
    if (host->discovery_socket == nullptr)
    {
        enet_uint32 condition = ENET_SOCKET_WAIT_RECEIVE | ENET_SOCKET_WAIT_INTERRUPT;
        enet_socket_wait(host->enet->socket, &condition, milliseconds);
        return;
    }
    // Either socket wakes it: a discovery request is answered at once too.
    ENetSocket game = host->enet->socket;
    ENetSocket discovery = host->discovery_socket->socket;
    ENetSocketSet readable;
    ENET_SOCKETSET_EMPTY(readable);
    ENET_SOCKETSET_ADD(readable, game);
    ENET_SOCKETSET_ADD(readable, discovery);
    enet_socketset_select(game > discovery ? game : discovery, &readable, nullptr, milliseconds);
}

// --- discovery requests -----------------------------------------------------

// Where a question to the whole LAN goes. 255.255.255.255 leaves by one
// interface, the system's choice: it can be a virtual adapter's or a VPN's,
// and then nobody on the LAN hears it (Andrés's Windows, 2026-12-29). So it goes to
// each network's own broadcast address too; a device that hears both answers
// twice, which the lists take as one.
struct LanTargets
{
    ENetAddress to[1 + NET_ADDRESS_MAX_BROADCASTS];
    uint32_t    count = 0;
};

static void lan_targets(uint16_t port, LanTargets* targets)
{
    // 255.255.255.255 as ::ffff:255.255.255.255: the dual-stack socket sends
    // it as an IPv4 broadcast (ENet's own mapping turns 255.255.255.255 into
    // all-ones IPv6, which isn't one).
    NetAddress everyone;
    for (uint32_t i = 10; i < 16; i++)
    {
        everyone.ip[i] = 0xFF;
    }
    everyone.port = port;
    targets->to[0] = net_address_to_enet(everyone);
    targets->count = 1;
    NetAddress networks[NET_ADDRESS_MAX_BROADCASTS];
    uint32_t count = net_address_broadcasts(port, networks, NET_ADDRESS_MAX_BROADCASTS);
    for (uint32_t i = 0; i < count; i++)
    {
        targets->to[targets->count] = net_address_to_enet(networks[i]);
        targets->count++;
    }
}

// True if it left for one of them at least.
static bool send_to_each(NetHost* host, const ENetAddress* to, uint32_t count, uint8_t* packet, size_t size)
{
    bool sent = false;
    for (uint32_t i = 0; i < count; i++)
    {
        sent = send_raw(host->enet, &to[i], packet, size) || sent;
    }
    return sent;
}

// `fresh`: a new request (a new nonce; replies to an older one are stale).
static bool discover_to(NetHost* host, const ENetAddress* to, uint32_t count, bool fresh)
{
    if (host->enet == nullptr)
    {
        return false;
    }
    if (fresh)
    {
        host->discovery_nonce = random_u32();
        host->discovered_count = 0;   // replies to an older request are stale now
    }
    uint8_t packet[NET_DISCOVERY_REQUEST_SIZE];
    size_t size = net_discovery_write_request(packet, sizeof(packet), host->discovery_nonce);
    if (!send_to_each(host, to, count, packet, size))
    {
        host_log(LogLevel::warning, "Network: discovery request could not be sent");
        return false;
    }
    return true;
}

bool net_host_discover_devices(NetHost* host)
{
    LanTargets first;
    LanTargets second;
    lan_targets(NET_DISCOVERY_PORT, &first);
    lan_targets(NET_PICCOLINO_PORT, &second);
    bool sent = discover_to(host, first.to, first.count, true);
    return discover_to(host, second.to, second.count, false) || sent;
}

void net_host_set_discovery_info(NetHost* host, uint8_t kind, uint32_t offers, bool signed_build)
{
    host->discovery_kind = kind;
    host->discovery_offers = offers;
    host->discovery_signed = signed_build;
}

void net_host_set_discovery_key(NetHost* host, const uint8_t* public_key)
{
    std::memcpy(host->discovery_key_id, public_key, NET_DISCOVERY_KEY_ID_SIZE);
    host->discovery_key_id_known = true;
}

bool net_host_discover(NetHost* host, uint16_t port)
{
    LanTargets lan;
    lan_targets(port, &lan);
    return discover_to(host, lan.to, lan.count, true);
}

bool net_host_discover_at(NetHost* host, NetAddress address)
{
    ENetAddress to = net_address_to_enet(address);
    return discover_to(host, &to, 1, true);
}

void net_host_set_room(NetHost* host, const NetDiscoveryRoom* room)
{
    host->room_open = room != nullptr;
    host->room = room != nullptr ? *room : NetDiscoveryRoom{};
}

// `fresh`: as in discover_to.
static bool discover_rooms_to(NetHost* host, const ENetAddress* to, uint32_t count, bool fresh)
{
    if (host->enet == nullptr)
    {
        return false;
    }
    if (fresh)
    {
        host->rooms_nonce = random_u32();
        host->rooms_count = 0;   // replies to an older request are stale now
        host->rooms_asked_at = net_seconds();
    }
    uint8_t packet[NET_DISCOVERY_ROOMS_REQUEST_SIZE];
    size_t size = net_discovery_write_rooms_request(packet, sizeof(packet), host->rooms_nonce);
    if (!send_to_each(host, to, count, packet, size))
    {
        host_log(LogLevel::warning, "Network: rooms request could not be sent");
        return false;
    }
    return true;
}

bool net_host_discover_rooms(NetHost* host)
{
    LanTargets lan;
    lan_targets(NET_DISCOVERY_PORT, &lan);
    return discover_rooms_to(host, lan.to, lan.count, true);
}

bool net_host_discover_rooms_at(NetHost* host, NetAddress address)
{
    ENetAddress to = net_address_to_enet(address);
    return discover_rooms_to(host, &to, 1, true);
}

bool net_host_discover_rooms_also(NetHost* host, NetAddress address)
{
    ENetAddress to = net_address_to_enet(address);
    return discover_rooms_to(host, &to, 1, false);
}

bool net_host_send_datagram(NetHost* host, NetAddress to, const uint8_t* data, size_t size)
{
    if (host->enet == nullptr)
    {
        return false;
    }
    ENetAddress enet_to = net_address_to_enet(to);
    return send_raw(host->enet, &enet_to, const_cast<uint8_t*>(data), size);
}

// --- peers ------------------------------------------------------------------

bool net_host_connect(NetHost* host, NetAddress address, uint32_t* peer)
{
    if (host->enet == nullptr)
    {
        return false;
    }
    ENetAddress to = net_address_to_enet(address);
    ENetPeer* enet_peer = enet_host_connect(host->enet, &to, NET_CHANNEL_COUNT, 0);
    if (enet_peer == nullptr)
    {
        host_log(LogLevel::warning, "Network: no free peer slot to connect");
        return false;
    }
    *peer = net_host_slot_take(host, NetTransport::enet, enet_index(host, enet_peer));
    if (*peer == NET_NO_PEER)
    {
        enet_peer_reset(enet_peer);
        host_log(LogLevel::warning, "Network: no free peer slot to connect");
        return false;
    }
    return true;
}

bool net_channel_reliable(NetChannel channel)
{
    return channel == NetChannel::control || channel == NetChannel::files || channel == NetChannel::link;
}

const char* net_channel_name(NetChannel channel)
{
    switch (channel)
    {
    case NetChannel::control:
        return "control";
    case NetChannel::input:
        return "input";
    case NetChannel::stream:
        return "stream";
    case NetChannel::files:
        return "files";
    case NetChannel::link:
        return "link";
    }
    return "unknown";
}

// The ENet peer behind a slot, or nullptr (no such peer, or it's WebRTC).
static ENetPeer* enet_peer_of(const NetHost* host, uint32_t peer)
{
    const NetHostSlot* slot = slot_get(host, peer);
    if (host->enet == nullptr || slot == nullptr || slot->transport != NetTransport::enet || slot->cancelled ||
        slot->index >= host->enet->peerCount)
    {
        return nullptr;
    }
    return &host->enet->peers[slot->index];
}

bool net_host_send(NetHost* host, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size)
{
    if (net_host_is_rtc(host, peer))
    {
        return net_rtc_send(host->rtc, host->slots[peer].index, channel, data, size);
    }
    ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer == nullptr || enet_peer->state != ENET_PEER_STATE_CONNECTED)
    {
        return false;
    }
    uint32_t number = static_cast<uint32_t>(channel);
    if (number >= NET_CHANNEL_COUNT)
    {
        return false;
    }
    if (number >= enet_peer->channelCount)
    {
        // A peer from before that channel (net_host.h: 3 channels before
        // `files`, 4 before `link`).
        uint32_t bit = 1u << number;
        if ((host->channels_refused_logged & bit) == 0)
        {
            host_log(LogLevel::warning, "Network: a peer without channel %u (%s), an older build",
                     static_cast<unsigned>(number), net_channel_name(channel));
            host->channels_refused_logged |= bit;
        }
        return false;
    }
    // No flag = unreliable but sequenced, which is what `input` and `stream` want.
    bool reliable = net_channel_reliable(channel);
    enet_uint32 flags = reliable ? ENET_PACKET_FLAG_RELIABLE : 0;
    ENetPacket* packet = enet_packet_create(data, size, flags);
    if (packet == nullptr)
    {
        return false;
    }
    if (enet_peer_send(enet_peer, static_cast<enet_uint8>(channel), packet) != 0)
    {
        enet_packet_destroy(packet);   // ENet only takes ownership on success
        return false;
    }
    return true;
}

static size_t queued_bytes(const ENetList* list)
{
    size_t total = 0;
    for (const ENetListNode* node = list->sentinel.next; node != &list->sentinel; node = node->next)
    {
        // The command node is the first member of ENetOutgoingCommand.
        const ENetOutgoingCommand* command = reinterpret_cast<const ENetOutgoingCommand*>(node);
        if ((command->command.header.command & ENET_PROTOCOL_COMMAND_FLAG_ACKNOWLEDGE) != 0)
        {
            total += command->fragmentLength;
        }
    }
    return total;
}

size_t net_host_peer_stream_pending(const NetHost* host, uint32_t peer)
{
    if (!net_host_is_rtc(host, peer))
    {
        return 0;   // ENet sends unreliable packets at once (no window holds them)
    }
    return net_rtc_buffered(host->rtc, host->slots[peer].index, NetChannel::stream);
}

size_t net_host_peer_pending(const NetHost* host, uint32_t peer)
{
    if (net_host_is_rtc(host, peer))
    {
        // What the data channels still hold to send (reliable ones).
        uint32_t index = host->slots[peer].index;
        return net_rtc_buffered(host->rtc, index, NetChannel::control) +
               net_rtc_buffered(host->rtc, index, NetChannel::files) +
               net_rtc_buffered(host->rtc, index, NetChannel::link);
    }
    const ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer == nullptr || enet_peer->state != ENET_PEER_STATE_CONNECTED)
    {
        return 0;
    }
    // In flight, plus what waits for the window (a few hundred nodes at most
    // while a sender paces against this).
    return enet_peer->reliableDataInTransit + queued_bytes(&enet_peer->outgoingCommands) +
           queued_bytes(&enet_peer->outgoingSendReliableCommands);
}

bool net_host_peer_stats(const NetHost* host, uint32_t peer, NetLinkStats* stats)
{
    if (net_host_is_rtc(host, peer))
    {
        // NetHost's own pings (libdatachannel's C API and the browser's
        // channels give no round trip): 0 until the first pong.
        const NetHostSlot* slot = &host->slots[peer];
        *stats = {};
        stats->round_trip_ms = static_cast<uint32_t>(slot->round_trip_ms + 0.5f);
        stats->jitter_ms = static_cast<uint32_t>(slot->jitter_ms + 0.5f);
        stats->loss = slot->loss;
        return net_rtc_connected(host->rtc, slot->index);
    }
    const ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer == nullptr || enet_peer->state != ENET_PEER_STATE_CONNECTED)
    {
        return false;
    }
    stats->round_trip_ms = enet_peer->roundTripTime;
    stats->jitter_ms = enet_peer->roundTripTimeVariance;
    stats->loss = static_cast<float>(enet_peer->packetLoss) / static_cast<float>(ENET_PEER_PACKET_LOSS_SCALE);
    return true;
}

bool net_host_peer_address(const NetHost* host, uint32_t peer, NetAddress* address)
{
    const ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer == nullptr || enet_peer->state != ENET_PEER_STATE_CONNECTED)
    {
        return false;   // WebRTC peers too: their address is the browser's business
    }
    *address = net_address_from_enet(&enet_peer->address);
    return true;
}

bool net_host_peer_set_timeout(NetHost* host, uint32_t peer, uint32_t ping_ms, uint32_t timeout_ms)
{
    if (net_host_is_rtc(host, peer))
    {
        NetHostSlot* slot = &host->slots[peer];
        slot->ping_seconds = ping_ms > 0 ? static_cast<double>(ping_ms) / 1000.0 : NET_HOST_PING_SECONDS;
        slot->timeout_seconds = static_cast<double>(timeout_ms) / 1000.0;
        slot->heard_at = net_seconds();   // counted from now
        slot->next_ping = 0.0;            // the new pace from the next look
        return true;
    }
    ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer == nullptr)
    {
        return false;
    }
    NetHostSlot* slot = &host->slots[peer];
    slot->timeout_seconds = static_cast<double>(timeout_ms) / 1000.0;
    if (slot->heard_at < 0.0)
    {
        slot->heard_at = net_seconds();
    }
    enet_peer_ping_interval(enet_peer, ping_ms);
    // The minimum and the maximum both: past either, unanswered, it's gone
    // (the limit on resends stays ENet's). Connected, ours closes it first
    // (take_enet_timeout, from its last datagram): ENet's a margin later.
    // Still connecting, ENet's is the only one: exact (a try to nobody fails
    // in that time).
    uint32_t enet_ms = timeout_ms;
    if (timeout_ms != 0 && enet_peer->state == ENET_PEER_STATE_CONNECTED)
    {
        enet_ms = timeout_ms + NET_HOST_ENET_TIMEOUT_MARGIN_MS;
    }
    enet_peer_timeout(enet_peer, 0, enet_ms, enet_ms);
    return true;
}

uint32_t net_host_peer_silent_ms(const NetHost* host, uint32_t peer)
{
    const NetHostSlot* slot = slot_get(host, peer);
    if (slot == nullptr || slot->heard_at < 0.0)
    {
        return 0;
    }
    double silent = net_seconds() - slot->heard_at;
    if (silent <= 0.0)
    {
        return 0;
    }
    constexpr double MOST_MS = 4000000000.0;   // (clamped: fits a uint32_t)
    double silent_ms = silent * 1000.0;
    return static_cast<uint32_t>(silent_ms < MOST_MS ? silent_ms : MOST_MS);
}

void net_host_disconnect(NetHost* host, uint32_t peer)
{
    if (net_host_is_rtc(host, peer))
    {
        net_host_rtc_close_slot(host, peer);
        return;
    }
    ENetPeer* enet_peer = enet_peer_of(host, peer);
    if (enet_peer != nullptr)
    {
        // Its goodbye gets NET_HOST_CLOSE_GRACE_MS from now, however long
        // the peer was silent: on a dead path it's let go then, not after
        // the session's hold, so a new connection never waits on it.
        NetHostSlot* slot = &host->slots[peer];
        if (!slot->said_bye)
        {
            slot->heard_at = net_seconds();   // (once: it may be closed again every frame)
        }
        slot->said_bye = true;
        slot->timeout_seconds = static_cast<double>(NET_HOST_CLOSE_GRACE_MS) / 1000.0;
        enet_peer_timeout(enet_peer, 0, NET_HOST_CLOSE_GRACE_MS, NET_HOST_CLOSE_GRACE_MS);
        enet_peer_disconnect_later(enet_peer, 0);
        if (enet_peer->state == ENET_PEER_STATE_DISCONNECTED)
        {
            // It was still connecting: ENet let go of it at once, without an
            // event, and may use it again before the next poll says so.
            host->enet_slot[slot->index] = NET_NO_PEER;
            slot->cancelled = true;
        }
    }
}

bool net_host_is_local(const NetHost* host, NetAddress address)
{
    return net_address_is_local(address) && !(host->loopback_is_remote && net_address_is_loopback(address));
}

NetTransport net_host_peer_transport(const NetHost* host, uint32_t peer)
{
    const NetHostSlot* slot = slot_get(host, peer);
    return slot != nullptr ? slot->transport : NetTransport::enet;
}
