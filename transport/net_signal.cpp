// Signaling through the beacon's WebSocket: the beacon's names, the socket, the
// host's rooms, the client's starts, the sealed blobs that go out and come in,
// then the update that drives it and the status.

#include "net_signal.h"

#include <cstring>

#include <monocypher.h>

#include "host_log.h"
#include "net_beacon.h"
#include "net_random.h"

// --- beacon names -----------------------------------------------------------

// Who sealed a blob, in its associated data: a blob can't be sent back to
// the side that made it.
static const uint8_t FROM_HOST = 1;
static const uint8_t FROM_CLIENT = 2;

// "name:55430" -> "name" (a port given for UDP isn't the signaling one); a
// bracketed IPv6 address and a name with more than one ':' are left as they are.
static void strip_port(std::string* name)
{
    if (!name->empty() && (*name)[0] != '[')
    {
        size_t colon = name->find(':');
        if (colon != std::string::npos && name->find(':', colon + 1) == std::string::npos)
        {
            name->resize(colon);
        }
    }
}

std::string net_signal_url(const char* beacon)
{
    if (std::strstr(beacon, "://") != nullptr)
    {
        return beacon;
    }
    // A port given for UDP ("name:55430") isn't the signaling one: the name only.
    std::string name = beacon;
    strip_port(&name);
    return "wss://" + name + "/signal";
}

std::string net_signal_stun(const char* beacon)
{
    std::string name = beacon;
    size_t scheme = name.find("://");
    if (scheme != std::string::npos)
    {
        name = name.substr(scheme + 3);
        size_t slash = name.find('/');
        if (slash != std::string::npos)
        {
            name.resize(slash);
        }
    }
    strip_port(&name);
    return "stun:" + name + ":55430";
}

// --- the socket -------------------------------------------------------------

static void close_socket(NetSignal* signal)
{
    net_rtc_socket_close(signal->socket);
    signal->socket = nullptr;
    signal->open = false;
    signal->joined = false;
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        signal->rooms[i].joined = false;   // a new socket joins them again
    }
}

static bool send_message(NetSignal* signal, const BeaconSignalingMessage* message)
{
    uint32_t size = beacon_signaling_encode(message, signal->out, sizeof(signal->out));
    return size > 0 && net_rtc_socket_send(signal->socket, signal->out, size);
}

static void join_all(NetSignal* signal)
{
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (signal->rooms[i].listed)
        {
            signal->listing.wanted = true;   // the public room: PUBLISH instead (publish_step)
            continue;
        }
        BeaconSignalingMessage join;
        join.type = BeaconSignalingType::JOIN;
        join.room = signal->rooms[i].room;
        bool host = signal->role == NetSignalRole::host;
        if (signal->rooms[i].guest)
        {
            join.role = host ? BeaconRole::GUEST_HOST : BeaconRole::GUEST;
        }
        else
        {
            join.role = host ? BeaconRole::HOST : BeaconRole::CLIENT;
        }
        send_message(signal, &join);
    }
}

static NetSignalRoom* room_of(NetSignal* signal, const BeaconId* id)
{
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (beacon_id_equal(&signal->rooms[i].room, id))
        {
            return &signal->rooms[i];
        }
    }
    return nullptr;
}

// The host's public room, or nullptr.
static const NetSignalRoom* listed_room(const NetSignal* signal)
{
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (signal->rooms[i].listed)
        {
            return &signal->rooms[i];
        }
    }
    return nullptr;
}

// The PUBLISH that is due, if any.
static void publish_step(NetSignal* signal, double now)
{
    NetSignalPublic* listing = &signal->listing;
    const NetSignalRoom* room = listed_room(signal);
    if (room == nullptr || !signal->open || !listing->wanted || now < listing->next)
    {
        return;
    }
    BeaconSignalingMessage publish;
    publish.type = BeaconSignalingType::PUBLISH;
    publish.room = room->room;
    publish.owner_key = listing->owner_key;
    publish.room_info = listing->info;
    listing->wanted = false;
    listing->next = now + NET_SIGNAL_PUBLISH_GAP_SECONDS;
    if (send_message(signal, &publish))
    {
        listing->unanswered = true;
    }
}

// A socket opened: its PUBLISHes are counted from zero there, unless the last
// ones closed theirs (NET_SIGNAL_PUBLISH_TRIES).
static void publish_socket_opened(NetSignal* signal)
{
    if (signal->listing.dropped < NET_SIGNAL_PUBLISH_TRIES)
    {
        signal->listing.next = 0.0;
    }
}

static void publish_socket_closed(NetSignal* signal, double now)
{
    NetSignalPublic* listing = &signal->listing;
    if (!listing->unanswered)
    {
        return;
    }
    listing->unanswered = false;
    listing->dropped++;
    if (listing->dropped >= NET_SIGNAL_PUBLISH_TRIES)
    {
        host_log(LogLevel::warning, "Network: the beacon closes at the public room (one from before them?): waiting");
        listing->next = now + NET_SIGNAL_PUBLISH_WAIT_SECONDS;
    }
}

// The beacon answered a PUBLISH, with the room's name or a refusal.
static void publish_answered(NetSignal* signal, const BeaconSignalingMessage* message)
{
    NetSignalPublic* listing = &signal->listing;
    listing->unanswered = false;
    listing->dropped = 0;
    listing->refused = message->type == BeaconSignalingType::REFUSED;
    if (listing->refused)
    {
        listing->refusal = message->reason;
    }
    else
    {
        std::memcpy(listing->name, message->name, sizeof(listing->name));
    }
}

// --- host rooms -------------------------------------------------------------

void net_signal_host_start(NetSignal* signal, const char* url)
{
    if (signal->role == NetSignalRole::host && signal->url == (url != nullptr ? url : ""))
    {
        return;
    }
    close_socket(signal);
    signal->role = NetSignalRole::host;
    signal->url = url != nullptr ? url : "";
    signal->retry_at = 0.0;
    signal->failed_once = false;
    // What the last beacon said of the public room, or did at its PUBLISHes.
    signal->listing.next = 0.0;
    signal->listing.unanswered = false;
    signal->listing.dropped = 0;
    signal->listing.refused = false;
    signal->listing.name[0] = '\0';
    net_ping_host_clear(&signal->pings);
}

static void keep_peer(const NetSignal* signal, NetSignalRoom* room)
{
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        if (beacon_id_equal(&signal->rooms[j].room, &room->room) && signal->rooms[j].guest == room->guest)
        {
            room->peer = signal->rooms[j].peer;   // a room that stays keeps its connection
            room->joined = signal->rooms[j].joined;   // ... and stays joined
            std::memcpy(room->guest_peers, signal->rooms[j].guest_peers, sizeof(room->guest_peers));
        }
    }
}

// One of the two guest rooms: the link's, or the public one (`listed`). The
// other one stays as it is.
static void set_guest_room(NetSignal* signal, bool listed, const BeaconId* room, const uint8_t* key)
{
    // The old guest room is left on the beacon at once (its card goes with it,
    // and guests of an old link find nobody there).
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        bool same = room != nullptr && beacon_id_equal(&signal->rooms[j].room, room);
        if (signal->rooms[j].guest && signal->rooms[j].listed == listed && !same && signal->open)
        {
            BeaconSignalingMessage leave;
            leave.type = BeaconSignalingType::LEAVE;
            leave.room = signal->rooms[j].room;
            send_message(signal, &leave);
        }
    }
    std::vector<NetSignalRoom> rooms;
    if (room != nullptr)
    {
        NetSignalRoom guest;
        guest.room = *room;
        guest.guest = true;
        guest.listed = listed;
        std::memcpy(guest.key, key, NET_SIGNAL_KEY_SIZE);
        keep_peer(signal, &guest);
        rooms.push_back(guest);
    }
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        if (signal->rooms[j].guest && signal->rooms[j].listed == listed)
        {
            crypto_wipe(signal->rooms[j].key, sizeof(signal->rooms[j].key));
        }
        else
        {
            rooms.push_back(signal->rooms[j]);
        }
    }
    signal->rooms = rooms;
    signal->next_join = 0.0;   // the new room joins at the next update
}

void net_signal_host_set_guest_room(NetSignal* signal, const BeaconId* room, const uint8_t* key)
{
    set_guest_room(signal, false, room, key);
}

static void listing_forget(NetSignal* signal)
{
    crypto_wipe(signal->listing.owner_key, sizeof(signal->listing.owner_key));
    signal->listing = {};
    net_ping_host_clear(&signal->pings);   // pings are for that room only
}

void net_signal_host_set_public_room(NetSignal* signal, const BeaconId* room, const uint8_t* key,
                                     const uint8_t* owner_key, const uint8_t* info)
{
    const NetSignalRoom* before = listed_room(signal);
    bool same = room != nullptr && before != nullptr && beacon_id_equal(&before->room, room);
    if (!same)
    {
        // The gap is the socket's, not the room's.
        double next = signal->listing.next;
        listing_forget(signal);
        signal->listing.next = next;
    }
    if (room != nullptr)
    {
        std::memcpy(signal->listing.owner_key, owner_key, sizeof(signal->listing.owner_key));
        net_signal_host_set_public_info(signal, info);
    }
    set_guest_room(signal, true, room, key);
}

void net_signal_host_answer_pings(NetSignal* signal, const char* stun)
{
    net_ping_host_start(&signal->pings, stun);
}

void net_signal_host_set_public_info(NetSignal* signal, const uint8_t* info)
{
    if (std::memcmp(signal->listing.info, info, sizeof(signal->listing.info)) != 0)
    {
        std::memcpy(signal->listing.info, info, sizeof(signal->listing.info));
        signal->listing.wanted = true;
    }
}

void net_signal_host_set_rooms(NetSignal* signal, const NetKeypair* own, const uint8_t (*device_keys)[NET_KEY_SIZE],
                               uint32_t count, const char* pair_slot)
{
    std::vector<NetSignalRoom> rooms;
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        if (signal->rooms[j].guest)
        {
            rooms.push_back(signal->rooms[j]);   // the guest rooms stay (set_guest_room)
        }
    }
    if (pair_slot != nullptr)
    {
        NetSignalRoom room;
        net_beacon_pair_id(pair_slot, &room.room);
        net_beacon_pair_signal_key(pair_slot, room.key);
        keep_peer(signal, &room);
        rooms.push_back(room);
    }
    for (uint32_t i = 0; i < count && rooms.size() < NET_SIGNAL_MAX_ROOMS; i++)
    {
        NetSignalRoom room;
        if (!net_beacon_host_meeting_id(own, device_keys[i], &room.room) ||
            !net_beacon_signal_key(own, device_keys[i], room.key))
        {
            continue;
        }
        keep_peer(signal, &room);
        rooms.push_back(room);
    }
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        if (!signal->rooms[j].guest)
        {
            crypto_wipe(signal->rooms[j].key, sizeof(signal->rooms[j].key));
        }
    }
    signal->rooms = rooms;
    signal->next_join = 0.0;   // joined again at the next update (new rooms at once)
}

// --- client -----------------------------------------------------------------

void net_signal_stop(NetSignal* signal)
{
    close_socket(signal);
    signal->url.clear();
    for (size_t j = 0; j < signal->rooms.size(); j++)
    {
        crypto_wipe(signal->rooms[j].key, sizeof(signal->rooms[j].key));
    }
    signal->rooms.clear();
    listing_forget(signal);
    signal->failure = NetSignalFailure::none;
    signal->patient = false;
}

// The client's socket to `url`, with `room` as its only room (the signal is
// stopped and the room built by the caller).
static bool start_client(NetSignal* signal, const char* url, const NetSignalRoom* room, double now)
{
    signal->role = NetSignalRole::client;
    signal->url = url;
    signal->rooms.push_back(*room);
    signal->socket = net_rtc_socket_open(url);
    signal->started = now;
    signal->failure = NetSignalFailure::none;
    return signal->socket != nullptr;
}

bool net_signal_client_start(NetSignal* signal, const char* url, const NetKeypair* own, const uint8_t* host_key,
                             double now)
{
    net_signal_stop(signal);
    NetSignalRoom room;
    if (!net_beacon_client_meeting_id(own, host_key, &room.room) || !net_beacon_signal_key(own, host_key, room.key))
    {
        return false;
    }
    return start_client(signal, url, &room, now);
}

bool net_signal_client_start_pair(NetSignal* signal, const char* url, const char* slot, double now)
{
    net_signal_stop(signal);
    NetSignalRoom room;
    net_beacon_pair_id(slot, &room.room);
    net_beacon_pair_signal_key(slot, room.key);
    signal->patient = true;
    return start_client(signal, url, &room, now);
}

bool net_signal_client_start_guest(NetSignal* signal, const char* url, const BeaconId* room, const uint8_t* key,
                                   double now)
{
    net_signal_stop(signal);
    NetSignalRoom guest;
    guest.room = *room;
    guest.guest = true;
    std::memcpy(guest.key, key, NET_SIGNAL_KEY_SIZE);
    return start_client(signal, url, &guest, now);
}

uint32_t net_signal_client_peer(const NetSignal* signal)
{
    return signal->rooms.empty() ? NET_NO_PEER : signal->rooms[0].peer;
}

// --- outgoing ---------------------------------------------------------------

// Seals `size` bytes of `blob` for the other side of `room` and sends it
// (on a host's guest room: to guest `guest`).
static void send_blob(NetSignal* signal, NetSignalRoom* room, const uint8_t* blob, size_t size, uint32_t guest)
{
    // In a guest room the beacon adds the guest's index: 4 bytes less.
    size_t limit = room->guest ? BEACON_SIGNALING_MAX_GUEST_BLOB : BEACON_SIGNALING_MAX_BLOB;
    if (!signal->open || size == 0 || size + NET_SIGNAL_OVERHEAD > limit)
    {
        return;
    }
    uint8_t* sealed = signal->plain;   // nonce | mac | cipher, built in place
    if (!net_random_bytes(sealed, 24))
    {
        return;
    }
    uint8_t from = signal->role == NetSignalRole::host ? FROM_HOST : FROM_CLIENT;
    crypto_aead_lock(sealed + 40, sealed + 24, room->key, sealed, &from, 1, blob, size);
    BeaconSignalingMessage message;
    message.type = BeaconSignalingType::SIGNAL;
    message.room = room->room;
    message.blob = sealed;
    message.blob_size = static_cast<uint32_t>(size + NET_SIGNAL_OVERHEAD);
    if (room->guest && signal->role == NetSignalRole::host)
    {
        message.type = BeaconSignalingType::GUEST_SIGNAL;
        message.guest = static_cast<uint8_t>(guest);
    }
    send_message(signal, &message);
}

void net_signal_outgoing(NetSignal* signal, uint32_t peer, const uint8_t* blob, size_t size)
{
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        NetSignalRoom* room = &signal->rooms[i];
        if (room->peer == peer)
        {
            send_blob(signal, room, blob, size, 0);
            return;
        }
        for (uint32_t g = 0; room->guest && g < BEACON_SIGNALING_MAX_GUESTS; g++)
        {
            if (room->guest_peers[g] == peer)
            {
                send_blob(signal, room, blob, size, g);
                return;
            }
        }
    }
}

bool net_signal_host_pairing_peer(const NetSignal* signal, const char* slot, uint32_t peer)
{
    BeaconId id;
    net_beacon_pair_id(slot, &id);
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        const NetSignalRoom* room = &signal->rooms[i];
        if (!room->guest && room->peer == peer && beacon_id_equal(&room->room, &id))
        {
            return true;
        }
    }
    return false;
}

void net_signal_peer_gone(NetSignal* signal, uint32_t peer)
{
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (signal->rooms[i].peer == peer)
        {
            signal->rooms[i].peer = NET_NO_PEER;
        }
        for (uint32_t g = 0; g < BEACON_SIGNALING_MAX_GUESTS; g++)
        {
            if (signal->rooms[i].guest_peers[g] == peer)
            {
                signal->rooms[i].guest_peers[g] = NET_NO_PEER;
            }
        }
    }
}

// --- incoming ---------------------------------------------------------------

// An offer starts a new connection on the host (a client that came back
// offers again: the old peer, if any, times out on its own).
static bool is_offer(const uint8_t* blob, size_t size)
{
    return size > 7 && blob[0] == 'd' && std::memcmp(blob + 1, "offer", 6) == 0;
}

// Opens a blob sealed by `from` for `room` into signal->plain; false if it is
// too small or wasn't sealed with the room's key.
static bool unseal(NetSignal* signal, const NetSignalRoom* room, uint8_t from, const uint8_t* sealed, size_t size,
                   size_t* plain_size)
{
    if (size <= NET_SIGNAL_OVERHEAD)
    {
        return false;
    }
    *plain_size = size - NET_SIGNAL_OVERHEAD;
    return crypto_aead_unlock(signal->plain, sealed + 24, room->key, sealed, &from, 1, sealed + 40, *plain_size) == 0;
}

// An offer whose nonce we took before is a replay: true. Otherwise the nonce
// is remembered (the oldest of NET_SIGNAL_SEEN_OFFERS goes).
static bool offer_replayed(NetSignal* signal, const uint8_t* nonce)
{
    for (uint32_t i = 0; i < signal->seen_count; i++)
    {
        if (std::memcmp(signal->seen_offers[i], nonce, 24) == 0)
        {
            return true;
        }
    }
    std::memcpy(signal->seen_offers[signal->seen_next], nonce, 24);
    signal->seen_next = (signal->seen_next + 1) % NET_SIGNAL_SEEN_OFFERS;
    signal->seen_count = signal->seen_count < NET_SIGNAL_SEEN_OFFERS ? signal->seen_count + 1 : signal->seen_count;
    return false;
}

// A new offer for a room (or guest) whose last peer never came up: that
// attempt is over (closed) and the new one takes its place. A peer that came
// up stays until it closes or times out (a client that came back).
static void replace_waiting_peer(NetSession* session, uint32_t peer)
{
    if (peer < NET_MAX_PEERS && !session->peers[peer].secured_reported)
    {
        net_session_close(session, peer);
    }
}

// A guest's blob in the host's guest room: an offer starts its peer.
static void on_guest_signal(NetSignal* signal, NetSession* session, NetSignalRoom* room, uint32_t guest,
                            const uint8_t* sealed, size_t size)
{
    if (guest >= BEACON_SIGNALING_MAX_GUESTS)
    {
        return;
    }
    size_t plain_size = 0;
    if (!unseal(signal, room, FROM_CLIENT, sealed, size, &plain_size))
    {
        return;   // too small, or not sealed with this link's key: dropped
    }
    if (is_offer(signal->plain, plain_size))
    {
        if (offer_replayed(signal, sealed))
        {
            host_log(LogLevel::warning, "Network: a guest's WebRTC offer came again (replayed): dropped");
            return;
        }
        if (room->guest_peers[guest] != NET_NO_PEER)
        {
            replace_waiting_peer(session, room->guest_peers[guest]);
            room->guest_peers[guest] = NET_NO_PEER;
        }
        uint32_t peer = NET_NO_PEER;
        if (!net_session_rtc_accept(session, &peer))
        {
            host_log(LogLevel::warning, "Network: a guest's WebRTC offer came, but there's no free peer slot");
            return;
        }
        room->guest_peers[guest] = peer;
    }
    if (room->guest_peers[guest] != NET_NO_PEER)
    {
        net_session_rtc_signal(session, room->guest_peers[guest], signal->plain, plain_size);
    }
}

static void on_signal(NetSignal* signal, NetSession* session, NetSignalRoom* room, const uint8_t* sealed, size_t size)
{
    size_t plain_size = 0;
    uint8_t from = signal->role == NetSignalRole::host ? FROM_CLIENT : FROM_HOST;
    if (!unseal(signal, room, from, sealed, size, &plain_size))
    {
        return;   // too small, or not from the other side of this pairing: dropped
    }
    if (signal->role == NetSignalRole::host && is_offer(signal->plain, plain_size))
    {
        if (offer_replayed(signal, sealed))
        {
            host_log(LogLevel::warning, "Network: a WebRTC offer came again (replayed): dropped");
            return;
        }
        if (room->peer != NET_NO_PEER)
        {
            replace_waiting_peer(session, room->peer);
            room->peer = NET_NO_PEER;
        }
        uint32_t peer = NET_NO_PEER;
        if (!net_session_rtc_accept(session, &peer))
        {
            host_log(LogLevel::warning, "Network: a WebRTC offer came, but there's no free peer slot");
            return;
        }
        room->peer = peer;
    }
    if (room->peer != NET_NO_PEER)
    {
        net_session_rtc_signal(session, room->peer, signal->plain, plain_size);
    }
}

void net_signal_receive(NetSignal* signal, NetSession* session, const uint8_t* data, size_t size)
{
    BeaconSignalingMessage message;
    if (!beacon_signaling_decode(data, size, &message))
    {
        return;
    }
    NetSignalRoom* room = room_of(signal, &message.room);
    if (room == nullptr)
    {
        return;
    }
    bool client = signal->role == NetSignalRole::client;
    switch (message.type)
    {
    case BeaconSignalingType::JOINED:
        room->joined = true;
        if (client)
        {
            signal->joined = true;
            if (message.peer_present == 0 && !signal->patient)
            {
                signal->failure = NetSignalFailure::host_offline;
            }
            else if (room->peer == NET_NO_PEER && !net_session_rtc_connect(session, &room->peer))
            {
                room->peer = NET_NO_PEER;
            }
        }
        break;
    case BeaconSignalingType::PEER_JOINED:
        // The host arrived after us (client: offer now); or a client came
        // back (host: its new offer will start a new peer).
        if (client && room->peer == NET_NO_PEER && signal->failure == NetSignalFailure::none &&
            !net_session_rtc_connect(session, &room->peer))
        {
            room->peer = NET_NO_PEER;
        }
        break;
    case BeaconSignalingType::NOT_FOUND:
        if (client && !signal->patient && net_signal_client_peer(signal) == NET_NO_PEER)
        {
            signal->failure = NetSignalFailure::host_offline;
        }
        break;
    case BeaconSignalingType::SIGNAL:
        on_signal(signal, session, room, message.blob, message.blob_size);
        break;
    case BeaconSignalingType::GUEST_SIGNAL:
        if (!client && room->guest)
        {
            on_guest_signal(signal, session, room, message.guest, message.blob, message.blob_size);
        }
        break;
    case BeaconSignalingType::PING_SIGNAL:
        if (!client && room->listed)
        {
            net_ping_host_signal(&signal->pings, message.ping, message.blob, message.blob_size);
        }
        break;
    case BeaconSignalingType::GUEST_LEFT:
        // The guest's socket to the beacon went: its peer, if it got through,
        // lives on (the connection is direct); its index can be taken again.
        // From the public room anybody comes: there, one that goes before it
        // got through gives its place back at once, or a few strangers coming
        // and going would hold every place of the transport.
        if (!client && room->guest && message.guest < BEACON_SIGNALING_MAX_GUESTS)
        {
            if (room->listed)
            {
                replace_waiting_peer(session, room->guest_peers[message.guest]);
            }
            room->guest_peers[message.guest] = NET_NO_PEER;
        }
        break;
    case BeaconSignalingType::REFUSED:
        host_log(LogLevel::warning, "Network: the beacon refused a signaling room (reason %u)",
                 static_cast<unsigned>(message.reason));
        if (room->listed)
        {
            publish_answered(signal, &message);   // (a room listed before stays: `joined` doesn't change)
        }
        if (client && net_signal_client_peer(signal) == NET_NO_PEER && signal->failure == NetSignalFailure::none)
        {
            signal->failure = NetSignalFailure::refused;
        }
        break;
    case BeaconSignalingType::PUBLISHED:
        if (room->listed)
        {
            room->joined = true;
            publish_answered(signal, &message);
        }
        break;
    case BeaconSignalingType::LEFT:
        if (room->listed)
        {
            // The beacon ended the public room (nothing published in time, a
            // device that slept): opened again.
            room->joined = false;
            signal->listing.wanted = true;
        }
        break;
    case BeaconSignalingType::GUEST_JOINED:
    case BeaconSignalingType::JOIN:
    case BeaconSignalingType::LEAVE:
    case BeaconSignalingType::PUBLISH:
        break;
    }
}

// --- update and status ------------------------------------------------------

// Echoes the pings of the public room's visitors and sends them our side of
// the connection. Not sealed: the room's token is on the list anyway.
static void pings_step(NetSignal* signal, double now)
{
    uint32_t place = 0;
    const uint8_t* blob = nullptr;
    size_t size = 0;
    while (net_ping_host_poll(&signal->pings, now, &place, &blob, &size))
    {
        const NetSignalRoom* room = listed_room(signal);
        if (room == nullptr || !signal->open)
        {
            continue;
        }
        BeaconSignalingMessage message;
        message.type = BeaconSignalingType::PING_SIGNAL;
        message.room = room->room;
        message.ping = static_cast<uint8_t>(place);
        message.blob = blob;
        message.blob_size = static_cast<uint32_t>(size);
        send_message(signal, &message);
    }
}

void net_signal_update(NetSignal* signal, NetSession* session, double now)
{
    if (signal->url.empty())
    {
        return;
    }
    pings_step(signal, now);
    // The host keeps a socket open, opening a new one after a failure.
    if (signal->socket == nullptr)
    {
        if (signal->role != NetSignalRole::host || now < signal->retry_at)
        {
            return;
        }
        signal->socket = net_rtc_socket_open(signal->url.c_str());
        signal->started = now;
        if (signal->socket == nullptr)
        {
            signal->retry_at = now + NET_SIGNAL_RETRY_SECONDS;
            signal->failed_once = true;
            return;
        }
    }
    const uint8_t* data = nullptr;
    size_t size = 0;
    for (;;)
    {
        NetRtcSocketEvent event = net_rtc_socket_poll(signal->socket, &data, &size);
        if (event == NetRtcSocketEvent::none)
        {
            break;
        }
        if (event == NetRtcSocketEvent::open)
        {
            signal->open = true;
            signal->failed_once = false;
            publish_socket_opened(signal);
            join_all(signal);
            signal->next_join = now + NET_SIGNAL_JOIN_SECONDS;
        }
        else if (event == NetRtcSocketEvent::message)
        {
            net_signal_receive(signal, session, data, size);
        }
        else
        {
            bool was_open = signal->open;
            close_socket(signal);
            publish_socket_closed(signal, now);
            signal->failed_once = !was_open;
            signal->retry_at = now + NET_SIGNAL_RETRY_SECONDS;
            if (signal->role == NetSignalRole::client && net_signal_client_peer(signal) == NET_NO_PEER &&
                signal->failure == NetSignalFailure::none)
            {
                signal->failure = NetSignalFailure::unreachable;
            }
            return;
        }
    }
    if ((signal->role == NetSignalRole::host || signal->patient) && signal->open && now >= signal->next_join)
    {
        join_all(signal);
        signal->next_join = now + NET_SIGNAL_JOIN_SECONDS;
    }
    publish_step(signal, now);
    if (signal->role == NetSignalRole::client && !signal->joined && signal->failure == NetSignalFailure::none &&
        now - signal->started > NET_SIGNAL_CLIENT_SECONDS)
    {
        signal->failure = NetSignalFailure::unreachable;
    }
}

NetSignalStatus net_signal_status(const NetSignal* signal, double now)
{
    (void)now;
    if (signal->url.empty())
    {
        return NetSignalStatus::off;
    }
    if (signal->open)
    {
        return NetSignalStatus::ready;
    }
    return signal->failed_once ? NetSignalStatus::unreachable : NetSignalStatus::connecting;
}

bool net_signal_rooms_joined(const NetSignal* signal)
{
    if (signal->url.empty() || !signal->open)
    {
        return false;
    }
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (!signal->rooms[i].joined && !signal->rooms[i].listed)
        {
            return false;
        }
    }
    return true;
}

bool net_signal_guest_room_joined(const NetSignal* signal)
{
    if (signal->url.empty() || !signal->open)
    {
        return false;
    }
    for (size_t i = 0; i < signal->rooms.size(); i++)
    {
        if (signal->rooms[i].guest && !signal->rooms[i].listed)
        {
            return signal->rooms[i].joined;
        }
    }
    return false;
}

NetSignalPublicStatus net_signal_public_status(const NetSignal* signal)
{
    const NetSignalRoom* room = listed_room(signal);
    if (room == nullptr || signal->url.empty())
    {
        return NetSignalPublicStatus::off;
    }
    if (room->joined)
    {
        return NetSignalPublicStatus::listed;
    }
    if (signal->listing.dropped >= NET_SIGNAL_PUBLISH_TRIES)
    {
        return NetSignalPublicStatus::unsupported;
    }
    return signal->listing.refused ? NetSignalPublicStatus::refused : NetSignalPublicStatus::waiting;
}
