// WebRTC through the beacon's signaling, end to end on loopback: the real
// `beacon` binary (argv[1], built from deps/beacon) is started with its
// WebSocket listener; a host joins its paired device's room, the client joins
// it, offers, and the encrypted blobs go through the beacon; the data
// channels connect and the Noise handshake runs on them (each side sees the
// other's device key). Then a client whose host isn't there (host_offline)
// and one pointed at no beacon at all (unreachable). Last, the whole flow
// with NetAccess and NetClient: a host with only signaling (like a browser),
// net_client_connect_beacon with no UDP servers, ready on both sides.

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "host_fs.h"
#include "monocypher.h"
#include "net_access.h"
#include "net_client.h"
#include "net_paired_links.h"
#include "net_public_list.h"
#include "net_session.h"
#include "net_ping.h"
#include "net_signal.h"
#include "test_check.h"

extern char** environ;

// A device as these tests describe it: a piccolo (offers everything) or a
// phone (offers nothing), using everything they could.
static NetDeviceInfo test_device(const char* name, bool phone)
{
    NetDeviceInfo info;
    net_device_info_set_name(&info, name);
    info.kind = phone ? NetAppKind::piccoletto : NetAppKind::piccolo;
    info.offers = phone ? 0 : NET_CAPS_ALL;
    info.uses = NET_CAPS_ALL;
    return info;
}

struct Side
{
    NetSession session;
    NetSignal  signal;
    bool       secured = false;
    uint8_t    saw_key[NET_KEY_SIZE] = {};
    bool       got_message = false;
};

static void pump_side(Side* side, double now)
{
    net_signal_update(&side->signal, &side->session, now);
    NetSessionEvent event;
    while (net_session_poll(&side->session, &event))
    {
        if (event.type == NetSessionEventType::signal)
        {
            net_signal_outgoing(&side->signal, event.peer, event.data, event.size);
        }
        else if (event.type == NetSessionEventType::secured)
        {
            side->secured = true;
            std::memcpy(side->saw_key, event.remote_key, NET_KEY_SIZE);
        }
        else if (event.type == NetSessionEventType::message && event.size == 2 && std::memcmp(event.data, "hi", 2) == 0)
        {
            side->got_message = true;
        }
        else if (event.type == NetSessionEventType::closed)
        {
            net_signal_peer_gone(&side->signal, event.peer);
        }
    }
}

static bool pump_until(Side* host, Side* client, const bool* flag, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5 && !*flag; i++)
    {
        double now = net_seconds();
        pump_side(host, now);
        pump_side(client, now);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return *flag;
}

static bool pump_until_failure(Side* host, Side* client, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5 && client->signal.failure == NetSignalFailure::none; i++)
    {
        double now = net_seconds();
        pump_side(host, now);
        pump_side(client, now);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return client->signal.failure != NetSignalFailure::none;
}

// The beacon listens: its signaling port takes a TCP connection (it opens
// that port after its UDP ones). A fixed wait was too short under ASan with
// other tests running, and a refused socket retries only after 5 s.
static bool wait_for_listener(uint16_t port, int milliseconds)
{
    for (int i = 0; i < milliseconds / 20; i++)
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
        {
            return false;
        }
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bool connected = connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0;
        close(fd);
        if (connected)
        {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

// Polls the host until the beacon has answered the JOIN of each of its
// rooms (a client sent before that is told the host is offline).
static bool access_rooms_joined(NetAccess* access, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5; i++)
    {
        NetAccessEvent ignored;
        while (net_access_poll(access, &ignored))
        {
        }
        if (net_signal_rooms_joined(&access->signal))
        {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
}

// A sealed offer for `room` as a client seals it (FROM_CLIENT = 2 in the
// associated data), in a SIGNAL message.
static uint32_t sealed_offer(const NetSignalRoom* room, const uint8_t* nonce, uint8_t* out, size_t capacity)
{
    const char offer[] = "doffer\0v=0 fake";   // 'd', the type "offer" and its NUL, then the SDP
    size_t plain_size = sizeof(offer) - 1;
    uint8_t sealed[NET_SIGNAL_OVERHEAD + 64];
    std::memcpy(sealed, nonce, 24);
    uint8_t from = 2;
    crypto_aead_lock(sealed + 40, sealed + 24, room->key, sealed, &from, 1,
                     reinterpret_cast<const uint8_t*>(offer), plain_size);
    BeaconSignalingMessage message;
    message.type = BeaconSignalingType::SIGNAL;
    message.room = room->room;
    message.blob = sealed;
    message.blob_size = static_cast<uint32_t>(NET_SIGNAL_OVERHEAD + plain_size);
    return beacon_signaling_encode(&message, out, capacity);
}

// The beacon's `message` as `signal` gets it.
static void feed(NetSignal* signal, NetSession* session, const BeaconSignalingMessage* message)
{
    uint8_t bytes[BEACON_SIGNALING_MAX_SIZE];
    uint32_t size = beacon_signaling_encode(message, bytes, sizeof(bytes));
    check(size > 0, "a message of the beacon's");
    net_signal_receive(signal, session, bytes, size);
}

// A host's guest offers, in either guest room: which peer the room gave it.
static uint32_t feed_guest_offer(NetSignal* signal, NetSession* session, size_t room, uint8_t guest, uint8_t nonce_byte)
{
    uint8_t bytes[BEACON_SIGNALING_MAX_SIZE];
    uint8_t nonce[24] = {nonce_byte, 1};
    uint32_t size = sealed_offer(&signal->rooms[room], nonce, bytes, sizeof(bytes));
    BeaconSignalingMessage message;
    check(beacon_signaling_decode(bytes, size, &message), "guests: an offer");
    message.type = BeaconSignalingType::GUEST_SIGNAL;
    message.guest = guest;
    feed(signal, session, &message);
    return signal->rooms[room].guest_peers[guest];
}

// The two guest rooms of a host, the link's and the public one, side by side:
// each keeps its guests, whatever happens to the other. Messages fed by hand.
static void test_two_guest_rooms()
{
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetSession* session = new NetSession();
    NetSignal* signal = new NetSignal();
    check(net_session_create_listener(session, 0, "TWO ROOMS", &host_key) && net_session_enable_rtc(session, nullptr),
          "guests: host session with WebRTC");
    NetGuestLink link;
    NetGuestLink listed;
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    check(net_guest_link_make(&link) && net_guest_public_link_make(owner, &listed), "guests: two links");
    uint8_t info[BEACON_ROOM_INFO_SIZE] = {1};
    net_signal_host_start(signal, "ws://127.0.0.1:9/signal");   // never opened
    check(net_signal_public_status(signal) == NetSignalPublicStatus::off, "guests: no public room yet");
    net_signal_host_set_guest_room(signal, &link.meeting, link.signal_key);
    net_signal_host_set_public_room(signal, &listed.meeting, listed.signal_key, owner, info);
    net_signal_host_set_rooms(signal, &host_key, nullptr, 0, nullptr);
    check(signal->rooms.size() == 2, "guests: both rooms, kept when the paired devices change");
    size_t public_at = signal->rooms[0].listed ? 0 : 1;
    size_t link_at = 1 - public_at;
    check(signal->rooms[public_at].listed && !signal->rooms[link_at].listed &&
              beacon_id_equal(&signal->rooms[public_at].room, &listed.meeting),
          "guests: only one of them is the public room");

    // The same guest index in both rooms is two guests.
    uint32_t by_link = feed_guest_offer(signal, session, link_at, 0, 1);
    uint32_t by_list = feed_guest_offer(signal, session, public_at, 0, 2);
    check(by_link != NET_NO_PEER && by_list != NET_NO_PEER && by_link != by_list, "guests: one in each room");

    // The beacon's answers to PUBLISH. The guest link's room knows nothing of them.
    check(net_signal_public_status(signal) == NetSignalPublicStatus::waiting, "guests: not listed yet");
    BeaconSignalingMessage answer;
    answer.type = BeaconSignalingType::REFUSED;
    answer.room = listed.meeting;
    answer.reason = BeaconRefusal::PUBLIC_FULL;
    feed(signal, session, &answer);
    check(net_signal_public_status(signal) == NetSignalPublicStatus::refused &&
              signal->listing.refusal == BeaconRefusal::PUBLIC_FULL,
          "guests: the refusal's reason is kept");
    answer.type = BeaconSignalingType::PUBLISHED;
    std::snprintf(answer.name, sizeof(answer.name), "%s", "Lively Lynx");
    feed(signal, session, &answer);
    check(net_signal_public_status(signal) == NetSignalPublicStatus::listed && !signal->listing.refused &&
              std::strcmp(signal->listing.name, "Lively Lynx") == 0 && !signal->rooms[link_at].joined,
          "guests: listed, with the name it was given");
    answer.type = BeaconSignalingType::REFUSED;
    answer.reason = BeaconRefusal::PUBLIC_TEXT;
    feed(signal, session, &answer);
    check(net_signal_public_status(signal) == NetSignalPublicStatus::listed && signal->listing.refused &&
              signal->listing.refusal == BeaconRefusal::PUBLIC_TEXT,
          "guests: a refused refresh leaves the room listed");
    answer.type = BeaconSignalingType::LEFT;
    signal->listing.wanted = false;
    feed(signal, session, &answer);
    check(net_signal_public_status(signal) != NetSignalPublicStatus::listed && signal->listing.wanted,
          "guests: ended by the beacon, it's opened again");

    // A stranger that goes before its connection came up gives its place back.
    uint32_t free_before = net_host_free_slots(&session->host);
    BeaconSignalingMessage left;
    left.type = BeaconSignalingType::GUEST_LEFT;
    left.room = listed.meeting;
    left.guest = 0;
    feed(signal, session, &left);
    for (int i = 0; i < 100 && net_host_free_slots(&session->host) == free_before; i++)
    {
        NetSessionEvent event;
        while (net_session_poll(session, &event))
        {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(net_host_free_slots(&session->host) == free_before + 1, "guests: a public guest that left holds no place");

    // Replacing or closing one leaves the other as it was.
    check(net_guest_public_link_make(owner, &listed), "guests: a new public link");
    net_signal_host_set_public_room(signal, &listed.meeting, listed.signal_key, owner, info);
    check(signal->rooms.size() == 2 && signal->listing.name[0] == '\0' && !signal->listing.refused,
          "guests: a new public room replaces the old one");
    net_signal_host_set_public_room(signal, nullptr, nullptr, nullptr, nullptr);
    check(signal->rooms.size() == 1 && !signal->rooms[0].listed && signal->rooms[0].guest_peers[0] == by_link,
          "guests: closed, the link's room keeps its guest");
    uint8_t zero[BEACON_OWNER_KEY_SIZE] = {};
    check(std::memcmp(signal->listing.owner_key, zero, sizeof(zero)) == 0, "guests: and the owner key is wiped");
    net_signal_stop(signal);
    net_session_destroy(session);
    delete signal;
    delete session;
}

// A server from before public rooms closes the socket at a PUBLISH: after
// NET_SIGNAL_PUBLISH_TRIES the public room waits, so the other rooms stay.
static void test_publish_unsupported()
{
    NetSignal* signal = new NetSignal();
    BeaconId room;
    room.bytes[0] = 1;
    uint8_t key[NET_SIGNAL_KEY_SIZE] = {};
    uint8_t owner[BEACON_OWNER_KEY_SIZE] = {};
    uint8_t info[BEACON_ROOM_INFO_SIZE] = {1};
    net_signal_host_start(signal, "ws://127.0.0.1:9/signal");
    net_signal_host_set_public_room(signal, &room, key, owner, info);
    NetSession* session = new NetSession();
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    net_session_create_client(session, &host_key);
    double now = 1000.0;
    for (uint32_t i = 0; i < NET_SIGNAL_PUBLISH_TRIES; i++)
    {
        check(net_signal_public_status(signal) == NetSignalPublicStatus::waiting, "old beacon: still trying");
        // A socket nobody answers on, taken for one that was open: its close is what counts.
        now += NET_SIGNAL_RETRY_SECONDS + 1.0;
        net_signal_update(signal, session, now);
        signal->listing.unanswered = true;
        for (int k = 0; k < 400 && signal->socket != nullptr; k++)
        {
            net_signal_update(signal, session, now);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    check(net_signal_public_status(signal) == NetSignalPublicStatus::unsupported &&
              signal->listing.next >= now + NET_SIGNAL_PUBLISH_WAIT_SECONDS,
          "old beacon: the public room waits before it tries again");
    net_signal_stop(signal);
    net_session_destroy(session);
    delete session;
    delete signal;
}

// --- a public room through the real beacon ----------------------------------

// GET `path` from the beacon's HTTP side: the answer's body.
static std::string http_body(uint16_t port, const char* path)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::string answer;
    if (fd >= 0 && connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0)
    {
        std::string request = std::string("GET ") + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        char piece[4096];
        ssize_t got = write(fd, request.data(), request.size());
        while (got > 0)
        {
            got = read(fd, piece, sizeof(piece));
            answer.append(piece, got > 0 ? static_cast<size_t>(got) : 0);
        }
    }
    if (fd >= 0)
    {
        close(fd);
    }
    size_t head = answer.find("\r\n\r\n");
    return head != std::string::npos ? answer.substr(head + 4) : "";
}

// The hosts and the guest of the public room's checks, and what they said.
struct PublicWorld
{
    NetAccess* host = nullptr;
    NetAccess* impostor = nullptr;   // another host on the same meeting id, over UDP (nullptr: none)
    NetClient* guest = nullptr;
    uint16_t   http_port = 0;
    bool       accept = true;        // the host's user, about every ask
    uint32_t   asked = 0;
    uint32_t   asked_public = 0;
    uint32_t   impostor_events = 0;
    bool       ready = false;
    bool       refused = false;
    NetClientRefusal refusal = NetClientRefusal::none;
};

static void public_pump(PublicWorld* world)
{
    NetAccessEvent event;
    while (net_access_poll(world->host, &event))
    {
        if (event.type == NetAccessEventType::guest_asking)
        {
            world->asked++;
            world->asked_public += event.guest_public ? 1u : 0u;
            net_access_guest_answer(world->host, event.peer, event.key, world->accept);
        }
    }
    while (world->impostor != nullptr && net_access_poll(world->impostor, &event))
    {
        world->impostor_events++;
    }
    NetClientEvent client_event;
    while (net_client_poll(world->guest, &client_event))
    {
        world->ready = world->ready || client_event.type == NetClientEventType::ready;
        if (client_event.type == NetClientEventType::refused)
        {
            world->refused = true;
            world->refusal = client_event.refusal;
        }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
}

// Pumps until the guest is in or refused (its last join's end).
static void public_join_pump(PublicWorld* world, int milliseconds)
{
    world->ready = false;
    world->refused = false;
    world->asked = 0;
    world->asked_public = 0;
    for (int i = 0; i < milliseconds / 5 && !world->ready && !world->refused; i++)
    {
        public_pump(world);
    }
}

// Pumps until the beacon lists `rooms` rooms with `players` in the first.
static bool public_listed(PublicWorld* world, NetPublicList* list, uint32_t rooms, uint32_t players, int milliseconds)
{
    for (int i = 0; i < milliseconds / 100; i++)
    {
        for (int k = 0; k < 20; k++)
        {
            public_pump(world);
        }
        std::string body = http_body(world->http_port, "/netplay/rooms");
        if (net_public_list_refresh(list, reinterpret_cast<const uint8_t*>(body.data()), body.size()) &&
            list->count == rooms && (rooms == 0 || list->rooms[0].info.players_in == players))
        {
            return true;
        }
    }
    return false;
}

static void guest_leave(PublicWorld* world)
{
    net_client_close(world->guest);
    for (int i = 0; i < 600 && (world->guest->state != NetClientState::idle || net_access_guest_count(world->host) > 0); i++)
    {
        public_pump(world);
    }
}

// A visitor measures the public room while a guest plays in it, and a room
// that isn't there.
static void public_ping_checks(PublicWorld* world, const char* url, const BeaconId* room)
{
    BeaconId rooms[3] = {*room, {}, *room};
    rooms[1].bytes[0] = 7;
    NetPings* pings = net_pings_create(url, nullptr);
    uint32_t milliseconds = 0;
    check(net_pings_result(pings, room, &milliseconds) == NetPingResult::unknown, "ping: nothing asked yet");
    net_pings_set_rooms(pings, rooms, 3);
    check(pings->count == 2, "ping: a room given twice is one");
    uint32_t guests = net_access_guest_count(world->host);
    for (int i = 0; i < 2000 && (net_pings_result(pings, &rooms[0], &milliseconds) == NetPingResult::measuring ||
                                 net_pings_result(pings, &rooms[1], &milliseconds) == NetPingResult::measuring);
         i++)
    {
        net_pings_poll(pings, net_seconds());
        public_pump(world);
    }
    check(net_pings_result(pings, &rooms[0], &milliseconds) == NetPingResult::measured && milliseconds >= 1 &&
              milliseconds < 1000,
          "ping: the public room is measured");
    check(net_pings_result(pings, &rooms[1], &milliseconds) == NetPingResult::no_answer, "ping: a closed room has no answer");
    check(world->asked == 0 && net_access_guest_count(world->host) == guests && world->ready && !world->refused,
          "ping: nobody is asked, no seat is taken, the guest plays on");
    for (int i = 0; i < 200 && pings->socket != nullptr; i++)
    {
        net_pings_poll(pings, net_seconds());
        public_pump(world);
    }
    check(pings->socket == nullptr, "ping: all measured, the socket closes");
    net_pings_set_rooms(pings, &rooms[0], 1);
    check(net_pings_result(pings, &rooms[0], &milliseconds) == NetPingResult::measured &&
              net_pings_result(pings, &rooms[1], &milliseconds) == NetPingResult::unknown,
          "ping: a refreshed list keeps the result of a room that stays");
    net_pings_destroy(pings);

    // No beacon there: an answer all the same.
    pings = net_pings_create("ws://127.0.0.1:9/signal", nullptr);
    net_pings_set_rooms(pings, room, 1);
    double now = 1.0;
    for (int i = 0; i < 400 && net_pings_result(pings, room, &milliseconds) == NetPingResult::measuring; i++)
    {
        now += 0.1;
        net_pings_poll(pings, now);
        public_pump(world);
    }
    check(net_pings_result(pings, room, &milliseconds) == NetPingResult::no_answer, "ping: no beacon, no answer");
    net_pings_destroy(pings);
}

static void public_room_checks(const std::string& dir, const char* url, uint16_t udp_port, uint16_t http_port)
{
    std::string nobody = dir + "/public_devices.cfg";
    PublicWorld world;
    world.http_port = http_port;
    world.host = new NetAccess();
    world.guest = new NetClient();
    NetKeypair host_key;
    NetKeypair guest_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&guest_key);
    NetDeviceInfo host_info = test_device("LIVING ROOM", false);
    NetDeviceInfo guest_info = test_device("VISITOR", false);
    check(net_access_create(world.host, 0, &host_info, &host_key, nobody.c_str()) &&
              net_access_set_signal(world.host, url, nullptr) &&
              net_client_create(world.guest, &guest_key, &guest_info, nobody.c_str()),
          "public: host and visitor");
    net_client_set_signal(world.guest, url, nullptr);

    // Both guest rooms, on one socket.
    NetGuestLink link;
    NetGuestLink listed;
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    check(net_guest_link_make(&link) && net_guest_public_link_make(owner, &listed), "public: links");
    BeaconRoomInfo info;
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    std::snprintf(info.core_name, sizeof(info.core_name), "%s", "lotus");
    net_access_guest_open(world.host, &link, 2, 0);
    check(net_access_public_open(world.host, owner, &info, 2, 0), "public: open");
    NetPublicList* list = new NetPublicList();
    check(public_listed(&world, list, 1, 0, 10000), "public: the beacon lists it");
    NetAccessPublicState state;
    net_access_public_state(world.host, &state);
    check(state.status == NetSignalPublicStatus::listed && state.name[0] != '\0' && list->count == 1 &&
              std::strcmp(state.name, list->rooms[0].name) == 0,
          "public: under the name it told the host");
    check(net_access_guest_ready(world.host), "public: the private link's room is there too");
    BeaconRoomRecord room = list->count == 1 ? list->rooms[0] : BeaconRoomRecord{};
    check(std::strcmp(room.token, listed.token) == 0 && std::strcmp(room.info.title, "Lotus Racer") == 0,
          "public: with its token and game");

    // The visitor joins from the list: asked about, let in; the list says so.
    NetGuestLink from_list;
    net_guest_link_from_token(room.token, &from_list);
    check(net_client_join_public(world.guest, &from_list, room.info.host_check, nullptr, 0), "public: the visitor joins");
    public_join_pump(&world, 15000);
    check(world.ready && world.asked == 1 && world.asked_public == 1, "public: the host was asked, and let it in");
    uint32_t strangers = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* peer = &world.host->peers[i];
        strangers += peer->state == NetAccessPeerState::guest && peer->remote && !peer->code_meeting ? 1u : 0u;
    }
    check(strangers == 1, "public: over WebRTC it is a stranger, on this same machine too");
    check(public_listed(&world, list, 1, 1, 8000), "public: published again at once, with its seat taken");
    guest_leave(&world);

    // The private link, meanwhile: in at once.
    check(net_client_join_guest(world.guest, &link, nullptr, 0), "public: a friend joins by the private link");
    public_join_pump(&world, 15000);
    check(world.ready && world.asked == 0, "public: nobody is asked about the link's guest");
    public_ping_checks(&world, url, &room.meeting);
    guest_leave(&world);

    // Refused by the host's user.
    world.accept = false;
    check(net_client_join_public(world.guest, &from_list, room.info.host_check, nullptr, 0), "public: joins again");
    public_join_pump(&world, 15000);
    check(world.refused && world.refusal == NetClientRefusal::guest_refused, "public: refused by the host");
    world.accept = true;
    world.host->guest_refused.clear();   // the wait, without waiting it

    // Another device than the listed host: hung up on.
    uint8_t other_check[NET_GUEST_HOST_CHECK_SIZE];
    net_guest_host_check(&listed.meeting, guest_key.public_key, other_check);
    check(net_client_join_public(world.guest, &from_list, other_check, nullptr, 0), "public: joins with another host check");
    public_join_pump(&world, 15000);
    check(world.refused && world.refusal == NetClientRefusal::guest_other_host && world.asked == 0 &&
              world.guest->state == NetClientState::idle && !world.guest->has_host_check,
          "public: a host that isn't the listed one is refused");

    // Over UDP somebody else holds the room's meeting id (its token is on the
    // list): met first, hung up on, and the join goes on to the host's own
    // signaling room.
    NetKeypair impostor_key;
    net_keypair_generate(&impostor_key);
    world.impostor = new NetAccess();
    NetAddress udp;
    net_address_from_text("127.0.0.1", udp_port, &udp);
    check(net_access_create(world.impostor, 0, &host_info, &impostor_key, nobody.c_str()), "public: an impostor");
    net_access_guest_open(world.impostor, &from_list, 2, 0);
    net_access_set_beacon(world.impostor, &udp, 1);
    for (int i = 0; i < 1000 && net_access_beacon_status(world.impostor) != NetBeaconStatus::registered; i++)
    {
        public_pump(&world);
    }
    check(net_access_beacon_status(world.impostor) == NetBeaconStatus::registered, "public: it holds the meeting id over UDP");
    check(net_client_join_guest(world.guest, &from_list, &udp, 1), "public: without the check ...");
    public_join_pump(&world, 15000);
    check(world.ready && !world.guest->via_signal && world.impostor_events > 0, "public: ... it is the one that answers");
    net_client_close(world.guest);
    for (int i = 0; i < 600 && world.guest->state != NetClientState::idle; i++)
    {
        public_pump(&world);
    }
    uint32_t heard = world.impostor_events;
    check(net_client_join_public(world.guest, &from_list, room.info.host_check, &udp, 1), "public: with it");
    public_join_pump(&world, 20000);
    check(world.ready && world.guest->via_signal && world.asked == 1 &&
              std::memcmp(world.guest->host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "public: it goes on through WebRTC and finds the listed host");
    check(net_access_guest_count(world.impostor) == 0 && world.impostor_events >= heard,
          "public: the impostor never had the guest");
    guest_leave(&world);

    // Closed: off the list at once, the private link still there.
    net_access_public_close(world.host);
    check(public_listed(&world, list, 0, 0, 3000), "public: closed, it leaves the list");
    net_access_public_state(world.host, &state);
    check(state.status == NetSignalPublicStatus::off && net_access_guest_ready(world.host), "public: the link stays");

    delete list;
    net_client_destroy(world.guest);
    net_access_destroy(world.impostor);
    net_access_destroy(world.host);
    delete world.guest;
    delete world.impostor;
    delete world.host;
}

// Replayed offers: the same sealed offer again is dropped, and a new offer
// replaces the room's waiting peer instead of taking another place. No beacon
// needed: the messages are fed in.
static void test_offer_replay()
{
    NetKeypair host_key;
    NetKeypair device_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&device_key);
    NetSession* session = new NetSession();
    NetSignal* signal = new NetSignal();
    check(net_session_create_listener(session, 0, "REPLAY HOST", &host_key) && net_session_enable_rtc(session, nullptr),
          "replay: host session with WebRTC");
    uint8_t keys[1][NET_KEY_SIZE];
    std::memcpy(keys[0], device_key.public_key, NET_KEY_SIZE);
    net_signal_host_start(signal, "ws://127.0.0.1:9/signal");   // never opened: messages are fed by hand
    net_signal_host_set_rooms(signal, &host_key, keys, 1, nullptr);
    check(signal->rooms.size() == 1, "replay: one room");
    uint8_t message[BEACON_SIGNALING_MAX_SIZE];
    uint8_t nonce[24] = {1, 2, 3};
    uint32_t size = sealed_offer(&signal->rooms[0], nonce, message, sizeof(message));
    net_signal_receive(signal, session, message, size);
    uint32_t first = signal->rooms[0].peer;
    check(first != NET_NO_PEER, "replay: the offer started a peer");
    net_signal_receive(signal, session, message, size);
    net_signal_receive(signal, session, message, size);
    check(signal->rooms[0].peer == first, "replay: the same offer again is dropped (the room keeps its peer)");
    uint32_t free_before = net_host_free_slots(&session->host);
    nonce[0] = 9;
    size = sealed_offer(&signal->rooms[0], nonce, message, sizeof(message));
    net_signal_receive(signal, session, message, size);
    check(signal->rooms[0].peer != NET_NO_PEER, "replay: a new offer starts a new peer");
    for (int i = 0; i < 100 && net_host_free_slots(&session->host) < free_before; i++)
    {
        NetSessionEvent event;
        while (net_session_poll(session, &event))
        {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(net_host_free_slots(&session->host) >= free_before,
          "replay: and the waiting one it replaces gives its place back");
    net_signal_stop(signal);
    net_session_destroy(session);
    delete signal;
    delete session;
}

// --- light paired links over WebRTC (a browser's, 2026-12-17) ---------------

// What a light-link check saw while pumping.
struct LightSeen
{
    uint32_t authorized = 0;   // the host's frontend heard of a connection
    bool link_ready = false;
    bool link_closed = false;
    bool phone_closed = false;
};

// Polls the host (unless `host_frozen`), the link and the phone (unless
// `phones_frozen`) for up to `milliseconds`, or until `*until` is true. The
// seconds it took (or -1).
static double light_pump(NetAccess* access, NetClient* link, NetClient* phone, LightSeen* seen, bool host_frozen,
                         bool phones_frozen, const bool* until, int milliseconds)
{
    double start = net_seconds();
    while (net_seconds() - start < milliseconds / 1000.0)
    {
        if (until != nullptr && *until)
        {
            return net_seconds() - start;
        }
        if (!host_frozen)
        {
            NetAccessEvent event;
            while (net_access_poll(access, &event))
            {
                seen->authorized += event.type == NetAccessEventType::authorized ? 1u : 0u;
            }
        }
        if (!phones_frozen)
        {
            NetClientEvent event;
            while (net_client_poll(link, &event))
            {
                seen->link_ready = seen->link_ready || event.type == NetClientEventType::ready;
                seen->link_closed = seen->link_closed || event.type == NetClientEventType::closed ||
                                    event.type == NetClientEventType::refused;
            }
            while (net_client_poll(phone, &event))
            {
                seen->phone_closed = seen->phone_closed || event.type == NetClientEventType::closed;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return until != nullptr && *until ? net_seconds() - start : -1.0;
}

// A browser's light link: through the signaling, beside the phone's WebRTC
// session; invisible to the host's frontend and no session place; NetHost's
// own pings over the data channel tell each side within about a second that
// the other went silent (NET_LINK_REMOTE_TIMEOUT_MS). The session holds
// through the silence (NET_SESSION_*: it says how long, and goes on when the
// host answers again; the host keeps a silent phone's session too).
static void light_link_checks(NetAccess* access, NetClient* phone, const NetKeypair* client_key,
                              const NetDeviceInfo* phone_info, const char* client_hosts, const char* url)
{
    NetClient* link = new NetClient();
    check(net_client_create(link, client_key, phone_info, client_hosts), "web link: client created");
    net_client_set_link(link, true);
    net_client_set_timeout(link, NET_LINK_REMOTE_PING_MS, NET_LINK_REMOTE_TIMEOUT_MS);
    net_client_set_signal(link, url, nullptr);
    LightSeen seen;
    check(net_client_connect_beacon(link, nullptr, 0, 0), "web link: meets through signaling");
    light_pump(access, link, phone, &seen, false, false, &seen.link_ready, 15000);
    check(seen.link_ready && link->via_signal, "web link: up over WebRTC");
    light_pump(access, link, phone, &seen, false, false, nullptr, 300);
    check(seen.authorized == 0 && net_access_link_count(access) == 1 && net_access_session_count(access) == 1,
          "web link: beside the phone's session, invisible, no session place");

    // The host goes silent (no goodbye) for 5 s: the link says so within
    // about a second; the session holds, says it's silent, and goes on.
    double link_gone = light_pump(access, link, phone, &seen, true, false, &seen.link_closed, 5000);
    check(link_gone >= 0.0 && link_gone < 1.5, "web link: a host gone silent is seen within about a second");
    light_pump(access, link, phone, &seen, true, false, nullptr, static_cast<int>(5000.0 - link_gone * 1000.0));
    uint32_t silent_ms = net_client_silent_ms(phone);
    std::printf("web link: host silent: link down after %.3f s, the session silent for %u ms at 5 s\n", link_gone,
                static_cast<unsigned>(silent_ms));
    check(!seen.phone_closed && silent_ms >= 4000, "web link: the WebRTC session holds through 5 s of silence");
    double back_start = net_seconds();
    while (net_client_silent_ms(phone) >= NET_SESSION_SILENT_MS && net_seconds() - back_start < 3.0)
    {
        light_pump(access, link, phone, &seen, false, false, nullptr, 20);
    }
    check(net_client_silent_ms(phone) < NET_SESSION_SILENT_MS && !seen.phone_closed,
          "web link: the host answers again and the session just goes on");

    // The host is back: the link comes up again; then the phone vanishes and
    // the host lets its link go within ~2 s.
    light_pump(access, link, phone, &seen, false, false, nullptr, 2500);   // its stale peers time out
    seen.link_ready = false;
    seen.link_closed = false;
    check(net_client_connect_beacon(link, nullptr, 0, 0), "web link: meets again");
    light_pump(access, link, phone, &seen, false, false, &seen.link_ready, 15000);
    check(seen.link_ready && net_access_link_count(access) == 1, "web link: up again");
    double start = net_seconds();
    double host_lost = -1.0;
    while (net_seconds() - start < 5.0 && host_lost < 0.0)
    {
        light_pump(access, link, phone, &seen, false, true, nullptr, 20);
        if (net_access_link_count(access) == 0)
        {
            host_lost = net_seconds() - start;
        }
    }
    std::printf("web link: phone gone: the host let its link go after %.3f s\n", host_lost);
    check(host_lost >= 0.0 && host_lost < 1.6, "web link: a phone gone silent loses its link within about a second");
    uint32_t phone_peer = NET_NO_PEER;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (access->peers[i].state == NetAccessPeerState::authorized)
        {
            phone_peer = i;
        }
    }
    light_pump(access, link, phone, &seen, false, true, nullptr, 1000);
    check(phone_peer != NET_NO_PEER && net_access_session_count(access) == 1 &&
              net_access_peer_silent_ms(access, phone_peer) >= NET_SESSION_SILENT_MS,
          "web link: ... while the host keeps its silent session");
    net_client_destroy(link);
    delete link;
}

// Through the beacon, a try nobody answers (Andrés, 2026-12-17): the first
// NET_LINK_REMOTE_QUICK_TRIES come NET_LINK_REMOTE_RETRY_SECONDS apart, then
// further apart, up to NET_LINK_REMOTE_RETRY_MAX_SECONDS (the beacon is asked
// at each: it says the host isn't there). NetPairedLinks on a device paired
// with a host that never joined the beacon.
static void web_retry_checks(const char* url, const NetKeypair* client_key, const NetDeviceInfo* phone_info,
                             const std::string& dir)
{
    std::string hosts_path = dir + "/retry_hosts.cfg";
    NetKeypair absent;
    net_keypair_generate(&absent);
    NetTrust list;
    net_trust_add(&list, absent.public_key, "Away");
    net_trust_save(&list, hosts_path.c_str());
    NetPairedLinks* links = new NetPairedLinks();
    check(net_paired_links_start(links, client_key, phone_info, hosts_path.c_str()), "web retry: the links start");
    NetPairedLinkWant want;
    std::memcpy(want.key, absent.public_key, NET_KEY_SIZE);
    want.beacon = url;
    net_paired_links_sync(links, &want, 1);
    // When each try started (its client left idle).
    constexpr uint32_t MAX_TRIES = 32;
    double tries[MAX_TRIES] = {};
    uint32_t count = 0;
    bool trying = false;
    uint32_t misses = 0;
    uint32_t refusals = 0;
    double start = net_seconds();
    while (net_seconds() - start < 14.0 && count < MAX_TRIES)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        std::lock_guard<std::mutex> guard(links->lock);
        for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
        {
            NetPairedLink* link = &links->links[i];
            if (!link->wanted || std::memcmp(link->key, absent.public_key, NET_KEY_SIZE) != 0)
            {
                continue;
            }
            bool now_trying = link->made && link->client.state != NetClientState::idle;
            if (now_trying && !trying)
            {
                tries[count] = net_seconds() - start;
                count++;
            }
            trying = now_trying;
            misses = link->misses;
            refusals = link->refusals;
        }
    }
    net_paired_links_stop(links);
    delete links;
    double longest = 0.0;
    for (uint32_t i = 1; i < count; i++)
    {
        double gap = tries[i] - tries[i - 1];
        longest = gap > longest ? gap : longest;
    }
    double first_gap = count >= 2 ? tries[1] - tries[0] : -1.0;
    double last_gap = count >= 2 ? tries[count - 1] - tries[count - 2] : -1.0;
    std::printf("web retry: %u tries in 14 s (first gap %.3f s, last %.3f s, longest %.3f s), %u unanswered\n",
                static_cast<unsigned>(count), first_gap, last_gap, longest, static_cast<unsigned>(misses));
    check(count > NET_LINK_REMOTE_QUICK_TRIES + 1 && refusals == 0 && misses > NET_LINK_REMOTE_QUICK_TRIES,
          "web retry: a host the beacon doesn't know is unanswered, not a refusal");
    check(first_gap >= 0.0 && first_gap < NET_LINK_REMOTE_RETRY_SECONDS + 0.5, "web retry: the first tries come quickly");
    check(last_gap > 2.0 * NET_LINK_REMOTE_RETRY_SECONDS, "web retry: then further apart");
    check(longest < NET_LINK_REMOTE_RETRY_MAX_SECONDS + 1.0, "web retry: never more than ~3 s apart");
}

int main(int argc, char** argv)
{
    if (argc < 3)
    {
        std::printf("FAIL usage: net_signal_test <beacon binary> <scratch folder>\n");
        return 1;
    }
    std::string dir = argv[2];
    host_fs_make_directories(argv[2]);
    check(net_signal_url("beacon.get-piccolo.app") == "wss://beacon.get-piccolo.app/signal", "signaling URL from a name");
    check(net_signal_url("beacon.example.org:55430") == "wss://beacon.example.org/signal", "the UDP port isn't kept");
    check(net_signal_stun("beacon.get-piccolo.app") == "stun:beacon.get-piccolo.app:55430", "STUN URL from a name");

    // The beacon, on ports of its own for this run.
    uint16_t port = static_cast<uint16_t>(42000 + (getpid() % 4000) * 2);
    uint16_t signal_port = static_cast<uint16_t>(port + 1);
    std::string port_text = std::to_string(port);
    std::string signal_text = std::to_string(signal_port);
    const char* beacon_argv[] = {argv[1], "--bind", "127.0.0.1", "--port", port_text.c_str(), "--secondary-port", "0",
                                 "--signal-port", signal_text.c_str(), "--stats-interval", "0", "--log-level",
                                 "warning", nullptr};
    pid_t beacon = 0;
    if (posix_spawn(&beacon, argv[1], nullptr, nullptr, const_cast<char**>(beacon_argv), environ) != 0)
    {
        std::printf("FAIL could not start %s\n", argv[1]);
        return 1;
    }
    check(wait_for_listener(signal_port, 10000), "beacon listening");
    std::string url = "ws://127.0.0.1:" + signal_text + "/signal";

    net_init();
    test_offer_replay();
    test_two_guest_rooms();
    test_publish_unsupported();
    Side* host = new Side();
    Side* client = new Side();
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    check(net_session_create_listener(&host->session, 0, "SIGNAL HOST", &host_key), "host session");
    check(net_session_create_client(&client->session, &client_key), "client session");
    check(net_session_enable_rtc(&host->session, nullptr) && net_session_enable_rtc(&client->session, nullptr),
          "WebRTC on both");

    // The host joins its room (one paired device: the client).
    net_signal_host_start(&host->signal, url.c_str());
    uint8_t devices[1][NET_KEY_SIZE];
    std::memcpy(devices[0], client_key.public_key, NET_KEY_SIZE);
    net_signal_host_set_rooms(&host->signal, &host_key, devices, 1, nullptr);
    bool host_ready = false;
    for (int i = 0; i < 2000 && !host_ready; i++)
    {
        pump_side(host, net_seconds());
        host_ready = net_signal_rooms_joined(&host->signal);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(host_ready, "host's signaling socket open, room joined");
    check(net_signal_status(&host->signal, net_seconds()) == NetSignalStatus::ready, "host's signaling ready");

    check(net_signal_client_start(&client->signal, url.c_str(), &client_key, host_key.public_key, net_seconds()),
          "client meets its host's room");
    check(pump_until(host, client, &client->secured, 15000), "client secured over WebRTC (signaled by the beacon)");
    check(pump_until(host, client, &host->secured, 3000), "host secured");
    check(std::memcmp(client->saw_key, host_key.public_key, NET_KEY_SIZE) == 0, "client sees the host's key");
    check(std::memcmp(host->saw_key, client_key.public_key, NET_KEY_SIZE) == 0, "host sees the client's key");
    uint32_t peer = net_signal_client_peer(&client->signal);
    const uint8_t hi[] = {'h', 'i'};
    check(net_session_send(&client->session, peer, NetChannel::control, hi, sizeof(hi)), "message sent");
    check(pump_until(host, client, &host->got_message, 3000), "message arrived over the data channel");
    net_session_close(&client->session, peer);
    net_signal_stop(&client->signal);

    // A host that isn't in its room: host_offline.
    NetKeypair stranger;
    net_keypair_generate(&stranger);
    check(net_signal_client_start(&client->signal, url.c_str(), &client_key, stranger.public_key, net_seconds()),
          "client meets a host that isn't there");
    check(pump_until_failure(host, client, 5000) && client->signal.failure == NetSignalFailure::host_offline,
          "host_offline");
    net_signal_stop(&client->signal);

    // No beacon at all: unreachable.
    std::string nowhere = "ws://127.0.0.1:" + std::to_string(signal_port + 2) + "/signal";
    check(net_signal_client_start(&client->signal, nowhere.c_str(), &client_key, host_key.public_key, net_seconds()),
          "client meets through a missing beacon");
    check(pump_until_failure(host, client, 12000) && client->signal.failure == NetSignalFailure::unreachable,
          "unreachable");
    net_signal_stop(&client->signal);

    net_signal_stop(&host->signal);
    net_session_destroy(&client->session);
    net_session_destroy(&host->session);
    delete client;
    delete host;

    // The whole flow: NetAccess (signaling only) and NetClient.
    std::string host_devices = dir + "/host_devices.cfg";
    std::string client_hosts = dir + "/client_hosts.cfg";
    NetTrust trust;
    net_trust_add(&trust, client_key.public_key, "PHONE");
    net_trust_save(&trust, host_devices.c_str());
    NetTrust hosts;
    net_trust_add(&hosts, host_key.public_key, "LIVING ROOM");
    net_trust_save(&hosts, client_hosts.c_str());
    NetAccess* access = new NetAccess();
    NetClient* phone = new NetClient();
    NetDeviceInfo host_info = test_device("LIVING ROOM", false);
    check(net_access_create(access, 0, &host_info, &host_key, host_devices.c_str()), "access created");
    check(net_access_set_signal(access, url.c_str(), nullptr), "access signals");
    NetDeviceInfo phone_info = test_device("PHONE", true);
    check(net_client_create(phone, &client_key, &phone_info, client_hosts.c_str()), "client created");
    net_client_set_signal(phone, url.c_str(), nullptr);
    check(access_rooms_joined(access, 10000), "access in its rooms");
    check(net_access_signal_status(access) == NetSignalStatus::ready, "access signaling ready");
    check(net_client_connect_beacon(phone, nullptr, 0, 0), "client meets through signaling only");
    bool phone_ready = false;
    bool access_authorized = false;
    for (int i = 0; i < 3000 && !(phone_ready && access_authorized); i++)
    {
        NetAccessEvent access_event;
        while (net_access_poll(access, &access_event))
        {
            access_authorized = access_authorized || access_event.type == NetAccessEventType::authorized;
        }
        NetClientEvent phone_event;
        while (net_client_poll(phone, &phone_event))
        {
            phone_ready = phone_ready || phone_event.type == NetClientEventType::ready;
            if (phone_event.type == NetClientEventType::refused)
            {
                std::printf("refused %d\n", static_cast<int>(phone_event.refusal));
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(phone_ready, "client ready (WebRTC, the paired host)");
    check(access_authorized, "host authorized the paired device");
    check(net_host_peer_transport(&phone->session.host, phone->peer) == NetTransport::rtc, "over WebRTC");

    // UDP first, then WebRTC: the beacon's UDP side doesn't know this host
    // (it only signals), so MEET gets NOT_FOUND and the client goes on to
    // signaling by itself. One flow, whatever the transport.
    net_client_close(phone);
    bool phone_closed = false;
    for (int i = 0; i < 2000 && !phone_closed; i++)
    {
        NetAccessEvent ignored;
        while (net_access_poll(access, &ignored))
        {
        }
        NetClientEvent phone_event;
        while (net_client_poll(phone, &phone_event))
        {
            phone_closed = phone_closed || phone_event.type == NetClientEventType::closed;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(phone_closed, "client closed");
    NetAddress udp;
    net_address_from_text("127.0.0.1", port, &udp);
    check(net_client_connect_beacon(phone, &udp, 1, 0), "client meets through UDP first");
    phone_ready = false;
    bool refused = false;
    for (int i = 0; i < 4000 && !phone_ready && !refused; i++)
    {
        NetAccessEvent ignored;
        while (net_access_poll(access, &ignored))
        {
        }
        NetClientEvent phone_event;
        while (net_client_poll(phone, &phone_event))
        {
            phone_ready = phone_ready || phone_event.type == NetClientEventType::ready;
            refused = refused || phone_event.type == NetClientEventType::refused;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(phone_ready && phone->via_signal, "UDP didn't find it; WebRTC did (ready)");

    // Pairing through signaling (a browser across the internet): the tablet
    // The host shows a code (GENERATE PAIRING CODE: its slot's room), the
    // tablet's user types it, CPace over the data channels.
    std::string tablet_hosts = dir + "/tablet_hosts.cfg";
    NetTrust empty;
    net_trust_save(&empty, tablet_hosts.c_str());
    NetKeypair tablet_key;
    net_keypair_generate(&tablet_key);
    NetClient* tablet = new NetClient();
    NetDeviceInfo tablet_info = test_device("TABLET", true);
    check(net_client_create(tablet, &tablet_key, &tablet_info, tablet_hosts.c_str()), "tablet created");
    net_client_set_signal(tablet, url.c_str(), nullptr);
    char code[NET_PAIR_CODE_DIGITS + 1];
    // A public room is open meanwhile: WebRTC counts as the internet, so the
    // pairing room is what tells the tablet from a stranger.
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    BeaconRoomInfo room;
    std::snprintf(room.title, sizeof(room.title), "%s", "Lotus Racer");
    std::snprintf(room.core_name, sizeof(room.core_name), "%s", "lotus");
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(access, owner, &room, 2, 0),
          "a public room open meanwhile");
    check(net_access_show_code(access, NET_CAPS_ALL, code), "host shows a code (GENERATE PAIRING CODE)");
    check(access_rooms_joined(access, 10000), "the pairing room joined");
    check(net_client_pair_beacon(tablet, nullptr, 0, code), "tablet pairs by signaling");
    bool tablet_ready = false;
    bool tablet_new = false;
    bool host_paired = false;
    for (int i = 0; i < 3000 && !(tablet_ready && host_paired); i++)
    {
        NetAccessEvent access_event;
        while (net_access_poll(access, &access_event))
        {
            host_paired = host_paired || access_event.type == NetAccessEventType::paired;
        }
        NetClientEvent tablet_event;
        while (net_client_poll(tablet, &tablet_event))
        {
            if (tablet_event.type == NetClientEventType::ready)
            {
                tablet_ready = true;
                tablet_new = tablet_event.newly_paired;
            }
            if (tablet_event.type == NetClientEventType::refused)
            {
                std::printf("refused %d\n", static_cast<int>(tablet_event.refusal));
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(tablet_ready && tablet_new, "tablet paired over WebRTC");
    check(host_paired, "host saw it pair");
    net_access_public_close(access);
    net_client_destroy(tablet);
    delete tablet;

    light_link_checks(access, phone, &client_key, &phone_info, client_hosts.c_str(), url.c_str());
    web_retry_checks(url.c_str(), &client_key, &phone_info, dir);
    public_room_checks(dir, url.c_str(), port, signal_port);

    net_client_destroy(phone);
    net_access_destroy(access);
    delete phone;
    delete access;
    net_shutdown();

    kill(beacon, SIGTERM);
    int status = 0;
    waitpid(beacon, &status, 0);
    return test_result("net signal");
}
