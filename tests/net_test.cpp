// Checks the network's transport:
//   - discovery packets (net_discovery): round trips, malformed packets
//     refused; how many replies a host sends (per address, in total, a new
//     second);
//   - net_host over loopback: a listener on a free port answers a client's
//     discovery request with its name (a long UTF-8 name cut cleanly) and port, ignores garbage on the same
//     socket, answers a burst from one address only up to the limit, accepts an ENet connection and gets a message on each channel;
//   - IPv6 (and IPv4 peers on the dual-stack socket);
//   - NetSession: handshakes, sending (the link channel both ways, in
//     order), pending bytes, ENet's reused memory, peers that never finish a
//     handshake;
//   - older peers with fewer channels (4, before `link`), either side: they
//     connect, and `link` is refused to them while the others go through.
//   - a host that answers from another address than the one connected to: the
//     connection moves there, but only for our own connect id;
//   - netplay rooms on the LAN (ROOMS / ROOM): round trips, malformed packets
//     refused, and a listener that answers ROOMS only while it has a room;
// Broadcast isn't checked here (whether 255.255.255.255 reaches loopback
// depends on the machine); tools/net_probe/ checks it on a real LAN.
// Codes, capabilities, trust files and pairing are in net_access_test.cpp.
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include <enet.h>

#include "host_log.h"
#include "net_discovery.h"
#include "net_host.h"
#include "net_memory.h"
#include "net_session.h"
#include "net_trust.h"
#include "test_check.h"

static void test_discovery_packets()
{
    uint8_t packet[NET_DISCOVERY_MAX_PACKET];
    uint32_t nonce = 0;

    size_t size = net_discovery_write_request(packet, sizeof(packet), 0xA1B2C3D4u);
    check(size == NET_DISCOVERY_REQUEST_SIZE, "request size");
    check(net_discovery_read_request(packet, size, &nonce) && nonce == 0xA1B2C3D4u, "request round trip");
    check(!net_discovery_read_request(packet, size - 1, &nonce), "short request refused");
    check(net_discovery_write_request(packet, NET_DISCOVERY_REQUEST_SIZE - 1, 1) == 0, "request: small buffer");

    packet[5] = NET_DISCOVERY_VERSION + 1;
    check(!net_discovery_read_request(packet, size, &nonce), "other version refused");
    packet[5] = 1;
    check(!net_discovery_read_request(packet, size, &nonce), "an old request isn't answered");
    net_discovery_write_request(packet, sizeof(packet), 7);
    packet[0] = 'X';
    check(!net_discovery_read_request(packet, size, &nonce), "bad magic refused");

    NetDiscoveryReply reply;
    reply.nonce = 42;
    reply.port = 55420;
    reply.kind = static_cast<uint8_t>(NetAppKind::piccolino);
    reply.offers = NET_CAP_SHARE | NET_CAP_SETTINGS;
    reply.signed_build = true;
    std::snprintf(reply.name, sizeof(reply.name), "Living room PC");
    // Version 3: carries the first 8 bytes of the key.
    for (uint32_t i = 0; i < NET_DISCOVERY_KEY_ID_SIZE; i++)
    {
        reply.key_id[i] = static_cast<uint8_t>(0xA0 + i);
    }
    reply.key_id_known = true;
    size = net_discovery_write_reply(packet, sizeof(packet), &reply);
    NetDiscoveryReply read;
    check(size == NET_DISCOVERY_V3_REPLY_HEADER_SIZE + std::strlen("Living room PC"), "reply size");
    check(net_discovery_read_reply(packet, size, &read), "reply round trip");
    check(read.nonce == 42 && read.port == 55420 && std::strcmp(read.name, "Living room PC") == 0, "reply fields");
    check(read.version == 3 && read.kind == static_cast<uint8_t>(NetAppKind::piccolino) &&
              read.offers == (NET_CAP_SHARE | NET_CAP_SETTINGS) && read.signed_build,
          "v3 reply: kind, offers, signed");
    check(read.key_id_known && std::memcmp(read.key_id, reply.key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0,
          "v3 reply: the key id round trips");
    reply.key_id_known = false;
    size_t unknown_size = net_discovery_write_reply(packet, sizeof(packet), &reply);
    check(net_discovery_read_reply(packet, unknown_size, &read) && !read.key_id_known, "v3 without a key: not known");
    reply.key_id_known = true;
    uint8_t v3_packet[NET_DISCOVERY_MAX_PACKET];
    size_t v3_size = net_discovery_write_reply(v3_packet, sizeof(v3_packet), &reply);

    // A version 2 reply (the previous version), written and read: everything
    // but the key id, which it never has.
    reply.version = 2;
    size = net_discovery_write_reply(packet, sizeof(packet), &reply);
    check(size == NET_DISCOVERY_REPLY_HEADER_SIZE + std::strlen("Living room PC"), "v2 reply size");
    read = NetDiscoveryReply{};
    check(net_discovery_read_reply(packet, size, &read), "v2 reply read by the new reader");
    check(read.version == 2 && read.port == 55420 && std::strcmp(read.name, "Living room PC") == 0 &&
              read.kind == static_cast<uint8_t>(NetAppKind::piccolino) &&
              read.offers == (NET_CAP_SHARE | NET_CAP_SETTINGS) && read.signed_build && !read.key_id_known,
          "v2 reply: kind, offers, signed, no key id");
    // The v3 packet read "as far as v2": the same name, kind and offers.
    check(net_discovery_read_reply(v3_packet, v3_size, &read) && read.port == 55420 &&
              std::strcmp(read.name, "Living room PC") == 0 && read.kind == static_cast<uint8_t>(NetAppKind::piccolino) &&
              read.offers == (NET_CAP_SHARE | NET_CAP_SETTINGS),
          "v3 reply: the v2 fields are the same");
    // A version 1 reply (an older device): port and name only, still read.
    uint8_t old[NET_DISCOVERY_MAX_PACKET];
    std::memcpy(old, packet, 12);
    old[5] = 1;
    old[12] = 0x7C;
    old[13] = 0xD8;   // 55420
    old[14] = 3;
    std::memcpy(old + 15, "Old", 3);
    check(net_discovery_read_reply(old, 18, &read) && read.version == 1 && read.port == 55420 &&
              std::strcmp(read.name, "Old") == 0 && read.offers == 0 && !read.key_id_known,
          "v1 reply still read (no offers)");
    packet[19] = 2;
    check(!net_discovery_read_reply(packet, size, &read), "v2 reply with unknown flags refused");
    packet[19] = 1;
    v3_packet[19] = 4;
    check(!net_discovery_read_reply(v3_packet, v3_size, &read), "v3 reply with unknown flags refused");
    v3_packet[19] = 3;
    check(!net_discovery_read_reply(v3_packet, v3_size - 1, &read), "v3 reply with a wrong length refused");
    // Requests are this version too: a host answers only its own.
    uint8_t request[NET_DISCOVERY_REQUEST_SIZE];
    net_discovery_write_request(request, sizeof(request), 9);
    check(request[5] == NET_DISCOVERY_VERSION, "requests are written as this version");
    check(!net_discovery_read_request(packet, size, &nonce), "a reply is not a request");
    check(!net_discovery_read_reply(packet, size + 1, &read), "reply with a wrong length refused");
    packet[NET_DISCOVERY_REPLY_HEADER_SIZE + 3] = 0;
    check(!net_discovery_read_reply(packet, size, &read), "reply with a NUL in the name refused");

    // Names come off the wire clean: a line break and a control byte become '_'.
    NetDiscoveryReply dirty;
    std::snprintf(dirty.name, sizeof(dirty.name), "Bad\nName\x01!");
    size = net_discovery_write_reply(packet, sizeof(packet), &dirty);
    check(net_discovery_read_reply(packet, size, &read) && std::strcmp(read.name, "Bad_Name_!") == 0,
          "discovery name: line break and control byte replaced");

}

// Polls both hosts until `done` says so or two seconds pass.
struct Loopback
{
    NetHost listener;
    NetHost client;
    bool discovered = false;
    NetDiscoveryReply reply;
    bool client_connected = false;
    bool listener_connected = false;
    uint32_t listener_peer = NET_NO_PEER;
    bool got_control = false;
    bool got_input = false;
    bool got_largest = false;     // a control message of NET_NOISE_MAX_MESSAGE bytes
    bool got_oversized = false;   // one of 100000 bytes
    bool client_disconnected = false;
    uint32_t unexpected = 0;
};

static void pump(Loopback* loop)
{
    NetEvent event;
    while (net_host_poll(&loop->listener, &event))
    {
        if (event.type == NetEventType::connected)
        {
            loop->listener_connected = true;
            loop->listener_peer = event.peer;
        }
        else if (event.type == NetEventType::received)
        {
            if (event.channel == NetChannel::control && event.size == 5 && std::memcmp(event.data, "hello", 5) == 0)
            {
                loop->got_control = true;
            }
            else if (event.channel == NetChannel::input && event.size == 3 && std::memcmp(event.data, "abc", 3) == 0)
            {
                loop->got_input = true;
            }
            else if (event.channel == NetChannel::control && event.size == NET_NOISE_MAX_MESSAGE)
            {
                loop->got_largest = true;
            }
            else if (event.channel == NetChannel::control && event.size == 100000)
            {
                loop->got_oversized = true;
            }
            else
            {
                loop->unexpected++;
            }
        }
        else if (event.type != NetEventType::disconnected)
        {
            loop->unexpected++;
        }
    }
    while (net_host_poll(&loop->client, &event))
    {
        if (event.type == NetEventType::discovered)
        {
            loop->discovered = true;
            loop->reply = event.discovered;
        }
        else if (event.type == NetEventType::connected)
        {
            loop->client_connected = true;
        }
        else if (event.type == NetEventType::disconnected)
        {
            loop->client_disconnected = true;
        }
        else
        {
            loop->unexpected++;
        }
    }
}

static bool pump_until(Loopback* loop, const bool* flag)
{
    for (int i = 0; i < 200 && !*flag; i++)
    {
        pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return *flag;
}

// ROOMS and ROOM (net_discovery.h): what they carry, and what isn't them.
static void test_room_packets()
{
    uint8_t packet[NET_DISCOVERY_ROOM_MAX_PACKET + 8];
    size_t size = net_discovery_write_rooms_request(packet, sizeof(packet), 0x01020304u);
    uint32_t nonce = 0;
    check(size == NET_DISCOVERY_ROOMS_REQUEST_SIZE && size == 84, "rooms request: 84 bytes");
    check(net_discovery_read_rooms_request(packet, size, &nonce) && nonce == 0x01020304u, "rooms request round trip");
    check(!net_discovery_read_rooms_request(packet, size - 1, &nonce), "rooms request: a short one refused");
    check(!net_discovery_read_rooms_request(packet, NET_DISCOVERY_REQUEST_SIZE, &nonce),
          "rooms request: unpadded refused");
    check(net_discovery_write_rooms_request(packet, 83, 1) == 0, "rooms request: small buffer");
    check(!net_discovery_read_request(packet, size, &nonce), "a rooms request isn't a device request");
    packet[40] = 1;
    check(!net_discovery_read_rooms_request(packet, size, &nonce), "rooms request: padding that isn't zeros refused");
    packet[40] = 0;
    packet[5] = 1;
    check(!net_discovery_read_rooms_request(packet, size, &nonce), "rooms request: version 1 refused");
    packet[5] = 3;
    check(!net_discovery_read_rooms_request(packet, size, &nonce), "rooms request: a newer version refused");
    uint8_t device_request[NET_DISCOVERY_REQUEST_SIZE];
    net_discovery_write_request(device_request, sizeof(device_request), 5);
    check(!net_discovery_read_rooms_request(device_request, sizeof(device_request), &nonce),
          "a device request isn't a rooms request");

    NetDiscoveryRoom room;
    room.nonce = 77;
    room.port = 25601;
    for (uint8_t i = 0; i < NET_DISCOVERY_KEY_ID_SIZE; i++)
    {
        room.key_id[i] = static_cast<uint8_t>(0xA0 + i);
    }
    room.mode = 1;
    room.seats_free = 2;
    room.seats = 3;
    std::snprintf(room.host_name, sizeof(room.host_name), "%s", "Living room");
    std::snprintf(room.core_name, sizeof(room.core_name), "%s", "melonDS DS");
    std::snprintf(room.core_version, sizeof(room.core_version), "%s", "1.2.0");
    std::snprintf(room.core_build, sizeof(room.core_build), "%s", "a1B2c3");
    std::snprintf(room.game, sizeof(room.game), "%s", "New Super Mario Bros.");
    room.game_crc = 0x89abcdefu;
    room.game_size = 0x100000002ull;
    size = net_discovery_write_room(packet, sizeof(packet), &room);
    check(size == 37 + 5 + 11 + 10 + 5 + 6 + 21, "room: its size");
    NetDiscoveryRoom read;
    check(net_discovery_read_room(packet, size, &read) && read.nonce == 77 && read.port == 25601 &&
              std::memcmp(read.key_id, room.key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0 && read.mode == 1 &&
              read.seats_free == 2 && read.seats == 3 && std::strcmp(read.host_name, "Living room") == 0 &&
              std::strcmp(read.core_name, "melonDS DS") == 0 && std::strcmp(read.core_version, "1.2.0") == 0 &&
              std::strcmp(read.core_build, "a1B2c3") == 0 && read.game_crc == 0x89abcdefu &&
              read.game_size == 0x100000002ull && std::strcmp(read.game, "New Super Mario Bros.") == 0,
          "room round trip");
    for (size_t cut = 0; cut < size; cut++)
    {
        check(!net_discovery_read_room(packet, cut, &read), "room: a short one refused");
    }
    check(!net_discovery_read_room(packet, size + 1, &read), "room: a long one refused");
    NetDiscoveryReply reply;
    check(!net_discovery_read_reply(packet, size, &reply), "a room isn't a device reply");
    check(!net_discovery_read_room(packet, 12, &read), "room: a header alone refused");
    check(net_discovery_write_room(packet, size - 1, &room) == 0, "room: small buffer");

    // A host and a game at their longest fit; longer doesn't write.
    NetDiscoveryRoom longest = room;
    std::memset(longest.host_name, 'h', NET_DISCOVERY_ROOM_MAX_HOST);
    std::memset(longest.core_name, 'c', NET_DISCOVERY_ROOM_MAX_CORE);
    std::memset(longest.core_version, 'v', NET_DISCOVERY_ROOM_MAX_CORE);
    std::memset(longest.core_build, 'f', NET_DISCOVERY_ROOM_MAX_CORE);
    std::memset(longest.game, 'g', NET_DISCOVERY_ROOM_MAX_GAME);
    size = net_discovery_write_room(packet, sizeof(packet), &longest);
    check(size == NET_DISCOVERY_ROOM_MAX_PACKET && size == 361 && net_discovery_read_room(packet, size, &read) &&
              std::strlen(read.game) == NET_DISCOVERY_ROOM_MAX_GAME,
          "room: every text at its longest");
    check(NET_DISCOVERY_ROOM_MAX_PACKET <= NET_DISCOVERY_ROOMS_REQUEST_SIZE * 9 / 2, "room: at most 4.5 times the request");

    // What the reader refuses: no mode, no seats, more free than seats, a
    // core outside printable ASCII, a NUL in a text, another version.
    NetDiscoveryRoom bad = room;
    bad.mode = 0;
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(!net_discovery_read_room(packet, size, &read), "room: mode 0 refused");
    bad = room;
    bad.seats = 0;
    bad.seats_free = 0;
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(!net_discovery_read_room(packet, size, &read), "room: no seats refused");
    bad = room;
    bad.seats_free = 4;
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(!net_discovery_read_room(packet, size, &read), "room: more free seats than seats refused");
    bad = room;
    std::snprintf(bad.core_name, sizeof(bad.core_name), "%s", "m\xC3\xA9lon");
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(!net_discovery_read_room(packet, size, &read), "room: a core that isn't printable ASCII refused");
    bad = room;
    std::snprintf(bad.core_build, sizeof(bad.core_build), "%s", "a1b2g3");
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(!net_discovery_read_room(packet, size, &read), "room: a build that isn't hex digits refused");
    bad.core_build[0] = '\0';
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(net_discovery_read_room(packet, size, &read) && read.core_build[0] == '\0', "room: an empty build reads");
    size = net_discovery_write_room(packet, sizeof(packet), &room);
    packet[NET_DISCOVERY_ROOM_HEADER_SIZE] = 200;
    check(!net_discovery_read_room(packet, size, &read), "room: a text longer than its limit refused");
    size = net_discovery_write_room(packet, sizeof(packet), &room);
    packet[NET_DISCOVERY_ROOM_HEADER_SIZE + 3] = 0;   // inside the host's name
    check(!net_discovery_read_room(packet, size, &read), "room: a NUL in a text refused");
    size = net_discovery_write_room(packet, sizeof(packet), &room);
    packet[5] = 1;
    check(!net_discovery_read_room(packet, size, &read), "room: version 1 refused");
    packet[5] = 3;
    check(!net_discovery_read_room(packet, size, &read), "room: a newer version refused");
    bad = room;
    std::snprintf(bad.game, sizeof(bad.game), "%s", "Bad\tGame\x7F");
    std::snprintf(bad.host_name, sizeof(bad.host_name), "%s", "Kitchen\nPC");
    size = net_discovery_write_room(packet, sizeof(packet), &bad);
    check(net_discovery_read_room(packet, size, &read) && std::strcmp(read.game, "Bad_Game_") == 0 &&
              std::strcmp(read.host_name, "Kitchen_PC") == 0,
          "room: control characters in the names come back as '_'");
}

// A listener answers ROOMS only while it has a room; a client takes the
// answer to its own last request, with the port and key id filled in.
static void test_room_answers()
{
    NetHost listener;
    NetHost client;
    check(net_host_create_listener(&listener, 0, "Living room"), "rooms: listener created");
    check(net_host_create_client(&client), "rooms: client created");
    uint8_t key[NET_KEY_SIZE];
    for (uint32_t i = 0; i < NET_KEY_SIZE; i++)
    {
        key[i] = static_cast<uint8_t>(i + 1);
    }
    net_host_set_discovery_key(&listener, key);
    NetAddress at;
    net_address_from_text("127.0.0.1", net_host_port(&listener), &at);

    // `rounds` of polling both; the ROOM events the client got.
    std::vector<NetEvent> rooms;
    uint32_t other = 0;
    for (int ask = 0; ask < 2; ask++)
    {
        rooms.clear();
        if (ask == 1)
        {
            NetDiscoveryRoom room;
            room.mode = 1;
            room.seats = 3;
            room.seats_free = 3;
            std::snprintf(room.host_name, sizeof(room.host_name), "%s", "Living room");
            std::snprintf(room.core_name, sizeof(room.core_name), "%s", "mGBA");
            std::snprintf(room.core_version, sizeof(room.core_version), "%s", "0.10.3");
            std::snprintf(room.game, sizeof(room.game), "%s", "Pokemon Emerald");
            net_host_set_room(&listener, &room);
        }
        check(net_host_discover_rooms_at(&client, at), "rooms: the request goes");
        for (int i = 0; i < 40; i++)
        {
            NetEvent event;
            while (net_host_poll(&listener, &event))
            {
            }
            while (net_host_poll(&client, &event))
            {
                if (event.type == NetEventType::room)
                {
                    rooms.push_back(event);
                }
                else
                {
                    other++;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        if (ask == 0)
        {
            check(rooms.empty() && listener.rooms_requests_answered == 0, "rooms: a host without a room doesn't answer");
        }
    }
    check(rooms.size() == 1 && listener.rooms_requests_answered == 1, "rooms: a host with a room answers once");
    if (rooms.size() == 1)
    {
        const NetDiscoveryRoom* got = &rooms[0].room;
        check(got->port == net_host_port(&listener) && std::memcmp(got->key_id, key, NET_DISCOVERY_KEY_ID_SIZE) == 0 &&
                  got->mode == 1 && got->seats == 3 && std::strcmp(got->game, "Pokemon Emerald") == 0 &&
                  rooms[0].address.port == net_host_port(&listener),
              "rooms: the answer carries the game port, the key id and the room");
        check(got->round_trip_ms < 1000, "rooms: a round trip measured");
    }
    check(other == 0, "rooms: nothing else reached the client");
    // A device request still gets its device reply; a room gone, no answer.
    net_host_set_room(&listener, nullptr);
    check(net_host_discover_rooms_at(&client, at), "rooms: asked again");
    for (int i = 0; i < 20; i++)
    {
        NetEvent event;
        while (net_host_poll(&listener, &event))
        {
        }
        while (net_host_poll(&client, &event))
        {
            check(event.type != NetEventType::room, "rooms: a host whose room ended doesn't answer");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    net_host_destroy(&client);
    net_host_destroy(&listener);
}

// The lines of `path` with `text` in them.
static uint32_t count_lines(const char* path, const char* text)
{
    uint32_t count = 0;
    std::FILE* file = std::fopen(path, "r");
    char line[512];
    while (file != nullptr && std::fgets(line, sizeof(line), file) != nullptr)
    {
        count += std::strstr(line, text) != nullptr ? 1u : 0u;
    }
    if (file != nullptr)
    {
        std::fclose(file);
    }
    return count;
}

// The first request dropped is logged, once, also when it is a ROOMS one.
static void test_rate_logged()
{
    NetHost listener;
    NetHost client;
    check(net_host_create_listener(&listener, 0, "Living room") && net_host_create_client(&client), "rate log: hosts");
    NetDiscoveryRoom room;
    room.mode = 1;
    room.seats = 3;
    room.seats_free = 3;
    std::snprintf(room.host_name, sizeof(room.host_name), "%s", "Living room");
    net_host_set_room(&listener, &room);
    NetAddress at;
    net_address_from_text("127.0.0.1", net_host_port(&listener), &at);
    const char* log_path = "net_test_rate.log";   // in ctest's folder, removed below
    check(host_log_file_open(log_path), "rate log: a log file");
    uint32_t lines[2] = {0, 0};
    for (int round = 0; round < 2; round++)
    {
        for (uint32_t i = 0; i < 3 * NET_DISCOVERY_REPLIES_PER_ADDRESS; i++)
        {
            if (round == 0)
            {
                net_host_discover_rooms_at(&client, at);
            }
            else
            {
                net_host_discover_at(&client, at);
            }
        }
        for (int i = 0; i < 20; i++)
        {
            NetEvent event;
            while (net_host_poll(&listener, &event))
            {
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        lines[round] = count_lines(log_path, "too many discovery requests");
    }
    host_log_file_close();
    std::remove(log_path);
    check(lines[0] == 1, "rate log: a ROOMS request dropped first is logged");
    check(lines[1] == 1 && listener.discovery_rate.dropped > 1, "rate log: and only once, whichever comes next");
    net_host_destroy(&client);
    net_host_destroy(&listener);
}

// The reply limit (net_discovery_rate_allow), on its own clock.
static void test_discovery_rate()
{
    NetDiscoveryRate rate;
    NetAddress one;
    one.ip[10] = 0xFF;
    one.ip[11] = 0xFF;
    one.ip[12] = 192;
    one.ip[13] = 168;
    one.ip[15] = 20;
    one.port = 40000;

    // A LAN scan: a few devices, each with two apps, every 3 s, for a minute.
    bool all = true;
    for (int scan = 0; scan < 20; scan++)
    {
        for (uint8_t device = 1; device <= 6; device++)
        {
            for (uint16_t app = 0; app < 2; app++)
            {
                NetAddress from = one;
                from.ip[15] = device;
                from.port = static_cast<uint16_t>(40000 + app);
                all = net_discovery_rate_allow(&rate, from, 100.0 + scan * 3.0 + device * 0.01) && all;
            }
        }
    }
    check(all && rate.dropped == 0, "discovery rate: a normal LAN scan is never cut");

    // One address, any port: up to the limit in a second, then dropped.
    NetDiscoveryRate burst;
    uint32_t allowed = 0;
    for (uint32_t i = 0; i < 3 * NET_DISCOVERY_REPLIES_PER_ADDRESS; i++)
    {
        NetAddress from = one;
        from.port = static_cast<uint16_t>(40000 + i);
        allowed += net_discovery_rate_allow(&burst, from, 10.0 + i * 0.001) ? 1u : 0u;
    }
    check(allowed == NET_DISCOVERY_REPLIES_PER_ADDRESS, "discovery rate: one address is cut at its limit");
    NetAddress other = one;
    other.ip[15] = 21;
    check(net_discovery_rate_allow(&burst, other, 10.5), "discovery rate: another address still answered");
    check(net_discovery_rate_allow(&burst, one, 11.0), "discovery rate: the next second answers again");

    // Many addresses (spoofed): the total is cut.
    NetDiscoveryRate many;
    allowed = 0;
    for (uint32_t i = 0; i < 4 * NET_DISCOVERY_REPLIES_PER_SECOND; i++)
    {
        NetAddress from = one;
        from.ip[14] = static_cast<uint8_t>(i >> 8);
        from.ip[15] = static_cast<uint8_t>(i);
        allowed += net_discovery_rate_allow(&many, from, 20.0 + i * 0.0001) ? 1u : 0u;
    }
    check(allowed == NET_DISCOVERY_REPLIES_PER_SECOND, "discovery rate: the total is cut at its limit");
    check(many.dropped == 3 * NET_DISCOVERY_REPLIES_PER_SECOND, "discovery rate: the rest counted as dropped");
}

static void test_loopback()
{
    // 62 ASCII bytes, then "é" (2 bytes) and more: a cut at 63 bytes would
    // split the "é", so the name must stop at 62.
    char long_name[80];
    std::memset(long_name, 'a', 62);
    long_name[62] = static_cast<char>(0xC3);
    long_name[63] = static_cast<char>(0xA9);
    long_name[64] = 'b';
    long_name[65] = '\0';
    char cut_name[80];
    std::memcpy(cut_name, long_name, 62);
    cut_name[62] = '\0';

    Loopback loop;
    if (!net_host_create_listener(&loop.listener, 0, long_name))
    {
        check(false, "listener created");
        return;
    }
    check(net_host_create_client(&loop.client), "client created");
    uint16_t port = net_host_port(&loop.listener);
    check(port != 0, "listener has a port");

    NetAddress address;
    check(net_address_from_text("127.0.0.1", port, &address), "address from text");
    char text[64];
    net_address_to_text(address, text, sizeof(text));
    char expected[64];
    std::snprintf(expected, sizeof(expected), "127.0.0.1:%u", static_cast<unsigned>(port));
    check(std::strcmp(text, expected) == 0, "address to text");

    // Garbage and a reply nobody asked for, on the listener's socket: both
    // must be ignored (no event, no crash).
    ENetAddress to = {};
    std::memcpy(&to.host, address.ip, sizeof(address.ip));
    to.port = port;
    uint8_t garbage[] = {'M', 'T', 'A', 'P', 9, 9, 9};
    ENetBuffer buffer = {};
    buffer.data = garbage;
    buffer.dataLength = sizeof(garbage);
    enet_socket_send(loop.client.enet->socket, &to, &buffer, 1);
    uint8_t stray[NET_DISCOVERY_MAX_PACKET];
    NetDiscoveryReply stray_reply;
    stray_reply.nonce = 1;
    buffer.data = stray;
    buffer.dataLength = net_discovery_write_reply(stray, sizeof(stray), &stray_reply);
    enet_socket_send(loop.client.enet->socket, &to, &buffer, 1);

    check(net_host_discover_at(&loop.client, address), "discovery request sent");
    check(pump_until(&loop, &loop.discovered), "discovery reply received");
    check(std::strcmp(loop.reply.name, cut_name) == 0, "reply carries the name, cut before the UTF-8 sequence");
    check(loop.reply.port == port, "reply carries the port");
    check(loop.listener.discovery_requests_answered == 1, "listener answered once");

    // A burst from one address: answered only up to the limit.
    for (uint32_t i = 0; i < 3 * NET_DISCOVERY_REPLIES_PER_ADDRESS; i++)
    {
        net_host_discover_at(&loop.client, address);
    }
    for (int i = 0; i < 50; i++)
    {
        pump(&loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    check(loop.listener.discovery_requests_answered <= NET_DISCOVERY_REPLIES_PER_ADDRESS + 1 &&
              loop.listener.discovery_rate.dropped > 0,
          "a burst from one address is answered only up to the limit");

    uint32_t peer = NET_NO_PEER;
    check(net_host_connect(&loop.client, address, &peer), "connect started");
    check(pump_until(&loop, &loop.client_connected), "client connected");
    check(pump_until(&loop, &loop.listener_connected), "listener saw the connection");

    const uint8_t hello[] = {'h', 'e', 'l', 'l', 'o'};
    const uint8_t abc[] = {'a', 'b', 'c'};
    check(net_host_send(&loop.client, peer, NetChannel::control, hello, sizeof(hello)), "send on control");
    check(net_host_send(&loop.client, peer, NetChannel::input, abc, sizeof(abc)), "send on input");
    check(pump_until(&loop, &loop.got_control), "control message arrived");
    check(pump_until(&loop, &loop.got_input), "input message arrived");

    // ENet's own limits are ours: our largest message goes through, one past
    // the limit isn't sent, and a peer that sends more anyway (its limit raised
    // here) is not delivered.
    check(loop.listener.enet->maximumPacketSize == NET_HOST_MAX_PACKET &&
              loop.listener.enet->maximumWaitingData == NET_HOST_MAX_WAITING &&
              loop.client.enet->maximumPacketSize == NET_HOST_MAX_PACKET,
          "ENet's packet and waiting-data limits are set");
    std::vector<uint8_t> big(100000, 7);
    check(net_host_send(&loop.client, peer, NetChannel::control, big.data(), NET_NOISE_MAX_MESSAGE),
          "the largest message is sent");
    check(pump_until(&loop, &loop.got_largest), "and arrives");
    check(!net_host_send(&loop.client, peer, NetChannel::control, big.data(), NET_HOST_MAX_PACKET + 1),
          "one past the limit isn't sent");
    loop.client.enet->maximumPacketSize = 1024 * 1024;   // a peer that doesn't keep to it
    check(net_host_send(&loop.client, peer, NetChannel::control, big.data(), big.size()), "an oversized message goes out");
    for (int i = 0; i < 100; i++)
    {
        pump(&loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(!loop.got_oversized, "and is not delivered");

    net_host_disconnect(&loop.listener, loop.listener_peer);
    check(pump_until(&loop, &loop.client_disconnected), "client saw the disconnect");
    check(loop.unexpected == 0, "no unexpected events");

    net_host_destroy(&loop.client);
    net_host_destroy(&loop.listener);
}

// A host that is destroyed says so, at once and not as a silence, from
// either side. With a last message before it closed the peer (rounds 2 and
// 3), the message arrives first.
static void test_goodbye()
{
    for (uint32_t round = 0; round < 4; round++)
    {
        NetHost hosts[2];
        check(net_host_create_listener(&hosts[0], 0, "goodbye") && net_host_create_client(&hosts[1]),
              "goodbye: two hosts");
        NetAddress address;
        net_address_from_text("127.0.0.1", net_host_port(&hosts[0]), &address);
        uint32_t peers[2] = {NET_NO_PEER, NET_NO_PEER};
        bool up[2] = {false, false};
        check(net_host_connect(&hosts[1], address, &peers[1]), "goodbye: connecting");
        NetEvent event;
        for (int i = 0; i < 200 && !(up[0] && up[1]); i++)
        {
            for (uint32_t h = 0; h < 2; h++)
            {
                while (net_host_poll(&hosts[h], &event))
                {
                    if (event.type == NetEventType::connected)
                    {
                        up[h] = true;
                        peers[h] = event.peer;
                    }
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        check(up[0] && up[1], "goodbye: connected");
        uint32_t leaves = round % 2;      // the listener, then the client
        uint32_t stays = 1u - leaves;
        bool last_message = round >= 2;
        const uint8_t last[3] = {'b', 'y', 'e'};
        if (last_message)
        {
            check(net_host_send(&hosts[leaves], peers[leaves], NetChannel::control, last, sizeof(last)),
                  "goodbye: a last message");
            net_host_disconnect(&hosts[leaves], peers[leaves]);
        }
        std::thread leaving(net_host_destroy, &hosts[leaves]);   // it waits for the other side, polled here
        bool got_last = false;
        bool gone = false;
        bool timed_out = true;
        for (int i = 0; i < 100 && !gone; i++)
        {
            while (net_host_poll(&hosts[stays], &event))
            {
                got_last = got_last || (event.type == NetEventType::received && event.size == sizeof(last));
                if (event.type == NetEventType::disconnected)
                {
                    gone = true;
                    timed_out = event.timed_out;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        leaving.join();
        check(got_last == last_message, "goodbye: the last message arrives");
        check(gone && !timed_out, "goodbye: the other side hears it at once");
        net_host_destroy(&hosts[stays]);
    }
}

// Closed while it was still connecting (nobody answers there): it's told as
// closed at the next poll, and the place serves the next connection.
static void test_cancelled()
{
    NetHost listener;
    NetHost client;
    check(net_host_create_listener(&listener, 0, "cancelled") && net_host_create_client(&client), "cancelled: two hosts");
    uint32_t free_slots = net_host_free_slots(&client);
    NetAddress nobody;
    net_address_from_text("127.0.0.1", 9, &nobody);
    uint32_t first = NET_NO_PEER;
    check(net_host_connect(&client, nobody, &first), "cancelled: connecting to nobody");
    NetEvent event;
    net_host_poll(&client, &event);
    net_host_disconnect(&client, first);
    net_host_disconnect(&client, first);   // again: nothing more
    // Another one right away, before the first's end was read: ENet gives it the same peer.
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&listener), &address);
    uint32_t second = NET_NO_PEER;
    check(net_host_connect(&client, address, &second) && second != first, "cancelled: the next connection has its own place");
    uint32_t ends = 0;
    bool timed_out = false;
    bool up = false;
    for (int i = 0; i < 200 && !(up && ends > 0); i++)
    {
        while (net_host_poll(&client, &event))
        {
            if (event.type == NetEventType::disconnected && event.peer == first)
            {
                ends++;
                timed_out = timed_out || event.timed_out;
            }
            up = up || (event.type == NetEventType::connected && event.peer == second);
        }
        NetEvent other;
        while (net_host_poll(&listener, &other))
        {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(ends == 1 && !timed_out, "cancelled: told as closed, once, not as a silence");
    check(up, "cancelled: the next one connects");
    check(net_host_free_slots(&client) == free_slots - 1, "cancelled: its place is free");
    net_host_destroy(&client);
    net_host_destroy(&listener);
}

// IPv6: the text forms, and a connection over ::1 to the same dual-stack
// listener that IPv4 peers reach (zpl-c's ENet).
static void test_ipv6()
{
    NetAddress address;
    char text[64];
    check(net_address_from_text("2001:db8::5", 55420, &address), "IPv6 from text");
    net_address_to_text(address, text, sizeof(text));
    check(std::strcmp(text, "[2001:db8::5]:55420") == 0, "IPv6 to text, in brackets");
    check(!net_address_is_ipv4(address), "IPv6 isn't IPv4");
    NetAddress bracketed;
    check(net_address_from_text("[2001:db8::5]", 55420, &bracketed), "IPv6 in brackets from text");
    check(net_address_equal(address, bracketed), "brackets make no difference");
    check(net_address_from_text("192.168.1.20", 7, &address), "IPv4 from text");
    check(net_address_is_ipv4(address), "IPv4 is kept IPv4-mapped");
    net_address_to_text(address, text, sizeof(text));
    check(std::strcmp(text, "192.168.1.20:7") == 0, "IPv4 to text, plain");
    check(!net_address_from_text("[2001:db8::5", 1, &address), "a lone bracket is refused");
    check(net_address_is_literal("192.168.1.20") && net_address_is_literal("2001:db8::5") &&
              net_address_is_literal("[2001:db8::5]") && net_address_is_literal("fe80::1%wlan0") &&
              net_address_is_literal("[fe80::1%wlan0]") && net_address_is_literal("::ffff:192.168.1.20"),
          "addresses are literal");
    check(!net_address_is_literal("cafe.dad") && !net_address_is_literal("beef") && !net_address_is_literal("a.b:c") &&
              !net_address_is_literal("example.org") && !net_address_is_literal("") &&
              !net_address_is_literal("%wlan0") && !net_address_is_literal("[2001:db8::5"),
          "names aren't, even one all of hexadecimal letters");

    Loopback loop;
    if (!net_host_create_listener(&loop.listener, 0, "V6"))
    {
        check(false, "listener created");
        return;
    }
    check(net_host_create_client(&loop.client), "client created");
    uint16_t port = net_host_port(&loop.listener);
    check(net_address_from_text("::1", port, &address), "::1 from text");
    check(net_host_discover_at(&loop.client, address), "discovery over IPv6 sent");
    check(pump_until(&loop, &loop.discovered), "discovery reply over IPv6");
    uint32_t peer = NET_NO_PEER;
    check(net_host_connect(&loop.client, address, &peer), "connect over IPv6 started");
    check(pump_until(&loop, &loop.client_connected), "client connected over IPv6");
    check(pump_until(&loop, &loop.listener_connected), "listener saw the IPv6 connection");
    NetAddress seen;
    check(net_host_peer_address(&loop.listener, loop.listener_peer, &seen), "listener knows the peer's address");
    net_address_to_text(seen, text, sizeof(text));
    check(std::strncmp(text, "[::1]:", 6) == 0, "the peer's address is ::1");
    const uint8_t hello[] = {'h', 'e', 'l', 'l', 'o'};
    check(net_host_send(&loop.client, peer, NetChannel::control, hello, sizeof(hello)), "send over IPv6");
    check(pump_until(&loop, &loop.got_control), "message arrived over IPv6");
    check(loop.unexpected == 0, "no unexpected events over IPv6");
    net_host_destroy(&loop.client);
    net_host_destroy(&loop.listener);
}

struct SessionLoop
{
    NetSession listener;
    NetSession client;
    NetKeypair listener_key;
    NetKeypair client_key;
    bool listener_secured = false;
    bool client_secured = false;
    uint32_t listener_peer = NET_NO_PEER;
    uint8_t listener_saw_key[NET_KEY_SIZE] = {};
    uint8_t client_saw_key[NET_KEY_SIZE] = {};
    uint8_t listener_hash[NET_HASH_SIZE] = {};
    uint8_t client_hash[NET_HASH_SIZE] = {};
    bool listener_got_control = false;
    bool listener_got_input = false;
    uint32_t listener_files_bytes = 0;   // file chunks received (all 0xF1)
    uint32_t listener_link_next = 0;     // link packets {0x4C, n} received in order, each echoed
    uint32_t client_link_next = 0;       // their echoes, back in order
    bool link_out_of_order = false;
    bool client_got_control = false;
    bool client_closed = false;
    bool listener_closed_unsecured = false;
};

static void session_pump(SessionLoop* loop)
{
    NetSessionEvent event;
    while (net_session_poll(&loop->listener, &event))
    {
        if (event.type == NetSessionEventType::secured)
        {
            loop->listener_secured = true;
            loop->listener_peer = event.peer;
            std::memcpy(loop->listener_saw_key, event.remote_key, NET_KEY_SIZE);
            std::memcpy(loop->listener_hash, event.handshake_hash, NET_HASH_SIZE);
        }
        else if (event.type == NetSessionEventType::message)
        {
            if (event.channel == NetChannel::control && event.size == 4 && std::memcmp(event.data, "ping", 4) == 0)
            {
                loop->listener_got_control = true;
                const uint8_t pong[] = {'p', 'o', 'n', 'g'};
                net_session_send(&loop->listener, event.peer, NetChannel::control, pong, sizeof(pong));
            }
            else if (event.channel == NetChannel::input && event.size == 2 && event.data[0] == 7)
            {
                loop->listener_got_input = true;
            }
            else if (event.channel == NetChannel::files && event.size > 0 && event.data[0] == 0xF1)
            {
                loop->listener_files_bytes += static_cast<uint32_t>(event.size);
            }
            else if (event.channel == NetChannel::link && event.size == 2 && event.data[0] == 0x4C)
            {
                if (event.data[1] != loop->listener_link_next)
                {
                    loop->link_out_of_order = true;
                }
                loop->listener_link_next++;
                uint8_t echo[2] = {0x4C, event.data[1]};
                net_session_send(&loop->listener, event.peer, NetChannel::link, echo, sizeof(echo));
            }
        }
        else if (event.type == NetSessionEventType::closed && !event.was_secured)
        {
            loop->listener_closed_unsecured = true;
        }
    }
    while (net_session_poll(&loop->client, &event))
    {
        if (event.type == NetSessionEventType::secured)
        {
            loop->client_secured = true;
            std::memcpy(loop->client_saw_key, event.remote_key, NET_KEY_SIZE);
            std::memcpy(loop->client_hash, event.handshake_hash, NET_HASH_SIZE);
        }
        else if (event.type == NetSessionEventType::message && event.channel == NetChannel::control &&
                 event.size == 4 && std::memcmp(event.data, "pong", 4) == 0)
        {
            loop->client_got_control = true;
        }
        else if (event.type == NetSessionEventType::message && event.channel == NetChannel::link && event.size == 2 &&
                 event.data[0] == 0x4C)
        {
            if (event.data[1] != loop->client_link_next)
            {
                loop->link_out_of_order = true;
            }
            loop->client_link_next++;
        }
        else if (event.type == NetSessionEventType::closed)
        {
            loop->client_closed = true;
        }
    }
}

static bool session_pump_until(SessionLoop* loop, const bool* flag)
{
    for (int i = 0; i < 300 && !*flag; i++)
    {
        session_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return *flag;
}

static void test_session()
{
    SessionLoop* loop = new SessionLoop();
    net_keypair_generate(&loop->listener_key);
    net_keypair_generate(&loop->client_key);
    loop->listener.handshake_seconds = 0.5;
    check(net_session_create_listener(&loop->listener, 0, "session test", &loop->listener_key), "session listener");
    check(net_session_create_client(&loop->client, &loop->client_key), "session client");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&loop->listener.host), &address);

    uint32_t peer = NET_NO_PEER;
    check(net_session_connect(&loop->client, address, &peer), "session connect");
    check(session_pump_until(loop, &loop->client_secured), "client secured");
    check(session_pump_until(loop, &loop->listener_secured), "listener secured");
    check(std::memcmp(loop->client_saw_key, loop->listener_key.public_key, NET_KEY_SIZE) == 0,
          "client learned the listener's device key");
    check(std::memcmp(loop->listener_saw_key, loop->client_key.public_key, NET_KEY_SIZE) == 0,
          "listener learned the client's device key");
    check(std::memcmp(loop->client_hash, loop->listener_hash, NET_HASH_SIZE) == 0, "same handshake hash");

    const uint8_t ping[] = {'p', 'i', 'n', 'g'};
    const uint8_t input[] = {7, 1};
    check(net_session_send(&loop->client, peer, NetChannel::control, ping, sizeof(ping)), "send ping");
    check(net_session_send(&loop->client, peer, NetChannel::input, input, sizeof(input)), "send input");
    check(session_pump_until(loop, &loop->listener_got_control), "ping arrived (decrypted)");
    check(session_pump_until(loop, &loop->listener_got_input), "input arrived (decrypted)");
    check(session_pump_until(loop, &loop->client_got_control), "pong came back");

    // The files channel: reliable, its own nonces. 8 chunks of 16 KiB: what
    // ENet still has for that peer shows in net_host_peer_pending, and goes
    // back to 0 once everything is acknowledged.
    static uint8_t chunk[16 * 1024];
    std::memset(chunk, 0xF1, sizeof(chunk));
    bool files_sent = true;
    for (int i = 0; i < 8; i++)
    {
        files_sent = files_sent && net_session_send(&loop->client, peer, NetChannel::files, chunk, sizeof(chunk));
    }
    check(files_sent, "chunks sent on files");
    check(net_host_peer_pending(&loop->client.host, peer) >= 8 * sizeof(chunk), "pending counts what's queued");
    bool files_done = false;
    for (int i = 0; i < 400 && !files_done; i++)
    {
        session_pump(loop);
        files_done = loop->listener_files_bytes == 8 * sizeof(chunk) && net_host_peer_pending(&loop->client.host, peer) == 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(loop->listener_files_bytes == 8 * sizeof(chunk), "every chunk arrived (decrypted, in order)");
    check(net_host_peer_pending(&loop->client.host, peer) == 0, "pending back to 0 once acknowledged");

    // The link channel (netplay LINK mode): reliable, in order, its own
    // nonces. 32 packets, each echoed by the listener.
    bool link_sent = true;
    for (uint32_t i = 0; i < 32; i++)
    {
        uint8_t packet[2] = {0x4C, static_cast<uint8_t>(i)};
        link_sent = link_sent && net_session_send(&loop->client, peer, NetChannel::link, packet, sizeof(packet));
    }
    check(link_sent, "packets sent on link");
    for (int i = 0; i < 300 && loop->client_link_next < 32; i++)
    {
        session_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(loop->listener_link_next == 32 && loop->client_link_next == 32, "every link packet arrived and came back");
    check(!loop->link_out_of_order, "link packets kept their order");

    // The frame loop must not allocate: like a game sending input every frame,
    // both ways. Warmed up, a round of 1000 packets each way takes nothing from
    // the system. On a busy machine (or under ASan) more packets can be in
    // flight at once in a later round than in the first, which takes a block
    // more, once: so rounds go on (up to 5) until one takes none.
    uint8_t frame_input[48] = {7, 1};
    uint64_t taken = 1;
    int rounds = 0;
    for (int round = 0; round < 5 && taken > 0; round++)
    {
        uint64_t before = net_memory_stats().system_allocations;
        for (int frame = 0; frame < 1000; frame++)
        {
            net_session_send(&loop->client, peer, NetChannel::input, frame_input, sizeof(frame_input));
            net_session_send(&loop->listener, loop->listener_peer, NetChannel::input, frame_input, sizeof(frame_input));
            session_pump(loop);
        }
        for (int i = 0; i < 20; i++)
        {
            session_pump(loop);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        taken = round == 0 ? 1 : net_memory_stats().system_allocations - before;   // the first only warms up
        rounds = round + 1;
    }
    char what[128];
    std::snprintf(what, sizeof(what),
                  "warmed up: a round of 1000 input packets each way takes no blocks from the system (%d rounds)",
                  rounds);
    check(taken == 0, what);
    check(net_memory_stats().reused > 4000, "ENet's memory is being reused");

    // A plain ENet client (no handshake) and one that sends garbage as its
    // first handshake message: the listener closes both, never secured.
    NetHost raw;
    net_host_create_client(&raw);
    uint32_t raw_peer = NET_NO_PEER;
    net_host_connect(&raw, address, &raw_peer);
    bool raw_closed = false;
    bool raw_connected = false;
    for (int i = 0; i < 300 && !raw_closed; i++)
    {
        session_pump(loop);
        NetEvent event;
        while (net_host_poll(&raw, &event))
        {
            if (event.type == NetEventType::connected)
            {
                raw_connected = true;
            }
            else if (event.type == NetEventType::disconnected)
            {
                raw_closed = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(raw_connected && raw_closed, "a peer without a handshake is closed after the deadline");
    check(session_pump_until(loop, &loop->listener_closed_unsecured), "listener reported it closed, never secured");

    loop->listener_closed_unsecured = false;
    net_host_connect(&raw, address, &raw_peer);
    raw_closed = false;
    bool sent_garbage = false;
    for (int i = 0; i < 300 && !raw_closed; i++)
    {
        session_pump(loop);
        NetEvent event;
        while (net_host_poll(&raw, &event))
        {
            if (event.type == NetEventType::connected && !sent_garbage)
            {
                uint8_t garbage[40] = {1, 2, 3};
                net_host_send(&raw, event.peer, NetChannel::control, garbage, 10);   // too short for "e"
                sent_garbage = true;
            }
            else if (event.type == NetEventType::disconnected)
            {
                raw_closed = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(sent_garbage && raw_closed, "a peer sending a bad handshake is closed");
    net_host_destroy(&raw);

    net_session_close(&loop->client, peer);
    check(session_pump_until(loop, &loop->client_closed), "client closed");
    net_session_destroy(&loop->client);
    net_session_destroy(&loop->listener);
    delete loop;
}

// Older peers: a plain ENet host with 4 channels (a build from before
// `link`), as the client and as the listener. Both connect; `link` is refused
// to them, `files` (the last channel they have) still goes through.
static bool old_peer_got_files(ENetHost* old_host)
{
    ENetEvent event;
    bool got = false;
    while (enet_host_service(old_host, &event, 0) > 0)
    {
        if (event.type == ENET_EVENT_TYPE_RECEIVE)
        {
            got = got || (event.channelID == static_cast<uint8_t>(NetChannel::files) && event.packet->dataLength == 3);
            enet_packet_destroy(event.packet);
        }
    }
    return got;
}

static void test_older_peers()
{
    constexpr uint8_t OLD_CHANNELS = 4;
    const uint8_t abc[] = {'a', 'b', 'c'};
    check(NET_CHANNEL_COUNT == 5 && static_cast<uint32_t>(NetChannel::link) == 4, "5 channels, link the last");

    // The old one connects to us.
    NetHost listener;
    check(net_host_create_listener(&listener, 0, "older peers"), "older: listener");
    ENetHost* old_client = enet_host_create(nullptr, 1, OLD_CHANNELS, 0, 0);
    check(old_client != nullptr, "older: a 4-channel ENet client");
    ENetAddress to = {};
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&listener), &address);
    std::memcpy(&to.host, address.ip, sizeof(address.ip));
    to.port = address.port;
    enet_host_connect(old_client, &to, OLD_CHANNELS, 0);
    uint32_t peer = NET_NO_PEER;
    for (int i = 0; i < 200 && peer == NET_NO_PEER; i++)
    {
        old_peer_got_files(old_client);
        NetEvent event;
        while (net_host_poll(&listener, &event))
        {
            if (event.type == NetEventType::connected)
            {
                peer = event.peer;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(peer != NET_NO_PEER, "older: a 4-channel client connects");
    check(!net_host_send(&listener, peer, NetChannel::link, abc, sizeof(abc)), "older: link refused to it");
    check(net_host_send(&listener, peer, NetChannel::files, abc, sizeof(abc)), "older: files still sent");
    bool got = false;
    for (int i = 0; i < 200 && !got; i++)
    {
        NetEvent event;
        while (net_host_poll(&listener, &event))
        {
        }
        got = old_peer_got_files(old_client);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(got, "older: and it arrives");
    check((listener.channels_refused_logged & (1u << static_cast<uint32_t>(NetChannel::link))) != 0,
          "older: the refusal is logged (once)");
    enet_host_destroy(old_client);
    net_host_destroy(&listener);

    // We connect to the old one: ENet clamps our 5 to its 4.
    ENetAddress any = {};
    any.host = ENET_HOST_ANY;
    any.port = 0;
    ENetHost* old_listener = enet_host_create(&any, 1, OLD_CHANNELS, 0, 0);
    check(old_listener != nullptr, "older: a 4-channel ENet listener");
    NetHost client;
    check(net_host_create_client(&client), "older: client");
    net_address_from_text("127.0.0.1", old_listener->address.port, &address);
    peer = NET_NO_PEER;
    check(net_host_connect(&client, address, &peer), "older: connect started");
    bool connected = false;
    for (int i = 0; i < 200 && !connected; i++)
    {
        old_peer_got_files(old_listener);
        NetEvent event;
        while (net_host_poll(&client, &event))
        {
            connected = connected || event.type == NetEventType::connected;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(connected, "older: we connect to a 4-channel listener");
    check(!net_host_send(&client, peer, NetChannel::link, abc, sizeof(abc)), "older: link refused to it");
    check(net_host_send(&client, peer, NetChannel::files, abc, sizeof(abc)), "older: files still sent");
    got = false;
    for (int i = 0; i < 200 && !got; i++)
    {
        NetEvent event;
        while (net_host_poll(&client, &event))
        {
        }
        got = old_peer_got_files(old_listener);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(got, "older: and it arrives there");
    net_host_destroy(&client);
    enet_host_destroy(old_listener);
}

// Pumps `listener` and `raw` for `milliseconds`; counts raw's connected and
// disconnected events.
static void raw_pump(NetSession* listener, NetHost* raw, int milliseconds, uint32_t* connected, uint32_t* closed)
{
    for (int i = 0; i < milliseconds / 10; i++)
    {
        NetSessionEvent session_event;
        while (net_session_poll(listener, &session_event))
        {
        }
        NetEvent event;
        while (net_host_poll(raw, &event))
        {
            if (event.type == NetEventType::connected)
            {
                (*connected)++;
            }
            else if (event.type == NetEventType::disconnected)
            {
                (*closed)++;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// The per-address limits: one address holds at most
// NET_SESSION_HANDSHAKES_PER_ADDRESS handshakes at once, and makes at most
// NET_SESSION_ATTEMPTS_PER_ADDRESS connections per window.
static void test_address_limits()
{
    NetSession* listener = new NetSession();
    NetKeypair key;
    net_keypair_generate(&key);
    listener->handshake_seconds = 3.0;
    listener->limit_loopback = true;   // (loopback is exempt otherwise)
    check(net_session_create_listener(listener, 0, "limits test", &key), "limits: listener");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&listener->host), &address);
    NetHost raw;
    net_host_create_client(&raw);

    // Handshakes that never finish, one more than the limit: the last one is
    // closed at once, the others wait for the handshake deadline.
    uint32_t connected = 0;
    uint32_t closed = 0;
    for (uint32_t i = 0; i < NET_SESSION_HANDSHAKES_PER_ADDRESS + 1; i++)
    {
        uint32_t peer = NET_NO_PEER;
        net_host_connect(&raw, address, &peer);
        raw_pump(listener, &raw, 100, &connected, &closed);
    }
    raw_pump(listener, &raw, 500, &connected, &closed);
    check(connected == NET_SESSION_HANDSHAKES_PER_ADDRESS + 1 && closed == 1,
          "limits: one handshake over the limit from one address is closed at once");
    raw_pump(listener, &raw, 3500, &connected, &closed);
    check(closed == NET_SESSION_HANDSHAKES_PER_ADDRESS + 1, "limits: the others at the handshake deadline");

    // One at a time up to the attempts limit (5 used above): the one after
    // is closed at once.
    uint32_t attempts = NET_SESSION_HANDSHAKES_PER_ADDRESS + 1;
    bool early = false;
    while (attempts < NET_SESSION_ATTEMPTS_PER_ADDRESS + 1)
    {
        uint32_t peer = NET_NO_PEER;
        net_host_connect(&raw, address, &peer);
        attempts++;
        uint32_t before = closed;
        raw_pump(listener, &raw, 200, &connected, &closed);
        early = closed > before;
        if (!early)
        {
            net_host_disconnect(&raw, peer);
            raw_pump(listener, &raw, 100, &connected, &closed);
        }
        else if (attempts <= NET_SESSION_ATTEMPTS_PER_ADDRESS)
        {
            check(false, "limits: a connection within the attempts limit was closed early");
        }
    }
    check(early, "limits: the connection over the attempts limit is closed at once");

    net_host_destroy(&raw);
    net_session_destroy(listener);
    delete listener;
}

// The discovery port (Andrés, 2026-12-04): shared by every listener on the
// machine, answered from the game port with the game port in the reply; a
// port that can't be opened leaves the listener working.
static bool wait_reply(NetHost* client, NetHost* a, NetHost* b, NetDiscoveryReply* reply, NetAddress* from)
{
    for (int i = 0; i < 200; i++)
    {
        NetEvent event;
        while (net_host_poll(a, &event))
        {
        }
        while (b != nullptr && net_host_poll(b, &event))
        {
        }
        while (net_host_poll(client, &event))
        {
            if (event.type == NetEventType::discovered)
            {
                *reply = event.discovered;
                *from = event.address;
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

// The networks a question to the LAN goes to.
static void test_broadcasts()
{
    const uint8_t ip[4] = { 192, 168, 70, 110 };
    const uint8_t mask_24[4] = { 255, 255, 255, 0 };
    const uint8_t mask_22[4] = { 255, 255, 252, 0 };
    const uint8_t mask_32[4] = { 255, 255, 255, 255 };
    NetAddress broadcast;
    char text[64];
    check(net_address_ipv4_broadcast(ip, mask_24, &broadcast), "broadcasts: a /24 has one");
    net_address_to_text(broadcast, text, sizeof(text));
    check(std::strcmp(text, "192.168.70.255:0") == 0, "broadcasts: the /24's");
    check(net_address_ipv4_broadcast(ip, mask_22, &broadcast), "broadcasts: a /22 has one");
    net_address_to_text(broadcast, text, sizeof(text));
    check(std::strcmp(text, "192.168.71.255:0") == 0, "broadcasts: the /22's");
    check(!net_address_ipv4_broadcast(ip, mask_32, &broadcast), "broadcasts: one address alone has none");

    NetAddress networks[NET_ADDRESS_MAX_BROADCASTS];
    uint32_t count = net_address_broadcasts(NET_DISCOVERY_PORT, networks, NET_ADDRESS_MAX_BROADCASTS);
    check(count <= NET_ADDRESS_MAX_BROADCASTS, "broadcasts: no more than fit");
    for (uint32_t i = 0; i < count; i++)
    {
        net_address_to_text(networks[i], text, sizeof(text));
        std::printf("broadcasts: this device's network %s\n", text);
        check(net_address_is_ipv4(networks[i]) && networks[i].port == NET_DISCOVERY_PORT && networks[i].ip[12] != 127,
              "broadcasts: IPv4, the port asked for, not the loopback");
    }
    check(net_address_broadcasts(NET_DISCOVERY_PORT, networks, 0) == 0, "broadcasts: none without room");
}

static void test_discovery_port()
{
    static_assert(NET_DISCOVERY_PORT < 32768 && NET_DEFAULT_PORT < 32768,
                  "below the range systems hand out to outgoing connections");
    static_assert(NET_DISCOVERY_PORT != NET_DEFAULT_PORT, "discovery has a port of its own");

    NetHost first;
    NetHost second;
    NetHost client;
    if (!net_host_create_listener(&first, 0, "FIRST") || !net_host_create_listener(&second, 0, "SECOND") ||
        !net_host_create_client(&client))
    {
        check(false, "discovery port: hosts created");
        return;
    }
    check(net_host_discovery_port(&first) == 0, "discovery port: none until asked for");
    check(net_host_listen_discovery(&first, 0), "discovery port: opened");
    uint16_t shared = net_host_discovery_port(&first);
    check(shared != 0 && shared != net_host_port(&first), "discovery port: a port of its own");
    // The same port again, from another listener: shared, as two piccolo on one machine.
    check(net_host_listen_discovery(&second, shared), "discovery port: a second listener shares it");
    check(net_host_discovery_port(&second) == shared, "discovery port: the same port");

    // A request to the discovery port: answered from a game port, carrying it.
    NetAddress at;
    net_address_from_text("127.0.0.1", shared, &at);
    check(net_host_discover_at(&client, at), "discovery port: request sent");
    NetDiscoveryReply reply;
    NetAddress from;
    bool answered = wait_reply(&client, &first, &second, &reply, &from);
    check(answered, "discovery port: answered");
    bool first_game = reply.port == net_host_port(&first) && std::strcmp(reply.name, "FIRST") == 0;
    bool second_game = reply.port == net_host_port(&second) && std::strcmp(reply.name, "SECOND") == 0;
    check(answered && (first_game || second_game), "discovery port: the reply says the game port, not the discovery port");
    check(answered && from.port == reply.port, "discovery port: the reply comes from the game port");

    // A port another program holds without sharing it (here: the first
    // listener's game port): refused, and the listener goes on working.
#if !defined(_WIN32)
    // (Windows lets SO_REUSEADDR bind over a socket that didn't share.)
    NetHost third;
    if (net_host_create_listener(&third, 0, "THIRD"))
    {
        check(!net_host_listen_discovery(&third, net_host_port(&first)), "discovery port: a taken port is refused");
        check(net_host_discovery_port(&third) == 0, "discovery port: none then");
        NetAddress game;
        net_address_from_text("127.0.0.1", net_host_port(&third), &game);
        check(net_host_discover_at(&client, game), "discovery port: asked at the game port");
        bool still = wait_reply(&client, &third, nullptr, &reply, &from);
        check(still && reply.port == net_host_port(&third), "discovery port: the game port still answers");
        net_host_destroy(&third);
    }
#endif
    net_host_destroy(&client);
    net_host_destroy(&second);
    net_host_destroy(&first);
}

// --- a host that answers from another address --------------------------------

// Two sockets in front of a listener, as a host with two addresses: what
// comes to either goes to the listener from `answers`, which is also where
// the listener's datagrams go out to the client.
struct TwoAddresses
{
    ENetSocket  asked = ENET_SOCKET_NULL;
    ENetSocket  answers = ENET_SOCKET_NULL;
    ENetAddress listener = {};
    ENetAddress client = {};
    bool        client_known = false;
    uint32_t    from_client_at_answers = 0;   // the client's datagrams that came to `answers`
};

static ENetSocket open_socket()
{
    ENetSocket opened = enet_socket_create(ENET_SOCKET_TYPE_DATAGRAM);
    enet_socket_set_option(opened, ENET_SOCKOPT_IPV6_V6ONLY, 0);
    enet_socket_set_option(opened, ENET_SOCKOPT_NONBLOCK, 1);
    ENetAddress any = {};
    any.host = ENET_HOST_ANY;
    check(opened != ENET_SOCKET_NULL && enet_socket_bind(opened, &any) == 0, "two addresses: a socket opened");
    return opened;
}

static uint16_t socket_port(ENetSocket opened)
{
    ENetAddress bound = {};
    enet_socket_get_address(opened, &bound);
    return bound.port;
}

static bool same_address(const ENetAddress* a, const ENetAddress* b)
{
    return a->port == b->port && std::memcmp(&a->host, &b->host, sizeof(a->host)) == 0;
}

static void forward_from(TwoAddresses* two, ENetSocket from_socket)
{
    uint8_t data[2048];
    for (;;)
    {
        ENetBuffer buffer = {};
        buffer.data = data;
        buffer.dataLength = sizeof(data);
        ENetAddress from = {};
        int size = enet_socket_receive(from_socket, &from, &buffer, 1);
        if (size <= 0)
        {
            return;
        }
        buffer.dataLength = static_cast<size_t>(size);
        if (same_address(&from, &two->listener))
        {
            if (two->client_known)
            {
                enet_socket_send(two->answers, &two->client, &buffer, 1);
            }
            continue;
        }
        two->client = from;
        two->client_known = true;
        two->from_client_at_answers += from_socket == two->answers ? 1u : 0u;
        enet_socket_send(two->answers, &two->listener, &buffer, 1);
    }
}

// A VERIFY_CONNECT with a connect id that isn't the client's, from a stranger.
static void send_false_verify(ENetSocket stranger, const ENetAddress* client)
{
    uint8_t data[sizeof(ENetProtocolHeaderMinimal) + sizeof(ENetProtocolVerifyConnect)] = {};
    ENetProtocolVerifyConnect verify = {};
    verify.header.command = ENET_PROTOCOL_COMMAND_VERIFY_CONNECT;
    verify.connectID = 0x01020304u;
    std::memcpy(data + sizeof(ENetProtocolHeaderMinimal), &verify, sizeof(verify));   // (peer 0, no flags)
    ENetBuffer buffer = {};
    buffer.data = data;
    buffer.dataLength = sizeof(data);
    enet_socket_send(stranger, client, &buffer, 1);
}

static void test_host_with_two_addresses()
{
    NetHost listener;
    NetHost client;
    check(net_host_create_listener(&listener, 0, "TWO") && net_host_create_client(&client), "two addresses: hosts created");
    TwoAddresses two;
    two.asked = open_socket();
    two.answers = open_socket();
    ENetSocket stranger = open_socket();
    // (_new, as net_address.cpp: on Windows the other one doesn't read every address.)
    check(enet_address_set_host_ip_new(&two.listener, "127.0.0.1") == 0, "two addresses: the listener's");
    two.listener.port = net_host_port(&listener);

    NetAddress asked;
    net_address_from_text("127.0.0.1", socket_port(two.asked), &asked);
    uint32_t peer = NET_NO_PEER;
    check(net_host_connect(&client, asked, &peer), "two addresses: connecting");
    bool connected = false;
    bool heard = false;
    bool false_sent = false;
    for (int i = 0; i < 300 && !heard; i++)
    {
        NetEvent event;
        while (net_host_poll(&client, &event))
        {
            if (event.type == NetEventType::connected)
            {
                connected = true;
                check(net_host_send(&client, peer, NetChannel::control, reinterpret_cast<const uint8_t*>("hello"), 5),
                      "two addresses: a message sent");
            }
            check(event.type != NetEventType::disconnected, "two addresses: still connected");
        }
        forward_from(&two, two.asked);
        forward_from(&two, two.answers);
        if (two.client_known && !false_sent)
        {
            false_sent = true;   // before the listener's own answer
            send_false_verify(stranger, &two.client);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            net_host_poll(&client, &event);
            check(!connected && two.from_client_at_answers == 0, "two addresses: another connect id is no answer");
        }
        while (net_host_poll(&listener, &event))
        {
            heard = heard || (event.type == NetEventType::received && event.size == 5 && std::memcmp(event.data, "hello", 5) == 0);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(connected, "two addresses: connected though the host answers from another one");
    check(heard && two.from_client_at_answers > 0, "two addresses: the messages go to the address that answers");
    enet_socket_destroy(stranger);
    enet_socket_destroy(two.asked);
    enet_socket_destroy(two.answers);
    net_host_destroy(&client);
    net_host_destroy(&listener);
}

int main()
{
    test_discovery_rate();
    test_discovery_packets();
    test_room_packets();
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    test_loopback();
    test_goodbye();
    test_cancelled();
    test_broadcasts();
    test_discovery_port();
    test_room_answers();
    test_rate_logged();
    test_ipv6();
    test_host_with_two_addresses();
    test_session();
    test_older_peers();
    test_address_limits();
    net_shutdown();
    return test_result("net");
}
