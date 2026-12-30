// net_guest: the derivations (the beacon's vectors, computed with Python's
// hashlib.blake2b: deps/beacon tests/http_test.cpp has the same), every form
// of the link, the messages, the title, the card's body and what a guest may
// send (net_access_guest_may_send), and netplay rooms' messages, check and router.

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "net_access.h"
#include "net_guest.h"
#include "net_public_list.h"
#include "test_check.h"

static std::string hex(const uint8_t* data, size_t size)
{
    std::string text;
    char piece[3];
    for (size_t i = 0; i < size; i++)
    {
        std::snprintf(piece, sizeof(piece), "%02x", data[i]);
        text += piece;
    }
    return text;
}

static const char TOKEN[] = "abcdefghijklmnopqrstuvwxyz";
static const char ROOM[] = "7hqelxhbgx2e3";

static void test_derivations()
{
    NetGuestLink link;
    check(net_guest_link_from_token(TOKEN, &link), "a token");
    check(hex(link.card_key, 32) == "08df115380262124acd5de50e376071f05ef0e65857d278af6e0f52d01b4e1c2",
          "card key (vector)");
    check(std::strcmp(link.room, ROOM) == 0, "room (vector)");
    check(hex(link.meeting.bytes, 16) == "cef90bb0d95aa2ae4643af9cab828945", "meeting id (vector)");
    check(hex(link.signal_key, 32) == "4af31e6521153e7d52a7368b575154eb5117dfd3da83795f454871e2612ad695",
          "signal key (vector)");
    check(!net_guest_link_from_token("abcdefghijklmnopqrstuvwxy", &link), "25 characters: no");
    check(!net_guest_link_from_token("abcdefghijklmnopqrstuvwxy1", &link), "'1' isn't base32");
    check(!net_guest_link_from_token("Abcdefghijklmnopqrstuvwxyz", &link), "upper case: no");

    NetGuestLink a;
    NetGuestLink b;
    check(net_guest_link_make(&a) && net_guest_link_make(&b), "random links");
    check(std::strcmp(a.token, b.token) != 0 && std::strcmp(a.room, b.room) != 0, "two links differ");
    NetGuestLink again;
    check(net_guest_link_from_token(a.token, &again) && std::strcmp(again.room, a.room) == 0, "a link's token gives its room");
}

// A public room's link and its host check (the beacon's PROTOCOL.md, "Public
// rooms"; vectors as above, the same as deps/beacon tests/http_test.cpp's).
static void test_public_link()
{
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    uint8_t host_key[NET_KEY_SIZE];
    for (size_t i = 0; i < sizeof(owner); i++)
    {
        owner[i] = static_cast<uint8_t>(i);
        host_key[i] = static_cast<uint8_t>(i + 32);
    }
    NetGuestLink link;
    net_guest_public_link_from_owner(owner, &link);
    check(std::strcmp(link.token, "ahi72vccru7tqnl2245as7u6h2") == 0, "a public link's token (vector)");
    check(std::strcmp(link.room, "sofljfzk2jd3q") == 0, "its room (vector)");
    check(hex(link.meeting.bytes, 16) == "9b307e22c7c454c6cb0979d377152aeb", "its meeting id (vector)");
    NetGuestLink same;
    check(net_guest_link_from_token(link.token, &same) && std::memcmp(&same, &link, sizeof(link)) == 0,
          "from the token on it's a guest link like any other");

    uint8_t host[NET_GUEST_HOST_CHECK_SIZE];
    net_guest_host_check(&link.meeting, host_key, host);
    check(hex(host, sizeof(host)) == "05cf4c42cb5123113054b15f4e3efa80613be4d72d15fbb78a227950ddc73470",
          "host check (vector)");
    uint8_t other[NET_GUEST_HOST_CHECK_SIZE];
    BeaconId meeting = link.meeting;
    meeting.bytes[15] ^= 1;
    net_guest_host_check(&meeting, host_key, other);
    check(std::memcmp(host, other, sizeof(host)) != 0, "another room's host check isn't this one's");
    host_key[0] ^= 1;
    net_guest_host_check(&link.meeting, host_key, other);
    check(std::memcmp(host, other, sizeof(host)) != 0, "another device's neither");

    uint8_t owner_a[NET_GUEST_OWNER_KEY_SIZE];
    uint8_t owner_b[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink a;
    NetGuestLink b;
    check(net_guest_public_link_make(owner_a, &a) && net_guest_public_link_make(owner_b, &b), "new public links");
    check(std::memcmp(owner_a, owner_b, sizeof(owner_a)) != 0 && std::strcmp(a.token, b.token) != 0, "they differ");
    net_guest_public_link_from_owner(owner_a, &same);
    check(std::strcmp(same.token, a.token) == 0, "the owner key gives its link again");
}

// A listed room as a beacon would say it: its link from `owner_byte`.
static BeaconRoomRecord public_record(uint8_t owner_byte, const char* name)
{
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    std::memset(owner, owner_byte, sizeof(owner));
    NetGuestLink link;
    net_guest_public_link_from_owner(owner, &link);
    BeaconRoomRecord record;
    std::memcpy(record.room, link.room, sizeof(record.room));
    std::memcpy(record.token, link.token, sizeof(record.token));
    record.meeting = link.meeting;
    std::snprintf(record.name, sizeof(record.name), "%s", name);
    record.info.player_seats = 2;
    std::snprintf(record.info.title, sizeof(record.info.title), "%s", "Lotus Racer");
    std::snprintf(record.info.core_name, sizeof(record.info.core_name), "%s", "lotus");
    return record;
}

// The answer to GET /netplay/rooms with these records, each `record_size` bytes.
static std::vector<uint8_t> public_answer(const BeaconRoomRecord* records, uint32_t count, uint32_t record_size)
{
    std::vector<uint8_t> bytes(BEACON_ROOM_LIST_HEAD_SIZE + static_cast<size_t>(count) * record_size, 0xee);
    beacon_room_list_encode_head(count, bytes.data());
    bytes[6] = static_cast<uint8_t>(record_size);
    bytes[7] = static_cast<uint8_t>(record_size >> 8);
    for (uint32_t i = 0; i < count; i++)
    {
        check(beacon_room_list_encode_record(&records[i], &bytes[BEACON_ROOM_LIST_HEAD_SIZE + static_cast<size_t>(i) * record_size]),
              "list: a record");
    }
    return bytes;
}

static void test_public_list()
{
    check(net_public_list_url("beacon.get-piccolo.app") == "https://beacon.get-piccolo.app/netplay/rooms" &&
              net_public_list_url("beacon.example.org:55430") == "https://beacon.example.org/netplay/rooms" &&
              net_public_list_url("ws://127.0.0.1:8080/signal") == "http://127.0.0.1:8080/netplay/rooms",
          "list: where a beacon has it");

    NetPublicList* list = new NetPublicList();
    BeaconRoomRecord records[4] = {public_record(1, "Merry Moth"), public_record(2, "Lively Lynx"),
                                   public_record(3, "Amber Ant"), public_record(4, "Zesty Zebra")};
    std::vector<uint8_t> answer = public_answer(records, 4, BEACON_ROOM_RECORD_SIZE);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == 4 && list->loaded && !list->failed,
          "list: four rooms");
    check(std::strcmp(list->rooms[0].name, "Amber Ant") == 0 && std::strcmp(list->rooms[1].name, "Lively Lynx") == 0 &&
              std::strcmp(list->rooms[2].name, "Merry Moth") == 0 && std::strcmp(list->rooms[3].name, "Zesty Zebra") == 0,
          "list: by name");
    // Another order, one gone, and a later beacon's longer records: the same places.
    BeaconRoomRecord fewer[3] = {records[3], records[0], records[2]};
    answer = public_answer(fewer, 3, BEACON_ROOM_RECORD_SIZE + 8);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == 3 &&
              std::strcmp(list->rooms[0].name, "Amber Ant") == 0 && std::strcmp(list->rooms[1].name, "Merry Moth") == 0 &&
              std::strcmp(list->rooms[2].name, "Zesty Zebra") == 0,
          "list: the order doesn't depend on the answer's");
    check(net_public_list_find(list, &records[0].meeting) == &list->rooms[1] &&
              net_public_list_find(list, &records[1].meeting) == nullptr,
          "list: a room found again by its meeting id, one that closed isn't");

    // Broken answers: the rooms stay.
    uint32_t revision = list->revision;
    check(!net_public_list_refresh(list, nullptr, 0) && list->failed && list->count == 3, "list: a request that failed");
    bool all_refused = true;
    for (size_t size = 0; size < answer.size(); size++)
    {
        all_refused = all_refused && !net_public_list_refresh(list, answer.data(), size);
    }
    check(all_refused, "list: an answer cut anywhere");
    answer[9] ^= 0xff;
    check(!net_public_list_refresh(list, answer.data(), answer.size()), "list: a count that isn't true");
    const char page[] = "<html>502 Bad Gateway</html>";
    check(!net_public_list_refresh(list, reinterpret_cast<const uint8_t*>(page), sizeof(page)), "list: a page instead");
    check(list->count == 3 && list->revision == revision && std::strcmp(list->rooms[0].name, "Amber Ant") == 0,
          "list: the rooms survive all of it");

    // Bad records are skipped, the others stay: a token of another room, a
    // name with an address, a room twice.
    BeaconRoomRecord mixed[4] = {records[0], records[1], records[2], records[2]};
    std::memcpy(mixed[0].token, records[3].token, sizeof(mixed[0].token));
    std::snprintf(mixed[1].name, sizeof(mixed[1].name), "%s", "www.example.com");
    answer = public_answer(mixed, 4, BEACON_ROOM_RECORD_SIZE);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == 1 && !list->failed &&
              std::strcmp(list->rooms[0].name, "Amber Ant") == 0,
          "list: bad records skipped");

    // More rooms than it holds, and none.
    std::vector<BeaconRoomRecord> many;
    for (uint32_t i = 0; i < NET_PUBLIC_LIST_MAX + 6; i++)
    {
        many.push_back(public_record(static_cast<uint8_t>(i + 10), "Busy Bee"));
    }
    answer = public_answer(many.data(), static_cast<uint32_t>(many.size()), BEACON_ROOM_RECORD_SIZE);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == NET_PUBLIC_LIST_MAX,
          "list: no more than it holds");
    answer = public_answer(nullptr, 0, BEACON_ROOM_RECORD_SIZE);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == 0 && list->loaded,
          "list: a list with no rooms empties it");

    // This device's own room isn't listed.
    uint8_t own_key[NET_KEY_SIZE] = {7, 7, 7};
    net_public_list_set_own_key(list, own_key);
    net_guest_host_check(&records[0].meeting, own_key, records[0].info.host_check);
    answer = public_answer(records, 2, BEACON_ROOM_RECORD_SIZE);
    check(net_public_list_refresh(list, answer.data(), answer.size()) && list->count == 1 &&
              std::strcmp(list->rooms[0].name, "Lively Lynx") == 0,
          "list: this device's own room isn't in it");
    delete list;
}

static void test_links()
{
    NetGuestLink link;
    net_guest_link_from_token(TOKEN, &link);
    char url[NET_GUEST_MAX_LINK];
    check(net_guest_link_url(&link, "beacon.get-piccolo.app", url, sizeof(url)) > 0 &&
              std::string(url) == "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz",
          "the link");
    check(net_guest_link_url(&link, "beacon.get-piccolo.app", url, 20) == 0 && url[0] == '\0', "a link that doesn't fit");
    // A LINK room's link names its mode and core for the join page.
    check(net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::link, "lotusgba", url, sizeof(url)) > 0 &&
              std::string(url) ==
                  "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz&m=link&c=lotusgba",
          "a LINK room's link");
    check(net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::link, "LotusGBA", url, sizeof(url)) == 0 &&
              net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::link, "", url, sizeof(url)) == 0 &&
              net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::link, "a&b", url, sizeof(url)) == 0,
          "a LINK room's link needs a plain core name");
    check(net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::rollback, "snes9x", url,
                                     sizeof(url)) > 0 &&
              std::string(url) ==
                  "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz&m=rollback&c=snes9x",
          "a ROLLBACK room's link");
    check(net_guest_link_url_netplay(&link, "beacon.get-piccolo.app", NetGuestNetplayMode::link_cable, "mgba-link", url,
                                     sizeof(url)) > 0 &&
              std::string(url) ==
                  "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz&m=cable&c=mgba-link",
          "a LINK CABLE room's link");

    struct Case
    {
        const char* text;
        const char* beacon;
    };
    const Case good[] = {
        {"https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz", "beacon.get-piccolo.app"},
        {"https://beacon.get-piccolo.app/join/7hqelxhbgx2e3/#abcdefghijklmnopqrstuvwxyz", "beacon.get-piccolo.app"},
        {"https://my.beacon:8443/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz", "my.beacon:8443"},
        {"https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz&m=link&c=lotusgba", "beacon.get-piccolo.app"},
        {"piccoletto://join/7hqelxhbgx2e3?t=abcdefghijklmnopqrstuvwxyz", ""},
        {"piccoletto://join/7hqelxhbgx2e3?t=abcdefghijklmnopqrstuvwxyz&b=my.beacon", "my.beacon"},
        {"piccolo://join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz", ""},
        {"piccolo://join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz&b=my.beacon:8443", "my.beacon:8443"},
        {"join=7hqelxhbgx2e3.abcdefghijklmnopqrstuvwxyz", ""},
        {"#join=7hqelxhbgx2e3.abcdefghijklmnopqrstuvwxyz&b=my.beacon", "my.beacon"},
        {"https://get-piccolo.app/play/piccoletto/#join=7hqelxhbgx2e3.abcdefghijklmnopqrstuvwxyz", ""},
        // Typed from piccolo's capitals: read in lowercase, the beacon too.
        {"HTTPS://BEACON.GET-PICCOLO.APP/JOIN/7HQELXHBGX2E3#ABCDEFGHIJKLMNOPQRSTUVWXYZ", "beacon.get-piccolo.app"},
        {"https://beacon.get-piccolo.app/JOIN/7HQELXHBGX2E3#ABCDEFGHIJKLMNOPQRSTUVWXYZ", "beacon.get-piccolo.app"},
        {"PICCOLETTO://JOIN/7HQELXHBGX2E3?T=ABCDEFGHIJKLMNOPQRSTUVWXYZ", ""},
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++)
    {
        NetGuestLink parsed;
        char beacon[NET_GUEST_MAX_BEACON];
        bool ok = net_guest_link_parse(good[i].text, &parsed, beacon, sizeof(beacon));
        if (!ok || std::strcmp(parsed.token, TOKEN) != 0 || std::strcmp(beacon, good[i].beacon) != 0)
        {
            std::printf("     case %s\n", good[i].text);
            check(false, "a good link parses, with its beacon");
        }
        check(net_guest_link_looks_like(good[i].text), "it looks like a guest link");
    }
    const char* bad[] = {
        "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3",                            // no token
        "https://beacon.get-piccolo.app/join/7hqelxhbgx2e4#abcdefghijklmnopqrstuvwxyz", // the room doesn't match
        "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxy",  // short token
        "https://beacon.get-piccolo.app/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyzz",
        "https://beac<on/join/7hqelxhbgx2e3#abcdefghijklmnopqrstuvwxyz",
        "piccoletto://join/7hqelxhbgx2e3?t=abcdefghijklmnopqrstuvwxyz&b=bad/host",
        "piccoletto://pair?k=abc",
        "xjoin=7hqelxhbgx2e3.abcdefghijklmnopqrstuvwxyz",
        "",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    {
        NetGuestLink parsed;
        char beacon[NET_GUEST_MAX_BEACON];
        if (net_guest_link_parse(bad[i], &parsed, beacon, sizeof(beacon)) || parsed.token[0] != '\0')
        {
            std::printf("     case %s\n", bad[i]);
            check(false, "a bad link doesn't parse");
        }
    }
}

static void test_messages()
{
    NetGuestLink link;
    net_guest_link_from_token(TOKEN, &link);
    uint8_t hash[NET_HASH_SIZE];
    for (size_t i = 0; i < sizeof(hash); i++)
    {
        hash[i] = static_cast<uint8_t>(i);
    }
    uint8_t client_mac[NET_GUEST_MAC_SIZE];
    uint8_t host_mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(&link, false, hash, client_mac);
    net_guest_mac(&link, true, hash, host_mac);
    check(std::memcmp(client_mac, host_mac, NET_GUEST_MAC_SIZE) != 0, "each side's proof differs");
    hash[0] ^= 1;
    uint8_t other[NET_GUEST_MAC_SIZE];
    net_guest_mac(&link, false, hash, other);
    check(std::memcmp(client_mac, other, NET_GUEST_MAC_SIZE) != 0, "another connection, another proof");

    uint8_t out[NET_GUEST_MAX_MESSAGE];
    uint8_t mac[NET_GUEST_MAC_SIZE];
    char name[NET_GUEST_MAX_NAME + 1];
    size_t size = net_guest_write_hello(out, sizeof(out), client_mac, "PIXEL 8");
    check(size == 1 + 32 + 1 + 7 && out[0] == 10 && net_guest_read_hello(out, size, mac, name) &&
              std::memcmp(mac, client_mac, 32) == 0 && std::strcmp(name, "PIXEL 8") == 0,
          "hello");
    check(!net_guest_read_hello(out, size - 1, mac, name), "a hello cut short");
    size = net_guest_write_hello(out, sizeof(out), client_mac, "a\nb\x1b" "c");
    check(net_guest_read_hello(out, size, mac, name) && std::strcmp(name, "abc") == 0, "control characters dropped");
    size = net_guest_write_hello(out, sizeof(out), client_mac, "ÁÁÁÁÁÁÁÁÁÁÁÁÁÁÁÁÁ");   // 34 bytes
    check(net_guest_read_hello(out, size, mac, name) && std::strlen(name) == 32, "a long name cut at a UTF-8 boundary");

    NetGuestLevel level = NetGuestLevel::watch;
    size = net_guest_write_welcome(out, sizeof(out), host_mac, NetGuestLevel::play);
    check(size == 34 && net_guest_read_welcome(out, size, mac, &level) && level == NetGuestLevel::play &&
              std::memcmp(mac, host_mac, 32) == 0,
          "welcome");
    out[33] = 2;
    check(!net_guest_read_welcome(out, size, mac, &level), "an unknown level");
    size = net_guest_write_full(out, sizeof(out), host_mac);
    check(size == 33 && net_guest_read_full(out, size, mac) && !net_guest_read_welcome(out, size, mac, &level), "full");
    NetGuestBye bye = NetGuestBye::none;
    size = net_guest_write_bye(out, sizeof(out), NetGuestBye::kicked);
    check(size == 2 && net_guest_read_bye(out, size, &bye) && bye == NetGuestBye::kicked, "bye");
    out[1] = 0;
    check(!net_guest_read_bye(out, size, &bye), "bye without a reason");
    uint8_t port = 0;
    size = net_guest_write_port(out, sizeof(out), 2);
    check(size == 2 && out[0] == 78 && net_guest_read_port(out, size, &port) && port == 2, "port");
}

static void test_titles()
{
    struct Case
    {
        const char* name;
        const char* title;
    };
    const Case cases[] = {
        {"Teenage Mutant Ninja Turtles IV - Turtles in Time (USA)", "Teenage Mutant Ninja Turtles IV - Turtles in Time"},
        {"Tetris [!] (World)", "Tetris"},
        {"Legend of Zelda, The - Link's Awakening DX (USA, Europe) (Rev 2) (SGB Enhanced) (GB Compatible)",
         "Legend of Zelda, The - Link's Awakening DX"},
        {"Super_Mario_World", "Super Mario World"},
        {"(USA)", "USA"},
        {"[BIOS] (World)", "BIOS World"},
        {"[BIOS] Sega CD (USA) (v2.00)", "Sega CD"},
        {"", ""},
        {"  ()  [] ", ""},
        {"  Kirby   (Japan)  [b1]  ", "Kirby"},
        {"ゼルダの伝説 (Japan)", "ゼルダの伝説"},
        {"Pokemon - Edicion Roja (Spain) (SGB Enhanced)", "Pokemon - Edicion Roja"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        char title[NET_GUEST_MAX_TITLE + 1];
        net_guest_title_clean(cases[i].name, title);
        if (std::strcmp(title, cases[i].title) != 0)
        {
            std::printf("     \"%s\" -> \"%s\"\n", cases[i].name, title);
            check(false, "a title cleaned");
        }
    }
    std::string long_name;
    for (int i = 0; i < 30; i++)
    {
        long_name += "ä";
    }
    char title[NET_GUEST_MAX_TITLE + 1];
    net_guest_title_clean(long_name.c_str(), title);
    check(std::strlen(title) == 60, "a long title cut at a UTF-8 boundary");
    net_guest_title_clean((long_name + "ab").c_str(), title);
    check(std::strlen(title) == 62, "and up to 64 bytes");
    net_guest_title_clean((long_name + "abcä").c_str(), title);
    check(std::strlen(title) == 63, "never through a character");
}

static void test_card()
{
    NetGuestLink link;
    net_guest_link_from_token(TOKEN, &link);
    std::vector<uint8_t> png(100, 7);
    std::vector<uint8_t> body;
    check(net_guest_card_body(&link, "Zelda", png.data(), png.size(), &body), "a card body");
    check(body.size() == 32 + 1 + 5 + 100 && std::memcmp(body.data(), link.card_key, 32) == 0 && body[32] == 5 &&
              std::memcmp(body.data() + 33, "Zelda", 5) == 0 && body[38] == 7,
          "card key, title, PNG");
    check(!net_guest_card_body(&link, "", png.data(), png.size(), &body), "no title");
    check(net_guest_card_body(&link, "Zelda", nullptr, 0, &body) && body.size() == 32 + 1 + 5,
          "a card with only its title");
    std::vector<uint8_t> big(NET_GUEST_CARD_MAX_PNG + 1, 0);
    check(!net_guest_card_body(&link, "Zelda", big.data(), big.size(), &body), "a PNG too big");

    // The seats upload: card key, then players in / seats, spectators in / seats.
    NetGuestSeats seats;
    seats.players = 1;
    seats.player_seats = 2;
    seats.spectators = 0;
    seats.spectator_seats = 3;
    check(net_guest_seats_body(&link, &seats, &body) && body.size() == NET_GUEST_SEATS_BODY &&
              std::memcmp(body.data(), link.card_key, NET_GUEST_KEY_SIZE) == 0 && body[32] == 1 && body[33] == 2 &&
              body[34] == 0 && body[35] == 3,
          "a seats body");
    seats.players = 3;
    check(!net_guest_seats_body(&link, &seats, &body), "more players than seats");
    seats = NetGuestSeats{};
    check(!net_guest_seats_body(&link, &seats, &body), "no seat at all");
    seats.spectator_seats = NET_GUEST_SEATS_LIMIT + 1;
    check(!net_guest_seats_body(&link, &seats, &body), "too many seats");
}

// What a guest may send: the stream's start / stop / keyframe request, its player's name, its pad
// only at PLAY, and never a console start (81, the owner's: Andrés,
// 2026-12-16), whatever its level.
static void test_may_send()
{
    const uint8_t start[1] = {70};
    const uint8_t stop[1] = {71};
    const uint8_t keyframe[1] = {72};
    const uint8_t user_name[3] = {83, 0, 0};
    const uint8_t console_start[5] = {81, 2, 0, 0, 0};
    const uint8_t other[1] = {75};   // NET_STREAM_TUNING_RESULT
    const uint8_t pad[4] = {1, 0, 0, 0};
    const NetGuestLevel levels[2] = {NetGuestLevel::watch, NetGuestLevel::play};
    for (uint32_t i = 0; i < 2; i++)
    {
        NetGuestLevel level = levels[i];
        check(net_access_guest_may_send(level, false, false, NetChannel::control, start, sizeof(start)) &&
                  net_access_guest_may_send(level, false, false, NetChannel::control, stop, sizeof(stop)) &&
                  net_access_guest_may_send(level, false, false, NetChannel::control, keyframe, sizeof(keyframe)) &&
                  net_access_guest_may_send(level, false, false, NetChannel::control, user_name, sizeof(user_name)),
              "a guest starts, stops, asks for keyframes and says its player's name");
        check(!net_access_guest_may_send(level, true, true, NetChannel::control, start, sizeof(start)) &&
                  !net_access_guest_may_send(level, true, false, NetChannel::control, stop, sizeof(stop)) &&
                  !net_access_guest_may_send(level, true, true, NetChannel::control, keyframe, sizeof(keyframe)) &&
                  net_access_guest_may_send(level, true, true, NetChannel::control, user_name, sizeof(user_name)),
              "in a netplay room nobody turns the host's stream on, checked or not");
        check(!net_access_guest_may_send(level, false, false, NetChannel::control, console_start, sizeof(console_start)),
              "a guest never starts a console (81)");
        check(!net_access_guest_may_send(level, false, false, NetChannel::control, other, sizeof(other)),
              "nor sends anything else on control");
        check(!net_access_guest_may_send(level, false, false, NetChannel::control, nullptr, 0), "nor an empty message");
    }
    check(net_access_guest_may_send(NetGuestLevel::play, false, false, NetChannel::input, pad, sizeof(pad)), "PLAY: its pad");
    check(!net_access_guest_may_send(NetGuestLevel::watch, false, false, NetChannel::input, pad, sizeof(pad)),
          "WATCH: no pad");
    check(!net_access_guest_may_send(NetGuestLevel::play, false, false, NetChannel::input, console_start,
                                     sizeof(console_start)),
          "no application message on input");
    const uint8_t frame[6] = {1, 0, 0xff, 0xff, 'h', 'i'};
    check(net_access_guest_may_send(NetGuestLevel::watch, true, true, NetChannel::link, frame, sizeof(frame)),
          "netplay, checked: link frames");
    check(!net_access_guest_may_send(NetGuestLevel::play, true, false, NetChannel::link, frame, sizeof(frame)),
          "not seated or not checked: no link");
    const uint8_t fast[7] = {NET_GUEST_NETPLAY_FAST_TYPE, 1, 0, 0xff, 0xff, 'h', 'i'};
    check(net_access_guest_may_send(NetGuestLevel::watch, true, true, NetChannel::input, fast, sizeof(fast)) &&
              !net_access_guest_may_send(NetGuestLevel::watch, true, false, NetChannel::input, fast, sizeof(fast)),
          "an unreliable frame: like link's");
    check(!net_access_guest_may_send(NetGuestLevel::watch, true, true, NetChannel::input, pad, sizeof(pad)),
          "netplay: still no pad");
}

static void test_netplay_messages()
{
    uint8_t out[NET_GUEST_NETPLAY_MAX_MESSAGE + 8];
    NetAppKind kind = NetAppKind::piccolino;
    NetGuestGame said;
    net_guest_game_set(&said, 0x01020304u, 5, "stale");
    size_t size = net_guest_write_netplay_app(out, sizeof(out), NetAppKind::piccoletto, nullptr);
    check(size == 3 && out[0] == 14 && out[1] == 1 && net_guest_read_netplay_app(out, size, &kind, &said) &&
              kind == NetAppKind::piccoletto && said.crc == 0 && said.size == 0 && said.name[0] == '\0',
          "netplay app: the published piccoletto's 3 bytes, no game");
    check(!net_guest_read_netplay_app(out, 2, &kind, &said) && !net_guest_read_netplay_app(out, 4, &kind, &said),
          "netplay app: exactly its size");
    out[2] = NET_APP_KIND_COUNT;
    check(!net_guest_read_netplay_app(out, 3, &kind, &said), "netplay app: no app we don't know");
    check(net_guest_netplay_kind(out, 3) == 1 && net_guest_netplay_kind(out, 1) == 0, "netplay: its kind byte");

    NetGuestCore core;
    check(net_guest_core_set(&core, "mGBA", "0.10.3", "00ff7a"), "a core");
    check(!net_guest_core_set(&core, "mGBA", "0.10.3", "00fg") && core.library_name[0] == '\0',
          "a build of anything but hex digits: no (and nothing kept)");
    check(!net_guest_core_set(&core, "mGBA\t", "0.10.3", ""), "no control characters");
    check(!net_guest_core_set(&core, "m\xc3\xa9", "0.10.3", ""), "printable ASCII only");
    std::string long_name(NET_GUEST_MAX_CORE_NAME + 1, 'a');
    check(!net_guest_core_set(&core, long_name.c_str(), "1", "") &&
              net_guest_core_set(&core, long_name.substr(1).c_str(), "1", ""),
          "a name up to its limit");
    std::string long_build(NET_GUEST_MAX_CORE_BUILD + 1, 'f');
    check(!net_guest_core_set(&core, "x", "1", long_build.c_str()), "a build up to its limit");

    NetGuestNetplayRoom room;
    net_guest_core_set(&room.core, "mGBA", "0.10.3", "00ff7a");
    room.seats = 3;
    size = net_guest_write_netplay_room(out, sizeof(out), &room, 2);
    NetGuestNetplayRoom read;
    uint8_t seat = 0;
    check(size == 5 + 3 + 4 + 6 + 6 + 13 && net_guest_read_netplay_room(out, size, &read, &seat) && seat == 2 &&
              read.seats == 3 && read.mode == NetGuestNetplayMode::link &&
              std::strcmp(read.core.library_name, "mGBA") == 0 && std::strcmp(read.core.version, "0.10.3") == 0 &&
              std::strcmp(read.core.build, "00ff7a") == 0,
          "netplay room: round trip");
    check(!net_guest_read_netplay_room(out, size - 1, &read, &seat) && !net_guest_read_netplay_room(out, size + 1, &read, &seat),
          "netplay room: exactly its size");
    check(net_guest_write_netplay_room(out, size - 1, &room, 2) == 0, "netplay room: a writer that doesn't fit");
    uint8_t bad[sizeof(out)];
    std::memcpy(bad, out, size);
    bad[3] = 0;
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: seat 0 is the host's");
    bad[3] = 4;
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: no seat past the seats");
    std::memcpy(bad, out, size);
    bad[4] = NET_GUEST_NETPLAY_MAX_SEATS + 1;
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: at most NET_GUEST_NETPLAY_MAX_SEATS");
    std::memcpy(bad, out, size);
    bad[2] = 4;
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: a mode we don't know");
    for (uint8_t mode = 1; mode <= 2; mode++)
    {
        bad[2] = mode;
        check(net_guest_read_netplay_room(bad, size, &read, &seat) && !net_guest_read_netplay_room(bad, size - 13, &read, &seat),
              "netplay room: always with its game, in every mode");
    }
    std::memcpy(bad, out, size);
    bad[5] = 200;   // the name's length runs past the end
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: a length past the end");
    std::memcpy(bad, out, size);
    bad[size - 14] = 'z';   // the build's last digit
    check(!net_guest_read_netplay_room(bad, size, &read, &seat), "netplay room: a build that isn't hex");

    // LINK: the host's game, as in ROLLBACK.
    NetGuestNetplayRoom linked = room;
    net_guest_game_set(&linked.game, 7, 8, "Lotus Racer");
    size = net_guest_write_netplay_room(out, sizeof(out), &linked, 1);
    check(net_guest_read_netplay_room(out, size, &read, &seat) && read.mode == NetGuestNetplayMode::link &&
              read.game.crc == 7 && read.game.size == 8 && std::strcmp(read.game.name, "Lotus Racer") == 0,
          "link room: its game");

    // ROLLBACK.
    NetGuestNetplayRoom rollback = room;
    rollback.mode = NetGuestNetplayMode::rollback;
    net_guest_game_set(&rollback.game, 0x89abcdef, 0x100000002ull, "Tobu\tTobu Girl");
    check(std::strcmp(rollback.game.name, "TobuTobu Girl") == 0, "a game's name has no control characters");
    size = net_guest_write_netplay_room(out, sizeof(out), &rollback, 1);
    check(size == 24 + 4 + 8 + 1 + 13 && net_guest_read_netplay_room(out, size, &read, &seat) &&
              read.mode == NetGuestNetplayMode::rollback && read.game.crc == 0x89abcdef &&
              read.game.size == 0x100000002ull && std::strcmp(read.game.name, "TobuTobu Girl") == 0 &&
              net_guest_game_same(&read.game, &rollback.game),
          "rollback room: round trip");
    check(!net_guest_read_netplay_room(out, size + 1, &read, &seat), "rollback room: nothing after it");
    for (size_t cut = 0; cut < size; cut++)
    {
        check(!net_guest_read_netplay_room(out, cut, &read, &seat), "rollback room: never a cut one");
    }
    rollback.mode = NetGuestNetplayMode::link_cable;
    size = net_guest_write_netplay_room(out, sizeof(out), &rollback, 1);
    check(net_guest_read_netplay_room(out, size, &read, &seat) && read.mode == NetGuestNetplayMode::link_cable,
          "link cable room: round trip");
    out[2] = 4;
    check(!net_guest_read_netplay_room(out, size, &read, &seat), "a mode newer than us");
    out[2] = 0;
    check(!net_guest_read_netplay_room(out, size, &read, &seat), "no mode");
    NetGuestGame other = rollback.game;
    other.size++;
    check(!net_guest_game_same(&other, &rollback.game), "another size is another game");
    std::string long_game(NET_GUEST_MAX_TITLE + 20, 'g');
    net_guest_game_set(&rollback.game, 1, 2, long_game.c_str());
    std::string long_version(NET_GUEST_MAX_CORE_VERSION, 'v');
    check(net_guest_core_set(&rollback.core, long_name.substr(1).c_str(), long_version.c_str(),
                             long_build.substr(1).c_str()),
          "the longest core");
    size = net_guest_write_netplay_room(out, NET_GUEST_NETPLAY_MAX_MESSAGE, &rollback, 1);
    check(size == NET_GUEST_NETPLAY_MAX_MESSAGE && net_guest_read_netplay_room(out, size, &read, &seat) &&
              std::strlen(read.game.name) == NET_GUEST_MAX_TITLE,
          "the longest room fits NET_GUEST_NETPLAY_MAX_MESSAGE");

    NetGuestCore got;
    net_guest_core_set(&core, "Snes9x", "1.62.3 abc", "");
    size = net_guest_write_netplay_core(out, sizeof(out), &core);
    check(size == 2 + 3 + 6 + 10 && net_guest_read_netplay_core(out, size, &got) &&
              std::strcmp(got.library_name, "Snes9x") == 0 && std::strcmp(got.version, "1.62.3 abc") == 0 &&
              got.build[0] == '\0',
          "netplay core: round trip, an empty build");
    check(!net_guest_read_netplay_core(out, size - 1, &got) && !net_guest_read_netplay_core(out, size + 1, &got),
          "netplay core: exactly its size");
    std::memcpy(bad, out, size);
    bad[4] = 0x07;   // a control character in the name
    check(!net_guest_read_netplay_core(bad, size, &got), "netplay core: no control characters");

    size = net_guest_write_netplay_stopped(out, sizeof(out));
    check(size == 2 && net_guest_read_netplay_stopped(out, size) && !net_guest_read_netplay_stopped(out, 3),
          "netplay stopped: round trip, exactly its size");
    bool unverified = false;
    size = net_guest_write_netplay_core_ok(out, sizeof(out), true);
    check(size == 3 && net_guest_read_netplay_core_ok(out, size, &unverified) && unverified, "netplay core_ok: round trip");
    out[2] = 2;
    check(!net_guest_read_netplay_core_ok(out, size, &unverified) && !net_guest_read_netplay_core_ok(out, 2, &unverified),
          "netplay core_ok: a flag is 0 or 1, exactly its size");

    NetGuestBye bye = NetGuestBye::none;
    size = net_guest_write_bye(out, sizeof(out), NetGuestBye::netplay_build);
    check(net_guest_read_bye(out, size, &bye) && bye == NetGuestBye::netplay_build, "bye: netplay_build");
    size = net_guest_write_bye(out, sizeof(out), NetGuestBye::ask_refused);
    check(net_guest_read_bye(out, size, &bye) && bye == NetGuestBye::ask_refused, "bye: ask_refused");
    out[1] = static_cast<uint8_t>(NetGuestBye::ask_refused) + 1;
    check(!net_guest_read_bye(out, size, &bye), "bye: none past ask_refused");

    // Frames.
    const uint8_t packet[3] = {9, 8, 7};
    uint16_t from = 0;
    uint16_t to = 0;
    const uint8_t* got_packet = nullptr;
    size_t got_size = 0;
    size = net_guest_write_netplay_frame(out, sizeof(out), 2, NET_GUEST_NETPLAY_BROADCAST, packet, sizeof(packet));
    check(size == 7 && out[0] == 2 && out[1] == 0 && out[2] == 0xff && out[3] == 0xff &&
              net_guest_read_netplay_frame(out, size, &from, &to, &got_packet, &got_size) && from == 2 &&
              to == NET_GUEST_NETPLAY_BROADCAST && got_size == 3 && got_packet == out + 4,
          "frame: round trip, little-endian");
    check(net_guest_read_netplay_frame(out, 4, &from, &to, &got_packet, &got_size) && got_size == 0,
          "frame: an empty packet");
    check(!net_guest_read_netplay_frame(out, 3, &from, &to, &got_packet, &got_size), "frame: less than a header");
    std::vector<uint8_t> big(NET_GUEST_NETPLAY_FRAME_HEADER + NET_GUEST_NETPLAY_MAX_PACKET + 1, 0);
    check(!net_guest_read_netplay_frame(big.data(), big.size(), &from, &to, &got_packet, &got_size) &&
              net_guest_read_netplay_frame(big.data(), big.size() - 1, &from, &to, &got_packet, &got_size),
          "frame: a packet up to NET_GUEST_NETPLAY_MAX_PACKET");
    check(net_guest_write_netplay_frame(big.data(), big.size(), 0, 0, big.data(), NET_GUEST_NETPLAY_MAX_PACKET + 1) == 0,
          "frame: a writer won't make a bigger one");

    // Unreliable ones.
    size = net_guest_write_netplay_fast(out, sizeof(out), 2, 0, packet, sizeof(packet));
    check(size == 8 && out[0] == NET_GUEST_NETPLAY_FAST_TYPE &&
              net_guest_read_netplay_fast(out, size, &from, &to, &got_packet, &got_size) && from == 2 && to == 0 &&
              got_size == 3 && got_packet == out + 5,
          "fast frame: round trip");
    check(!net_guest_read_netplay_fast(out, 4, &from, &to, &got_packet, &got_size), "fast frame: less than a header");
    out[0] = 1;
    check(!net_guest_read_netplay_fast(out, size, &from, &to, &got_packet, &got_size), "fast frame: not a pad");
    big[0] = NET_GUEST_NETPLAY_FAST_TYPE;
    check(net_guest_read_netplay_fast(big.data(), NET_GUEST_NETPLAY_FAST_HEADER + NET_GUEST_NETPLAY_MAX_FAST, &from, &to,
                                      &got_packet, &got_size) &&
              !net_guest_read_netplay_fast(big.data(), NET_GUEST_NETPLAY_FAST_HEADER + NET_GUEST_NETPLAY_MAX_FAST + 1,
                                           &from, &to, &got_packet, &got_size) &&
              net_guest_write_netplay_fast(big.data(), big.size(), 0, 0, packet, NET_GUEST_NETPLAY_MAX_FAST + 1) == 0,
          "fast frame: a packet up to NET_GUEST_NETPLAY_MAX_FAST");
}

// app with the guest's game: a stranger's bytes, shown on the host.
static void test_netplay_app_game()
{
    uint8_t out[NET_GUEST_NETPLAY_MAX_APP + 8] = {};
    NetGuestGame game;
    net_guest_game_set(&game, 0x89abcdefu, 0x100000002ull, "Tobu");
    NetAppKind kind = NetAppKind::piccoletto;
    NetGuestGame read;
    size_t size = net_guest_write_netplay_app(out, sizeof(out), NetAppKind::piccolo, &game);
    check(size == 3 + 4 + 8 + 1 + 4 && net_guest_read_netplay_app(out, size, &kind, &read) &&
              kind == NetAppKind::piccolo && read.crc == 0x89abcdefu && read.size == 0x100000002ull &&
              std::strcmp(read.name, "Tobu") == 0,
          "app with a game: round trip");
    check(net_guest_write_netplay_app(out, size - 1, NetAppKind::piccolo, &game) == 0, "app: a writer that doesn't fit");
    for (size_t cut = 0; cut < size; cut++)
    {
        // 3 bytes is the form without a game.
        check(net_guest_read_netplay_app(out, cut, &kind, &read) == (cut == 3), "app: never a cut one");
    }
    check(!net_guest_read_netplay_app(out, size + 1, &kind, &read), "app: nothing after it");
    out[15] = 200;
    check(!net_guest_read_netplay_app(out, size, &kind, &read), "app: a name's length past the end");
    uint8_t too_long[3 + 13 + NET_GUEST_MAX_TITLE + 1] = {14, 1, 0};
    too_long[15] = NET_GUEST_MAX_TITLE + 1;
    check(!net_guest_read_netplay_app(too_long, sizeof(too_long), &kind, &read), "app: a name longer than its limit");
    size = net_guest_write_netplay_app(out, sizeof(out), NetAppKind::piccolo, &game);
    out[16] = '\n';
    out[17] = 0;
    out[19] = 0xC3;   // the first half of a character
    check(net_guest_read_netplay_app(out, size, &kind, &read) && std::strcmp(read.name, "b") == 0,
          "app: control characters and a cut character dropped");
    std::string long_name(NET_GUEST_MAX_TITLE - 1, 'g');
    long_name += "\xC3\xA9";
    net_guest_game_set(&game, 1, 2, long_name.c_str());
    check(std::strlen(game.name) == NET_GUEST_MAX_TITLE - 1, "a game's name is cut between characters");
    long_name.assign(NET_GUEST_MAX_TITLE, 'g');
    net_guest_game_set(&game, 1, 2, long_name.c_str());
    size = net_guest_write_netplay_app(out, NET_GUEST_NETPLAY_MAX_APP, NetAppKind::piccolo, &game);
    check(size == NET_GUEST_NETPLAY_MAX_APP && net_guest_read_netplay_app(out, size, &kind, &read) &&
              std::strcmp(read.name, long_name.c_str()) == 0,
          "app: the longest fits NET_GUEST_NETPLAY_MAX_APP");
}

static void test_netplay_players()
{
    uint8_t out[NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE + 8] = {};
    NetGuestPlayers players;
    players.count = 3;
    players.players[0].ready = true;
    std::snprintf(players.players[0].name, sizeof(players.players[0].name), "%s", "Lively Lynx");
    players.players[1].seat = 1;
    players.players[2].seat = 3;
    players.players[2].ready = true;
    std::snprintf(players.players[2].name, sizeof(players.players[2].name), "%s", "Mom");
    NetGuestPlayers read;
    size_t size = net_guest_write_netplay_players(out, sizeof(out), &players);
    check(size == 3 + 3 * 3 + 11 + 0 + 3 && out[0] == 14 && out[1] == 7 && out[2] == 3 &&
              net_guest_read_netplay_players(out, size, &read) && read.count == 3 && read.players[0].seat == 0 &&
              read.players[0].ready && std::strcmp(read.players[0].name, "Lively Lynx") == 0 &&
              read.players[1].seat == 1 && !read.players[1].ready && read.players[1].name[0] == '\0' &&
              read.players[2].seat == 3 && read.players[2].ready && std::strcmp(read.players[2].name, "Mom") == 0,
          "players: round trip");
    for (size_t cut = 0; cut < size; cut++)
    {
        check(!net_guest_read_netplay_players(out, cut, &read), "players: never a cut one");
        check(net_guest_write_netplay_players(out, cut, &players) == 0, "players: a writer that doesn't fit");
    }
    size = net_guest_write_netplay_players(out, sizeof(out), &players);
    check(!net_guest_read_netplay_players(out, size + 1, &read), "players: nothing after it");

    // Hostile ones. Offsets: the host at 3, seat 1 at 17, seat 3 at 20.
    uint8_t bad[sizeof(out)];
    const size_t at[8] = {2, 2, 3, 17, 20, 20, 4, 5};
    const uint8_t value[8] = {0, NET_GUEST_NETPLAY_MAX_SEATS + 2, 1, 0, 1, NET_GUEST_NETPLAY_MAX_SEATS + 1, 2, 200};
    const char* what[8] = {"players: nobody", "players: more than the seats", "players: the host isn't first",
                           "players: the host twice", "players: a seat twice", "players: a seat past the last",
                           "players: ready is 0 or 1", "players: a name's length past the end"};
    for (size_t i = 0; i < 8; i++)
    {
        std::memcpy(bad, out, sizeof(bad));
        bad[at[i]] = value[i];
        check(!net_guest_read_netplay_players(bad, size, &read), what[i]);
    }
    std::memcpy(bad, out, sizeof(bad));
    bad[size - 3] = 0x07;
    bad[size - 1] = 0xC3;
    check(net_guest_read_netplay_players(bad, size, &read) && std::strcmp(read.players[2].name, "o") == 0,
          "players: control characters and a cut character dropped");
    players.players[2].seat = 1;
    check(net_guest_write_netplay_players(out, sizeof(out), &players) == 0, "players: the writer refuses a seat twice");
    players.count = 0;
    check(net_guest_write_netplay_players(out, sizeof(out), &players) == 0, "players: and nobody");

    players.count = NET_GUEST_NETPLAY_MAX_SEATS + 1;
    for (uint8_t i = 0; i <= NET_GUEST_NETPLAY_MAX_SEATS; i++)
    {
        players.players[i].seat = i;
        std::memset(players.players[i].name, 'n', NET_GUEST_MAX_NAME);
    }
    size = net_guest_write_netplay_players(out, NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE, &players);
    check(size == NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE && net_guest_read_netplay_players(out, size, &read) &&
              read.count == NET_GUEST_NETPLAY_MAX_SEATS + 1 &&
              std::strlen(read.players[NET_GUEST_NETPLAY_MAX_SEATS].name) == NET_GUEST_MAX_NAME,
          "players: a full room with the longest names fits");
}

static void test_netplay_check()
{
    NetGuestCore host;
    NetGuestCore guest;
    net_guest_core_set(&host, "mGBA", "0.10.3", "a1b2");
    net_guest_core_set(&guest, "mGBA", "0.10.3", "A1B2");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::same_build, "the same build (either case)");
    net_guest_core_set(&guest, "mGBA", "0.10.4", "a1b2");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::same_build, "the build decides when both are known");
    net_guest_core_set(&guest, "mGBA", "0.10.3", "a1b3");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::other_build, "another build: refused");
    net_guest_core_set(&guest, "mGBA", "0.10.3", "");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::unverified &&
              net_guest_core_check(&guest, &host) == NetGuestCoreCheck::unverified,
          "an empty build id on either side, the same version: unverified");
    net_guest_core_set(&guest, "mGBA", "0.11.0", "");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::other_version, "empty, another version: refused");
    net_guest_core_set(&guest, "VBA-M", "0.10.3", "a1b2");
    check(net_guest_core_check(&host, &guest) == NetGuestCoreCheck::other_core, "another core: refused");
    check(net_guest_core_check_ok(NetGuestCoreCheck::same_build) && net_guest_core_check_ok(NetGuestCoreCheck::unverified) &&
              !net_guest_core_check_ok(NetGuestCoreCheck::other_core) &&
              !net_guest_core_check_ok(NetGuestCoreCheck::other_version) &&
              !net_guest_core_check_ok(NetGuestCoreCheck::other_build),
          "which checks pass");
}

static bool route_is(const NetGuestNetplayRoute* route, bool local, const uint16_t* seats, uint32_t count)
{
    if (route->local != local || route->count != count)
    {
        return false;
    }
    for (uint32_t i = 0; i < count; i++)
    {
        if (route->seats[i] != seats[i])
        {
            return false;
        }
    }
    return true;
}

static void test_netplay_route()
{
    const uint16_t seated[3] = {1, 2, 3};
    const uint16_t two_three[2] = {2, 3};
    const uint16_t one_two_three[3] = {1, 2, 3};
    const uint16_t two[1] = {2};
    const uint16_t three[1] = {3};
    NetGuestNetplayRoute route;
    net_guest_netplay_route(1, NET_GUEST_NETPLAY_BROADCAST, seated, 3, &route);
    check(route_is(&route, true, two_three, 2), "broadcast from seat 1: the host and every other guest");
    net_guest_netplay_route(NET_GUEST_NETPLAY_HOST, NET_GUEST_NETPLAY_BROADCAST, seated, 3, &route);
    check(route_is(&route, false, one_two_three, 3), "broadcast from the host: every guest, not itself");
    net_guest_netplay_route(2, 0, seated, 3, &route);
    check(route_is(&route, true, nullptr, 0), "to 0: the host's core");
    net_guest_netplay_route(NET_GUEST_NETPLAY_HOST, 0, seated, 3, &route);
    check(route_is(&route, false, nullptr, 0), "the host to itself: nowhere");
    net_guest_netplay_route(1, 3, seated, 3, &route);
    check(route_is(&route, false, three, 1), "to seat 3: that guest only");
    net_guest_netplay_route(NET_GUEST_NETPLAY_HOST, 2, seated, 3, &route);
    check(route_is(&route, false, two, 1), "the host to seat 2");
    net_guest_netplay_route(1, 5, seated, 3, &route);
    check(route_is(&route, false, nullptr, 0), "to a seat nobody holds: nowhere");
    net_guest_netplay_route(2, 2, seated, 3, &route);
    check(route_is(&route, false, nullptr, 0), "to itself: nowhere");
    net_guest_netplay_route(1, NET_GUEST_NETPLAY_BROADCAST, seated, 1, &route);
    check(route_is(&route, true, nullptr, 0), "broadcast alone in the room: the host only");
    const uint16_t repeated[4] = {2, 2, 0, 3};
    net_guest_netplay_route(1, NET_GUEST_NETPLAY_BROADCAST, repeated, 4, &route);
    check(route_is(&route, true, two_three, 2), "a seat listed twice, or seat 0, goes once / not at all");
}

int main()
{
    test_derivations();
    test_public_link();
    test_public_list();
    test_links();
    test_messages();
    test_titles();
    test_card();
    test_may_send();
    test_netplay_messages();
    test_netplay_app_game();
    test_netplay_players();
    test_netplay_check();
    test_netplay_route();
    return test_result("net guest");
}
