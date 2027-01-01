// net_beacon end to end over loopback, against the real beacon server
// (deps/beacon's server code, run in this process): a host registers its
// paired device, the client meets it through the beacon, punches and connects
// (Noise and the paired-key check as on the LAN). Then the failures: a host
// the beacon doesn't know, and no beacon at all. Plus the client taking the
// host's PUNCH source over a wrong INTRO address (peer-reflexive).
//
// No NAT on loopback: what's checked is the protocol and the plumbing; real
// NATs need two networks (net_probe --beacon).

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include "beacon_net.h"
#include "beacon_server.h"
#include "host_fs.h"
#include "net_access.h"
#include "net_beacon.h"
#include "net_client.h"
#include "net_guest.h"
#include "net_client_internal.h"   // net_client_on_presence, fed by hand
#include "test_check.h"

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

struct World
{
    std::string  invite_code;   // the code the host's user typed in INVITE: answers requests with it
    BeaconServer server;
    BeaconNet    net;
    NetAccess*   host = nullptr;
    NetClient*   client = nullptr;
    NetAddress   beacon_address;
    bool         host_authorized = false;
    bool         host_paired = false;
    bool         newly_paired = false;
    bool         client_ready = false;
    bool         client_refused = false;
    NetClientRefusal refusal = NetClientRefusal::none;
};

static void pump(World* world)
{
    uint64_t now = beacon_now_ms();
    beacon_net_drain(&world->net, &world->server, now, BeaconSocket::PRIMARY, 64);
    beacon_net_drain(&world->net, &world->server, now, BeaconSocket::SECONDARY, 64);
    beacon_server_tick(&world->server, now);
    NetAccessEvent host_event;
    while (net_access_poll(world->host, &host_event))
    {
        if (host_event.type == NetAccessEventType::authorized)
        {
            world->host_authorized = true;
        }
        if (host_event.type == NetAccessEventType::paired)
        {
            world->host_paired = true;
        }
        // (Pairing across the internet uses the shown code: no request.)
    }
    if (world->client != nullptr)
    {
        NetClientEvent client_event;
        while (net_client_poll(world->client, &client_event))
        {
            if (client_event.type == NetClientEventType::ready)
            {
                world->client_ready = true;
                world->newly_paired = client_event.newly_paired;
            }
            else if (client_event.type == NetClientEventType::refused)
            {
                world->client_refused = true;
                world->refusal = client_event.refusal;
            }
        }
    }
}

static bool pump_until(World* world, const bool* flag, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5 && !*flag; i++)
    {
        pump(world);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return *flag;
}

static bool open_beacon(World* world)
{
    BeaconServerConfig config;
    if (!beacon_server_create(&world->server, &config, beacon_now_ms()))
    {
        return false;
    }
    // net_beacon finds the secondary port at primary + 1: try a few pairs.
    for (uint16_t attempt = 0; attempt < 20; attempt++)
    {
        uint16_t port = static_cast<uint16_t>(41000 + (beacon_now_ms() % 9000) + attempt * 2);
        if (beacon_net_open(&world->net, "::", port, port + 1, -1))
        {
            return net_address_from_text("127.0.0.1", port, &world->beacon_address);
        }
    }
    return false;
}

static void test_peer_reflexive()
{
    NetHost host;
    check(net_host_create_client(&host), "client socket");
    NetAddress server;
    net_address_from_text("127.0.0.1", 9, &server);
    BeaconId id;
    id.bytes[0] = 7;
    NetBeaconClient beacon;
    check(net_beacon_client_start(&beacon, &server, 1, &id, 0.0), "meeting starts");
    net_beacon_client_update(&beacon, &host, 0.0);

    BeaconMessage intro;
    intro.type = BeaconType::INTRO;
    intro.nonce = beacon.nonce;
    intro.ids[0] = id;
    NetAddress wrong;
    net_address_from_text("192.0.2.1", 5000, &wrong);   // where the beacon thought the host was
    std::memcpy(intro.address.ip, wrong.ip, sizeof(wrong.ip));
    intro.address.port = wrong.port;
    check(net_beacon_client_receive(&beacon, &intro, server, 0.1), "INTRO taken");
    check(beacon.state == NetBeaconMeetState::punching, "punching after INTRO");

    BeaconMessage stranger = intro;
    stranger.type = BeaconType::INTRO;
    NetAddress elsewhere;
    net_address_from_text("127.0.0.1", 10, &elsewhere);
    check(!net_beacon_client_receive(&beacon, &stranger, elsewhere, 0.1), "INTRO from a non-server dropped");

    BeaconMessage punch;
    punch.type = BeaconType::PUNCH;
    punch.nonce = beacon.nonce + 1;
    punch.ids[0] = id;
    NetAddress real;
    net_address_from_text("198.51.100.7", 6000, &real);
    check(!net_beacon_client_receive(&beacon, &punch, real, 0.2), "PUNCH with another nonce dropped");
    punch.nonce = beacon.nonce;
    check(net_beacon_client_receive(&beacon, &punch, real, 0.2), "PUNCH taken");
    check(beacon.state == NetBeaconMeetState::connect && net_address_equal(beacon.target, real),
          "connects where the host's PUNCH came from, not the INTRO address");
    net_host_destroy(&host);
}

static void test_end_to_end(const std::string& dir)
{
    World world;
    if (!open_beacon(&world))
    {
        check(false, "beacon server opened");
        return;
    }
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    std::string host_trust = dir + "/host_devices.cfg";
    std::string client_trust = dir + "/client_hosts.cfg";
    NetTrust trust;
    net_trust_add(&trust, client_key.public_key, "PHONE");
    net_trust_save(&trust, host_trust.c_str());
    NetTrust hosts;
    net_trust_add(&hosts, host_key.public_key, "LIVING ROOM");
    net_trust_save(&hosts, client_trust.c_str());

    world.host = new NetAccess();
    NetDeviceInfo host_info = test_device("LIVING ROOM", false);
    check(net_access_create(world.host, 0, &host_info, &host_key, host_trust.c_str()), "host created");
    check(net_access_beacon_status(world.host) == NetBeaconStatus::off, "beacon off until set");
    net_access_set_beacon(world.host, &world.beacon_address, 1);
    bool registered = false;
    for (int i = 0; i < 400 && !registered; i++)
    {
        pump(&world);
        registered = net_access_beacon_status(world.host) == NetBeaconStatus::registered;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(registered, "host registered with the beacon (not symmetric on loopback)");
    check(world.server.stats.ids_accepted >= 1, "the beacon holds the id");

    world.client = new NetClient();
    NetDeviceInfo phone_info = test_device("PHONE", true);
    check(net_client_create(world.client, &client_key, &phone_info, client_trust.c_str()), "client created");
    check(net_client_connect_beacon(world.client, &world.beacon_address, 1, 0), "meeting through the beacon");
    check(pump_until(&world, &world.client_ready, 8000), "client ready through the beacon");
    check(pump_until(&world, &world.host_authorized, 2000), "host saw the paired device");
    check(world.host->beacon.intros >= 1, "the host got an INTRO");
    check(!world.client_refused, "no refusal");
    net_client_destroy(world.client);
    delete world.client;

    // The same by the beacon's name: the client looks it up on its own thread.
    // A call closed while it looks up reports nothing.
    char beacon_text[80];
    net_address_to_text(world.beacon_address, beacon_text, sizeof(beacon_text));
    world.client = nullptr;
    pump_until(&world, &world.client_refused, 300);   // the host sees the last one go
    world.client = new NetClient();
    world.client_ready = false;
    world.client_refused = false;
    check(net_client_create(world.client, &client_key, &phone_info, client_trust.c_str()), "client created again");
    check(!net_client_connect_beacon_named(world.client, "", 0), "a named connect needs a name");
    check(net_client_connect_beacon_named(world.client, beacon_text, 0) &&
              world.client->state == NetClientState::meeting,
          "a named connect starts at once (meeting while the name is looked up)");
    net_client_close(world.client);
    pump_until(&world, &world.client_ready, 500);
    check(!world.client_ready && !world.client_refused && world.client->state == NetClientState::idle,
          "closed while looking up: nothing follows");
    check(net_client_connect_beacon_named(world.client, beacon_text, 0), "a named connect again");
    check(pump_until(&world, &world.client_ready, 8000), "client ready through the beacon, by its name");
    check(!world.client_refused, "no refusal by name");
    check(world.client->paired.trust.devices.size() == 1 && world.client->paired.trust.devices[0].beacon == beacon_text,
          "the host's record keeps the beacon it was reached through");
    net_client_destroy(world.client);
    delete world.client;

    // The host is held by its key during the lookup: another device forgotten
    // meanwhile moves the indexes, and the connect still goes to this host;
    // the host itself forgotten meanwhile ends as not_paired.
    {
        NetKeypair other_key;
        net_keypair_generate(&other_key);
        NetTrust two;
        net_trust_add(&two, other_key.public_key, "OTHER");
        net_trust_add(&two, host_key.public_key, "LIVING ROOM");
        std::string two_trust = dir + "/two_hosts.cfg";
        net_trust_save(&two, two_trust.c_str());
        world.client = nullptr;
        pump_until(&world, &world.client_refused, 300);
        world.client = new NetClient();
        world.client_ready = false;
        world.client_refused = false;
        check(net_client_create(world.client, &client_key, &phone_info, two_trust.c_str()), "client with two hosts");
        check(net_client_connect_beacon_named(world.client, beacon_text, 1), "a named connect to the second");
        net_client_unpair(world.client, 0);   // OTHER forgotten here while the name is looked up
        check(pump_until(&world, &world.client_ready, 8000) && !world.client_refused &&
                  std::memcmp(world.client->host_key, host_key.public_key, NET_KEY_SIZE) == 0,
              "a device forgotten during the lookup: the connect still reaches its host");
        net_client_close(world.client);
        world.client_ready = false;
        pump_until(&world, &world.client_ready, 300);
        check(net_client_connect_beacon_named(world.client, beacon_text, 0), "a named connect again");
        net_client_unpair(world.client, 0);   // the host itself forgotten during the lookup
        check(pump_until(&world, &world.client_refused, 8000) && world.refusal == NetClientRefusal::not_paired,
              "its host forgotten during the lookup: not_paired, nowhere else");
        net_client_destroy(world.client);
        delete world.client;
    }

    // A host the beacon doesn't know (another key): host_offline.
    NetKeypair stranger_key;
    net_keypair_generate(&stranger_key);
    std::string stranger_trust = dir + "/stranger_hosts.cfg";
    NetTrust stranger_hosts;
    net_trust_add(&stranger_hosts, stranger_key.public_key, "NOBODY");
    net_trust_save(&stranger_hosts, stranger_trust.c_str());
    world.client = new NetClient();
    world.client_refused = false;
    net_client_create(world.client, &client_key, &phone_info, stranger_trust.c_str());
    check(net_client_connect_beacon(world.client, &world.beacon_address, 1, 0), "meeting an unknown host");
    check(pump_until(&world, &world.client_refused, 3000), "refused");
    check(world.refusal == NetClientRefusal::host_offline, "as host_offline");
    net_client_destroy(world.client);
    delete world.client;

    // No beacon there: beacon_unreachable after the meeting time.
    world.client = new NetClient();
    world.client_refused = false;
    net_client_create(world.client, &client_key, &phone_info, client_trust.c_str());
    NetAddress nowhere = world.beacon_address;
    nowhere.port = static_cast<uint16_t>(nowhere.port + 2);
    check(net_client_connect_beacon(world.client, &nowhere, 1, 0), "meeting through a missing beacon");
    check(pump_until(&world, &world.client_refused, 8000), "refused");
    check(world.refusal == NetClientRefusal::beacon_unreachable, "as beacon_unreachable");
    net_client_destroy(world.client);
    delete world.client;
    world.client = nullptr;

    // Pairing across the internet (2026-11-25): the host shows a code
    // (GENERATE PAIRING CODE) and waits in its slot's pairing room; the
    // tablet's user types it and meets the host there.
    NetKeypair tablet_key;
    net_keypair_generate(&tablet_key);
    std::string tablet_trust = dir + "/tablet_hosts.cfg";
    NetTrust empty;
    net_trust_save(&empty, tablet_trust.c_str());
    world.client = new NetClient();
    world.client_refused = false;
    world.client_ready = false;
    NetDeviceInfo tablet_info = test_device("TABLET", true);
    net_client_create(world.client, &tablet_key, &tablet_info, tablet_trust.c_str());
    char code[NET_PAIR_CODE_DIGITS + 1];
    net_pair_code_generate(code);
    check(net_client_pair_beacon(world.client, &world.beacon_address, 1, code), "the client waits for a host");
    for (int i = 0; i < 1200 && !world.client_refused; i++)   // 6 s: longer than a meeting's time limit
    {
        pump(&world);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(!world.client_refused && world.client->state == NetClientState::meeting,
          "nobody shows that code: still waiting (no host_offline)");
    net_client_close(world.client);
    // With a public room open, and from the internet: the code's own meeting is
    // what lets the tablet pair.
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    BeaconRoomInfo room;
    std::snprintf(room.title, sizeof(room.title), "%s", "Lotus Racer");
    std::snprintf(room.core_name, sizeof(room.core_name), "%s", "lotus");
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(world.host, owner, &room, 2, 0),
          "a public room open meanwhile");
    world.host->session.host.loopback_is_remote = true;
    check(net_access_show_code(world.host, NET_CAPS_ALL, code), "the host shows a code");
    world.invite_code = code;
    check(net_client_pair_beacon(world.client, &world.beacon_address, 1, code), "the tablet's user types it");
    check(pump_until(&world, &world.client_ready, 12000), "client paired and ready");
    check(world.newly_paired, "as newly paired");
    check(pump_until(&world, &world.host_paired, 2000), "host saw the new device");
    check(world.client->paired.trust.devices.size() == 1 &&
              std::memcmp(world.client->paired.trust.devices[0].key, host_key.public_key, NET_KEY_SIZE) == 0,
          "the client keeps the host's key");
    check(!world.host->showing, "the shown code ended once it paired a device");
    net_access_public_close(world.host);
    world.host->session.host.loopback_is_remote = false;
    world.invite_code.clear();

    // Presence: the host registers the tablet's meeting id now, so the
    // tablet sees it online without meeting it.
    for (int i = 0; i < 200; i++)   // the host's REGISTER with the new id
    {
        pump(&world);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    net_client_ask_presence(world.client, &world.beacon_address, 1);
    for (int i = 0; i < 400 && !(world.client->online.size() == 1 && world.client->online[0] == 1); i++)
    {
        pump(&world);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(world.client->online.size() == 1 && world.client->online[0] == 1, "presence: the paired host is online");
    // A PRESENT from anyone but the beacon asked is ignored: it would fake the
    // online marks.
    net_client_ask_presence(world.client, &world.beacon_address, 1);
    world.client->online.assign(1, 0);
    NetSessionEvent fake;
    fake.type = NetSessionEventType::beacon;
    fake.beacon.type = BeaconType::PRESENT;
    fake.beacon.nonce = world.client->presence_base;
    fake.beacon.present = 1;
    net_address_from_text("127.0.0.1", static_cast<uint16_t>(world.beacon_address.port + 7), &fake.address);
    net_client_on_presence(world.client, &fake);
    check(world.client->online[0] == 0, "presence: an answer from another address is ignored");
    fake.address = world.beacon_address;
    net_client_on_presence(world.client, &fake);
    check(world.client->online[0] == 1, "presence: the beacon's own is taken");
    net_client_destroy(world.client);
    delete world.client;
    world.client = nullptr;

    net_access_destroy(world.host);
    delete world.host;
    beacon_net_close(&world.net);
    beacon_server_destroy(&world.server);
}

// The ids of a pairing (v2): the host registers what the client meets by,
// and two piccolos paired with each other have one id per direction, so
// neither ever looks up its own registration.
static void test_meeting_ids()
{
    NetKeypair desktop;
    NetKeypair shield;
    net_keypair_generate(&desktop);
    net_keypair_generate(&shield);
    BeaconId desktop_registers;
    BeaconId shield_meets;
    BeaconId shield_registers;
    BeaconId desktop_meets;
    check(net_beacon_host_meeting_id(&desktop, shield.public_key, &desktop_registers) &&
              net_beacon_client_meeting_id(&shield, desktop.public_key, &shield_meets) &&
              net_beacon_host_meeting_id(&shield, desktop.public_key, &shield_registers) &&
              net_beacon_client_meeting_id(&desktop, shield.public_key, &desktop_meets),
          "ids computed");
    check(beacon_id_equal(&desktop_registers, &shield_meets), "the client meets by the id its host registers");
    check(beacon_id_equal(&shield_registers, &desktop_meets), "and the other way round");
    check(!beacon_id_equal(&desktop_registers, &desktop_meets),
          "a device never meets by an id it registers itself (each is the other's host)");
}

// Andrés, 2026-12-04: two piccolos paired with each other, both registered;
// the SHIELD left and the desktop, meeting it, was introduced to its own
// address (same id for both directions, v1). Now: the desktop's host stays
// registered, the SHIELD's is gone, and the desktop's meeting finds nobody
// (host_offline), with no INTRO to its own host. And a connection that does
// reach this device's own host (here straight to its address) is refused
// at the handshake, never ready.
static void test_never_ourselves(const std::string& dir)
{
    World world;
    if (!open_beacon(&world))
    {
        check(false, "beacon server opened (ourselves)");
        return;
    }
    NetKeypair desktop_key;
    NetKeypair shield_key;
    net_keypair_generate(&desktop_key);
    net_keypair_generate(&shield_key);
    std::string desktop_trust = dir + "/desktop_devices.cfg";
    NetTrust trust;
    net_trust_add(&trust, shield_key.public_key, "SHIELD");
    net_trust_save(&trust, desktop_trust.c_str());

    // The desktop's host, registered with the SHIELD's id; the SHIELD isn't there.
    world.host = new NetAccess();
    NetDeviceInfo desktop_info = test_device("DESKTOP", false);
    check(net_access_create(world.host, 0, &desktop_info, &desktop_key, desktop_trust.c_str()), "desktop host created");
    net_access_set_beacon(world.host, &world.beacon_address, 1);
    bool registered = false;
    for (int i = 0; i < 400 && !registered; i++)
    {
        pump(&world);
        registered = net_access_beacon_status(world.host) == NetBeaconStatus::registered;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    check(registered, "the desktop's host registered");

    // The desktop's own client (same key, same devices) meets the SHIELD.
    world.client = new NetClient();
    check(net_client_create(world.client, &desktop_key, &desktop_info, desktop_trust.c_str()), "desktop client created");
    check(net_client_connect_beacon(world.client, &world.beacon_address, 1, 0), "the desktop meets the SHIELD");
    check(pump_until(&world, &world.client_refused, 8000), "the meeting ends");
    check(!world.client_ready, "never connected to its own host");
    check(world.refusal == NetClientRefusal::host_offline, "as host_offline (the SHIELD isn't registered)");
    check(world.host->beacon.intros == 0, "the beacon introduced nobody to the desktop's own host");
    check(world.client->beacon.state == NetBeaconMeetState::idle, "the meeting stopped");

    // Straight to its own host's address: refused once the handshake shows our own key.
    world.client_refused = false;
    world.refusal = NetClientRefusal::none;
    NetAddress own;
    net_address_from_text("127.0.0.1", net_host_port(&world.host->session.host), &own);
    check(net_client_connect(world.client, own, false), "a connection to our own address");
    check(pump_until(&world, &world.client_refused, 8000), "refused");
    check(!world.client_ready && world.refusal == NetClientRefusal::connection,
          "never ready with ourselves (refused at the handshake)");

    net_client_destroy(world.client);
    delete world.client;
    world.client = nullptr;
    net_access_destroy(world.host);
    delete world.host;
    beacon_net_close(&world.net);
    beacon_server_destroy(&world.server);
}

// A server's answer to one REGISTER, fed by hand.
static void hear_registered(NetBeaconHost* beacon, NetHost* host, NetAddress server, uint8_t accepted, double now)
{
    BeaconMessage reply;
    reply.type = BeaconType::REGISTERED_REPLY;
    reply.nonce = beacon->servers[0].nonce;
    reply.id_count = accepted;
    check(net_beacon_host_receive(beacon, host, &reply, server, now), "REGISTERED taken");
}

// More ids than one REGISTER holds: registered only once the server took all
// of them, whichever of its answers came last.
static void test_many_ids()
{
    NetHost host;
    check(net_host_create_client(&host), "client socket (many ids)");
    NetAddress server;
    net_address_from_text("127.0.0.1", 9, &server);
    BeaconId ids[BEACON_MAX_IDS + 1];
    for (uint32_t i = 0; i <= BEACON_MAX_IDS; i++)
    {
        ids[i].bytes[0] = static_cast<uint8_t>(i + 1);
    }
    NetBeaconHost beacon;
    net_beacon_host_set_servers(&beacon, &server, 1);
    net_beacon_host_set_ids(&beacon, ids, BEACON_MAX_IDS + 1);
    net_beacon_host_update(&beacon, &host, 1.0);
    BeaconMessage cookie;
    cookie.type = BeaconType::COOKIE;
    cookie.nonce = beacon.servers[0].nonce;
    check(net_beacon_host_receive(&beacon, &host, &cookie, server, 1.1), "COOKIE taken");

    hear_registered(&beacon, &host, server, 0, 1.2);
    hear_registered(&beacon, &host, server, 1, 1.3);
    check(!beacon.servers[0].registered, "the first ids refused, the last taken: not registered");

    net_beacon_host_update(&beacon, &host, 30.0);
    hear_registered(&beacon, &host, server, BEACON_MAX_IDS, 30.1);
    check(!beacon.servers[0].registered, "half the answers: not yet");
    hear_registered(&beacon, &host, server, 1, 30.2);
    check(beacon.servers[0].registered, "every id taken: registered");

    net_beacon_host_update(&beacon, &host, 60.0);
    hear_registered(&beacon, &host, server, 1, 60.1);
    hear_registered(&beacon, &host, server, 0, 60.2);
    check(!beacon.servers[0].registered, "refused later: no longer");
    net_host_destroy(&host);
}

// Andrés, 2026-12-29: a guest that left a room while it met (CANCEL, never
// refused) and opened a link again got "couldn't be joined" each time: the
// client kept its old state. Stopped and created again, it joins.
static void test_join_again_after_stop()
{
    NetKeypair key;
    net_keypair_generate(&key);
    NetDeviceInfo info = test_device("GUEST", false);
    NetGuestLink link;
    net_guest_link_make(&link);
    NetClient* client = new NetClient();
    check(net_client_create(client, &key, &info, ""), "guest client created");
    check(net_client_join_guest_named(client, "127.0.0.1", &link), "the first join starts");
    check(client->state != NetClientState::idle, "it is meeting");
    net_client_destroy(client);
    check(client->state == NetClientState::idle, "stopped, it is back at idle");
    check(net_client_create(client, &key, &info, ""), "guest client created again");
    check(net_client_join_guest_named(client, "127.0.0.1", &link), "a second join starts");
    net_client_destroy(client);
    delete client;
}

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        std::printf("FAIL no scratch folder given\n");
        return 1;
    }
    host_fs_make_directories(argv[1]);
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    test_peer_reflexive();
    test_meeting_ids();
    test_many_ids();
    test_join_again_after_stop();
    test_end_to_end(argv[1]);
    test_never_ourselves(argv[1]);
    net_shutdown();
    return test_result("net beacon");
}
