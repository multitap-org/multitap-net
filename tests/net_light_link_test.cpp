// Light paired links (net_access.h, net_paired_links.h; Andrés, 2026-12-17):
// a link (link_hello) takes none of the host's 8 session places, is invisible
// to the host's frontend (no event, not authorized, nothing sent to it), is
// one per device, still hears grant changes and FORGET, stays up beside a
// real session, and tells both ends within about a second that the other one
// vanished: the link itself, then the device's real sessions. The review of
// 2026-12-17: a full host says so (`full`: SESSION FULL for a session); a link
// refused or closed on purpose waits longer at each try, and doesn't make the
// device's sessions short (only a link that went silent does); a slot let go
// has its client destroyed, and links hold no more WebRTC instances than
// NET_PAIRED_LINKS_REMOTE_MAX.
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include "host_fs.h"
#include "net_access.h"
#include "net_client.h"
#include "net_paired_links.h"
#include "net_trust.h"

static int g_failures = 0;

static void check(bool condition, const char* what)
{
    if (!condition)
    {
        std::printf("FAIL %s\n", what);
        g_failures++;
    }
}

static NetDeviceInfo make_info(const char* name, NetAppKind kind, NetCaps offers, NetCaps uses)
{
    NetDeviceInfo info;
    net_device_info_set_name(&info, name);
    info.kind = kind;
    info.offers = offers;
    info.uses = uses;
    return info;
}

// One phone: a feature connection (`session`) and its paired link (`link`),
// both NetClients with the phone's key, and what each reported.
struct Phone
{
    NetKeypair key;
    std::string trust_path;
    NetClient session;
    NetClient link;
    bool session_ready = false;
    bool session_closed = false;   // closed or refused
    bool link_ready = false;
    bool link_closed = false;
    bool link_unpaired = false;
    NetCaps link_caps = 0;
    uint32_t link_caps_events = 0;
    NetClientRefusal link_refusal = NetClientRefusal::none;
    bool link_timed_out = false;
    NetClientRefusal session_refusal = NetClientRefusal::none;
    bool poll_link = true;   // false: its link stops answering (the rest of the phone goes on)
};

constexpr uint32_t PHONES = NET_MAX_LINKS + 1;

struct LightLoop
{
    NetAccess host;
    NetKeypair host_key;
    NetAddress address;
    Phone* phones[PHONES] = {};
    bool poll_host = true;
    bool poll_phones = true;
    uint32_t host_authorized = 0;
    uint32_t host_closed = 0;
    uint32_t host_unpaired = 0;
    uint32_t host_other = 0;   // anything else but `granted` (a link must make none)
};

static void client_take(Phone* phone, NetClient* client, bool link)
{
    NetClientEvent event;
    while (net_client_poll(client, &event))
    {
        bool ready = event.type == NetClientEventType::ready;
        bool closed = event.type == NetClientEventType::closed || event.type == NetClientEventType::refused;
        if (link)
        {
            phone->link_ready = phone->link_ready || ready;
            phone->link_closed = phone->link_closed || closed;
            phone->link_unpaired = phone->link_unpaired || event.type == NetClientEventType::unpaired;
            if (closed)
            {
                phone->link_refusal = event.refusal;
                phone->link_timed_out = event.timed_out;
            }
            if (ready || event.type == NetClientEventType::caps)
            {
                phone->link_caps = event.caps;
                phone->link_caps_events += event.type == NetClientEventType::caps ? 1u : 0u;
            }
        }
        else
        {
            phone->session_ready = phone->session_ready || ready;
            phone->session_closed = phone->session_closed || closed;
            if (event.type == NetClientEventType::refused)
            {
                phone->session_refusal = event.refusal;
            }
        }
    }
}

static void pump_once(LightLoop* loop)
{
    if (loop->poll_host)
    {
        NetAccessEvent event;
        while (net_access_poll(&loop->host, &event))
        {
            switch (event.type)
            {
            case NetAccessEventType::authorized:
                loop->host_authorized++;
                break;
            case NetAccessEventType::closed:
                loop->host_closed++;
                break;
            case NetAccessEventType::unpaired:
                loop->host_unpaired++;
                break;
            case NetAccessEventType::granted:
                break;   // (a session says what it grants at every connection; a link never does)
            default:
                loop->host_other++;
                break;
            }
        }
    }
    for (uint32_t i = 0; i < PHONES && loop->poll_phones; i++)
    {
        client_take(loop->phones[i], &loop->phones[i]->session, false);
        if (loop->phones[i]->poll_link)
        {
            client_take(loop->phones[i], &loop->phones[i]->link, true);
        }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
}

static void pump_for(LightLoop* loop, int milliseconds)
{
    double end = net_seconds() + milliseconds / 1000.0;
    while (net_seconds() < end)
    {
        pump_once(loop);
    }
}

// Pumps until `*flag` is true or `seconds` pass; the time it took (or -1).
static double pump_until(LightLoop* loop, const bool* flag, double seconds)
{
    double start = net_seconds();
    while (!*flag && net_seconds() - start < seconds)
    {
        pump_once(loop);
    }
    return *flag ? net_seconds() - start : -1.0;
}

static void phone_reset_flags(Phone* phone)
{
    phone->session_ready = false;
    phone->session_closed = false;
    phone->link_ready = false;
    phone->link_closed = false;
    phone->link_unpaired = false;
    phone->link_caps_events = 0;
    phone->link_refusal = NetClientRefusal::none;
    phone->link_timed_out = false;
    phone->session_refusal = NetClientRefusal::none;
}

static void connect_session(LightLoop* loop, uint32_t i)
{
    phone_reset_flags(loop->phones[i]);
    check(net_client_connect(&loop->phones[i]->session, loop->address, false), "a session starts connecting");
}

static void connect_link(LightLoop* loop, uint32_t i)
{
    loop->phones[i]->link_ready = false;
    loop->phones[i]->link_closed = false;
    loop->phones[i]->link_refusal = NetClientRefusal::none;
    loop->phones[i]->link_timed_out = false;
    check(net_client_connect(&loop->phones[i]->link, loop->address, false), "a link starts connecting");
}

static uint32_t peer_of(const LightLoop* loop, uint32_t phone, NetAccessPeerState state)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (loop->host.peers[i].state == state &&
            std::memcmp(loop->host.peers[i].key, loop->phones[phone]->key.public_key, NET_KEY_SIZE) == 0)
        {
            return i;
        }
    }
    return NET_NO_PEER;
}

static void close_all(LightLoop* loop)
{
    for (uint32_t i = 0; i < PHONES; i++)
    {
        net_client_close(&loop->phones[i]->session);
        net_client_close(&loop->phones[i]->link);
    }
    for (int i = 0; i < 100 && net_host_free_slots(&loop->host.session.host) < NET_MAX_PEERS; i++)
    {
        pump_for(loop, 50);
    }
}

// The host and PHONES phones, all paired with it (each other's keys in the
// files).
static LightLoop* light_create(const char* folder, const char* name)
{
    std::string prefix = std::string(folder) + "/" + name;
    std::string host_trust = prefix + "_host_devices.cfg";
    std::remove(host_trust.c_str());
    LightLoop* loop = new LightLoop();
    net_keypair_generate(&loop->host_key);
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE | NET_CAP_SETTINGS);
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    NetTrust host_list;
    for (uint32_t i = 0; i < PHONES; i++)
    {
        Phone* phone = new Phone();
        loop->phones[i] = phone;
        net_keypair_generate(&phone->key);
        phone->trust_path = prefix + "_phone_" + std::to_string(i) + ".cfg";
        std::remove(phone->trust_path.c_str());
        uint32_t device = net_trust_add(&host_list, phone->key.public_key, "Phone");
        host_list.devices[device].grants = NET_CAP_GAMEPAD | NET_CAP_STREAM;
        NetTrust phone_list;
        uint32_t host_device = net_trust_add(&phone_list, loop->host_key.public_key, "Living room");
        phone_list.devices[host_device].grants = 0;
        net_trust_save(&phone_list, phone->trust_path.c_str());
        check(net_client_create(&phone->session, &phone->key, &phone_info, phone->trust_path.c_str()),
              "light links: a phone's session client is made");
        check(net_client_create(&phone->link, &phone->key, &phone_info, phone->trust_path.c_str()),
              "light links: a phone's link client is made");
        // As NetPairedLinks makes them.
        net_client_set_timeout(&phone->link, NET_PAIRED_LINK_PING_MS, NET_PAIRED_LINK_TIMEOUT_MS);
        net_client_set_link(&phone->link, true);
    }
    net_trust_save(&host_list, host_trust.c_str());
    check(net_access_create(&loop->host, 0, &host_info, &loop->host_key, host_trust.c_str()), "light links: host made");
    net_address_from_text("127.0.0.1", net_host_port(&loop->host.session.host), &loop->address);
    return loop;
}

static void light_destroy(LightLoop* loop)
{
    for (uint32_t i = 0; i < PHONES; i++)
    {
        net_client_destroy(&loop->phones[i]->session);
        net_client_destroy(&loop->phones[i]->link);
        delete loop->phones[i];
    }
    net_access_destroy(&loop->host);
    delete loop;
}

// A link next to a session: the host's frontend sees the session only.
static void test_link_invisible(const char* folder)
{
    LightLoop* loop = light_create(folder, "invisible");
    Phone* phone = loop->phones[0];
    connect_link(loop, 0);
    pump_until(loop, &phone->link_ready, 3.0);
    check(phone->link_ready, "invisible: the link is welcomed");
    check(phone->link_caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM), "invisible: the link's welcome says what the phone may use");
    check(loop->host_authorized == 0 && loop->host_other == 0, "invisible: the host's frontend heard nothing of the link");
    uint32_t link_peer = peer_of(loop, 0, NetAccessPeerState::link);
    check(link_peer != NET_NO_PEER && peer_of(loop, 0, NetAccessPeerState::authorized) == NET_NO_PEER,
          "invisible: the link is a `link` peer, not an authorized one");
    check(net_access_link_count(&loop->host) == 1 && net_access_session_count(&loop->host) == 0,
          "invisible: one link, no session");
    check(net_access_device_linked(&loop->host, phone->key.public_key), "invisible: the host knows the phone is there");
    uint8_t message[2] = {NET_MESSAGE_FIRST_APP, 0};
    check(!net_access_send(&loop->host, link_peer, NetChannel::control, message, sizeof(message)),
          "invisible: nothing (game state, stream setup) can be sent to a link");
    check(net_access_peer_caps(&loop->host, link_peer) == 0, "invisible: a link may use nothing");
    NetLinkStats stats;
    check(!net_access_peer_stats(&loop->host, link_peer, &stats), "invisible: a link has no stats for the frontend");

    // A real session from the same phone: the frontend sees it, the link stays.
    connect_session(loop, 0);
    pump_until(loop, &phone->session_ready, 3.0);
    check(phone->session_ready && loop->host_authorized == 1, "invisible: the session is authorized and reported");
    check(net_access_session_count(&loop->host) == 1 && net_access_link_count(&loop->host) == 1,
          "invisible: one session and one link, side by side");
    check(!phone->link_closed, "invisible: the link survives the session starting (no let-go)");

    // A change of grants reaches the link too.
    int32_t device = net_trust_find(&loop->host.trust, phone->key.public_key);
    net_access_set_grants(&loop->host, static_cast<uint32_t>(device), NET_CAP_GAMEPAD);
    double took = -1.0;
    {
        double start = net_seconds();
        while (phone->link_caps_events == 0 && net_seconds() - start < 2.0)
        {
            pump_once(loop);
        }
        took = phone->link_caps_events > 0 ? net_seconds() - start : -1.0;
    }
    check(took >= 0.0 && phone->link_caps == NET_CAP_GAMEPAD, "invisible: a change of grants reaches the link");

    // The session ends: the link stays; its close is reported, the link's never.
    net_client_close(&phone->session);
    pump_for(loop, 300);
    check(loop->host_closed == 1 && !phone->link_closed && net_access_link_count(&loop->host) == 1,
          "invisible: the session's end is reported, the link stays up");
    net_client_close(&phone->link);
    pump_for(loop, 300);
    check(loop->host_closed == 1 && loop->host_other == 0 && net_access_link_count(&loop->host) == 0,
          "invisible: the link's own end is never reported");

    // FORGET on the host: the link hears it (unpaired), the frontend gets no `closed`.
    connect_link(loop, 0);
    pump_until(loop, &phone->link_ready, 3.0);
    device = net_trust_find(&loop->host.trust, phone->key.public_key);
    net_access_remove_device(&loop->host, static_cast<uint32_t>(device));
    pump_until(loop, &phone->link_unpaired, 2.0);
    pump_for(loop, 200);
    check(phone->link_unpaired, "invisible: FORGET on the host reaches the link");
    check(loop->host_closed == 1 && loop->host_other == 0, "invisible: the forgotten link's close isn't reported");

    // An unpaired device can't hold a link (phone 0 was just forgotten).
    connect_link(loop, 0);
    pump_until(loop, &phone->link_closed, 3.0);
    check(phone->link_closed && !phone->link_ready && net_access_link_count(&loop->host) == 0,
          "invisible: a device that isn't paired gets no link");
    close_all(loop);
    light_destroy(loop);
}

// Links don't count: 8 sessions and 10 links at once; a 9th session is closed.
static void test_links_dont_count(const char* folder)
{
    LightLoop* loop = light_create(folder, "count");
    for (uint32_t i = 0; i < NET_MAX_SESSIONS; i++)
    {
        connect_session(loop, i);
        connect_link(loop, i);
    }
    pump_for(loop, 800);
    bool all = true;
    for (uint32_t i = 0; i < NET_MAX_SESSIONS; i++)
    {
        all = all && loop->phones[i]->session_ready && loop->phones[i]->link_ready;
    }
    check(all, "count: 8 phones with a session and a link each are all in");
    check(net_access_session_count(&loop->host) == NET_MAX_SESSIONS && net_access_link_count(&loop->host) == NET_MAX_SESSIONS,
          "count: 8 sessions and 8 links");
    // A 9th phone: its link gets in, its session doesn't.
    uint32_t ninth = NET_MAX_SESSIONS;
    connect_link(loop, ninth);
    pump_until(loop, &loop->phones[ninth]->link_ready, 3.0);
    check(loop->phones[ninth]->link_ready, "count: a 9th phone's link gets in with 8 sessions up");
    connect_session(loop, ninth);
    loop->phones[ninth]->link_ready = true;   // (connect_session cleared it; the link is still up)
    pump_until(loop, &loop->phones[ninth]->session_closed, 3.0);
    check(loop->phones[ninth]->session_closed && !loop->phones[ninth]->session_ready,
          "count: a 9th session is closed (8 places for real sessions)");
    check(loop->phones[ninth]->session_refusal == NetClientRefusal::guest_full,
          "count: ... and told why: SESSION FULL (not a bare COULDN'T CONNECT)");
    check(net_access_session_count(&loop->host) == NET_MAX_SESSIONS && net_access_link_count(&loop->host) == NET_MAX_SESSIONS + 1,
          "count: still 8 sessions, and 9 links");
    check(loop->host_authorized == NET_MAX_SESSIONS, "count: the frontend heard of 8 devices, not of the links");

    // One link per device: a second one from phone 1 replaces the first.
    NetClient second;
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(net_client_create(&second, &loop->phones[1]->key, &phone_info, loop->phones[1]->trust_path.c_str()),
          "count: a second link client for phone 1");
    net_client_set_link(&second, true);
    net_client_connect(&second, loop->address, false);
    bool second_ready = false;
    double start = net_seconds();
    while (!second_ready && net_seconds() - start < 3.0)
    {
        pump_once(loop);
        NetClientEvent event;
        while (net_client_poll(&second, &event))
        {
            second_ready = second_ready || event.type == NetClientEventType::ready;
        }
    }
    pump_until(loop, &loop->phones[1]->link_closed, 2.0);
    check(second_ready && loop->phones[1]->link_closed, "count: a newer link from the same device replaces the older");
    check(net_access_link_count(&loop->host) == NET_MAX_SESSIONS + 1, "count: still one link per device");
    net_client_close(&second);
    for (int i = 0; i < 20; i++)
    {
        pump_for(loop, 20);
        NetClientEvent event;
        while (net_client_poll(&second, &event))
        {
        }
    }
    net_client_destroy(&second);
    close_all(loop);
    light_destroy(loop);
}

// The host vanishes in the middle of a mode: the link says so within a
// second; the session, its timeout made short then, follows within ~1 s more.
static void test_host_vanishes(const char* folder)
{
    LightLoop* loop = light_create(folder, "host_gone");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    connect_link(loop, 0);
    pump_for(loop, 600);
    check(phone->session_ready && phone->link_ready, "host gone: session and link are up");
    loop->poll_host = false;   // it stops answering (no goodbye)
    double link_gone = pump_until(loop, &phone->link_closed, 3.0);
    check(link_gone >= 0.0 && link_gone < 1.2, "host gone: the link says so within a second (OFFLINE)");
    check(!phone->session_closed, "host gone: the session (ENet's defaults) hasn't noticed yet");
    check(net_client_set_connection_timeout(&phone->session, NET_LINK_PING_MS, NET_LINK_LOST_TIMEOUT_MS),
          "host gone: the session's timeout is made short");
    double session_gone = pump_until(loop, &phone->session_closed, 4.0);
    std::printf("host gone: link down after %.3f s, the session %.3f s after that\n", link_gone, session_gone);
    check(session_gone >= 0.0 && session_gone < 2.0, "host gone: then the session ends about a second later");
    loop->poll_host = true;
    close_all(loop);
    light_destroy(loop);
}

// The phone vanishes in the middle of a mode: the host loses its link within a
// second, and then lets the phone's session go about a second later (its
// `closed`, so its pads go), not after ENet's 5-30 s.
static void test_phone_vanishes(const char* folder)
{
    LightLoop* loop = light_create(folder, "phone_gone");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    connect_link(loop, 0);
    pump_for(loop, 600);
    check(phone->session_ready && phone->link_ready && loop->host_authorized == 1, "phone gone: session and link are up");
    loop->poll_phones = false;   // it stops answering (no goodbye)
    double start = net_seconds();
    double link_gone = -1.0;
    while (net_seconds() - start < 3.0 && loop->host_closed == 0)
    {
        pump_once(loop);
        if (link_gone < 0.0 && net_access_link_count(&loop->host) == 0)
        {
            link_gone = net_seconds() - start;
        }
    }
    double session_gone = loop->host_closed > 0 ? net_seconds() - start : -1.0;
    std::printf("phone gone: the host lost the link after %.3f s, the session after %.3f s\n", link_gone, session_gone);
    check(link_gone >= 0.0 && link_gone < 1.2, "phone gone: the host loses its link within a second");
    check(session_gone >= 0.0 && session_gone < 2.8, "phone gone: and lets its session go soon after (not ENet's 5-30 s)");
    loop->poll_phones = true;
    close_all(loop);
    light_destroy(loop);
}

// Whether the host gave up early on phone `i`'s session (its link was lost).
static bool session_shortened(const LightLoop* loop, uint32_t i)
{
    uint32_t peer = peer_of(loop, i, NetAccessPeerState::authorized);
    return peer != NET_NO_PEER && loop->host.peers[peer].link_lost;
}

// Pumps until phone `i`'s session is shortened (or not, `want`), at most `seconds`.
static bool pump_until_shortened(LightLoop* loop, uint32_t i, bool want, double seconds)
{
    double start = net_seconds();
    while (session_shortened(loop, i) != want && net_seconds() - start < seconds)
    {
        pump_once(loop);
    }
    return session_shortened(loop, i) == want;
}

// Review 2026-12-17, 1 and 2: a link refused (links full) is told so, waits
// longer at each try, and doesn't make the device's session short; a link
// closed on purpose doesn't either; only one that went silent does, until
// it's back.
static void test_refusals(const char* folder)
{
    LightLoop* loop = light_create(folder, "refusals");
    for (uint32_t i = 0; i < NET_MAX_LINKS; i++)
    {
        connect_link(loop, i);
    }
    pump_for(loop, 1000);
    check(net_access_link_count(&loop->host) == NET_MAX_LINKS, "refusals: 16 links are up");

    // The 17th device: its session gets in, its link is refused as full.
    uint32_t last = NET_MAX_LINKS;
    Phone* phone = loop->phones[last];
    connect_session(loop, last);
    pump_until(loop, &phone->session_ready, 3.0);
    connect_link(loop, last);
    pump_until(loop, &phone->link_closed, 3.0);
    check(phone->session_ready && phone->link_closed && !phone->link_ready, "refusals: a 17th link is refused");
    check(phone->link_refusal == NetClientRefusal::guest_full && !phone->link_timed_out,
          "refusals: ... told it's full (not a silence)");
    pump_for(loop, 200);
    check(!session_shortened(loop, last), "refusals: a refused link leaves the device's session on ENet's defaults");

    // NetPairedLinks against that full host: a few tries, ever further apart.
    NetPairedLinks* links = new NetPairedLinks();
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(net_paired_links_start(links, &phone->key, &phone_info, phone->trust_path.c_str()), "refusals: the phone's links start");
    NetPairedLinkWant want;
    std::memcpy(want.key, loop->host_key.public_key, NET_KEY_SIZE);
    want.address = loop->address;
    net_paired_links_sync(links, &want, 1);
    pump_for(loop, 4500);
    uint32_t refusals = 0;
    {
        std::lock_guard<std::mutex> guard(links->lock);
        for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
        {
            if (links->links[i].wanted)
            {
                refusals = links->links[i].refusals;
            }
        }
    }
    std::printf("refusals: %u tries refused in 4.5 s\n", refusals);
    check(refusals >= 2 && refusals <= 4, "refusals: a refused link waits 1, 2, 4... s (not a try every 0.2 s)");
    check(!net_paired_links_up(links, loop->host_key.public_key), "refusals: and isn't up");
    check(!session_shortened(loop, last), "refusals: its tries leave the session alone");
    net_paired_links_stop(links);
    delete links;

    // A link closed on purpose next to a session: the session stays as it is.
    connect_session(loop, 0);
    pump_until(loop, &loop->phones[0]->session_ready, 3.0);
    net_client_close(&loop->phones[0]->link);
    pump_for(loop, 400);
    check(net_access_link_count(&loop->host) == NET_MAX_LINKS - 1, "refusals: phone 0's link closed");
    check(!session_shortened(loop, 0), "refusals: a link closed on purpose doesn't make the session short");

    // A link that goes silent: the session is made short, until the link is back.
    connect_session(loop, 1);
    pump_until(loop, &loop->phones[1]->session_ready, 3.0);
    loop->phones[1]->poll_link = false;
    check(pump_until_shortened(loop, 1, true, 2.0), "refusals: a link gone silent makes the session short");
    check(!session_shortened(loop, 0), "refusals: (phone 0's, closed on purpose, still isn't)");
    loop->phones[1]->poll_link = true;
    pump_until(loop, &loop->phones[1]->link_closed, 2.0);
    check(loop->phones[1]->link_closed && loop->phones[1]->link_timed_out, "refusals: the phone saw its link time out");
    connect_link(loop, 1);
    pump_until(loop, &loop->phones[1]->link_ready, 3.0);
    check(loop->phones[1]->link_ready && pump_until_shortened(loop, 1, false, 1.0),
          "refusals: the link back, the session gets ENet's defaults again");
    close_all(loop);
    light_destroy(loop);
}

static uint32_t slot_of(NetPairedLinks* links, const uint8_t* key)
{
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        if (std::memcmp(links->links[i].key, key, NET_KEY_SIZE) == 0 && (links->links[i].wanted || links->links[i].made))
        {
            return i;
        }
    }
    return NET_PAIRED_LINKS_MAX;
}

static uint32_t made_count(NetPairedLinks* links)
{
    std::lock_guard<std::mutex> guard(links->lock);
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        count += links->links[i].made ? 1u : 0u;
    }
    return count;
}

static uint32_t rtc_count(NetPairedLinks* links)
{
    std::lock_guard<std::mutex> guard(links->lock);
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        count += links->links[i].made && links->links[i].client.session.host.rtc != nullptr ? 1u : 0u;
    }
    return count;
}

// Review 2026-12-17, 3: slots let go have their clients destroyed, a new
// device takes a slot whose client is still there, and links never hold more
// WebRTC instances than NET_PAIRED_LINKS_REMOTE_MAX (a browser has 8 in all).
static void test_slots(const char* folder)
{
    LightLoop* loop = light_create(folder, "slots");
    Phone* phone = loop->phones[0];
    NetPairedLinks* links = new NetPairedLinks();
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(net_paired_links_start(links, &phone->key, &phone_info, phone->trust_path.c_str()), "slots: the links start");
    NetKeypair strangers[8];
    for (uint32_t i = 0; i < 8; i++)
    {
        net_keypair_generate(&strangers[i]);   // keys we aren't paired with: their slots never try
    }

    // Let go: its client goes.
    NetPairedLinkWant want;
    std::memcpy(want.key, strangers[0].public_key, NET_KEY_SIZE);
    want.address = loop->address;
    net_paired_links_sync(links, &want, 1);
    pump_for(loop, 150);
    check(made_count(links) == 1, "slots: a wanted slot has a client");
    net_paired_links_sync(links, nullptr, 0);
    pump_for(loop, 150);
    check(made_count(links) == 1, "slots: let go, its client stays a moment");
    pump_for(loop, static_cast<int>(NET_PAIRED_LINK_DROP_SECONDS * 1000.0) + 300);
    check(made_count(links) == 0, "slots: then it's destroyed");

    // A new device takes the slot whose client is still there.
    std::memcpy(want.key, strangers[1].public_key, NET_KEY_SIZE);
    net_paired_links_sync(links, &want, 1);
    pump_for(loop, 150);
    uint32_t first = 0;
    {
        std::lock_guard<std::mutex> guard(links->lock);
        first = slot_of(links, strangers[1].public_key);
    }
    std::memcpy(want.key, strangers[2].public_key, NET_KEY_SIZE);
    net_paired_links_sync(links, &want, 1);
    pump_for(loop, 150);
    uint32_t second = 0;
    {
        std::lock_guard<std::mutex> guard(links->lock);
        second = slot_of(links, strangers[2].public_key);
    }
    check(first < NET_PAIRED_LINKS_MAX && second == first && made_count(links) == 1,
          "slots: a new device reuses the made slot (no second client)");
    net_paired_links_sync(links, nullptr, 0);
    pump_for(loop, static_cast<int>(NET_PAIRED_LINK_DROP_SECONDS * 1000.0) + 300);

    // WebRTC instances: four slots hold one each and are still closing; a
    // fifth device through the beacon waits until one goes.
    if (net_rtc_available())
    {
        NetPairedLinkWant remote[NET_PAIRED_LINKS_REMOTE_MAX];
        for (uint32_t i = 0; i < NET_PAIRED_LINKS_REMOTE_MAX; i++)
        {
            std::memcpy(remote[i].key, strangers[3 + i].public_key, NET_KEY_SIZE);
            remote[i].beacon = "127.0.0.1";
        }
        net_paired_links_sync(links, remote, NET_PAIRED_LINKS_REMOTE_MAX);
        pump_for(loop, 150);
        {
            std::lock_guard<std::mutex> guard(links->lock);
            for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
            {
                NetPairedLink* link = &links->links[i];
                if (link->made)
                {
                    // As if each had tried through the beacon (an instance
                    // each) and were still connecting when let go.
                    net_session_enable_rtc(&link->client.session, nullptr);
                    link->client.state = NetClientState::connecting;
                }
            }
        }
        check(rtc_count(links) == NET_PAIRED_LINKS_REMOTE_MAX, "slots: four links hold an instance each");
        NetPairedLinkWant host_want;
        std::memcpy(host_want.key, loop->host_key.public_key, NET_KEY_SIZE);
        host_want.beacon = "127.0.0.1";
        net_paired_links_sync(links, &host_want, 1);
        uint32_t most = 0;
        bool tried_early = false;
        double start = net_seconds();
        while (net_seconds() - start < 0.6)
        {
            pump_once(loop);
            uint32_t held = rtc_count(links);
            most = held > most ? held : most;
            std::lock_guard<std::mutex> guard(links->lock);
            uint32_t slot = slot_of(links, loop->host_key.public_key);
            tried_early = tried_early || (slot < NET_PAIRED_LINKS_MAX && links->links[slot].client.state != NetClientState::idle);
        }
        check(most <= NET_PAIRED_LINKS_REMOTE_MAX && !tried_early,
              "slots: a fifth link through the beacon waits while four instances are held");
        bool tried = false;
        start = net_seconds();
        while (!tried && net_seconds() - start < 3.0 * NET_PAIRED_LINK_DROP_SECONDS)
        {
            pump_once(loop);
            std::lock_guard<std::mutex> guard(links->lock);
            uint32_t slot = slot_of(links, loop->host_key.public_key);
            tried = slot < NET_PAIRED_LINKS_MAX && links->links[slot].client.state != NetClientState::idle;
        }
        check(tried, "slots: ... and tries once the let-go ones are destroyed");
        check(rtc_count(links) <= NET_PAIRED_LINKS_REMOTE_MAX, "slots: never more instances than the cap");
    }
    net_paired_links_stop(links);
    delete links;
    close_all(loop);
    light_destroy(loop);
}

int main(int argc, char** argv)
{
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    check(NET_MAX_SESSIONS == 8 && NET_MAX_PEERS >= NET_MAX_SESSIONS + NET_MAX_LINKS + NET_MAX_WAITING_PEERS,
          "the transport has room for 8 sessions, the links and the waiting");
    if (argc > 1)
    {
        host_fs_make_directories(argv[1]);
        test_link_invisible(argv[1]);
        test_links_dont_count(argv[1]);
        test_host_vanishes(argv[1]);
        test_phone_vanishes(argv[1]);
        test_refusals(argv[1]);
        test_slots(argv[1]);
    }
    else
    {
        std::printf("FAIL no scratch folder given\n");
        g_failures++;
    }
    net_shutdown();
    if (g_failures == 0)
    {
        std::printf("net light link: all checks passed\n");
    }
    return g_failures == 0 ? 0 : 1;
}
