// Light paired links (net_access.h, net_paired_links.h; Andrés, 2026-12-17):
// a link (link_hello) takes none of the host's 8 session places, is invisible
// to the host's frontend (no event, not authorized, nothing sent to it), is
// one per device, still hears grant changes and FORGET, stays up beside a
// real session, and tells both ends within about a second that the other one
// went silent. The review of 2026-12-17: a full host says so (`full`: SESSION
// FULL for a session); a link refused or closed on purpose waits longer at
// each try; a slot let go has its client destroyed, and links hold no more
// WebRTC instances than NET_PAIRED_LINKS_REMOTE_MAX.
//
// The timers of 2026-12-17 (net_timing.h; Andrés): a link silent for 1 s is
// RECONNECTING for 30 s, then gone; a real session holds through a silence
// (5 s here) on both ends, says how long it has been silent, and closes only
// after 60 s.
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include <enet.h>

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
    bool poll_session = true;   // false: its session stops answering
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
    uint32_t host_replaced = NET_NO_PEER;   // the last `authorized`'s replaced peer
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
                loop->host_replaced = event.replaced;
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
        if (loop->phones[i]->poll_session)
        {
            client_take(loop->phones[i], &loop->phones[i]->session, false);
        }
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
        net_client_set_timeout(&phone->link, NET_LINK_PING_MS, NET_LINK_TIMEOUT_MS);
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

// NetPairedLinks for phone `i` of `loop`, holding a link to its host.
static NetPairedLinks* links_start(LightLoop* loop, uint32_t i)
{
    NetPairedLinks* links = new NetPairedLinks();
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(net_paired_links_start(links, &loop->phones[i]->key, &phone_info, loop->phones[i]->trust_path.c_str()),
          "the phone's paired links start");
    NetPairedLinkWant want;
    std::memcpy(want.key, loop->host_key.public_key, NET_KEY_SIZE);
    want.address = loop->address;
    net_paired_links_sync(links, &want, 1);
    return links;
}

static void links_stop(NetPairedLinks* links)
{
    net_paired_links_stop(links);
    delete links;
}

// Pumps until the paired link to the host is up (or not, `want`), at most `seconds`.
static bool pump_until_up(LightLoop* loop, NetPairedLinks* links, bool want, double seconds)
{
    double start = net_seconds();
    while (net_paired_links_up(links, loop->host_key.public_key) != want && net_seconds() - start < seconds)
    {
        pump_once(loop);
    }
    return net_paired_links_up(links, loop->host_key.public_key) == want;
}

// The host goes silent for 5 s in the middle of a mode (Andrés, 2026-12-17):
// the link says so within a second, timed out, and NetPairedLinks calls it
// RECONNECTING; the session doesn't close: it says it's silent (the phone
// shows CONNECTING held) and simply goes on when the host answers again,
// and the link is up again soon after.
static void test_host_silent(const char* folder)
{
    LightLoop* loop = light_create(folder, "host_silent");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    connect_link(loop, 0);
    NetPairedLinks* links = links_start(loop, 1);
    pump_for(loop, 600);
    check(phone->session_ready && phone->link_ready, "host silent: session and link are up");
    check(pump_until_up(loop, links, true, 2.0), "host silent: the paired link is up");
    check(net_client_silent_ms(&phone->session) < NET_SESSION_SILENT_MS, "host silent: the session isn't silent yet");
    loop->poll_host = false;   // it stops answering (no goodbye)
    double start = net_seconds();
    double link_gone = pump_until(loop, &phone->link_closed, 3.0);
    check(link_gone >= 0.0 && link_gone < 1.3 && phone->link_timed_out,
          "host silent: the link times out within about a second");
    bool reconnecting = false;
    double reconnecting_at = -1.0;
    while (net_seconds() - start < 2.0 && !reconnecting)
    {
        pump_once(loop);
        reconnecting = net_paired_links_reconnecting(links, loop->host_key.public_key);
        reconnecting_at = net_seconds() - start;
    }
    check(reconnecting && !net_paired_links_up(links, loop->host_key.public_key),
          "host silent: the paired link is RECONNECTING after about a second");
    bool silent_seen = false;
    while (net_seconds() - start < 5.0)
    {
        pump_once(loop);
        silent_seen = silent_seen || net_client_silent_ms(&phone->session) >= NET_SESSION_SILENT_MS;
    }
    uint32_t silent_ms = net_client_silent_ms(&phone->session);
    std::printf("host silent: link down after %.3f s, RECONNECTING after %.3f s, the session silent for %u ms at 5 s\n",
                link_gone, reconnecting_at, static_cast<unsigned>(silent_ms));
    check(silent_seen && silent_ms >= 4000, "host silent: the session says it has been silent");
    check(!phone->session_closed, "host silent: the session survives 5 s of silence");
    check(net_paired_links_reconnecting(links, loop->host_key.public_key), "host silent: still RECONNECTING at 5 s");
    loop->poll_host = true;
    double back_start = net_seconds();
    while (net_client_silent_ms(&phone->session) >= NET_SESSION_SILENT_MS && net_seconds() - back_start < 2.0)
    {
        pump_once(loop);
    }
    check(net_client_silent_ms(&phone->session) < NET_SESSION_SILENT_MS && !phone->session_closed &&
              phone->session.state == NetClientState::ready,
          "host silent: the host answers again and the session just goes on");
    check(pump_until_up(loop, links, true, 3.0) && !net_paired_links_reconnecting(links, loop->host_key.public_key),
          "host silent: the paired link is up again (ONLINE)");
    check(loop->host_closed == 0, "host silent: the host never let the session go");
    links_stop(links);
    close_all(loop);
    light_destroy(loop);
}

// The phone goes silent for 5 s in the middle of a mode: the host says how
// long (its pads at rest meanwhile), keeps its session and place, and it
// goes on when the phone answers again.
static void test_phone_silent(const char* folder)
{
    LightLoop* loop = light_create(folder, "phone_silent");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    pump_for(loop, 600);
    uint32_t peer = peer_of(loop, 0, NetAccessPeerState::authorized);
    check(phone->session_ready && peer != NET_NO_PEER, "phone silent: the session is up");
    phone->poll_session = false;   // it stops answering (no goodbye)
    double start = net_seconds();
    double silent_at = -1.0;
    while (net_seconds() - start < 5.0)
    {
        pump_once(loop);
        if (silent_at < 0.0 && net_access_peer_silent_ms(&loop->host, peer) >= NET_SESSION_SILENT_MS)
        {
            silent_at = net_seconds() - start;
        }
    }
    std::printf("phone silent: the host saw it silent after %.3f s\n", silent_at);
    check(silent_at >= 0.4 && silent_at < 1.6, "phone silent: the host sees it silent about a second after its last word");
    check(loop->host_closed == 0 && net_access_session_count(&loop->host) == 1,
          "phone silent: the host keeps its session (and place) through 5 s");
    phone->poll_session = true;
    double back_start = net_seconds();
    while (net_access_peer_silent_ms(&loop->host, peer) >= NET_SESSION_SILENT_MS && net_seconds() - back_start < 2.0)
    {
        pump_once(loop);
    }
    check(net_access_peer_silent_ms(&loop->host, peer) < NET_SESSION_SILENT_MS && loop->host_closed == 0 &&
              !phone->session_closed,
          "phone silent: it answers again and the session just goes on");
    close_all(loop);
    light_destroy(loop);
}

// Review 2026-12-17 (2), 1: a session closed while it's silent (the phone
// leaves a mode in its hold) is let go within NET_HOST_CLOSE_GRACE_MS, not
// at the hold's end: a new connection never waits on it.
static void test_close_while_silent(const char* folder)
{
    LightLoop* loop = light_create(folder, "close_silent");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    pump_for(loop, 600);
    check(phone->session_ready, "close silent: the session is up");
    loop->poll_host = false;
    pump_for(loop, 3000);
    check(net_client_silent_ms(&phone->session) >= NET_SESSION_SILENT_MS && phone->session.state == NetClientState::ready,
          "close silent: the session is silent, held");
    net_client_close(&phone->session);
    double start = net_seconds();
    while (phone->session.state != NetClientState::idle && net_seconds() - start < 5.0)
    {
        pump_once(loop);
    }
    double closed = net_seconds() - start;
    std::printf("close silent: the client was idle %.3f s after the close\n", closed);
    check(phone->session.state == NetClientState::idle && closed < 1.5,
          "close silent: a silent session closed is let go within about a second");
    loop->poll_host = true;
    pump_for(loop, 200);
    connect_session(loop, 0);
    check(pump_until(loop, &phone->session_ready, 3.0) >= 0.0, "close silent: a new connection gets in at once");
    close_all(loop);
    light_destroy(loop);
}

// Review 2026-12-17 (2), 2: the same device comes back (a new connection,
// its older session silent and still held on the host): the older one is
// closed at once, the new one takes its place (`replaced`), never a second
// place, and no `closed` comes for the older one.
static void test_device_back(const char* folder)
{
    LightLoop* loop = light_create(folder, "device_back");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    pump_for(loop, 600);
    uint32_t old_peer = peer_of(loop, 0, NetAccessPeerState::authorized);
    check(phone->session_ready && old_peer != NET_NO_PEER, "device back: the first session is up");
    phone->poll_session = false;   // its old connection goes silent (the phone lost it)
    pump_for(loop, 2000);
    // The phone again, on a new connection (as after a restart).
    NetDeviceInfo phone_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    NetClient again;
    check(net_client_create(&again, &phone->key, &phone_info, phone->trust_path.c_str()), "device back: a new client");
    check(net_client_connect(&again, loop->address, false), "device back: it connects");
    uint32_t authorized_before = loop->host_authorized;
    bool ready = false;
    double start = net_seconds();
    while (!ready && net_seconds() - start < 3.0)
    {
        pump_once(loop);
        NetClientEvent event;
        while (net_client_poll(&again, &event))
        {
            ready = ready || event.type == NetClientEventType::ready;
        }
    }
    uint32_t new_peer = peer_of(loop, 0, NetAccessPeerState::authorized);
    check(ready && loop->host_authorized == authorized_before + 1, "device back: the new session is authorized");
    check(new_peer != NET_NO_PEER && new_peer != old_peer && loop->host_replaced == old_peer,
          "device back: ... replacing the older one (authorized's `replaced`)");
    check(net_access_session_count(&loop->host) == 1, "device back: one place, not two");
    pump_for(loop, 1500);
    check(loop->host_closed == 0, "device back: no `closed` for the older session");
    check(net_access_session_count(&loop->host) == 1 && peer_of(loop, 0, NetAccessPeerState::authorized) == new_peer,
          "device back: the new session holds the one place");
    net_client_close(&again);
    for (int i = 0; i < 40 && again.state != NetClientState::idle; i++)
    {
        pump_for(loop, 50);
        NetClientEvent event;
        while (net_client_poll(&again, &event))
        {
        }
    }
    net_client_destroy(&again);
    phone->poll_session = true;
    close_all(loop);
    light_destroy(loop);
}

// Review 2026-12-17 (2), 3: silence counts any datagram, not only acks.
// One way only (the phone sends its pads and never reads: what the host
// sends is lost, its pings never acked): the host keeps hearing it.
static void test_one_way(const char* folder)
{
    LightLoop* loop = light_create(folder, "one_way");
    Phone* phone = loop->phones[0];
    connect_session(loop, 0);
    pump_for(loop, 600);
    uint32_t peer = peer_of(loop, 0, NetAccessPeerState::authorized);
    check(phone->session_ready && peer != NET_NO_PEER, "one way: the session is up");
    phone->poll_session = false;
    double start = net_seconds();
    uint32_t most_silent = 0;
    uint8_t pad[8] = {};
    while (net_seconds() - start < 4.0)
    {
        net_client_send(&phone->session, NetChannel::input, pad, sizeof(pad));
        enet_host_flush(phone->session.session.host.enet);   // sent, nothing read
        pump_once(loop);
        uint32_t silent = net_access_peer_silent_ms(&loop->host, peer);
        most_silent = silent > most_silent ? silent : most_silent;
        pump_once(loop);
    }
    std::printf("one way: the host's longest silence from the phone %u ms\n", static_cast<unsigned>(most_silent));
    check(most_silent < 200, "one way: the host hears a phone whose pads come in (never silent)");
    check(loop->host_closed == 0, "one way: ... and keeps its session");
    phone->poll_session = true;
    close_all(loop);
    light_destroy(loop);
}

// The hold's end (60 s; Andrés, 2026-12-17), on both ends at once: in `gone`
// the host stops answering (the phone's session closes, timed out, and its
// paired link is RECONNECTING for 30 s, then not); in `quiet` the phone stops
// answering (the host lets its session go).
static void test_hold_ends(const char* folder)
{
    LightLoop* gone = light_create(folder, "hold_gone");
    LightLoop* quiet = light_create(folder, "hold_quiet");
    connect_session(gone, 0);
    connect_session(quiet, 0);
    NetPairedLinks* links = links_start(gone, 1);
    pump_for(gone, 300);
    pump_for(quiet, 300);
    check(pump_until_up(gone, links, true, 2.0), "hold: the paired link is up");
    check(gone->phones[0]->session_ready && quiet->phones[0]->session_ready, "hold: both sessions are up");
    gone->poll_host = false;
    quiet->phones[0]->poll_session = false;
    double start = net_seconds();
    double phone_closed = -1.0;
    double host_closed = -1.0;
    bool reconnecting_at_25 = false;
    bool reconnecting_at_33 = true;
    bool offline_early = false;
    double limit = static_cast<double>(NET_SESSION_HOLD_MS) / 1000.0 + 6.0;
    while (net_seconds() - start < limit && (phone_closed < 0.0 || host_closed < 0.0))
    {
        pump_once(gone);
        pump_once(quiet);
        double t = net_seconds() - start;
        if (phone_closed < 0.0 && gone->phones[0]->session_closed)
        {
            phone_closed = t;
        }
        if (host_closed < 0.0 && quiet->host_closed > 0)
        {
            host_closed = t;
        }
        bool reconnecting = net_paired_links_reconnecting(links, gone->host_key.public_key);
        if (t >= 2.0 && t < 29.0 && !reconnecting)
        {
            offline_early = true;
        }
        if (t >= 25.0 && t < 26.0)
        {
            reconnecting_at_25 = reconnecting_at_25 || reconnecting;
        }
        if (t >= 33.0 && t < 34.0)
        {
            reconnecting_at_33 = reconnecting_at_33 && reconnecting;
        }
    }
    std::printf("hold: the phone closed its session after %.3f s, the host after %.3f s\n", phone_closed, host_closed);
    double hold = static_cast<double>(NET_SESSION_HOLD_MS) / 1000.0;
    check(phone_closed >= hold - 1.0 && phone_closed < hold + 3.0,
          "hold: the phone closes a session silent for 60 s (not before)");
    check(gone->phones[0]->session.state == NetClientState::idle, "hold: ... and its client is idle");
    check(host_closed >= hold - 1.0 && host_closed < hold + 3.0,
          "hold: the host lets go of a session silent for 60 s (not before)");
    check(reconnecting_at_25 && !offline_early, "hold: the paired link is RECONNECTING through the first 30 s");
    check(!reconnecting_at_33 && !net_paired_links_up(links, gone->host_key.public_key) &&
              net_paired_links_failed(links, gone->host_key.public_key),
          "hold: ... then not any more (OFFLINE)");
    links_stop(links);
    gone->poll_host = true;
    quiet->phones[0]->poll_session = true;
    close_all(gone);
    close_all(quiet);
    light_destroy(gone);
    light_destroy(quiet);
}

// Review 2026-12-17, 1 and 2: a link refused (links full) is told so and
// waits longer at each try.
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
    check(refusals >= 2 && refusals <= 4, "refusals: a refused link waits 1, 2, 4... s (not a try every 0.25 s)");
    check(!net_paired_links_up(links, loop->host_key.public_key), "refusals: and isn't up");
    net_paired_links_stop(links);
    delete links;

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
    pump_for(loop, static_cast<int>((NET_LINK_DROP_SECONDS + NET_LINK_DROP_LATE_SECONDS) * 1000.0) + 300);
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
    pump_for(loop, static_cast<int>((NET_LINK_DROP_SECONDS + NET_LINK_DROP_LATE_SECONDS) * 1000.0) + 300);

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
        while (!tried && net_seconds() - start < 2.0 * (NET_LINK_DROP_SECONDS + NET_LINK_DROP_LATE_SECONDS))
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
        test_host_silent(argv[1]);
        test_phone_silent(argv[1]);
        test_close_while_silent(argv[1]);
        test_device_back(argv[1]);
        test_one_way(argv[1]);
        test_hold_ends(argv[1]);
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
