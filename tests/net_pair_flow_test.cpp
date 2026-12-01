// Checks pairing's steps (net_pair_flow.h, review u33): PAIR A DEVICE's
// NetPairTry over a fake connection that records what it is asked (every
// step, the time-out from the press, each refusal's notice key), then over a
// real NetAccess + NetClient on loopback (LAN pairing with one wrong code, a
// device that knew us, a refusal taken within one frame).
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "net_pair_flow.h"
#include "host_fs.h"

static int g_failures = 0;

static void check(bool condition, const char* what)
{
    if (!condition)
    {
        std::printf("FAIL %s\n", what);
        g_failures++;
    }
}

// --- A fake connection ----------------------------------------------------------

struct FakeLink
{
    bool       connect_ok = true;
    bool       beacon_ok = true;
    bool       enter_ok = true;
    uint32_t   connects = 0;
    uint32_t   beacons = 0;
    uint32_t   enters = 0;
    uint32_t   closes = 0;
    NetAddress address;
    char       code[NET_PAIR_CODE_DIGITS + 1] = {};
};

static bool fake_connect(void* user, NetAddress address)
{
    FakeLink* link = static_cast<FakeLink*>(user);
    link->connects++;
    link->address = address;
    return link->connect_ok;
}

static bool fake_pair_beacon(void* user, const char* code)
{
    FakeLink* link = static_cast<FakeLink*>(user);
    link->beacons++;
    std::snprintf(link->code, sizeof(link->code), "%s", code);
    return link->beacon_ok;
}

static bool fake_enter_code(void* user, const char* code)
{
    FakeLink* link = static_cast<FakeLink*>(user);
    link->enters++;
    std::snprintf(link->code, sizeof(link->code), "%s", code);
    return link->enter_ok;
}

static void fake_close(void* user)
{
    FakeLink* link = static_cast<FakeLink*>(user);
    link->closes++;
}

static NetPairLinkCalls fake_calls(FakeLink* link)
{
    NetPairLinkCalls calls;
    calls.user = link;
    calls.connect = fake_connect;
    calls.pair_beacon = fake_pair_beacon;
    calls.enter_code = fake_enter_code;
    calls.close = fake_close;
    return calls;
}

static NetFoundDevice found_device(const char* name, uint16_t port)
{
    NetFoundDevice found;
    found.name = name;
    found.kind = NetAppKind::piccoletto;
    found.offers = NET_CAP_SHARE;
    net_address_from_text("127.0.0.1", port, &found.address);
    return found;
}

static NetClientEvent code_needed_event(const char* host, uint8_t key_byte, bool retry)
{
    NetClientEvent event;
    event.type = NetClientEventType::code_needed;
    net_device_info_set_name(&event.host, host);
    event.host_signed = true;
    std::memset(event.host_key, key_byte, NET_KEY_SIZE);
    event.retry = retry;
    return event;
}

static NetClientEvent ready_event(const char* host, uint8_t key_byte, bool newly_paired, NetCaps caps)
{
    NetClientEvent event;
    event.type = NetClientEventType::ready;
    net_device_info_set_name(&event.host, host);
    std::memset(event.host_key, key_byte, NET_KEY_SIZE);
    event.newly_paired = newly_paired;
    event.caps = caps;
    return event;
}

static NetClientEvent refused_event(NetClientRefusal refusal)
{
    NetClientEvent event;
    event.type = NetClientEventType::refused;
    event.refusal = refusal;
    return event;
}

static bool key_is(const uint8_t* key, uint8_t byte)
{
    for (size_t i = 0; i < NET_KEY_SIZE; i++)
    {
        if (key[i] != byte)
        {
            return false;
        }
    }
    return true;
}

// --- PAIR A DEVICE, step by step -------------------------------------------------

// On this network: the row, the code shown there, a wrong code, then right.
static void test_try_lan()
{
    FakeLink link;
    NetPairLinkCalls calls = fake_calls(&link);
    NetPairTry t;
    t.notice = NetPairNotice::timed_out;   // the last try's: a start clears it
    t.refusal = NetClientRefusal::refused;
    NetFoundDevice found = found_device("ANA'S PHONE", 4000);

    check(net_pair_try_start_device(&t, &calls, &found, 10.0), "lan: started");
    check(t.step == NetPairStep::typing && !t.internet && t.connection_started && t.since == 10.0,
          "lan: typing, since the press");
    check(link.connects == 1 && net_address_equal(link.address, found.address), "lan: connect to the row's address");
    check(std::strcmp(t.host.name, "ANA'S PHONE") == 0 && t.host.kind == NetAppKind::piccoletto &&
              t.host.offers == NET_CAP_SHARE,
          "lan: the host from the row");
    check(t.notice == NetPairNotice::none && t.refusal == NetClientRefusal::none &&
              net_pair_try_notice_key(&t)[0] == '\0',
          "lan: the last notice is gone");
    check(!net_pair_try_start_device(&t, &calls, &found, 11.0) && !net_pair_try_start_code(&t, 11.0) &&
              link.connects == 1 && t.since == 10.0,
          "lan: no second start while one runs");

    // Nothing to type to before the device shows its code.
    check(!net_pair_try_submit(&t, &calls, "123456789") && link.enters == 0 && link.beacons == 0 &&
              t.step == NetPairStep::typing,
          "lan: a code before the device asked goes nowhere");

    NetClientEvent event = code_needed_event("ANA", 7, false);
    check(net_pair_try_take(&t, &event, 11.0) == NetPairTryNews::code_asked && t.code_asked &&
              t.step == NetPairStep::typing && !t.wrong,
          "lan: code_needed: the boxes take the code");
    check(std::strcmp(t.host.name, "ANA") == 0 && t.host_signed && key_is(t.host_key, 7),
          "lan: who, as it says, with its key");

    check(!net_pair_try_submit(&t, &calls, "12345678") && !net_pair_try_submit(&t, &calls, "12345678x") &&
              link.enters == 0,
          "lan: not 9 digits: not sent");
    link.enter_ok = false;
    check(!net_pair_try_submit(&t, &calls, "123456789") && link.enters == 1 && t.step == NetPairStep::typing &&
              t.notice == NetPairNotice::none,
          "lan: a code the connection didn't take: still typing, no notice");
    link.enter_ok = true;
    check(net_pair_try_submit(&t, &calls, "123456789") && link.enters == 2 &&
              std::strcmp(link.code, "123456789") == 0 && t.step == NetPairStep::checking && !t.code_asked,
          "lan: submitted: checking");
    check(!net_pair_try_submit(&t, &calls, "123456789") && link.enters == 2, "lan: no second code while checking");

    event = code_needed_event("ANA", 7, true);
    check(net_pair_try_take(&t, &event, 12.0) == NetPairTryNews::code_wrong && t.step == NetPairStep::typing &&
              t.wrong && t.code_asked,
          "lan: wrong code: typing again, `wrong`");
    check(std::strcmp(net_pair_wrong_code_key(), "net_pair_wrong_code") == 0 &&
              std::strcmp(net_pair_wrong_code_english(), "INCORRECT CODE, TYPE THE NEW ONE") == 0,
          "lan: the wrong line's key and words");
    check(net_pair_try_submit(&t, &calls, "987654321") && link.enters == 3 && !t.wrong &&
              t.step == NetPairStep::checking,
          "lan: the new code: checking");

    event = ready_event("ANA", 7, true, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(net_pair_try_take(&t, &event, 13.0) == NetPairTryNews::paired && t.step == NetPairStep::done &&
              t.newly_paired && t.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM) && key_is(t.host_key, 7),
          "lan: ready: done, newly paired, what it lets us use, its key");
    event = {};
    event.type = NetClientEventType::caps;
    event.caps = NET_CAP_STREAM;
    check(net_pair_try_take(&t, &event, 14.0) == NetPairTryNews::none && t.caps == NET_CAP_STREAM,
          "lan: done follows what it lets us use");
    event = refused_event(NetClientRefusal::connection);
    check(net_pair_try_take(&t, &event, 14.0) == NetPairTryNews::none && t.step == NetPairStep::done,
          "lan: done ignores the rest");
    check(!net_pair_try_expire(&t, &calls, 10.0 + 10000.0) && t.step == NetPairStep::done, "lan: done never times out");

    // DONE with FILE TRANSFER open keeps the connection.
    net_pair_try_leave(&t, &calls, true);
    check(t.step == NetPairStep::list && link.closes == 0 && !t.connection_started, "lan: DONE, connection kept");

    // A device that knew us: ready at once, without a code.
    check(net_pair_try_start_device(&t, &calls, &found, 20.0), "lan again: started");
    event = ready_event("ANA", 7, false, NET_CAP_GAMEPAD);
    check(net_pair_try_take(&t, &event, 20.5) == NetPairTryNews::paired && t.step == NetPairStep::done &&
              !t.newly_paired,
          "lan again: ready while typing: done, it knew us");
    net_pair_try_leave(&t, &calls, false);
    check(t.step == NetPairStep::list && link.closes == 1, "lan again: DONE, nothing uses it: closed");

    // A connect that can't start ends the try at once: refused, connection.
    link.connect_ok = false;
    check(!net_pair_try_start_device(&t, &calls, &found, 30.0), "no connect: false");
    check(t.step == NetPairStep::list && t.notice == NetPairNotice::refused &&
              t.refusal == NetClientRefusal::connection && t.notice_at == 30.0 &&
              std::strcmp(net_pair_try_notice_key(&t), "net_refused_connection") == 0,
          "no connect: the list, refused (connection)");
    check(link.closes == 1, "no connect: nothing to close");
}

// ENTER A CODE: the code first, through the beacon; a wrong one comes back as
// code_needed on the same connection.
static void test_try_internet()
{
    FakeLink link;
    NetPairLinkCalls calls = fake_calls(&link);
    NetPairTry t;
    check(net_pair_try_start_code(&t, 5.0), "internet: started");
    check(t.step == NetPairStep::typing && t.internet && !t.connection_started && t.since == 5.0 &&
              t.host.name[0] == '\0' && link.connects == 0,
          "internet: typing at once, no connection, nobody yet");

    link.beacon_ok = false;
    check(!net_pair_try_submit(&t, &calls, "111222333") && link.beacons == 1 && t.step == NetPairStep::typing &&
              !t.connection_started && t.notice == NetPairNotice::none,
          "internet: the beacon call failed: still typing, not a refusal");
    link.beacon_ok = true;
    check(net_pair_try_submit(&t, &calls, "111222333") && link.beacons == 2 && link.enters == 0 &&
              t.connection_started && t.step == NetPairStep::checking,
          "internet: submitted through the beacon: checking");

    NetClientEvent event = code_needed_event("LIVING ROOM", 3, true);
    check(net_pair_try_take(&t, &event, 6.0) == NetPairTryNews::code_wrong && t.wrong &&
              std::strcmp(t.host.name, "LIVING ROOM") == 0 && key_is(t.host_key, 3),
          "internet: wrong: typing again, now we know who");
    check(net_pair_try_submit(&t, &calls, "444555666") && link.enters == 1 && link.beacons == 2,
          "internet: the second code goes on the same connection");
    event = ready_event("LIVING ROOM", 3, true, NET_CAP_STREAM);
    check(net_pair_try_take(&t, &event, 7.0) == NetPairTryNews::paired && t.step == NetPairStep::done,
          "internet: done");
    net_pair_try_leave(&t, &calls, false);
    check(link.closes == 1, "internet: left: closed");

    // CANCEL before any code: no connection to close.
    check(net_pair_try_start_code(&t, 8.0), "internet cancel: started");
    net_pair_try_leave(&t, &calls, false);
    check(t.step == NetPairStep::list && link.closes == 1, "internet cancel: nothing to close");
}

// Each refusal ends the try with its own notice key; unknown_host asks to
// remove us there first; a refusal without a reason, or a close, is failed.
static void test_try_refusals()
{
    FakeLink link;
    NetPairLinkCalls calls = fake_calls(&link);
    NetFoundDevice found = found_device("HOST", 4001);
    const NetClientRefusal all[] = {
        NetClientRefusal::not_paired,     NetClientRefusal::pairing_closed,     NetClientRefusal::wrong_code,
        NetClientRefusal::refused,        NetClientRefusal::unknown_host,       NetClientRefusal::connection,
        NetClientRefusal::beacon_unreachable, NetClientRefusal::host_offline, NetClientRefusal::no_route,
        NetClientRefusal::guest_full,     NetClientRefusal::guest_link,         NetClientRefusal::guest_kicked,
    };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
    {
        NetPairTry t;
        net_pair_try_start_device(&t, &calls, &found, 1.0);
        if (i % 2 == 1)
        {
            NetClientEvent asked = code_needed_event("HOST", 1, false);
            net_pair_try_take(&t, &asked, 1.5);
            net_pair_try_submit(&t, &calls, "123123123");   // refused while checking, too
        }
        NetClientEvent event = refused_event(all[i]);
        char what[128];
        std::snprintf(what, sizeof(what), "refusal %s: ended, refused, its key", net_client_refusal_key(all[i]));
        const char* want = all[i] == NetClientRefusal::unknown_host ? "net_pair_remove_first"
                                                                    : net_client_refusal_key(all[i]);
        check(net_pair_try_take(&t, &event, 2.0) == NetPairTryNews::ended && t.step == NetPairStep::list &&
                  t.notice == NetPairNotice::refused && t.refusal == all[i] && t.notice_at == 2.0 &&
                  std::strcmp(net_pair_try_notice_key(&t), want) == 0 &&
                  net_pair_try_notice_english(&t)[0] != '\0',
              what);
    }
    NetPairTry t;
    net_pair_try_start_device(&t, &calls, &found, 1.0);
    NetClientEvent event = refused_event(NetClientRefusal::unknown_host);
    net_pair_try_take(&t, &event, 2.0);
    check(std::strcmp(net_pair_try_notice_english(&t), "REMOVE THIS DEVICE ON IT FIRST") == 0,
          "unknown_host: its words");
    check(t.code_asked == false && t.connection_started == false && t.host.name[0] == '\0',
          "an ended try keeps only its notice");

    net_pair_try_start_device(&t, &calls, &found, 3.0);
    event = refused_event(NetClientRefusal::none);
    check(net_pair_try_take(&t, &event, 4.0) == NetPairTryNews::ended && t.notice == NetPairNotice::failed &&
              std::strcmp(net_pair_try_notice_key(&t), "net_pair_failed") == 0 &&
              std::strcmp(net_pair_try_notice_english(&t), "PAIRING FAILED") == 0,
          "refused with no reason: failed");
    net_pair_try_start_device(&t, &calls, &found, 5.0);
    event = {};
    event.type = NetClientEventType::closed;
    check(net_pair_try_take(&t, &event, 6.0) == NetPairTryNews::ended && t.notice == NetPairNotice::failed,
          "closed while waiting: failed");

    // Events with no try running change nothing (the feeder drops stale ones;
    // these are the rest).
    event = ready_event("HOST", 1, true, 0);
    check(net_pair_try_take(&t, &event, 7.0) == NetPairTryNews::none && t.step == NetPairStep::list &&
              t.notice == NetPairNotice::failed,
          "no try: ready ignored");
    event = code_needed_event("HOST", 1, false);
    check(net_pair_try_take(&t, &event, 7.0) == NetPairTryNews::none && !t.code_asked, "no try: code_needed ignored");
    check(link.closes == 0, "refusals: the connection closed itself, nothing to close");
}

// The 5 minutes count from the press (the start's `now`), typing and checking
// alike; they close the connection when there is one.
static void test_try_expire()
{
    FakeLink link;
    NetPairLinkCalls calls = fake_calls(&link);
    NetFoundDevice found = found_device("HOST", 4002);
    const double wait = static_cast<double>(NET_PAIR_WAIT_SECONDS);
    NetPairTry t;
    check(!net_pair_try_expire(&t, &calls, 1.0e6), "expire: nothing running, nothing");

    net_pair_try_start_device(&t, &calls, &found, 100.0);
    check(!net_pair_try_expire(&t, &calls, 100.0 + wait - 0.5) && t.step == NetPairStep::typing,
          "expire: typing, not yet");
    check(net_pair_try_expire(&t, &calls, 100.0 + wait), "expire: typing, 5 minutes after the press");
    check(t.step == NetPairStep::list && link.closes == 1 && t.notice == NetPairNotice::timed_out &&
              t.notice_at == 100.0 + wait && std::strcmp(net_pair_try_notice_key(&t), "net_pair_timed_out") == 0 &&
              std::strcmp(net_pair_try_notice_english(&t), "PAIRING TIMED OUT") == 0,
          "expire: closed, the list, timed out");

    // Checking: the time spent typing counts (the submit doesn't restart it).
    net_pair_try_start_device(&t, &calls, &found, 200.0);
    NetClientEvent event = code_needed_event("HOST", 2, false);
    net_pair_try_take(&t, &event, 210.0);
    net_pair_try_submit(&t, &calls, "123456789");
    check(t.step == NetPairStep::checking && !net_pair_try_expire(&t, &calls, 200.0 + wait - 1.0),
          "expire: checking, not yet");
    event = code_needed_event("HOST", 2, true);
    net_pair_try_take(&t, &event, 200.0 + wait - 0.5);   // a wrong code doesn't restart it either
    check(net_pair_try_expire(&t, &calls, 200.0 + wait) && link.closes == 2, "expire: from the press, not the submit");

    // ENTER A CODE with nothing typed: no connection to close.
    net_pair_try_start_code(&t, 300.0);
    check(net_pair_try_expire(&t, &calls, 300.0 + wait) && link.closes == 2 && t.notice == NetPairNotice::timed_out,
          "expire: internet, nothing typed: timed out, nothing to close");

    // Leaving keeps the notice; the next start clears it.
    net_pair_try_leave(&t, &calls, false);
    check(t.notice == NetPairNotice::timed_out, "leave: the notice stays");
    net_pair_try_start_code(&t, 400.0);
    check(t.notice == NetPairNotice::none, "start: the notice goes");
    net_pair_try_leave(&t, &calls, false);
    net_pair_try_start_device(&t, &calls, &found, 500.0);
    net_pair_try_leave(&t, &calls, true);
    check(link.closes == 3, "leave while typing: closed, even when the connection is kept for DONE");
}

// --- Over the real protocol ------------------------------------------------------

// The other device, played by the test: a NetAccess whose user shows each
// request's code (the typer reads it off "the screen").
struct RealHost
{
    NetAccess* access = nullptr;
    char       code[NET_PAIR_CODE_DIGITS + 1] = {};
    bool       code_fresh = false;
};

static bool client_connect(void* user, NetAddress address)
{
    return net_client_connect(static_cast<NetClient*>(user), address, true);
}

static bool client_pair_beacon(void* user, const char* code)
{
    (void)user;
    (void)code;
    return false;   // no beacon on loopback (net_beacon_test covers it)
}

static bool client_enter_code(void* user, const char* code)
{
    return net_client_enter_code(static_cast<NetClient*>(user), code);
}

static void client_close(void* user)
{
    net_client_close(static_cast<NetClient*>(user));
}

static void real_host_poll(RealHost* host)
{
    NetAccessEvent event;
    while (net_access_poll(host->access, &event))
    {
        if (event.type == NetAccessEventType::pairing_requested)
        {
            std::snprintf(host->code, sizeof(host->code), "%s", event.code);
            host->code_fresh = true;
        }
    }
}

// Polls both sides; the client's events go to the try as they come (one frame
// each), until `until` or `milliseconds`.
static void real_pump(RealHost* host, NetClient* client, NetPairTry* t, NetPairTryNews until, int milliseconds)
{
    for (int i = 0; i < milliseconds / 10; i++)
    {
        real_host_poll(host);
        NetClientEvent event;
        bool reached = false;
        while (net_client_poll(client, &event))
        {
            reached = net_pair_try_take(t, &event, net_seconds()) == until || reached;
        }
        if (reached)
        {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

static void test_try_real(const char* folder)
{
    std::string host_trust = std::string(folder) + "/flow_host_devices.cfg";
    std::string client_trust = std::string(folder) + "/flow_client_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    NetDeviceInfo host_info;
    net_device_info_set_name(&host_info, "FLOW HOST");
    host_info.offers = NET_CAPS_ALL;
    host_info.uses = NET_CAPS_ALL;
    NetDeviceInfo client_info;
    net_device_info_set_name(&client_info, "FLOW CLIENT");
    client_info.kind = NetAppKind::piccoletto;
    client_info.uses = NET_CAP_GAMEPAD | NET_CAP_STREAM;
    RealHost host;
    host.access = new NetAccess();
    NetClient* client = new NetClient();
    check(net_access_create(host.access, 0, &host_info, &host_key, host_trust.c_str()), "real: host created");
    check(net_client_create(client, &client_key, &client_info, client_trust.c_str()), "real: client created");
    NetPairLinkCalls calls;
    calls.user = client;
    calls.connect = client_connect;
    calls.pair_beacon = client_pair_beacon;
    calls.enter_code = client_enter_code;
    calls.close = client_close;
    NetFoundDevice found = found_device("FLOW HOST (LIST)", net_host_port(&host.access->session.host));

    // LAN pairing with one wrong code.
    NetPairTry t;
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "real: started");
    real_pump(&host, client, &t, NetPairTryNews::code_asked, 3000);
    check(t.step == NetPairStep::typing && t.code_asked && std::strcmp(t.host.name, "FLOW HOST") == 0 &&
              std::memcmp(t.host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "real: the device shows its code; who, by key");
    for (int i = 0; i < 300 && !host.code_fresh; i++)
    {
        real_pump(&host, client, &t, NetPairTryNews::none, 10);   // its request reaches the screen
    }
    char typed[NET_PAIR_CODE_DIGITS + 1];
    std::snprintf(typed, sizeof(typed), "%s", host.code);
    typed[8] = typed[8] == '9' ? '0' : static_cast<char>(typed[8] + 1);
    host.code_fresh = false;
    check(net_pair_try_submit(&t, &calls, typed) && t.step == NetPairStep::checking, "real: a wrong code: checking");
    real_pump(&host, client, &t, NetPairTryNews::code_wrong, 3000);
    check(t.step == NetPairStep::typing && t.wrong && t.code_asked, "real: wrong: typing again");
    for (int i = 0; i < 300 && !host.code_fresh; i++)
    {
        real_pump(&host, client, &t, NetPairTryNews::none, 10);
    }
    check(host.code_fresh, "real: a new code shown there");
    check(net_pair_try_submit(&t, &calls, host.code), "real: the new code");
    real_pump(&host, client, &t, NetPairTryNews::paired, 3000);
    check(t.step == NetPairStep::done && t.newly_paired && t.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM) &&
              std::memcmp(t.host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "real: done, newly paired, with what it lets us use");
    net_pair_try_leave(&t, &calls, false);
    real_pump(&host, client, &t, NetPairTryNews::ended, 300);
    check(client->state == NetClientState::idle, "real: DONE, nothing uses it: closed");
    check(t.step == NetPairStep::list && t.notice == NetPairNotice::none, "real: our close gives no notice");

    // Again: it knows us now.
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "real again: started");
    real_pump(&host, client, &t, NetPairTryNews::paired, 3000);
    check(t.step == NetPairStep::done && !t.newly_paired, "real again: done, it knew us");
    net_pair_try_leave(&t, &calls, false);
    real_pump(&host, client, &t, NetPairTryNews::ended, 300);

    // The host forgets us and isn't pairing: the refusal comes back within a
    // few milliseconds. The app's frame comes after it: every event of the
    // connection is taken at once, and the try still ends with the reason.
    net_access_remove_device(host.access, 0);
    host.access->accept_pairing = false;
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "one frame: started");
    std::vector<NetClientEvent> events;
    for (int i = 0; i < 300 && client->state != NetClientState::idle; i++)
    {
        real_host_poll(&host);
        NetClientEvent event;
        while (net_client_poll(client, &event))
        {
            events.push_back(event);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(client->state == NetClientState::idle && !events.empty(), "one frame: refused before the next frame");
    check(t.step == NetPairStep::typing, "one frame: the try hasn't seen it yet");
    NetPairTryNews news = NetPairTryNews::none;
    for (size_t i = 0; i < events.size(); i++)
    {
        NetPairTryNews one = net_pair_try_take(&t, &events[i], net_seconds());
        news = one != NetPairTryNews::none ? one : news;
    }
    check(news == NetPairTryNews::ended && t.step == NetPairStep::list && t.notice == NetPairNotice::refused &&
              t.refusal == NetClientRefusal::pairing_closed &&
              std::strcmp(net_pair_try_notice_key(&t), "net_refused_pairing_closed") == 0,
          "one frame: the list, refused (pairing_closed)");

    net_client_destroy(client);
    net_access_destroy(host.access);
    delete client;
    delete host.access;
}

int main(int argc, char** argv)
{
    test_try_lan();
    test_try_internet();
    test_try_refusals();
    test_try_expire();
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    if (argc > 1)
    {
        host_fs_make_directories(argv[1]);
        test_try_real(argv[1]);
    }
    else
    {
        std::printf("FAIL no scratch folder given (the real protocol not checked)\n");
        g_failures++;
    }
    net_shutdown();
    if (g_failures == 0)
    {
        std::printf("net pair flow: all checks passed\n");
    }
    return g_failures == 0 ? 0 : 1;
}
