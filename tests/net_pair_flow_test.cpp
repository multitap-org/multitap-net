// Checks pairing's steps (net_pair_flow.h): PAIR A DEVICE's NetPairTry over a
// fake connection that records what it is asked (every step, the time-out from
// the press, each refusal's notice key), then over a real NetAccess + NetClient
// on loopback (LAN pairing with one wrong code, a device that knew us, a
// refusal taken within one frame). GENERATE PAIRING CODE's NetPairOffer event
// by event, then against a NetPairTry over the real protocol (a request with
// ticks, its 5 minutes, the shown code, its 5 minutes).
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
#include "test_check.h"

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
    NetAccess*    access = nullptr;
    char          code[NET_PAIR_CODE_DIGITS + 1] = {};
    bool          code_fresh = false;
    NetPairOffer* offer = nullptr;   // the host's showing side, when the test runs one
    uint32_t      news = 0;          // NET_PAIR_NEWS_* it returned since the test cleared it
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
        if (host->offer != nullptr)
        {
            host->news |= net_pair_offer_take(host->offer, &event, net_seconds());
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

// --- GENERATE PAIRING CODE and requests, event by event -----------------------------

static NetAccessEvent access_event(NetAccessEventType type, uint32_t peer)
{
    NetAccessEvent event;
    event.type = type;
    event.peer = peer;
    return event;
}

static NetAccessEvent request_event(uint32_t peer, const char* name, const char* code, NetCaps ticks, bool retry)
{
    NetAccessEvent event = access_event(NetAccessEventType::pairing_requested, peer);
    net_device_info_set_name(&event.info, name);
    event.info.kind = NetAppKind::piccoletto;
    event.signed_build = true;
    std::snprintf(event.code, sizeof(event.code), "%s", code);
    event.caps = ticks;
    event.retry = retry;
    return event;
}

static NetAccessEvent paired_event(uint32_t peer, const char* name, uint8_t key_byte, NetCaps caps)
{
    NetAccessEvent event = access_event(NetAccessEventType::paired, peer);
    net_device_info_set_name(&event.info, name);
    std::memset(event.key, key_byte, NET_KEY_SIZE);
    event.device = 0;
    event.caps = caps;
    return event;
}

// A request: one at a time; the same peer asking again keeps its ticks; it
// pairs, then says what it lets us use.
static void test_offer_request()
{
    NetPairOffer o;
    NetAccessEvent event = request_event(2, "ANA", "111111111", NET_CAP_GAMEPAD | NET_CAP_STREAM, false);
    check(net_pair_offer_take(&o, &event, 10.0) == 0 && o.request && o.request_fresh && o.request_peer == 2 &&
              std::strcmp(o.request_info.name, "ANA") == 0 && o.request_signed &&
              std::strcmp(o.request_code, "111111111") == 0 && o.request_grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM) &&
              o.request_since == 10.0,
          "request: up, with its code and the default ticks");
    check(!net_pair_offer_set_request_grants(&o, nullptr, 3, NET_CAP_STREAM) &&
              o.request_grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
          "request: another peer's ticks: no");
    check(net_pair_offer_set_request_grants(&o, nullptr, 2, NET_CAP_STREAM) && o.request_grants == NET_CAP_STREAM,
          "request: the ticks changed");
    o.request_fresh = false;   // the app raised its window

    event = request_event(5, "BOB", "222222222", NET_CAP_GAMEPAD, false);
    check(net_pair_offer_take(&o, &event, 11.0) == 0 && o.request_peer == 2 && !o.request_fresh &&
              std::strcmp(o.request_code, "111111111") == 0,
          "request: one at a time (another one waits for its turn)");

    event = request_event(2, "ANA", "333333333", NET_CAP_GAMEPAD | NET_CAP_STREAM, true);
    check(net_pair_offer_take(&o, &event, 12.0) == 0 && o.request_fresh && o.request_retry &&
              std::strcmp(o.request_code, "333333333") == 0 && o.request_grants == NET_CAP_STREAM &&
              o.request_since == 10.0,
          "request: asked again after a wrong code: the new code, the ticks kept, since when it came");

    event = access_event(NetAccessEventType::closed, 5);
    net_pair_offer_take(&o, &event, 12.5);
    check(o.request && o.request_peer == 2 && o.waiting_count == 0,
          "request: another peer's close: still up, and that one no longer waits");

    event = paired_event(2, "ANA", 9, NET_CAP_STREAM);
    event.signed_build = true;
    check(net_pair_offer_take(&o, &event, 13.0) == NET_PAIR_NEWS_PAIRED, "request: paired: PAIRED WITH news");
    check(!o.request && o.done && o.done_peer == 2 && std::strcmp(o.done_info.name, "ANA") == 0 && o.done_signed &&
              key_is(o.done_key, 9) && o.done_here == NET_CAP_STREAM && !o.done_there_known && o.done_since == 13.0,
          "request: PAIRED WITH: who, by key, what it may use here, NOT KNOWN YET there");

    event = access_event(NetAccessEventType::granted, 4);
    event.caps = NET_CAP_SHARE;
    net_pair_offer_take(&o, &event, 14.0);
    check(!o.done_there_known, "granted: another peer's: not ours");
    event = access_event(NetAccessEventType::granted, 2);
    event.caps = NET_CAP_SHARE;
    net_pair_offer_take(&o, &event, 14.0);
    check(o.done_there_known && o.done_there == NET_CAP_SHARE, "granted: what it lets us use there");

    // A device paired some other way (FILE TRANSFER's own request elsewhere):
    // not ours, nothing changes.
    net_pair_offer_end_done(&o);
    event = paired_event(6, "OTHER", 1, NET_CAP_GAMEPAD);
    check(net_pair_offer_take(&o, &event, 15.0) == 0 && !o.done, "paired: neither the request's nor the shown code's");

    // A request that goes (cancelled there, left): gone, no notice.
    event = request_event(7, "CARL", "444444444", NET_CAP_GAMEPAD, false);
    net_pair_offer_take(&o, &event, 16.0);
    NetAccessEvent closed = access_event(NetAccessEventType::closed, 7);
    check(net_pair_offer_take(&o, &closed, 17.0) == 0 && !o.request && o.notice == NetPairNotice::none,
          "closed: the request is gone, no notice");

    // Refused here (CANCEL): gone.
    net_pair_offer_take(&o, &event, 18.0);
    net_pair_offer_refuse(&o, nullptr);
    check(!o.request && o.request_code[0] == '\0', "refuse: gone");
}

// ANA's request (peer 2) up and BOB's (peer 5) waiting behind it.
static void two_requests(NetPairOffer* o)
{
    *o = {};
    NetAccessEvent event = request_event(2, "ANA", "111111111", NET_CAP_GAMEPAD, false);
    net_pair_offer_take(o, &event, 10.0);
    o->request_fresh = false;   // the app raised its window
    event = request_event(5, "BOB", "222222222", NET_CAP_STREAM, false);
    net_pair_offer_take(o, &event, 11.0);
}

static bool bob_is_up(const NetPairOffer* o, const char* code)
{
    return o->request && o->request_fresh && o->request_peer == 5 && std::strcmp(o->request_info.name, "BOB") == 0 &&
           std::strcmp(o->request_code, code) == 0 && o->request_grants == NET_CAP_STREAM && o->request_since == 11.0 &&
           o->waiting_count == 0 && o->waiting[0].event.code[0] == '\0';
}

// A second device that asks meanwhile comes up once the first one ended,
// however it ended: it asks only once, so nothing else would bring it.
static void test_offer_waiting()
{
    NetPairOffer o;
    two_requests(&o);
    check(o.request_peer == 2 && o.waiting_count == 1, "waiting: behind the one up");
    net_pair_offer_refuse(&o, nullptr);
    check(bob_is_up(&o, "222222222"), "waiting: up after a refusal, with its code, its ticks and since when it asked");

    NetAccessEventType ends[3] = {NetAccessEventType::closed, NetAccessEventType::pairing_failed,
                                  NetAccessEventType::request_expired};
    uint32_t news[3] = {0, NET_PAIR_NEWS_NOTICE, NET_PAIR_NEWS_NOTICE};
    for (int i = 0; i < 3; i++)
    {
        two_requests(&o);
        NetAccessEvent event = access_event(ends[i], 2);
        check(net_pair_offer_take(&o, &event, 20.0) == news[i] && bob_is_up(&o, "222222222"),
              "waiting: up after the first left, failed or timed out");
    }

    // Paired: PAIRED WITH first, for its ticks.
    two_requests(&o);
    NetAccessEvent event = paired_event(2, "ANA", 9, NET_CAP_GAMEPAD);
    check(net_pair_offer_take(&o, &event, 20.0) == NET_PAIR_NEWS_PAIRED && o.done && !o.request && o.waiting_count == 1,
          "waiting: not over PAIRED WITH");
    net_pair_offer_end_done(&o);
    check(!o.done && bob_is_up(&o, "222222222"), "waiting: up once PAIRED WITH is dismissed");

    // A wrong code typed meanwhile: its new code.
    two_requests(&o);
    event = request_event(5, "BOB", "333333333", NET_CAP_STREAM, true);
    net_pair_offer_take(&o, &event, 12.0);
    check(o.waiting_count == 1, "waiting: the same one again isn't another");
    net_pair_offer_refuse(&o, nullptr);
    check(bob_is_up(&o, "333333333") && o.request_retry, "waiting: up with its last code");

    // It left, or its time ran out, before its turn: never shown, no notice.
    NetAccessEventType gone[2] = {NetAccessEventType::closed, NetAccessEventType::request_expired};
    for (int i = 0; i < 2; i++)
    {
        two_requests(&o);
        event = access_event(gone[i], 5);
        check(net_pair_offer_take(&o, &event, 20.0) == 0 && o.request_peer == 2 && o.waiting_count == 0,
              "waiting: one that left or timed out no longer waits");
        net_pair_offer_refuse(&o, nullptr);
        check(!o.request && o.notice == NetPairNotice::none, "waiting: and isn't shown afterwards");
    }

    two_requests(&o);
    net_pair_offer_network_stopped(&o);
    check(!o.request && o.waiting_count == 0 && o.waiting[0].event.code[0] == '\0', "waiting: gone with the network");
}

// The waits the NetAccess times out, and the codes guessed too often.
static void test_offer_ends()
{
    NetPairOffer o;
    NetAccessEvent event = request_event(3, "ANA", "111111111", NET_CAP_GAMEPAD, false);
    net_pair_offer_take(&o, &event, 1.0);
    NetAccessEvent expired = access_event(NetAccessEventType::request_expired, 4);
    check(net_pair_offer_take(&o, &expired, 2.0) == 0 && o.request, "request_expired: another peer's: nothing");
    expired.peer = 3;
    check(net_pair_offer_take(&o, &expired, 301.0) == NET_PAIR_NEWS_NOTICE && !o.request &&
              o.notice == NetPairNotice::timed_out && o.notice_at == 301.0 &&
              std::strcmp(net_pair_offer_notice_key(&o), "net_pair_timed_out") == 0 &&
              std::strcmp(net_pair_offer_notice_english(&o), "PAIRING TIMED OUT") == 0,
          "request_expired: gone, PAIRING TIMED OUT");
    NetAccessEvent closed = access_event(NetAccessEventType::closed, 3);
    check(net_pair_offer_take(&o, &closed, 301.5) == 0 && o.notice == NetPairNotice::timed_out,
          "request_expired: its closed follows, the notice stays");

    net_pair_offer_take(&o, &event, 302.0);
    NetAccessEvent failed = access_event(NetAccessEventType::pairing_failed, 3);
    check(net_pair_offer_take(&o, &failed, 303.0) == NET_PAIR_NEWS_NOTICE && !o.request &&
              o.notice == NetPairNotice::too_many_wrong &&
              std::strcmp(net_pair_offer_notice_key(&o), "net_refused_wrong_code") == 0 &&
              std::strcmp(net_pair_offer_notice_english(&o), "TOO MANY WRONG PAIRING ATTEMPTS") == 0,
          "pairing_failed: the request gone, TOO MANY WRONG PAIRING ATTEMPTS");

    // The shown code (as if shown: no NetAccess here).
    o = {};
    o.shown_grants = NET_CAP_STREAM;
    o.shown = true;
    std::snprintf(o.shown_code, sizeof(o.shown_code), "%s", "555555555");
    NetAccessEvent code_expired = access_event(NetAccessEventType::code_expired, NET_NO_PEER);
    check(net_pair_offer_take(&o, &code_expired, 400.0) == (NET_PAIR_NEWS_NOTICE | NET_PAIR_NEWS_CODE_GONE) &&
              !o.shown && o.shown_code[0] == '\0' && o.shown_grants == NET_CAP_STREAM &&
              o.notice == NetPairNotice::timed_out,
          "code_expired: gone (the window may close), timed out, its ticks stay");
    check(net_pair_offer_take(&o, &code_expired, 401.0) == 0 && o.notice_at == 400.0,
          "code_expired with no code shown: nothing");

    o.shown = true;
    net_pair_offer_take(&o, &event, 402.0);   // a request up: the window stays
    NetAccessEvent ended = access_event(NetAccessEventType::code_ended, NET_NO_PEER);
    check(net_pair_offer_take(&o, &ended, 403.0) == NET_PAIR_NEWS_NOTICE && !o.shown && o.request &&
              o.notice == NetPairNotice::too_many_wrong,
          "code_ended: gone, too many wrong; a request up keeps the window");

    // A device typed the shown code: PAIRED WITH from it, the code ends.
    net_pair_offer_refuse(&o, nullptr);
    o.shown = true;
    event = paired_event(8, "DAN", 4, NET_CAP_STREAM);
    check(net_pair_offer_take(&o, &event, 404.0) == NET_PAIR_NEWS_PAIRED && o.done && o.done_peer == 8 && !o.shown,
          "paired with the shown code: PAIRED WITH, the code gone");

    // Networking stopped: the request and the code were its; ticks and PAIRED WITH stay.
    net_pair_offer_take(&o, &event, 405.0);
    o.shown = true;
    event = request_event(1, "EVE", "666666666", NET_CAP_GAMEPAD, false);
    net_pair_offer_take(&o, &event, 406.0);
    net_pair_offer_network_stopped(&o);
    check(!o.shown && !o.request && o.done && o.shown_grants == NET_CAP_STREAM, "network stopped");
    check(!net_pair_offer_show(&o, nullptr, 407.0) && !o.shown, "show with networking off: nothing");

    // Events that aren't pairing's change nothing.
    NetAccessEvent other = access_event(NetAccessEventType::authorized, 1);
    check(net_pair_offer_take(&o, &other, 408.0) == 0 && o.done && !o.request && !o.shown &&
              o.notice == NetPairNotice::too_many_wrong,
          "authorized: nothing");
}

// --- Both sides over the real protocol ------------------------------------------------

// Pumps until the try reports `until` and the host's news has `news` (0: no need).
static void real_pump_both(RealHost* host, NetClient* client, NetPairTry* t, NetPairTryNews until, uint32_t news,
                           int milliseconds)
{
    bool reached = until == NetPairTryNews::none;
    for (int i = 0; i < milliseconds / 10; i++)
    {
        real_host_poll(host);
        NetClientEvent event;
        while (net_client_poll(client, &event))
        {
            reached = net_pair_try_take(t, &event, net_seconds()) == until || reached;
        }
        if (reached && (host->news & news) == news)
        {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// A NetPairTry typing what a NetPairOffer shows: a request with ticks, the
// request's 5 minutes, the shown code, the shown code's 5 minutes.
static void test_offer_real(const char* folder)
{
    std::string host_trust = std::string(folder) + "/offer_host_devices.cfg";
    std::string client_trust = std::string(folder) + "/offer_client_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    NetDeviceInfo host_info;
    net_device_info_set_name(&host_info, "OFFER HOST");
    host_info.offers = NET_CAPS_ALL;
    host_info.uses = NET_CAPS_ALL;
    NetDeviceInfo client_info;
    net_device_info_set_name(&client_info, "OFFER CLIENT");
    client_info.kind = NetAppKind::piccoletto;
    client_info.uses = NET_CAP_GAMEPAD | NET_CAP_STREAM;
    NetPairOffer* offer = new NetPairOffer();
    RealHost host;
    host.access = new NetAccess();
    host.offer = offer;
    NetClient* client = new NetClient();
    check(net_access_create(host.access, 0, &host_info, &host_key, host_trust.c_str()), "offer real: host created");
    check(net_client_create(client, &client_key, &client_info, client_trust.c_str()), "offer real: client created");
    NetPairLinkCalls calls;
    calls.user = client;
    calls.connect = client_connect;
    calls.pair_beacon = client_pair_beacon;
    calls.enter_code = client_enter_code;
    calls.close = client_close;
    NetFoundDevice found = found_device("OFFER HOST", net_host_port(&host.access->session.host));
    NetPairTry t;

    // A request: the host's user ticks GAMEPAD only; the typer types its code.
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "offer real: started");
    for (int i = 0; i < 300 && !(offer->request && t.code_asked); i++)
    {
        real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 10);
    }
    check(offer->request && offer->request_fresh && std::strcmp(offer->request_info.name, "OFFER CLIENT") == 0 &&
              offer->request_grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM) && net_pair_code_valid(offer->request_code),
          "offer real: the request, its code, the default ticks");
    check(net_pair_offer_set_request_grants(offer, host.access, offer->request_peer, NET_CAP_GAMEPAD),
          "offer real: ticks changed");
    host.news = 0;
    check(net_pair_try_submit(&t, &calls, offer->request_code), "offer real: the request's code typed");
    real_pump_both(&host, client, &t, NetPairTryNews::paired, NET_PAIR_NEWS_PAIRED, 3000);
    check(t.step == NetPairStep::done && t.caps == NET_CAP_GAMEPAD, "offer real: the typer is done, with the ticks");
    check(offer->done && !offer->request && offer->done_here == NET_CAP_GAMEPAD &&
              std::memcmp(offer->done_key, client_key.public_key, NET_KEY_SIZE) == 0 && !offer->done_there_known,
          "offer real: PAIRED WITH, by key, NOT KNOWN YET there");
    net_client_set_grants(client, 0, NET_CAP_STREAM);   // the typer's DONE ticks
    for (int i = 0; i < 300 && !offer->done_there_known; i++)
    {
        real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 10);
    }
    check(offer->done_there_known && offer->done_there == NET_CAP_STREAM, "offer real: granted: known there");
    net_pair_try_leave(&t, &calls, false);
    net_pair_offer_end_done(offer);
    for (int i = 0; i < 300 && client->state != NetClientState::idle; i++)
    {
        real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 10);
    }
    real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 200);

    // Forgotten on both sides; a request nobody answers for 5 minutes.
    net_access_remove_device(host.access, 0);
    net_client_unpair(client, 0);
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "offer real expire: started");
    for (int i = 0; i < 300 && !offer->request; i++)
    {
        real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 10);
    }
    uint32_t peer = offer->request_peer;
    check(offer->request && peer < NET_MAX_PEERS, "offer real expire: the request is up");
    if (peer < NET_MAX_PEERS)
    {
        host.news = 0;
        host.access->peers[peer].since -= NET_ACCESS_REQUEST_SECONDS + 1.0;
        real_pump_both(&host, client, &t, NetPairTryNews::ended, NET_PAIR_NEWS_NOTICE, 3000);
        check(!offer->request && offer->notice == NetPairNotice::timed_out &&
                  std::strcmp(net_pair_offer_notice_key(offer), "net_pair_timed_out") == 0,
              "offer real expire: request_expired: PAIRING TIMED OUT, the request gone");
        check(t.step == NetPairStep::list && t.notice != NetPairNotice::none,
              "offer real expire: the typer is closed (the other side's wait was shorter)");
    }
    real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 300);

    // GENERATE PAIRING CODE: the typer types the shown code on the LAN.
    net_pair_offer_set_shown_grants(offer, nullptr, NET_CAP_STREAM | NET_CAP_SHARE);
    check(net_pair_offer_show(offer, host.access, net_seconds()) && offer->shown && net_pair_code_valid(offer->shown_code),
          "offer real shown: a code");
    check(!net_pair_offer_show(offer, host.access, net_seconds()), "offer real shown: not twice");
    check(net_pair_try_start_device(&t, &calls, &found, net_seconds()), "offer real shown: started");
    real_pump_both(&host, client, &t, NetPairTryNews::code_asked, 0, 3000);
    host.news = 0;
    check(net_pair_try_submit(&t, &calls, offer->shown_code), "offer real shown: the shown code typed");
    real_pump_both(&host, client, &t, NetPairTryNews::paired, NET_PAIR_NEWS_PAIRED, 3000);
    check(t.step == NetPairStep::done && offer->done && !offer->shown && !host.access->showing &&
              offer->done_here == NET_CAP_STREAM,
          "offer real shown: PAIRED WITH from the shown code (what it uses of the ticks), the code ended");
    net_pair_try_leave(&t, &calls, false);
    net_pair_offer_end_done(offer);
    for (int i = 0; i < 300 && client->state != NetClientState::idle; i++)
    {
        real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 10);
    }
    real_pump_both(&host, client, &t, NetPairTryNews::none, 0, 200);

    // The shown code's 5 minutes.
    check(net_pair_offer_show(offer, host.access, net_seconds()), "offer real shown expire: a code");
    host.news = 0;
    host.access->shown_since -= NET_ACCESS_REQUEST_SECONDS + 1.0;
    real_pump_both(&host, client, &t, NetPairTryNews::none, NET_PAIR_NEWS_CODE_GONE, 3000);
    check(!offer->shown && offer->notice == NetPairNotice::timed_out &&
              (host.news & NET_PAIR_NEWS_NOTICE) != 0 && !host.access->showing,
          "offer real shown expire: gone, timed out");
    net_pair_offer_end_shown(offer, host.access);

    net_client_destroy(client);
    net_access_destroy(host.access);
    delete client;
    delete host.access;
    delete offer;
}

int main(int argc, char** argv)
{
    test_try_lan();
    test_try_internet();
    test_try_refusals();
    test_try_expire();
    test_offer_request();
    test_offer_waiting();
    test_offer_ends();
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    if (argc > 1)
    {
        host_fs_make_directories(argv[1]);
        test_try_real(argv[1]);
        test_offer_real(argv[1]);
    }
    else
    {
        std::printf("FAIL no scratch folder given (the real protocol not checked)\n");
        g_test_failures++;
    }
    net_shutdown();
    return test_result("net pair flow");
}
