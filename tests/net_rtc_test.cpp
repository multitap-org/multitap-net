// WebRTC data channels (net_rtc_datachannel.cpp) under NetSession, in one
// process: a host and a client hand each other their signal blobs directly
// (the beacon's job in real use), the data channels open, the Noise handshake
// runs on them as it does over ENet, and messages pass on all five channels.
// Then the client closes and the host sees it. Host candidates only (no
// STUN): loopback. Then a host's pings (net_ping.h) and what bounds them.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#include "net_ping.h"
#include "net_session.h"
#include "test_check.h"

struct RtcLoop
{
    NetSession host;
    NetSession client;
    uint32_t   host_peer = NET_NO_PEER;
    uint32_t   client_peer = NET_NO_PEER;
    bool       host_secured = false;
    bool       client_secured = false;
    uint8_t    host_saw_key[NET_KEY_SIZE] = {};
    bool       got[NET_CHANNEL_COUNT] = {};
    bool       host_closed = false;
    uint32_t   signals = 0;
};

static void pump(RtcLoop* loop)
{
    NetSessionEvent event;
    while (net_session_poll(&loop->client, &event))
    {
        if (event.type == NetSessionEventType::signal)
        {
            loop->signals++;
            // The first blob is the offer: the host takes it as a new peer.
            if (loop->host_peer == NET_NO_PEER)
            {
                check(net_session_rtc_accept(&loop->host, &loop->host_peer), "host accepts the offer");
            }
            check(net_session_rtc_signal(&loop->host, loop->host_peer, event.data, event.size), "client blob taken");
        }
        else if (event.type == NetSessionEventType::secured)
        {
            loop->client_secured = true;
        }
    }
    while (net_session_poll(&loop->host, &event))
    {
        if (event.type == NetSessionEventType::signal)
        {
            loop->signals++;
            check(net_session_rtc_signal(&loop->client, loop->client_peer, event.data, event.size), "host blob taken");
        }
        else if (event.type == NetSessionEventType::secured)
        {
            loop->host_secured = true;
            std::memcpy(loop->host_saw_key, event.remote_key, NET_KEY_SIZE);
        }
        else if (event.type == NetSessionEventType::message && event.size == 3 &&
                 std::memcmp(event.data, "abc", 3) == 0)
        {
            loop->got[static_cast<uint32_t>(event.channel)] = true;
        }
        else if (event.type == NetSessionEventType::closed)
        {
            loop->host_closed = true;
        }
    }
}

static bool pump_until(RtcLoop* loop, const bool* flag, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5 && !*flag; i++)
    {
        pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return *flag;
}

// --- pings -------------------------------------------------------------------

constexpr uint32_t PING_VISITORS = 5;

// Visitors made by hand: one WebRTC peer each, visitor i on ping place i. The
// clock is ours, so the 10 s don't have to pass.
struct PingLoop
{
    NetPingHost host;
    NetRtc*     visitors = nullptr;
    uint32_t    peers[PING_VISITORS] = {NET_NO_PEER, NET_NO_PEER, NET_NO_PEER, NET_NO_PEER, NET_NO_PEER};
    bool        connected[PING_VISITORS] = {};
    uint32_t    echoes[PING_VISITORS] = {};
    uint8_t     last[8] = {};
    uint32_t    host_candidates = 0;
    double      now = 100.0;
};

static void ping_pump(PingLoop* loop)
{
    NetRtcEvent event;
    while (net_rtc_poll(loop->visitors, &event, loop->now))
    {
        for (uint32_t i = 0; i < PING_VISITORS; i++)
        {
            if (loop->peers[i] != event.index)
            {
                continue;
            }
            if (event.type == NetRtcEventType::signal)
            {
                net_ping_host_signal(&loop->host, i, event.data, event.size);
            }
            loop->connected[i] = loop->connected[i] || event.type == NetRtcEventType::connected;
            if (event.type == NetRtcEventType::disconnected)
            {
                loop->peers[i] = NET_NO_PEER;   // the next visitor's may be the same number
            }
            if (event.type == NetRtcEventType::received && event.size == sizeof(loop->last))
            {
                loop->echoes[i]++;
                std::memcpy(loop->last, event.data, event.size);
            }
        }
    }
    uint32_t place = 0;
    const uint8_t* blob = nullptr;
    size_t size = 0;
    while (net_ping_host_poll(&loop->host, loop->now, &place, &blob, &size))
    {
        loop->host_candidates += blob[0] == 'c' ? 1u : 0u;
        net_rtc_signal(loop->visitors, loop->peers[place], blob, size);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
}

static bool ping_pump_until(PingLoop* loop, const bool* flag, int milliseconds)
{
    for (int i = 0; i < milliseconds / 5 && !*flag; i++)
    {
        ping_pump(loop);
    }
    return *flag;
}

// A new connection of visitor `i` (its offer goes out with the next pumps).
static bool ping_visit(PingLoop* loop, uint32_t i)
{
    loop->connected[i] = false;
    loop->echoes[i] = 0;
    return net_rtc_connect(loop->visitors, &loop->peers[i]) && ping_pump_until(loop, &loop->connected[i], 10000);
}

// One message until its echo comes (a channel that loses some).
static bool ping_echoed(PingLoop* loop, uint32_t i, uint8_t mark)
{
    const uint8_t message[8] = {mark, 2, 3, 4, 5, 6, 7, 8};
    uint32_t before = loop->echoes[i];
    net_rtc_send(loop->visitors, loop->peers[i], NetChannel::input, message, sizeof(message));
    for (int k = 0; k < 200 && loop->echoes[i] == before; k++)
    {
        ping_pump(loop);
    }
    return loop->echoes[i] == before + 1 && std::memcmp(loop->last, message, sizeof(message)) == 0;
}

static void test_ping_host()
{
    PingLoop* loop = new PingLoop();
    loop->visitors = net_rtc_create_ping(nullptr);
    const uint8_t offer[] = {'d', 'o', 'f', 'f', 'e', 'r', 0, 'x'};
    net_ping_host_signal(&loop->host, 0, offer, sizeof(offer));
    check(loop->host.rtc == nullptr, "ping: nothing is answered before net_ping_host_start");
    net_ping_host_start(&loop->host, nullptr);

    // Five echoes, then it closes.
    check(ping_visit(loop, 0), "ping: a visitor's one channel opens");
    const uint8_t message[8] = {};
    check(!net_rtc_send(loop->visitors, loop->peers[0], NetChannel::control, message, sizeof(message)),
          "ping: there is no other channel");
    bool all = true;
    for (uint8_t i = 0; i < BEACON_PING_MAX_MESSAGES; i++)
    {
        all = all && ping_echoed(loop, 0, i);
    }
    check(all, "ping: five messages come back as they went");
    check(loop->host_candidates > 0 &&
              loop->host_candidates <= NET_PING_MAX_HOST_CANDIDATES + NET_PING_MAX_OTHER_CANDIDATES,
          "ping: a bounded number of candidates");
    net_rtc_send(loop->visitors, loop->peers[0], NetChannel::input, message, sizeof(message));
    for (int k = 0; k < 40; k++)
    {
        ping_pump(loop);
    }
    check(loop->echoes[0] == BEACON_PING_MAX_MESSAGES && loop->host.places[0].peer == NET_NO_PEER,
          "ping: the sixth isn't answered, and closes it");

    // A message of another size ends it.
    check(ping_visit(loop, 1), "ping: another visitor");
    net_rtc_send(loop->visitors, loop->peers[1], NetChannel::input, message, 7);
    for (int k = 0; k < 200 && loop->host.places[1].peer != NET_NO_PEER; k++)
    {
        ping_pump(loop);
    }
    check(loop->host.places[1].peer == NET_NO_PEER && loop->echoes[1] == 0, "ping: 7 bytes end it, unanswered");

    // Only 10 s, whatever the visitor does; and places are BEACON_SIGNALING_MAX_PINGS.
    check(ping_visit(loop, 2) && ping_echoed(loop, 2, 9), "ping: a visitor that stays");
    loop->now += NET_PING_SECONDS + 0.5;
    ping_pump(loop);
    check(loop->host.places[2].peer == NET_NO_PEER, "ping: closed after 10 s");
    net_ping_host_signal(&loop->host, BEACON_SIGNALING_MAX_PINGS, offer, sizeof(offer));
    for (int k = 0; k < 400 && loop->host.peers > 0; k++)
    {
        ping_pump(loop);
    }
    check(loop->host.peers == 0, "ping: no place past the last one, and every peer has closed");

    // Offers on and on, on one place: only so many are taken, and a new one
    // replaces the last.
    double allowed = loop->host.allowed;
    for (int k = 0; k < 50; k++)
    {
        net_ping_host_signal(&loop->host, 3, offer, sizeof(offer));
    }
    check(allowed >= 1.0 && loop->host.allowed < 1.0 && loop->host.peers <= NET_PING_BURST,
          "ping: 50 offers start no more than the burst");
    uint32_t taken = 0;
    for (uint32_t i = 0; i < BEACON_SIGNALING_MAX_PINGS; i++)
    {
        taken += loop->host.places[i].peer != NET_NO_PEER ? 1 : 0;
    }
    check(taken <= 1, "ping: ... one at a time on a place");
    // Candidates for a ping that isn't there, and rubbish.
    const uint8_t candidate[] = {'c', '0', 0, 'x'};
    net_ping_host_signal(&loop->host, 1, candidate, sizeof(candidate));
    net_ping_host_signal(&loop->host, 1, candidate, 0);
    check(loop->host.places[1].peer == NET_NO_PEER, "ping: only an offer starts one");

    // Nobody for a while: the WebRTC instance goes, and comes back.
    loop->now += NET_PING_SECONDS + 1.0;
    ping_pump(loop);
    loop->now += NET_PING_IDLE_SECONDS + 1.0;
    ping_pump(loop);
    check(loop->host.rtc == nullptr && loop->host.peers == 0, "ping: nothing is kept without pings");
    check(ping_visit(loop, 0) && ping_echoed(loop, 0, 1), "ping: the next one is answered");
    net_ping_host_clear(&loop->host);
    check(loop->host.rtc == nullptr && loop->host.places[0].peer == NET_NO_PEER, "ping: all end with the room");

    net_rtc_destroy(loop->visitors);
    delete loop;
}

int main()
{
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    RtcLoop* loop = new RtcLoop();
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    check(net_session_create_listener(&loop->host, 0, "RTC HOST", &host_key), "host session");
    check(net_session_create_client(&loop->client, &client_key), "client session");
    check(net_session_enable_rtc(&loop->host, nullptr) && net_session_enable_rtc(&loop->client, nullptr),
          "WebRTC enabled on both");
    check(net_session_rtc_connect(&loop->client, &loop->client_peer), "client offers");
    check(net_host_peer_transport(&loop->client.host, loop->client_peer) == NetTransport::rtc, "the peer is WebRTC");

    check(pump_until(loop, &loop->client_secured, 15000), "client secured over data channels");
    check(pump_until(loop, &loop->host_secured, 3000), "host secured");
    check(std::memcmp(loop->host_saw_key, client_key.public_key, NET_KEY_SIZE) == 0, "host sees the client's key");
    check(loop->signals >= 2, "offer and answer went through signaling");

    const uint8_t abc[] = {'a', 'b', 'c'};
    // Unreliable channels may drop on a busy machine: a few tries each.
    bool all = false;
    for (int attempt = 0; attempt < 20 && !all; attempt++)
    {
        for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
        {
            if (!loop->got[c])
            {
                net_session_send(&loop->client, loop->client_peer, static_cast<NetChannel>(c), abc, sizeof(abc));
            }
        }
        for (int i = 0; i < 10; i++)
        {
            pump(loop);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        all = true;
        for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
        {
            all = all && loop->got[c];
        }
    }
    check(loop->got[0], "control message arrived");
    check(loop->got[1], "input message arrived");
    check(loop->got[2], "stream message arrived");
    check(loop->got[3], "files message arrived");
    check(loop->got[4], "link message arrived");

    // NetHost's pings give WebRTC peers a round trip (ENet's own on UDP).
    for (int i = 0; i < 300 && loop->client.host.slots[loop->client_peer].pongs == 0; i++)
    {
        pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    NetLinkStats stats;
    check(net_host_peer_stats(&loop->client.host, loop->client_peer, &stats), "stats of a WebRTC peer");
    check(loop->client.host.slots[loop->client_peer].pongs > 0, "a pong came back (round trip known)");
    check(stats.round_trip_ms < 1000 && stats.loss == 0.0f, "a sane round trip, no loss on loopback");

    // A clean close is seen at once through NetHost's bye (libdatachannel's
    // own teardown reaches a browser only after its ~15 s timeouts).
    net_session_close(&loop->client, loop->client_peer);
    check(pump_until(loop, &loop->host_closed, 1000), "host saw the client leave within a second");
    check(loop->host.host.rtc_byes_received >= 1, "... through the client's bye (sent twice: one or both)");

    test_ping_host();   // (while a session is there, as in an app)

    net_session_destroy(&loop->client);
    net_session_destroy(&loop->host);
    delete loop;
    net_shutdown();
    return test_result("net rtc");
}
