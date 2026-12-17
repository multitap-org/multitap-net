// NetHost's WebRTC peers (net_rtc.h): its own frames on them (bye, ping, pong),
// pings and loss, closing, polling, and enable / connect / accept / signal. The
// rest of NetHost is in net_host.cpp.

#include "net_host.h"

#include <chrono>
#include <thread>

#include "net_host_internal.h"
#include "net_rtc.h"
#include "net_wire.h"

// --- NetHost's own frames ---------------------------------------------------

// NetHost's own frames, WebRTC peers only, on the input channel (16 bytes):
//   'M' 'T' 'H' type | 0 0 0 0 | seq u32 | time_ms u32   (little-endian)
//   type 1 bye   the sender is closing: close at once (it may not arrive:
//                sent twice, unreliable; the 10-15 s timeouts stay the rest)
//   type 2 ping  answered by a pong with the same seq and time
//   type 3 pong
// net_link's input packets start with their nonce (8 bytes little-endian)
// whose top bit is always set (NET_LINK_INPUT_NONCE_BIT), so byte 7 of
// theirs is >= 0x80; ours is 0: the two can't be mistaken for each other.
// libdatachannel's close doesn't reach a browser as a channel close (it
// noticed a vanished host only after ~15 s) and its C API has no round
// trip: hence these.
constexpr size_t  HOST_FRAME_SIZE = 16;
constexpr uint8_t HOST_FRAME_BYE = 1;
constexpr uint8_t HOST_FRAME_PING = 2;
constexpr uint8_t HOST_FRAME_PONG = 3;

static uint32_t clock_ms(double now)
{
    return static_cast<uint32_t>(static_cast<uint64_t>(now * 1000.0) & 0xFFFFFFFFu);
}

static void send_host_frame(NetHost* host, uint32_t index, uint8_t type, uint32_t seq, uint32_t time_ms)
{
    uint8_t frame[HOST_FRAME_SIZE] = {'M', 'T', 'H', type};
    net_wire_store_u32(&frame[8], seq);
    net_wire_store_u32(&frame[12], time_ms);
    net_rtc_send(host->rtc, index, NetChannel::input, frame, sizeof(frame));
}

// True when `data` is one of NetHost's frames (handled here, never passed up).
static bool take_host_frame(NetHost* host, uint32_t slot, const uint8_t* data, size_t size, double now)
{
    if (size != HOST_FRAME_SIZE || data[0] != 'M' || data[1] != 'T' || data[2] != 'H' || data[4] != 0 ||
        data[5] != 0 || data[6] != 0 || data[7] != 0)
    {
        return false;
    }
    NetHostSlot* peer = &host->slots[slot];
    uint32_t seq = net_wire_load_u32(&data[8]);
    uint32_t time_ms = net_wire_load_u32(&data[12]);
    if (data[3] == HOST_FRAME_BYE)
    {
        host->rtc_byes_received++;
        peer->heard_bye = true;
        net_rtc_close(host->rtc, peer->index);   // `disconnected` follows
    }
    else if (data[3] == HOST_FRAME_PING)
    {
        send_host_frame(host, peer->index, HOST_FRAME_PONG, seq, time_ms);
    }
    else if (data[3] == HOST_FRAME_PONG && seq == peer->ping_seq)
    {
        // Only the latest ping's pong counts (an old one would be a late
        // sample, and it was already missing from its window).
        float sample = static_cast<float>(clock_ms(now) - time_ms);
        if (peer->pongs == 0)
        {
            peer->round_trip_ms = sample;
            peer->jitter_ms = sample / 2.0f;
        }
        else
        {
            float deviation = sample > peer->round_trip_ms ? sample - peer->round_trip_ms : peer->round_trip_ms - sample;
            peer->round_trip_ms += (sample - peer->round_trip_ms) / 8.0f;
            peer->jitter_ms += (deviation - peer->jitter_ms) / 4.0f;
        }
        peer->pongs++;
        peer->window_pongs++;
    }
    return true;
}

// Pings, and the closes whose bye has had its time.
static void tend_rtc_peers(NetHost* host, double now)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetHostSlot* peer = &host->slots[i];
        if (!peer->used || peer->transport != NetTransport::rtc)
        {
            continue;
        }
        if (peer->closing_at >= 0.0)
        {
            if (now >= peer->closing_at)
            {
                peer->closing_at = -1.0;
                net_rtc_close(host->rtc, peer->index);   // `disconnected` follows
            }
            continue;
        }
        if (!net_rtc_connected(host->rtc, peer->index))
        {
            continue;
        }
        if (peer->heard_at < 0.0)
        {
            peer->heard_at = now;
        }
        if (peer->timeout_seconds > 0.0 && now - peer->heard_at > peer->timeout_seconds)
        {
            // Nothing came for that long (not even a pong): gone. Closed as
            // a bye would, without one (nobody to hear it).
            peer->timeout_seconds = 0.0;
            peer->timed_out = true;
            net_rtc_close(host->rtc, peer->index);   // `disconnected` follows
            continue;
        }
        if (now < peer->next_ping)
        {
            continue;
        }
        if (peer->window_pings == NET_HOST_PING_WINDOW)
        {
            peer->loss = 1.0f - static_cast<float>(peer->window_pongs) / static_cast<float>(NET_HOST_PING_WINDOW);
            peer->window_pings = 0;
            peer->window_pongs = 0;
        }
        peer->ping_seq++;
        peer->window_pings++;
        peer->next_ping = now + peer->ping_seconds;
        send_host_frame(host, peer->index, HOST_FRAME_PING, peer->ping_seq, clock_ms(now));
    }
}

// --- closing ----------------------------------------------------------------

void net_host_rtc_bye_all(NetHost* host)
{
    // WebRTC peers still connected get a bye, and a moment for it to leave
    // (the backends send on their own threads): otherwise they'd notice only
    // after their timeouts (a browser: ~15 s).
    bool said_bye = false;
    for (uint32_t i = 0; i < NET_MAX_PEERS && host->rtc != nullptr; i++)
    {
        const NetHostSlot* slot = &host->slots[i];
        if (slot->used && slot->transport == NetTransport::rtc && net_rtc_connected(host->rtc, slot->index))
        {
            send_host_frame(host, slot->index, HOST_FRAME_BYE, 0, 0);
            send_host_frame(host, slot->index, HOST_FRAME_BYE, 0, 0);
            said_bye = true;
        }
    }
    if (said_bye)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

// net_host_disconnect for a WebRTC peer (`peer` is one).
void net_host_rtc_close_slot(NetHost* host, uint32_t peer)
{
    // The other side learns at once (a bye, twice: it's unreliable),
    // then the channels close once it had time to leave.
    NetHostSlot* slot = &host->slots[peer];
    slot->said_bye = true;
    if (slot->closing_at < 0.0)
    {
        double now = net_seconds();
        send_host_frame(host, slot->index, HOST_FRAME_BYE, 0, clock_ms(now));
        send_host_frame(host, slot->index, HOST_FRAME_BYE, 0, clock_ms(now));
        slot->closing_at = now + NET_HOST_BYE_SECONDS;
    }
}

// --- poll -------------------------------------------------------------------

// WebRTC's events, after ENet's (nothing when it isn't enabled).
bool net_host_poll_rtc(NetHost* host, NetEvent* event)
{
    if (host->rtc == nullptr)
    {
        return false;
    }
    // What came in first, then pings and timeouts (tend_rtc_peers): a poll
    // that came late mustn't take a peer whose pongs wait in the queue for gone.
    double now = net_seconds();
    NetRtcEvent rtc_event;
    while (net_rtc_poll(host->rtc, &rtc_event, now))
    {
        uint32_t slot = host->rtc_slot[rtc_event.index];
        if (slot == NET_NO_PEER)
        {
            continue;   // a peer we already let go
        }
        event->peer = slot;
        switch (rtc_event.type)
        {
        case NetRtcEventType::none:
            continue;
        case NetRtcEventType::connected:
            event->type = NetEventType::connected;
            return true;
        case NetRtcEventType::disconnected:
        {
            // Lost: our timeout, or the channel closed with no bye either way.
            const NetHostSlot* gone = &host->slots[slot];
            event->timed_out = gone->timed_out || (!gone->heard_bye && !gone->said_bye);
            net_host_slot_free(host, slot);
            event->type = NetEventType::disconnected;
            return true;
        }
        case NetRtcEventType::received:
            host->slots[slot].heard_at = now;   // anything counts as alive (a pong, a ping, a message)
            if (rtc_event.channel == NetChannel::input && take_host_frame(host, slot, rtc_event.data, rtc_event.size, now))
            {
                continue;
            }
            event->type = NetEventType::received;
            event->channel = rtc_event.channel;
            event->data = rtc_event.data;
            event->size = rtc_event.size;
            return true;
        case NetRtcEventType::signal:
            event->type = NetEventType::signal;
            event->data = rtc_event.data;
            event->size = rtc_event.size;
            return true;
        }
    }
    tend_rtc_peers(host, now);
    return false;
}

// --- enable, connect, accept, signal ----------------------------------------

bool net_host_enable_rtc(NetHost* host, const char* stun)
{
    if (host->rtc != nullptr)
    {
        return true;
    }
    if (!net_rtc_available())
    {
        return false;
    }
    host->rtc = net_rtc_create(stun);
    return host->rtc != nullptr;
}

static bool rtc_open(NetHost* host, bool accept, uint32_t* peer)
{
    uint32_t index = 0;
    if (host->rtc == nullptr || !(accept ? net_rtc_accept(host->rtc, &index) : net_rtc_connect(host->rtc, &index)))
    {
        return false;
    }
    *peer = net_host_slot_take(host, NetTransport::rtc, index);
    if (*peer == NET_NO_PEER)
    {
        net_rtc_close(host->rtc, index);
        return false;
    }
    return true;
}

bool net_host_rtc_connect(NetHost* host, uint32_t* peer)
{
    return rtc_open(host, false, peer);
}

bool net_host_rtc_accept(NetHost* host, uint32_t* peer)
{
    return rtc_open(host, true, peer);
}

bool net_host_rtc_signal(NetHost* host, uint32_t peer, const uint8_t* data, size_t size)
{
    return net_host_is_rtc(host, peer) && net_rtc_signal(host->rtc, host->slots[peer].index, data, size);
}
