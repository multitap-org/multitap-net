// Pings: what both sides share, the host that echoes, the visitor that measures.

#include "net_ping.h"

#include <cstring>

#include "net_random.h"

// WebRTC events taken per poll: a stranger that floods its channel gets no more
// of the network thread than this.
constexpr uint32_t MAX_EVENTS = 32;

// --- Both sides --------------------------------------------------------------

// A blob is 'd' type 0 sdp, or 'c' mid 0 candidate (net_rtc.h). Starts with
// `head` (its tag, its short text and the zero)?
static bool blob_is(const uint8_t* blob, size_t size, const char* head, size_t head_size)
{
    return size > head_size && std::memcmp(blob, head, head_size) == 0;
}

static bool is_offer(const uint8_t* blob, size_t size)
{
    return blob_is(blob, size, "doffer", 7);
}

static bool is_answer(const uint8_t* blob, size_t size)
{
    return blob_is(blob, size, "danswer", 8);
}

static bool is_candidate(const uint8_t* blob, size_t size)
{
    return size > 2 && blob[0] == 'c';
}

static bool contains(const uint8_t* data, size_t size, const char* text)
{
    size_t length = std::strlen(text);
    for (size_t i = 0; i + length <= size; i++)
    {
        if (std::memcmp(data + i, text, length) == 0)
        {
            return true;
        }
    }
    return false;
}

// May this blob of ours go? Counts it (NET_PING_MAX_HOST_CANDIDATES).
static bool blob_goes(NetPingCandidates* sent, const uint8_t* blob, size_t size)
{
    if (size == 0 || size > BEACON_SIGNALING_MAX_GUEST_BLOB)
    {
        return false;
    }
    if (!is_candidate(blob, size))
    {
        return true;
    }
    bool host = contains(blob, size, " typ host");
    uint32_t* count = host ? &sent->host : &sent->other;
    if (*count == (host ? NET_PING_MAX_HOST_CANDIDATES : NET_PING_MAX_OTHER_CANDIDATES))
    {
        return false;
    }
    (*count)++;
    return true;
}

// Tokens that come back one every `gap` seconds, `burst` at most.
static void refill(double* allowed, double* last_poll, double burst, double gap, double now)
{
    if (*last_poll >= 0.0 && now > *last_poll)
    {
        *allowed += (now - *last_poll) / gap;
    }
    *allowed = *allowed < burst ? *allowed : burst;
    *last_poll = now;
}

// --- The host ----------------------------------------------------------------

void net_ping_host_start(NetPingHost* host, const char* stun)
{
    host->on = true;
    host->stun = stun != nullptr ? stun : "";
}

void net_ping_host_clear(NetPingHost* host)
{
    net_rtc_destroy(host->rtc);
    host->rtc = nullptr;
    host->peers = 0;
    for (uint32_t i = 0; i < BEACON_SIGNALING_MAX_PINGS; i++)
    {
        host->places[i] = {};
    }
}

// The place is free at once; its peer counts until it has closed.
static void place_close(NetPingHost* host, NetPingPlace* place)
{
    if (place->peer != NET_NO_PEER)
    {
        net_rtc_close(host->rtc, place->peer);
    }
    *place = {};
}

void net_ping_host_signal(NetPingHost* host, uint32_t place, const uint8_t* blob, size_t size)
{
    if (!host->on || place >= BEACON_SIGNALING_MAX_PINGS)
    {
        return;
    }
    NetPingPlace* at = &host->places[place];
    if (is_offer(blob, size))
    {
        if (at->peer != NET_NO_PEER)
        {
            place_close(host, at);
        }
        if (host->allowed < 1.0 || host->peers >= NET_PING_MAX_PEERS)
        {
            return;
        }
        if (host->rtc == nullptr)
        {
            host->rtc = net_rtc_create_ping(host->stun.empty() ? nullptr : host->stun.c_str());
        }
        uint32_t peer = NET_NO_PEER;
        if (host->rtc == nullptr || !net_rtc_accept(host->rtc, &peer))
        {
            return;
        }
        host->allowed -= 1.0;
        host->peers++;
        host->last_used = host->last_poll;
        *at = {};
        at->peer = peer;
    }
    else if (!is_candidate(blob, size))
    {
        return;
    }
    if (at->peer == NET_NO_PEER || at->blobs == NET_PING_MAX_BLOBS)
    {
        return;
    }
    at->blobs++;
    net_rtc_signal(host->rtc, at->peer, blob, size);
}

// What a visitor sent: its bytes go back, and anything the protocol doesn't
// say ends the ping.
static void host_echo(NetPingHost* host, NetPingPlace* place, const NetRtcEvent* event, double now)
{
    if (event->size != BEACON_PING_MESSAGE_SIZE || place->echoes == BEACON_PING_MAX_MESSAGES)
    {
        place_close(host, place);
        return;
    }
    net_rtc_send(host->rtc, event->index, NetChannel::input, event->data, event->size);
    place->echoes++;
    if (place->echoes == BEACON_PING_MAX_MESSAGES)
    {
        place->close_at = now + NET_PING_LINGER_SECONDS;
    }
}

static NetPingPlace* place_of(NetPingHost* host, uint32_t peer, uint32_t* index)
{
    for (uint32_t i = 0; i < BEACON_SIGNALING_MAX_PINGS; i++)
    {
        if (host->places[i].peer == peer)
        {
            *index = i;
            return &host->places[i];
        }
    }
    return nullptr;
}

bool net_ping_host_poll(NetPingHost* host, double now, uint32_t* place, const uint8_t** blob, size_t* size)
{
    refill(&host->allowed, &host->last_poll, NET_PING_BURST, NET_PING_GAP_SECONDS, now);
    if (host->rtc == nullptr)
    {
        return false;
    }
    for (uint32_t i = 0; i < BEACON_SIGNALING_MAX_PINGS; i++)
    {
        NetPingPlace* at = &host->places[i];
        if (at->peer == NET_NO_PEER)
        {
            continue;
        }
        host->last_used = now;
        if (at->started < 0.0)
        {
            at->started = now;
        }
        if (now - at->started > NET_PING_SECONDS || (at->close_at >= 0.0 && now >= at->close_at))
        {
            place_close(host, at);
        }
    }
    NetRtcEvent event;
    for (uint32_t taken = 0; taken < MAX_EVENTS && net_rtc_poll(host->rtc, &event, now); taken++)
    {
        uint32_t index = 0;
        NetPingPlace* at = place_of(host, event.index, &index);
        switch (event.type)
        {
        case NetRtcEventType::disconnected:
            host->peers -= host->peers > 0 ? 1 : 0;
            if (at != nullptr)
            {
                *at = {};
            }
            break;
        case NetRtcEventType::received:
            if (at != nullptr)
            {
                host_echo(host, at, &event, now);
            }
            break;
        case NetRtcEventType::signal:
            if (at != nullptr && blob_goes(&at->sent, event.data, event.size))
            {
                *place = index;
                *blob = event.data;
                *size = event.size;
                return true;
            }
            break;
        case NetRtcEventType::connected:
        case NetRtcEventType::none:
            break;
        }
    }
    if (now - host->last_used > NET_PING_IDLE_SECONDS)
    {
        net_ping_host_clear(host);
    }
    return false;
}

// --- The visitor -------------------------------------------------------------

NetPings* net_pings_create(const char* url, const char* stun)
{
    if (!net_rtc_available())
    {
        return nullptr;
    }
    NetPings* pings = new NetPings();
    pings->url = url;
    pings->stun = stun != nullptr ? stun : "";
    return pings;
}

void net_pings_destroy(NetPings* pings)
{
    if (pings == nullptr)
    {
        return;
    }
    net_rtc_socket_close(pings->socket);
    net_rtc_destroy(pings->rtc);
    delete pings;
}

static bool on_its_way(const NetPing* ping)
{
    return ping->step != NetPingStep::waiting && ping->step != NetPingStep::done;
}

static bool send_message(NetPings* pings, const BeaconSignalingMessage* message)
{
    uint32_t size = beacon_signaling_encode(message, pings->out, sizeof(pings->out));
    return pings->open && size > 0 && net_rtc_socket_send(pings->socket, pings->out, size);
}

// Its connection and its place in the room go; what it measured stays.
static void ping_leave(NetPings* pings, NetPing* ping)
{
    if (ping->peer != NET_NO_PEER)
    {
        net_rtc_close(pings->rtc, ping->peer);
        ping->peer = NET_NO_PEER;
    }
    if (on_its_way(ping))
    {
        BeaconSignalingMessage leave;
        leave.type = BeaconSignalingType::LEAVE;
        leave.room = ping->room;
        send_message(pings, &leave);
    }
}

static void ping_finish(NetPings* pings, NetPing* ping)
{
    ping_leave(pings, ping);
    ping->step = NetPingStep::done;
    if (ping->time_count == 0)
    {
        return;
    }
    // Sorted in place (five at most): the median, the lower one of the middle
    // two when a message was lost.
    for (uint32_t i = 1; i < ping->time_count; i++)
    {
        double time = ping->times[i];
        uint32_t at = i;
        for (; at > 0 && ping->times[at - 1] > time; at--)
        {
            ping->times[at] = ping->times[at - 1];
        }
        ping->times[at] = time;
    }
    uint32_t milliseconds = static_cast<uint32_t>(ping->times[(ping->time_count - 1) / 2] * 1000.0 + 0.5);
    ping->milliseconds = milliseconds > 0 ? milliseconds : 1;
}

static NetPing* ping_of(NetPing* pings, uint32_t count, const BeaconId* room)
{
    for (uint32_t i = 0; i < count; i++)
    {
        if (beacon_id_equal(&pings[i].room, room))
        {
            return &pings[i];
        }
    }
    return nullptr;
}

void net_pings_set_rooms(NetPings* pings, const BeaconId* rooms, uint32_t count)
{
    NetPing wanted[NET_PINGS_MAX];
    uint32_t wanted_count = 0;
    for (uint32_t i = 0; i < count && wanted_count < NET_PINGS_MAX; i++)
    {
        if (ping_of(wanted, wanted_count, &rooms[i]) != nullptr)
        {
            continue;   // given twice
        }
        const NetPing* before = ping_of(pings->pings, pings->count, &rooms[i]);
        if (before != nullptr)
        {
            wanted[wanted_count] = *before;
        }
        wanted[wanted_count].room = rooms[i];
        wanted_count++;
    }
    for (uint32_t i = 0; i < pings->count; i++)
    {
        if (ping_of(wanted, wanted_count, &pings->pings[i].room) == nullptr)
        {
            ping_leave(pings, &pings->pings[i]);
        }
    }
    for (uint32_t i = 0; i < wanted_count; i++)
    {
        pings->pings[i] = wanted[i];
    }
    pings->count = wanted_count;
}

// The room can't take a ping now: later, or never.
static void ping_try_later(NetPing* ping, double now)
{
    if (ping->tries >= NET_PINGS_TRIES)
    {
        ping->step = NetPingStep::done;
        return;
    }
    ping->step = NetPingStep::waiting;
    ping->next = now + NET_PINGS_TRY_SECONDS;
}

static void on_message(NetPings* pings, const uint8_t* data, size_t size, double now)
{
    BeaconSignalingMessage message;
    if (!beacon_signaling_decode(data, size, &message))
    {
        return;
    }
    NetPing* ping = ping_of(pings->pings, pings->count, &message.room);
    if (ping == nullptr || !on_its_way(ping))
    {
        return;
    }
    if (message.type == BeaconSignalingType::SIGNAL)
    {
        if (ping->peer != NET_NO_PEER && (is_answer(message.blob, message.blob_size) ||
                                          is_candidate(message.blob, message.blob_size)))
        {
            net_rtc_signal(pings->rtc, ping->peer, message.blob, message.blob_size);
        }
        return;
    }
    if (ping->step != NetPingStep::joining)
    {
        return;   // the connection is direct: the room isn't needed any more
    }
    if (message.type == BeaconSignalingType::JOINED)
    {
        ping->step = NetPingStep::connecting;
        if (pings->rtc == nullptr)
        {
            pings->rtc = net_rtc_create_ping(pings->stun.empty() ? nullptr : pings->stun.c_str());
        }
        if (pings->rtc == nullptr || !net_rtc_connect(pings->rtc, &ping->peer))
        {
            ping->peer = NET_NO_PEER;
            ping_finish(pings, ping);
        }
    }
    else if (message.type == BeaconSignalingType::REFUSED)
    {
        ping_try_later(ping, now);
    }
    else if (message.type == BeaconSignalingType::NOT_FOUND)
    {
        ping->step = NetPingStep::done;   // closed since the list came
    }
}

// The socket went. Connected pings go on without it; the others wait for the
// next one, unless the beacon seems to be out of reach.
static void socket_gone(NetPings* pings, double now)
{
    net_rtc_socket_close(pings->socket);
    pings->socket = nullptr;
    pings->open = false;
    pings->socket_failures++;
    pings->socket_next = now + NET_PINGS_TRY_SECONDS;
    bool unreachable = pings->socket_failures >= NET_PINGS_SOCKET_TRIES;
    for (uint32_t i = 0; i < pings->count; i++)
    {
        NetPing* ping = &pings->pings[i];
        if (ping->step == NetPingStep::joining || ping->step == NetPingStep::connecting)
        {
            ping_leave(pings, ping);
            ping_try_later(ping, now);
        }
        if (unreachable && ping->step == NetPingStep::waiting)
        {
            ping->step = NetPingStep::done;
        }
    }
    if (unreachable)
    {
        pings->socket_failures = 0;   // for the rooms of a later list
    }
}

static void socket_step(NetPings* pings, double now)
{
    uint32_t waiting = 0;
    uint32_t busy = 0;
    for (uint32_t i = 0; i < pings->count; i++)
    {
        waiting += pings->pings[i].step == NetPingStep::waiting ? 1 : 0;
        busy += on_its_way(&pings->pings[i]) ? 1u : 0u;
    }
    if (pings->socket == nullptr)
    {
        if (waiting == 0 || now < pings->socket_next)
        {
            return;
        }
        pings->socket_started = now;
        pings->socket = net_rtc_socket_open(pings->url.c_str());
        if (pings->socket == nullptr)
        {
            socket_gone(pings, now);
            return;
        }
    }
    const uint8_t* data = nullptr;
    size_t size = 0;
    for (uint32_t taken = 0; taken < MAX_EVENTS; taken++)
    {
        NetRtcSocketEvent event = net_rtc_socket_poll(pings->socket, &data, &size);
        if (event == NetRtcSocketEvent::none)
        {
            break;
        }
        if (event == NetRtcSocketEvent::open)
        {
            pings->open = true;
        }
        else if (event == NetRtcSocketEvent::message)
        {
            pings->socket_failures = 0;
            on_message(pings, data, size, now);
        }
        else
        {
            socket_gone(pings, now);
            return;
        }
    }
    if (!pings->open && now - pings->socket_started > NET_PINGS_SOCKET_SECONDS)
    {
        socket_gone(pings, now);
    }
    else if (pings->open && waiting + busy == 0)
    {
        net_rtc_socket_close(pings->socket);   // everything is measured
        pings->socket = nullptr;
        pings->open = false;
    }
}

static void start_step(NetPings* pings, double now)
{
    refill(&pings->allowed, &pings->last_poll, NET_PINGS_AT_ONCE, NET_PINGS_GAP_SECONDS, now);
    uint32_t busy = 0;
    for (uint32_t i = 0; i < pings->count; i++)
    {
        busy += on_its_way(&pings->pings[i]) ? 1u : 0u;
    }
    for (uint32_t i = 0; i < pings->count && pings->open && busy < NET_PINGS_AT_ONCE && pings->allowed >= 1.0; i++)
    {
        NetPing* ping = &pings->pings[i];
        if (ping->step != NetPingStep::waiting || now < ping->next)
        {
            continue;
        }
        BeaconSignalingMessage join;
        join.type = BeaconSignalingType::JOIN;
        join.room = ping->room;
        join.role = BeaconRole::PING;
        send_message(pings, &join);
        uint32_t tries = ping->tries + 1;
        *ping = {};
        ping->room = join.room;
        ping->tries = tries;
        ping->step = NetPingStep::joining;
        ping->started = now;
        pings->allowed -= 1.0;
        busy++;
    }
}

// The next message, or the end after the last one's echo (or loss).
static void message_step(NetPings* pings, NetPing* ping, double now)
{
    if (ping->waits_echo && now - ping->message_at < NET_PING_REPLY_SECONDS)
    {
        return;
    }
    if (ping->messages == BEACON_PING_MAX_MESSAGES)
    {
        ping_finish(pings, ping);
        return;
    }
    ping->messages++;
    ping->waits_echo = net_random_bytes(ping->message, sizeof(ping->message)) &&
                       net_rtc_send(pings->rtc, ping->peer, NetChannel::input, ping->message, sizeof(ping->message));
    ping->message_at = now;
}

static NetPing* ping_with_peer(NetPings* pings, uint32_t peer)
{
    for (uint32_t i = 0; i < pings->count; i++)
    {
        if (pings->pings[i].peer == peer)
        {
            return &pings->pings[i];
        }
    }
    return nullptr;
}

static void rtc_step(NetPings* pings, double now)
{
    NetRtcEvent event;
    for (uint32_t taken = 0; pings->rtc != nullptr && taken < MAX_EVENTS && net_rtc_poll(pings->rtc, &event, now); taken++)
    {
        NetPing* ping = ping_with_peer(pings, event.index);
        if (ping == nullptr)
        {
            continue;   // one we closed
        }
        switch (event.type)
        {
        case NetRtcEventType::connected:
            ping->step = NetPingStep::measuring;
            message_step(pings, ping, now);
            break;
        case NetRtcEventType::received:
            if (ping->waits_echo && event.size == sizeof(ping->message) &&
                std::memcmp(event.data, ping->message, sizeof(ping->message)) == 0)
            {
                ping->times[ping->time_count++] = now - ping->message_at;
                ping->waits_echo = false;
                message_step(pings, ping, now);
            }
            break;
        case NetRtcEventType::signal:
            if (blob_goes(&ping->sent, event.data, event.size))
            {
                BeaconSignalingMessage signal;
                signal.type = BeaconSignalingType::SIGNAL;
                signal.room = ping->room;
                signal.blob = event.data;
                signal.blob_size = static_cast<uint32_t>(event.size);
                send_message(pings, &signal);
            }
            break;
        case NetRtcEventType::disconnected:
            ping->peer = NET_NO_PEER;
            ping_finish(pings, ping);
            break;
        case NetRtcEventType::none:
            break;
        }
    }
}

void net_pings_poll(NetPings* pings, double now)
{
    // Echoes first: what follows would only add to their time.
    rtc_step(pings, now);
    socket_step(pings, now);
    start_step(pings, now);
    for (uint32_t i = 0; i < pings->count; i++)
    {
        NetPing* ping = &pings->pings[i];
        if (on_its_way(ping) && now - ping->started > NET_PING_SECONDS)
        {
            ping_finish(pings, ping);
        }
        else if (ping->step == NetPingStep::measuring)
        {
            message_step(pings, ping, now);
        }
    }
}

NetPingResult net_pings_result(const NetPings* pings, const BeaconId* room, uint32_t* milliseconds)
{
    for (uint32_t i = 0; i < pings->count; i++)
    {
        const NetPing* ping = &pings->pings[i];
        if (!beacon_id_equal(&ping->room, room))
        {
            continue;
        }
        if (ping->step != NetPingStep::done)
        {
            return NetPingResult::measuring;
        }
        if (ping->milliseconds == 0)
        {
            return NetPingResult::no_answer;
        }
        *milliseconds = ping->milliseconds;
        return NetPingResult::measured;
    }
    return NetPingResult::unknown;
}
