// net_rtc.h with libdatachannel (deps/libdatachannel, MPL-2.0), its C API.
//
// Threads: libdatachannel calls back on its own threads for what happens to
// a connection (our SDP and candidates, channels opening, the connection
// failing). Those callbacks only copy into a small fixed queue under a mutex;
// net_rtc_poll (the caller's network thread) drains it. Messages are not
// taken in callbacks at all: no message callback is set, so libdatachannel
// keeps them and net_rtc_poll reads them with rtcReceiveMessage into one
// buffer (nothing allocated per message on our side).
//
// Every peer slot has a generation: a callback that was already queued when
// a slot was torn down (and maybe reused) is recognized and dropped.
//
// Library lifetime: when its last connection goes away, libdatachannel
// cleans up its globals (thread pool, SCTP, DTLS, ICE) on a detached thread
// of its own. A process that exits meanwhile races that thread (on Windows
// it aborted in a destroyed shared_mutex). So every NetRtc and NetRtcSocket
// holds the library: the first one preloads it (no automatic cleanup), the
// last one runs rtcCleanup, which waits until the cleanup is done.

#include "net_rtc.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include <rtc/rtc.h>

#include "beacon_wire.h"
#include "host_log.h"

constexpr uint32_t QUEUE_SIZE = 80;
constexpr uint32_t QUEUE_KEPT = 16;   // of them, not for signals: a lost candidate is one path less, a lost close a peer that never goes
constexpr int PING_MAX_MESSAGE = 1024;   // a ping's message is 8 bytes (net_ping.h)

// libdatachannel's start and cleanup are the whole process's (see "Library
// lifetime" above), so how many hold it is kept here, under one lock.
static std::mutex g_library_lock;
static uint32_t   g_library_users = 0;
static bool       g_logger = false;   // rtcInitLogger done

// Its log is the process's too, and its callback gets no pointer of ours: what
// on_log remembers is here. The lines come from any of its threads.
static std::mutex  g_log_lock;
static double      g_log_first = -1.0;      // when the first line came
static std::string g_log_last;              // the last line said
static double      g_log_last_said = 0.0;   // and when
static uint32_t    g_log_repeats = 0;       // the times it came again since

static void RTC_API on_log(rtcLogLevel level, const char* message)
{
    LogLevel ours = LogLevel::info;
    if (level <= RTC_LOG_ERROR)
    {
        ours = LogLevel::error;
    }
    else if (level == RTC_LOG_WARNING)
    {
        ours = LogLevel::warning;
    }
    std::lock_guard<std::mutex> guard(g_log_lock);
    // With MULTITAP_RTC_LOG: the time since the first line, to see the gaps.
    double now = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
    if (g_log_first < 0.0)
    {
        g_log_first = now;
    }
    // The same line again (libjuice says "Send failed, errno=101" for every
    // packet to an address there's no route to, an IPv6 one on a host
    // without IPv6): said once, then counted, and the count said with the
    // next different line or after 10 s.
    if (g_log_last == message && now - g_log_last_said < 10.0)
    {
        g_log_repeats++;
        return;
    }
    if (g_log_repeats > 0)
    {
        host_log(ours, "WebRTC: (the line before, %u more time(s))", g_log_repeats);
    }
    g_log_repeats = 0;
    g_log_last = message;
    g_log_last_said = now;
    host_log(ours, "WebRTC: [%.3f] %s", now - g_log_first, message);
}

// How much libdatachannel says: warnings, or more with MULTITAP_RTC_LOG=info /
// debug / verbose (to see ICE, DTLS and SCTP step by step; net_rtc_test sets it).
static rtcLogLevel log_level()
{
    const char* wanted = std::getenv("MULTITAP_RTC_LOG");
    if (wanted == nullptr)
    {
        return RTC_LOG_WARNING;
    }
    if (std::strcmp(wanted, "info") == 0)
    {
        return RTC_LOG_INFO;
    }
    if (std::strcmp(wanted, "debug") == 0)
    {
        return RTC_LOG_DEBUG;
    }
    if (std::strcmp(wanted, "verbose") == 0)
    {
        return RTC_LOG_VERBOSE;
    }
    return RTC_LOG_WARNING;
}

static void library_hold()
{
    g_library_lock.lock();
    if (!g_logger)
    {
        rtcInitLogger(log_level(), on_log);
        g_logger = true;
    }
    if (g_library_users == 0)
    {
        rtcPreload();
    }
    g_library_users++;
    g_library_lock.unlock();
}

static void library_release()
{
    g_library_lock.lock();
    g_library_users--;
    if (g_library_users == 0)
    {
        rtcCleanup();
    }
    g_library_lock.unlock();
}

enum class Queued : uint8_t
{
    signal,
    channel_open,
    failed,
    link_closed,   // only the `link` channel closed (net_rtc.h): the peer stays
    came_up,       // these two: ICE connected or gave up, for the line of say_candidates only
    gave_up,
};

struct QueuedEvent
{
    Queued   kind = Queued::signal;
    uint32_t index = 0;
    uint32_t generation = 0;
    uint32_t size = 0;
    uint8_t  data[NET_RTC_MAX_SIGNAL] = {};
};

struct NetRtcPeer
{
    NetRtc*  owner = nullptr;
    uint32_t index = 0;
    uint32_t generation = 0;
    bool     used = false;
    bool     answering = false;       // accepted an offer (vs. made one)
    bool     open_reported = false;
    uint32_t channels_open = 0;
    double   started = -1.0;          // net_rtc_poll's clock, set at its first look
    int      pc = -1;
    int      dc[NET_CHANNEL_COUNT] = {};   // -1 = none (set by open_peer / teardown)
    // The candidates each side offered, by kind (candidate_kind), for the line
    // said when the connection comes up or fails (which pairs could there be:
    // Andrés, 2026-12-17, a browser that never reached a VM host). `ours` are
    // counted by libdatachannel's thread, under the NetRtc's lock; `theirs`
    // and `told` are the network thread's.
    uint16_t ours[6] = {};
    uint16_t theirs[6] = {};
    bool     told = false;            // that line was said for this connection
};

struct NetRtc
{
    std::string stun;
    bool        ping = false;          // net_rtc_create_ping: one channel per peer
    NetRtcPeer  peers[NET_RTC_MAX_PEERS];
    std::mutex  lock;                  // guards the queue
    QueuedEvent queue[QUEUE_SIZE];
    uint32_t    head = 0;
    uint32_t    count = 0;
    QueuedEvent current;               // the event net_rtc_poll gave last (its data stays valid)
    std::vector<uint8_t> receive;      // the message net_rtc_poll gave last
    uint32_t    receive_cursor = 0;    // round robin over peers x channels
};

static void push(NetRtcPeer* peer, Queued kind, const uint8_t* first, size_t first_size, const char* second)
{
    NetRtc* rtc = peer->owner;
    size_t second_size = second != nullptr ? std::strlen(second) : 0;
    bool can_lose = kind == Queued::signal || kind == Queued::came_up || kind == Queued::gave_up;
    uint32_t room = can_lose ? QUEUE_SIZE - QUEUE_KEPT : QUEUE_SIZE;
    rtc->lock.lock();
    if (rtc->count >= room || first_size + second_size > NET_RTC_MAX_SIGNAL)
    {
        rtc->lock.unlock();
        return;
    }
    QueuedEvent* event = &rtc->queue[(rtc->head + rtc->count) % QUEUE_SIZE];
    rtc->count++;
    event->kind = kind;
    event->index = peer->index;
    event->generation = peer->generation;
    if (first_size > 0)
    {
        std::memcpy(event->data, first, first_size);
    }
    if (second_size > 0)
    {
        std::memcpy(event->data + first_size, second, second_size);
    }
    event->size = static_cast<uint32_t>(first_size + second_size);
    rtc->lock.unlock();
}

// A blob: tag, a short text, a zero, a long text ('d' type sdp / 'c' mid candidate).
static void push_signal(NetRtcPeer* peer, char tag, const char* short_text, const char* long_text)
{
    uint8_t head[64];
    size_t short_size = short_text != nullptr ? std::strlen(short_text) : 0;
    if (short_size + 2 > sizeof(head))
    {
        return;
    }
    head[0] = static_cast<uint8_t>(tag);
    if (short_size > 0)
    {
        std::memcpy(head + 1, short_text, short_size);
    }
    head[1 + short_size] = 0;
    push(peer, Queued::signal, head, short_size + 2, long_text);
}

// --- What each side offered -------------------------------------------------

enum CandidateKind
{
    CANDIDATE_HOST_V4,
    CANDIDATE_HOST_V6,
    CANDIDATE_HOST_MDNS,   // a browser's host address hidden behind a .local name (useless across the internet)
    CANDIDATE_SRFLX_V4,    // the address STUN saw (what a pair across the internet needs)
    CANDIDATE_SRFLX_V6,
    CANDIDATE_OTHER,       // relay, prflx, unreadable
};

// "candidate:1 1 UDP 2122 192.168.1.2 51234 typ host" (an "a=" before it in an SDP).
static int candidate_kind(const char* candidate)
{
    char foundation[64];
    char component[16];
    char transport[16];
    char priority[32];
    char address[128];
    char port[16];
    char typ[8];
    char type[16];
    const char* text = std::strncmp(candidate, "a=", 2) == 0 ? candidate + 2 : candidate;
    if (std::sscanf(text, "%63s %15s %15s %31s %127s %15s %7s %15s", foundation, component, transport, priority, address, port,
                    typ, type) != 8 ||
        std::strcmp(typ, "typ") != 0)
    {
        return CANDIDATE_OTHER;
    }
    bool v6 = std::strchr(address, ':') != nullptr;
    size_t length = std::strlen(address);
    bool mdns = length > 6 && std::strcmp(address + length - 6, ".local") == 0;
    if (std::strcmp(type, "host") == 0)
    {
        return mdns ? CANDIDATE_HOST_MDNS : v6 ? CANDIDATE_HOST_V6 : CANDIDATE_HOST_V4;
    }
    if (std::strcmp(type, "srflx") == 0)
    {
        return v6 ? CANDIDATE_SRFLX_V6 : CANDIDATE_SRFLX_V4;
    }
    return CANDIDATE_OTHER;
}

// Counts every "a=candidate:" line of an SDP (a browser may put them there
// instead of sending them one by one).
static void count_sdp_candidates(const char* sdp, uint16_t* counts)
{
    for (const char* line = std::strstr(sdp, "a=candidate:"); line != nullptr; line = std::strstr(line + 1, "a=candidate:"))
    {
        counts[candidate_kind(line)]++;
    }
}

// On the network thread.
static void say_candidates(NetRtcPeer* peer, const char* outcome)
{
    if (peer->told)
    {
        return;
    }
    peer->told = true;
    uint16_t o[6];
    peer->owner->lock.lock();
    std::memcpy(o, peer->ours, sizeof(o));
    peer->owner->lock.unlock();
    const uint16_t* t = peer->theirs;
    host_log(LogLevel::info,
             "WebRTC: peer %u %s. Ours: host %u IPv4 / %u IPv6, STUN %u IPv4 / %u IPv6, other %u. Theirs: host %u IPv4 / "
             "%u IPv6 / %u hidden (.local), STUN %u IPv4 / %u IPv6, other %u",
             peer->index, outcome, o[CANDIDATE_HOST_V4], o[CANDIDATE_HOST_V6] + o[CANDIDATE_HOST_MDNS], o[CANDIDATE_SRFLX_V4],
             o[CANDIDATE_SRFLX_V6], o[CANDIDATE_OTHER], t[CANDIDATE_HOST_V4], t[CANDIDATE_HOST_V6], t[CANDIDATE_HOST_MDNS],
             t[CANDIDATE_SRFLX_V4], t[CANDIDATE_SRFLX_V6], t[CANDIDATE_OTHER]);
    if (std::strcmp(outcome, "failed") == 0 && t[CANDIDATE_SRFLX_V4] + t[CANDIDATE_SRFLX_V6] == 0)
    {
        host_log(LogLevel::warning, "WebRTC: peer %u: the other side offered no STUN address: across the internet there is "
                                    "no pair to try (its STUN got no answer, or a firewall blocks UDP)", peer->index);
    }
    else if (std::strcmp(outcome, "failed") == 0 && o[CANDIDATE_SRFLX_V4] + o[CANDIDATE_SRFLX_V6] == 0)
    {
        host_log(LogLevel::warning, "WebRTC: peer %u: this side has no STUN address (the beacon's STUN didn't answer)",
                 peer->index);
    }
}

static void RTC_API on_description(int pc, const char* sdp, const char* type, void* user)
{
    (void)pc;
    push_signal(static_cast<NetRtcPeer*>(user), 'd', type, sdp);
}

static void RTC_API on_candidate(int pc, const char* candidate, const char* mid, void* user)
{
    (void)pc;
    NetRtcPeer* peer = static_cast<NetRtcPeer*>(user);
    int kind = candidate_kind(candidate);
    peer->owner->lock.lock();
    peer->ours[kind]++;
    peer->owner->lock.unlock();
    push_signal(peer, 'c', mid, candidate);
}

static void RTC_API on_state(int pc, rtcState state, void* user)
{
    (void)pc;
    if (state == RTC_CONNECTED)
    {
        push(static_cast<NetRtcPeer*>(user), Queued::came_up, nullptr, 0, nullptr);
    }
    if (state == RTC_FAILED)
    {
        push(static_cast<NetRtcPeer*>(user), Queued::gave_up, nullptr, 0, nullptr);   // before the `failed` that ends it
    }
    if (state == RTC_FAILED || state == RTC_CLOSED || state == RTC_DISCONNECTED)
    {
        push(static_cast<NetRtcPeer*>(user), Queued::failed, nullptr, 0, nullptr);
    }
}

static void RTC_API on_open(int dc, void* user)
{
    (void)dc;
    push(static_cast<NetRtcPeer*>(user), Queued::channel_open, nullptr, 0, nullptr);
}

static void RTC_API on_closed(int dc, void* user)
{
    (void)dc;
    push(static_cast<NetRtcPeer*>(user), Queued::failed, nullptr, 0, nullptr);
}

// Its own callback, so it needs no look at peer->dc from this thread.
static void RTC_API on_link_closed(int dc, void* user)
{
    (void)dc;
    push(static_cast<NetRtcPeer*>(user), Queued::link_closed, nullptr, 0, nullptr);
}

bool net_rtc_only()
{
    return false;
}

bool net_rtc_available()
{
    return true;
}

static NetRtc* create(const char* stun, bool ping)
{
    library_hold();
    NetRtc* rtc = new NetRtc();
    rtc->ping = ping;
    rtc->stun = stun != nullptr ? stun : "";
    rtc->receive.resize(NET_RTC_MAX_MESSAGE);
    for (uint32_t i = 0; i < NET_RTC_MAX_PEERS; i++)
    {
        rtc->peers[i].owner = rtc;
        rtc->peers[i].index = i;
        for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
        {
            rtc->peers[i].dc[c] = -1;
        }
    }
    return rtc;
}

NetRtc* net_rtc_create(const char* stun)
{
    return create(stun, false);
}

NetRtc* net_rtc_create_ping(const char* stun)
{
    return create(stun, true);
}

// Deleting a peer connection waits for its callbacks to finish, and none
// come after: the slot can be reused (with a new generation).
static void teardown(NetRtc* rtc, NetRtcPeer* peer)
{
    for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
    {
        if (peer->dc[c] >= 0)
        {
            rtcDeleteDataChannel(peer->dc[c]);
            peer->dc[c] = -1;
        }
    }
    if (peer->pc >= 0)
    {
        rtcDeletePeerConnection(peer->pc);
        peer->pc = -1;
    }
    rtc->lock.lock();
    peer->used = false;
    peer->generation++;
    peer->open_reported = false;
    peer->channels_open = 0;
    peer->started = -1.0;
    std::memset(peer->ours, 0, sizeof(peer->ours));
    std::memset(peer->theirs, 0, sizeof(peer->theirs));
    peer->told = false;
    rtc->lock.unlock();
}

void net_rtc_destroy(NetRtc* rtc)
{
    if (rtc == nullptr)
    {
        return;
    }
    for (uint32_t i = 0; i < NET_RTC_MAX_PEERS; i++)
    {
        if (rtc->peers[i].used)
        {
            teardown(rtc, &rtc->peers[i]);
        }
    }
    delete rtc;
    library_release();
}

// The channels, negotiated out of band with fixed stream ids (the stream id
// is the NetChannel's number; nothing is announced in band). Each side makes
// its own NET_CHANNEL_COUNT and counts its own opens, so an older peer with
// fewer still connects (net_rtc.h).
static bool open_peer(NetRtc* rtc, bool answering, uint32_t* index)
{
    NetRtcPeer* peer = nullptr;
    for (uint32_t i = 0; i < NET_RTC_MAX_PEERS && peer == nullptr; i++)
    {
        if (!rtc->peers[i].used)
        {
            peer = &rtc->peers[i];
        }
    }
    if (peer == nullptr)
    {
        return false;
    }
    rtcConfiguration config = {};
    const char* servers[1] = {rtc->stun.c_str()};
    if (!rtc->stun.empty())
    {
        config.iceServers = servers;
        config.iceServersCount = 1;
    }
    config.disableAutoNegotiation = true;   // the offer / answer go out when we say
    // What browsers take; our largest is ~64 KiB.
    config.maxMessageSize = rtc->ping ? PING_MAX_MESSAGE : 256 * 1024;
    peer->pc = rtcCreatePeerConnection(&config);
    if (peer->pc < 0)
    {
        peer->pc = -1;
        return false;
    }
    rtc->lock.lock();
    peer->used = true;
    rtc->lock.unlock();
    peer->answering = answering;
    peer->open_reported = false;
    peer->channels_open = 0;
    peer->started = -1.0;
    peer->told = rtc->ping;   // a ping isn't worth the line, and strangers decide how many there are
    rtcSetUserPointer(peer->pc, peer);
    rtcSetLocalDescriptionCallback(peer->pc, on_description);
    rtcSetLocalCandidateCallback(peer->pc, on_candidate);
    rtcSetStateChangeCallback(peer->pc, on_state);
    for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
    {
        peer->dc[c] = -1;
    }
    for (uint32_t c = 0; c < NET_CHANNEL_COUNT; c++)
    {
        rtcDataChannelInit init = {};
        // control, files, link: reliable, ordered. input, stream: unordered,
        // never sent again (net_link drops anything older than what it already took).
        NetChannel channel = static_cast<NetChannel>(c);
        if (rtc->ping && channel != NetChannel::input)
        {
            continue;
        }
        bool reliable = net_channel_reliable(channel);
        init.reliability.unordered = !reliable;
        init.reliability.unreliable = !reliable;
        init.reliability.maxRetransmits = 0;
        init.negotiated = true;
        init.manualStream = true;
        init.stream = static_cast<uint16_t>(c);
        peer->dc[c] = rtcCreateDataChannelEx(peer->pc, net_channel_name(channel), &init);
        if (peer->dc[c] < 0)
        {
            peer->dc[c] = -1;
            teardown(rtc, peer);
            return false;
        }
        rtcSetUserPointer(peer->dc[c], peer);
        rtcSetOpenCallback(peer->dc[c], on_open);
        rtcSetClosedCallback(peer->dc[c], channel == NetChannel::link ? on_link_closed : on_closed);
    }
    *index = peer->index;
    return true;
}

bool net_rtc_connect(NetRtc* rtc, uint32_t* index)
{
    if (!open_peer(rtc, false, index))
    {
        return false;
    }
    if (rtcSetLocalDescription(rtc->peers[*index].pc, "offer") < 0)
    {
        teardown(rtc, &rtc->peers[*index]);
        return false;
    }
    return true;
}

bool net_rtc_accept(NetRtc* rtc, uint32_t* index)
{
    return open_peer(rtc, true, index);
}

bool net_rtc_signal(NetRtc* rtc, uint32_t index, const uint8_t* data, size_t size)
{
    if (index >= NET_RTC_MAX_PEERS || !rtc->peers[index].used || size < 3 || size > NET_RTC_MAX_SIGNAL)
    {
        return false;
    }
    NetRtcPeer* peer = &rtc->peers[index];
    // Copied into a terminated buffer: the two texts, split at the zero.
    char text[NET_RTC_MAX_SIGNAL + 1];
    std::memcpy(text, data + 1, size - 1);
    text[size - 1] = '\0';
    size_t short_size = std::strlen(text);
    if (short_size + 1 >= size)
    {
        return false;   // no zero inside: malformed
    }
    const char* short_text = text;
    const char* long_text = text + short_size + 1;
    if (data[0] == 'd')
    {
        bool offer = std::strcmp(short_text, "offer") == 0;
        bool answer = std::strcmp(short_text, "answer") == 0;
        if ((offer && !peer->answering) || (answer && peer->answering) || (!offer && !answer))
        {
            return false;
        }
        count_sdp_candidates(long_text, peer->theirs);
        if (rtcSetRemoteDescription(peer->pc, long_text, short_text) < 0)
        {
            return false;
        }
        if (offer && rtcSetLocalDescription(peer->pc, "answer") < 0)
        {
            return false;
        }
        return true;
    }
    if (data[0] == 'c')
    {
        peer->theirs[candidate_kind(long_text)]++;
        return rtcAddRemoteCandidate(peer->pc, long_text, short_text[0] != '\0' ? short_text : nullptr) >= 0;
    }
    return false;
}

static bool take_queued(NetRtc* rtc, QueuedEvent* out)
{
    rtc->lock.lock();
    if (rtc->count == 0)
    {
        rtc->lock.unlock();
        return false;
    }
    QueuedEvent* event = &rtc->queue[rtc->head];
    out->kind = event->kind;
    out->index = event->index;
    out->generation = event->generation;
    out->size = event->size;
    std::memcpy(out->data, event->data, event->size);
    rtc->head = (rtc->head + 1) % QUEUE_SIZE;
    rtc->count--;
    rtc->lock.unlock();
    return true;
}

bool net_rtc_poll(NetRtc* rtc, NetRtcEvent* event, double now)
{
    *event = {};
    // What the callbacks queued.
    while (take_queued(rtc, &rtc->current))
    {
        QueuedEvent* queued = &rtc->current;
        NetRtcPeer* peer = &rtc->peers[queued->index];
        if (!peer->used || peer->generation != queued->generation)
        {
            continue;   // from a connection that's gone
        }
        event->index = queued->index;
        switch (queued->kind)
        {
        case Queued::signal:
            event->type = NetRtcEventType::signal;
            event->data = queued->data;
            event->size = queued->size;
            return true;
        case Queued::channel_open:
            peer->channels_open++;
            if (peer->channels_open == (rtc->ping ? 1u : NET_CHANNEL_COUNT) && !peer->open_reported)
            {
                peer->open_reported = true;
                event->type = NetRtcEventType::connected;
                return true;
            }
            break;
        case Queued::failed:
            teardown(rtc, peer);
            event->type = NetRtcEventType::disconnected;
            return true;
        case Queued::link_closed:
            // An older peer (no `link`) that got a message on it resets the
            // stream: from now on sends to `link` fail, the rest goes on.
            // When the whole connection closes, `link` closes with the others
            // (their `failed` follows): control is no longer open then.
            if (peer->dc[static_cast<uint32_t>(NetChannel::link)] >= 0 &&
                rtcIsOpen(peer->dc[static_cast<uint32_t>(NetChannel::control)]))
            {
                rtcDeleteDataChannel(peer->dc[static_cast<uint32_t>(NetChannel::link)]);
                peer->dc[static_cast<uint32_t>(NetChannel::link)] = -1;
                host_log(LogLevel::warning, "Network: WebRTC peer %u closed the link channel (an older build)",
                         static_cast<unsigned>(peer->index));
            }
            break;
        case Queued::came_up:
            say_candidates(peer, "connected");
            break;
        case Queued::gave_up:
            say_candidates(peer, "failed");
            break;
        }
    }
    // Connections that never came up.
    for (uint32_t i = 0; i < NET_RTC_MAX_PEERS; i++)
    {
        NetRtcPeer* peer = &rtc->peers[i];
        if (!peer->used || peer->open_reported)
        {
            continue;
        }
        if (peer->started < 0.0)
        {
            peer->started = now;
        }
        else if (now - peer->started > NET_RTC_CONNECT_SECONDS)
        {
            teardown(rtc, peer);
            event->type = NetRtcEventType::disconnected;
            event->index = i;
            return true;
        }
    }
    // Messages, one per call, round robin so one busy channel can't starve the others.
    uint32_t slots = NET_RTC_MAX_PEERS * NET_CHANNEL_COUNT;
    for (uint32_t step = 0; step < slots; step++)
    {
        uint32_t slot = (rtc->receive_cursor + step) % slots;
        NetRtcPeer* peer = &rtc->peers[slot / NET_CHANNEL_COUNT];
        uint32_t channel = slot % NET_CHANNEL_COUNT;
        if (!peer->used || !peer->open_reported || peer->dc[channel] < 0)
        {
            continue;
        }
        int size = static_cast<int>(rtc->receive.size());
        int result = rtcReceiveMessage(peer->dc[channel], reinterpret_cast<char*>(rtc->receive.data()), &size);
        if (result == RTC_ERR_TOO_SMALL)
        {
            // A message larger than our buffer (up to maxMessageSize, 256 KiB,
            // while ours is NET_RTC_MAX_MESSAGE): libdatachannel leaves it
            // queued (rtcReceiveMessage only discards what it copied), so
            // every later call meets it again and nothing after it on this
            // channel is ever delivered. No honest peer sends one (the link's
            // largest message fits): this peer is closed, reported as
            // disconnected like a failed one.
            host_log(LogLevel::warning, "Network: WebRTC peer %u sent a message of %d bytes (largest %u): closed",
                     static_cast<unsigned>(peer->index), size, static_cast<unsigned>(NET_RTC_MAX_MESSAGE));
            teardown(rtc, peer);
            event->type = NetRtcEventType::disconnected;
            event->index = peer->index;
            return true;
        }
        if (result != RTC_ERR_SUCCESS)
        {
            continue;   // nothing waiting
        }
        rtc->receive_cursor = slot + 1;
        if (size <= 0)
        {
            continue;   // a text message: never ours
        }
        event->type = NetRtcEventType::received;
        event->index = peer->index;
        event->channel = static_cast<NetChannel>(channel);
        event->data = rtc->receive.data();
        event->size = static_cast<size_t>(size);
        return true;
    }
    return false;
}

bool net_rtc_send(NetRtc* rtc, uint32_t index, NetChannel channel, const uint8_t* data, size_t size)
{
    if (index >= NET_RTC_MAX_PEERS || !rtc->peers[index].open_reported || size > NET_RTC_MAX_MESSAGE)
    {
        return false;
    }
    int dc = rtc->peers[index].dc[static_cast<uint32_t>(channel)];
    return dc >= 0 && rtcSendMessage(dc, reinterpret_cast<const char*>(data), static_cast<int>(size)) >= 0;
}

bool net_rtc_connected(const NetRtc* rtc, uint32_t index)
{
    return index < NET_RTC_MAX_PEERS && rtc->peers[index].used && rtc->peers[index].open_reported;
}

void net_rtc_close(NetRtc* rtc, uint32_t index)
{
    if (index < NET_RTC_MAX_PEERS && rtc->peers[index].used && rtc->peers[index].pc >= 0)
    {
        // The state callback reports it (failed / closed), then poll tears it down.
        rtcClosePeerConnection(rtc->peers[index].pc);
    }
}

size_t net_rtc_buffered(const NetRtc* rtc, uint32_t index, NetChannel channel)
{
    if (index >= NET_RTC_MAX_PEERS || !rtc->peers[index].used)
    {
        return 0;
    }
    int dc = rtc->peers[index].dc[static_cast<uint32_t>(channel)];
    int amount = dc >= 0 ? rtcGetBufferedAmount(dc) : 0;
    return amount > 0 ? static_cast<size_t>(amount) : 0;
}

// --- The signaling WebSocket ----------------------------------------------
// The same split as the peers: open / closed come through callbacks (two
// flags under a mutex), messages are read with rtcReceiveMessage.

struct NetRtcSocket
{
    int        ws = -1;
    std::mutex lock;
    bool       opened = false;          // set by the callback
    bool       closed = false;          // set by the callback
    bool       open_reported = false;
    bool       closed_reported = false;
    std::vector<uint8_t> receive;
};

static void RTC_API on_socket_open(int ws, void* user)
{
    (void)ws;
    NetRtcSocket* socket = static_cast<NetRtcSocket*>(user);
    socket->lock.lock();
    socket->opened = true;
    socket->lock.unlock();
}

static void RTC_API on_socket_closed(int ws, void* user)
{
    (void)ws;
    NetRtcSocket* socket = static_cast<NetRtcSocket*>(user);
    socket->lock.lock();
    socket->closed = true;
    socket->lock.unlock();
}

static void RTC_API on_socket_error(int ws, const char* error, void* user)
{
    (void)ws;
    host_log(LogLevel::warning, "Network: signaling socket: %s", error);
    on_socket_closed(ws, user);
}

NetRtcSocket* net_rtc_socket_open(const char* url)
{
    library_hold();
    NetRtcSocket* socket = new NetRtcSocket();
    socket->receive.resize(BEACON_SIGNALING_MAX_SIZE);
    rtcWsConfiguration config = {};
    const char* protocols[1] = {"multitap-beacon.1"};
    config.protocols = protocols;
    config.protocolsCount = 1;
    config.connectionTimeoutMs = 8000;
    config.maxMessageSize = static_cast<int>(BEACON_SIGNALING_MAX_SIZE);
#if MULTITAP_NET_RTC_MBEDTLS
    // With Mbed TLS (Android) libdatachannel checks a wss certificate only
    // against a CA bundle handed to it, which its C API can't take, and
    // Android's own store isn't one: without this every wss fails. Andrés,
    // 2026-11-21: no check on Android. What crosses this socket is sealed end
    // to end with the pairing keys and the beacon is untrusted by design;
    // someone in the middle sees room ids and can drop or replay messages (a
    // replayed offer costs a peer slot until it times out), but not read or
    // forge them.
    config.disableTlsVerification = true;
#endif
    socket->ws = rtcCreateWebSocketEx(url, &config);
    if (socket->ws < 0)
    {
        host_log(LogLevel::warning, "Network: can't open the signaling socket to %s", url);
        delete socket;
        library_release();
        return nullptr;
    }
    rtcSetUserPointer(socket->ws, socket);
    rtcSetOpenCallback(socket->ws, on_socket_open);
    rtcSetClosedCallback(socket->ws, on_socket_closed);
    rtcSetErrorCallback(socket->ws, on_socket_error);
    return socket;
}

void net_rtc_socket_close(NetRtcSocket* socket)
{
    if (socket == nullptr)
    {
        return;
    }
    if (socket->ws >= 0)
    {
        rtcDeleteWebSocket(socket->ws);   // no callbacks after it returns
    }
    delete socket;
    library_release();
}

NetRtcSocketEvent net_rtc_socket_poll(NetRtcSocket* socket, const uint8_t** data, size_t* size)
{
    *data = nullptr;
    *size = 0;
    socket->lock.lock();
    bool opened = socket->opened;
    bool closed = socket->closed;
    socket->lock.unlock();
    if (opened && !socket->open_reported)
    {
        socket->open_reported = true;
        return NetRtcSocketEvent::open;
    }
    if (socket->open_reported && !socket->closed_reported)
    {
        int length = static_cast<int>(socket->receive.size());
        while (rtcReceiveMessage(socket->ws, reinterpret_cast<char*>(socket->receive.data()), &length) ==
               RTC_ERR_SUCCESS)
        {
            if (length > 0)
            {
                *data = socket->receive.data();
                *size = static_cast<size_t>(length);
                return NetRtcSocketEvent::message;
            }
            length = static_cast<int>(socket->receive.size());   // a text message: never ours, skipped
        }
    }
    if (closed && !socket->closed_reported)
    {
        socket->closed_reported = true;
        return NetRtcSocketEvent::closed;
    }
    return NetRtcSocketEvent::none;
}

bool net_rtc_socket_send(NetRtcSocket* socket, const uint8_t* data, size_t size)
{
    return socket->open_reported && !socket->closed_reported &&
           rtcSendMessage(socket->ws, reinterpret_cast<const char*>(data), static_cast<int>(size)) >= 0;
}
