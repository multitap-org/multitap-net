// Paired links: a quiet connection to each paired device the app holds, and
// presence through the beacon (net_paired_links.h).

#include "net_paired_links.h"

#include <chrono>
#include <cstring>

#include "host_log.h"
#include "net_client_internal.h"

// --- the links' events ------------------------------------------------------

static void push_event(NetPairedLinks* links, NetPairedLinkEventType type, const uint8_t* key, NetCaps caps,
                       const NetDeviceInfo* host)
{
    if (links->events.size() >= NET_PAIRED_LINKS_EVENTS_MAX)
    {
        links->events.erase(links->events.begin());   // the oldest goes (the app drains every frame)
    }
    NetPairedLinkEvent event;
    event.type = type;
    std::memcpy(event.key, key, NET_KEY_SIZE);
    event.caps = caps;
    if (host != nullptr)
    {
        event.host = *host;
    }
    links->events.push_back(event);
}

// --- one link ---------------------------------------------------------------

// Its client, made when a wanted slot has none (its own socket); kept while
// the slot is wanted, and for whichever device the slot holds next until
// drop_client.
static bool make_client(NetPairedLinks* links, NetPairedLink* link)
{
    if (link->made)
    {
        return true;
    }
    if (!net_client_create(&link->client, &links->identity, &links->info, links->trust_path.c_str()))
    {
        host_log(LogLevel::warning, "Network: a paired link's socket couldn't be made");
        net_client_destroy(&link->client);
        return false;
    }
    net_client_set_link(&link->client, true);   // link_hello: no place on the host, invisible there
    link->made = true;   // (its timeouts are set at each try: LAN or the beacon)
    return true;
}

// A slot let go, its close done: its client goes (its socket, and its WebRTC
// instance: a browser has few). net_client_create makes it again if the slot
// is wanted later (an idle client keeps nothing of its last connection).
static void drop_client(NetPairedLink* link)
{
    net_client_destroy(&link->client);
    link->made = false;
    link->drop_at = -1.0;
}

// Link clients holding a WebRTC instance (a try through the beacon took one).
static uint32_t rtc_held(const NetPairedLinks* links)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        count += links->links[i].made && links->links[i].client.session.host.rtc != nullptr ? 1u : 0u;
    }
    return count;
}

// `base`, doubled `steps` times, at most `most`.
static double doubled(double base, uint32_t steps, double most)
{
    double wait = base;
    for (uint32_t i = 0; i < steps && wait < most; i++)
    {
        wait *= 2.0;
    }
    return wait < most ? wait : most;
}

// The wait before the next try when nobody answered (a link gone silent, a
// try to nobody). On the LAN always NET_LINK_RETRY_SECONDS (a try is a few
// ENet packets). Through the beacon (it's asked at each try) the first
// NET_LINK_REMOTE_QUICK_TRIES in a row come as quickly, then the wait doubles
// up to NET_LINK_REMOTE_RETRY_MAX_SECONDS (Andrés, 2026-12-17).
static double unanswered_delay(NetPairedLink* link)
{
    if (link->address.port != 0)
    {
        return NET_LINK_RETRY_SECONDS;
    }
    link->misses++;
    if (link->misses <= NET_LINK_REMOTE_QUICK_TRIES)
    {
        return NET_LINK_REMOTE_RETRY_SECONDS;
    }
    return doubled(NET_LINK_REMOTE_RETRY_SECONDS, link->misses - NET_LINK_REMOTE_QUICK_TRIES,
                   NET_LINK_REMOTE_RETRY_MAX_SECONDS);
}

// When to try again after a refusal or a close. Went silent, or nobody
// answered (no host there, the beacon doesn't know it): soon
// (unanswered_delay). Refused or closed by the host on purpose: a wait that
// doubles at each one in a row.
static double retry_delay(NetPairedLink* link, const NetClientEvent* event)
{
    NetClientRefusal refusal = event->refusal;
    bool unanswered = event->timed_out || refusal == NetClientRefusal::host_offline ||
                      refusal == NetClientRefusal::beacon_unreachable || refusal == NetClientRefusal::no_route;
    if (unanswered)
    {
        return unanswered_delay(link);
    }
    double wait = doubled(NET_LINK_BACKOFF_SECONDS, link->refusals, NET_LINK_BACKOFF_MAX_SECONDS);
    link->refusals++;
    return wait;
}

// What the link's connection reported. Only a wanted link tells the app; an
// unwanted one is only closing.
static void take_client_event(NetPairedLinks* links, NetPairedLink* link, const NetClientEvent* event, double now)
{
    switch (event->type)
    {
    case NetClientEventType::ready:
        link->up = true;
        link->failed = false;
        link->refusals = 0;
        link->misses = 0;
        link->lost_at = -1.0;
        if (link->wanted)
        {
            push_event(links, NetPairedLinkEventType::up, link->key, event->caps, &event->host);
        }
        else
        {
            net_client_close(&link->client);   // let go while it was connecting
        }
        break;
    case NetClientEventType::caps:
        if (link->wanted)
        {
            push_event(links, NetPairedLinkEventType::caps, link->key, event->caps, nullptr);
        }
        break;
    case NetClientEventType::unpaired:
        // The host forgot us (the client took it out of our list and saved
        // it); its close follows. The slot isn't tried again: the key is no
        // longer paired.
        push_event(links, NetPairedLinkEventType::unpaired, link->key, 0, nullptr);
        break;
    case NetClientEventType::refused:
    case NetClientEventType::closed:
    {
        bool was_up = link->up;
        link->up = false;
        link->failed = true;
        link->retry_at = now + retry_delay(link, event);
        if (was_up)
        {
            // Went silent: RECONNECTING from now (the tries go on). Closed
            // or refused by the host: it's there and said so, not
            // RECONNECTING.
            link->lost_at = event->timed_out ? now : -1.0;
        }
        else if (!event->timed_out && event->refusal != NetClientRefusal::host_offline &&
                 event->refusal != NetClientRefusal::beacon_unreachable &&
                 event->refusal != NetClientRefusal::no_route && event->refusal != NetClientRefusal::connection)
        {
            link->lost_at = -1.0;   // a try the host answered with a no
        }
        if (was_up && link->wanted)
        {
            push_event(links, NetPairedLinkEventType::down, link->key, 0, nullptr);
        }
        break;
    }
    case NetClientEventType::none:
    case NetClientEventType::code_needed:
    case NetClientEventType::message:
        break;   // (app messages are the feature connection's business: a link only listens)
    }
}

// One step of one link: what its connection says, then a try when it's due.
static void step_link(NetPairedLinks* links, NetPairedLink* link, double now)
{
    if (!link->made)
    {
        if (!link->wanted || !make_client(links, link))
        {
            return;
        }
    }
    NetClientEvent event;
    while (net_client_poll(&link->client, &event))
    {
        take_client_event(links, link, &event, now);
    }
    NetClient* client = &link->client;
    if (!link->wanted)
    {
        // Let go (FORGET, the app left it out): closed politely; the client
        // stays a moment (its close leaves, a new device may take the slot),
        // then goes.
        if (client->state != NetClientState::idle)
        {
            net_client_close(client);
        }
        link->up = false;
        link->lost_at = -1.0;
        if (link->drop_at < 0.0)
        {
            link->drop_at = now + NET_LINK_DROP_SECONDS;
        }
        else if (now >= link->drop_at &&
                 (client->state == NetClientState::idle || now >= link->drop_at + NET_LINK_DROP_LATE_SECONDS))
        {
            // Idle: its close went out (or it timed out). A try closed
            // before it connected never says so (ENet resets it without an
            // event): it goes a moment later all the same.
            drop_client(link);
        }
        return;
    }
    link->drop_at = -1.0;
    bool remote = link->address.port == 0;
    if (client->state != NetClientState::idle || now < link->retry_at || (remote && link->beacon.empty()))
    {
        return;
    }
    if (remote && client->session.host.rtc == nullptr && rtc_held(links) >= NET_PAIRED_LINKS_REMOTE_MAX)
    {
        return;   // as many WebRTC instances as links may hold: once one is let go
    }
    // Only a device still in our paired list (one that forgot us would
    // answer `not_paired` at every try).
    net_client_refresh_trust(client);
    int32_t device = net_trust_find(&client->trust, link->key);
    if (device < 0)
    {
        return;
    }
    bool started = false;
    if (remote)
    {
        net_client_set_timeout(client, NET_LINK_REMOTE_PING_MS, NET_LINK_REMOTE_TIMEOUT_MS);
        started = net_client_connect_beacon_named(client, link->beacon.c_str(), static_cast<uint32_t>(device));
    }
    else
    {
        net_client_set_timeout(client, NET_LINK_PING_MS, NET_LINK_TIMEOUT_MS);
        started = net_client_connect(client, link->address, false);
    }
    if (!started)
    {
        link->failed = true;
        link->retry_at = now + unanswered_delay(link);
    }
}

// --- presence across the internet -------------------------------------------

static void lookup_run(NetClientLookup* lookup)
{
    lookup->count = net_address_resolve(lookup->name.c_str(), NET_BEACON_DEFAULT_PORT, lookup->servers);
    lookup->done.store(true);
}

static void lookup_join(NetPairedLinks* links)
{
    if (links->lookup.thread.joinable())
    {
        links->lookup.thread.join();
    }
}

// Every NET_LINK_PRESENCE_SECONDS: the beacon asked which paired
// devices are registered (the answers come with the presence client's polls).
// Its addresses come from a lookup on a thread of its own, started when the
// name changed or (a name that didn't resolve) every
// NET_PAIRED_LINKS_LOOKUP_RETRY_SECONDS.
static void step_presence(NetPairedLinks* links, double now)
{
    if (!links->presence_made)
    {
        return;
    }
    NetClientEvent event;
    while (net_client_poll(&links->presence, &event))
    {
        // (A client that never connects reports nothing; the beacon's
        // answers are taken inside the poll.)
    }
    if (links->lookup.thread.joinable() && links->lookup.done.load())
    {
        links->lookup.thread.join();
        if (links->lookup.name == links->beacon && links->lookup.count > 0)
        {
            links->servers_name = links->lookup.name;
            links->server_count = links->lookup.count;
            for (uint32_t i = 0; i < links->lookup.count && i < NET_BEACON_MAX_SERVERS; i++)
            {
                links->servers[i] = links->lookup.servers[i];
            }
            links->presence_next = now;   // ask at once
        }
    }
    if (links->beacon.empty())
    {
        links->server_count = 0;
        links->presence.online.clear();
        links->presence.presence_answered = false;
        return;
    }
    bool resolved = links->servers_name == links->beacon && links->server_count > 0;
    if (!resolved && !links->lookup.thread.joinable() && now >= links->lookup_next)
    {
        links->lookup_next = now + NET_PAIRED_LINKS_LOOKUP_RETRY_SECONDS;
        links->lookup.name = links->beacon;
        links->lookup.count = 0;
        links->lookup.done.store(false);
        links->lookup.thread = std::thread(lookup_run, &links->lookup);
    }
    if (resolved && now >= links->presence_next)
    {
        links->presence_next = now + NET_LINK_PRESENCE_SECONDS;
        net_client_refresh_trust(&links->presence);
        net_client_ask_presence(&links->presence, links->servers, links->server_count);
    }
}

// --- the thread -------------------------------------------------------------

static void run(NetPairedLinks* links)
{
    for (;;)
    {
        links->lock.lock();
        if (!links->running)
        {
            links->lock.unlock();
            return;
        }
        double now = net_seconds();
        for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
        {
            step_link(links, &links->links[i], now);
        }
        step_presence(links, now);
        links->lock.unlock();
        // A plain sleep: one wait can't cover every link's socket. Pings are
        // 150 ms apart, so 20 ms of waiting costs little in their timing.
        std::this_thread::sleep_for(std::chrono::milliseconds(NET_PAIRED_LINKS_POLL_MS));
    }
}

// --- life -------------------------------------------------------------------

bool net_paired_links_start(NetPairedLinks* links, const NetKeypair* identity, const NetDeviceInfo* info,
                            const char* trust_path)
{
    if (links->running || links->stopped)
    {
        return links->running;   // (started once: its clients aren't made twice)
    }
    links->identity = *identity;
    links->info = *info;
    links->trust_path = trust_path;
    links->events.clear();
    links->events.reserve(NET_PAIRED_LINKS_EVENTS_MAX);
    links->presence_made = net_client_create(&links->presence, identity, info, trust_path);
    if (!links->presence_made)
    {
        host_log(LogLevel::warning, "Network: presence's socket couldn't be made (no presence across the internet)");
        net_client_destroy(&links->presence);
    }
    links->running = true;
    links->thread = std::thread(run, links);
    return true;
}

void net_paired_links_stop(NetPairedLinks* links)
{
    if (!links->running)
    {
        return;
    }
    links->lock.lock();
    links->running = false;
    links->lock.unlock();
    links->thread.join();
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        NetPairedLink* link = &links->links[i];
        if (link->made)
        {
            // Polite, without waiting for it: the host sees the close if ENet
            // gets it out before the socket goes, else its timeout.
            net_client_close(&link->client);
            NetClientEvent event;
            while (net_client_poll(&link->client, &event))
            {
            }
            net_client_destroy(&link->client);
        }
        link->made = false;
        link->up = false;
        link->wanted = false;
    }
    lookup_join(links);
    if (links->presence_made)
    {
        net_client_destroy(&links->presence);
    }
    links->presence_made = false;
    links->stopped = true;
    net_keypair_wipe(&links->identity);
}

void net_paired_links_set_name(NetPairedLinks* links, const char* name)
{
    std::lock_guard<std::mutex> guard(links->lock);
    net_device_info_set_name(&links->info, name);
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        if (links->links[i].made)
        {
            net_client_set_name(&links->links[i].client, name);
        }
    }
}

void net_paired_links_set_beacon(NetPairedLinks* links, const char* beacon)
{
    std::lock_guard<std::mutex> guard(links->lock);
    std::string name = beacon != nullptr ? beacon : "";
    if (name != links->beacon)
    {
        links->beacon = name;
        links->lookup_next = 0.0;
        links->presence.online.clear();
        links->presence.presence_answered = false;
    }
}

// --- what the app wants and sees --------------------------------------------

static NetPairedLink* find_link(NetPairedLinks* links, const uint8_t* key)
{
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        if (std::memcmp(links->links[i].key, key, NET_KEY_SIZE) == 0 &&
            (links->links[i].wanted || links->links[i].made))
        {
            return &links->links[i];
        }
    }
    return nullptr;
}

// A slot for a new device: one let go whose client is still there (it's
// reused, with its socket and WebRTC instance), else one with none.
static NetPairedLink* free_link(NetPairedLinks* links)
{
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        NetPairedLink* link = &links->links[i];
        if (!link->wanted && link->made && link->client.state == NetClientState::idle)
        {
            return link;
        }
    }
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        NetPairedLink* link = &links->links[i];
        if (!link->wanted && !link->made)
        {
            return link;
        }
    }
    return nullptr;
}

// Whether a want is held: one through the beacon needs the beacon's name, and
// only NET_PAIRED_LINKS_REMOTE_MAX are (as many as a browser holds).
static bool want_held(const NetPairedLinkWant* want, uint32_t* remote_count)
{
    if (want->address.port != 0)
    {
        return true;
    }
    if (want->beacon.empty() || *remote_count == NET_PAIRED_LINKS_REMOTE_MAX)
    {
        return false;
    }
    (*remote_count)++;
    return true;
}

void net_paired_links_sync(NetPairedLinks* links, const NetPairedLinkWant* wants, uint32_t count)
{
    std::lock_guard<std::mutex> guard(links->lock);
    // First the slots let go, so a new device can take one whose client is
    // still there (free_link).
    bool keep[NET_PAIRED_LINKS_MAX] = {};
    uint32_t remote_count = 0;
    for (uint32_t w = 0; w < count; w++)
    {
        NetPairedLink* link = want_held(&wants[w], &remote_count) ? find_link(links, wants[w].key) : nullptr;
        if (link != nullptr)
        {
            keep[static_cast<size_t>(link - links->links)] = true;
        }
    }
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        if (!keep[i])
        {
            links->links[i].wanted = false;   // the thread closes it
        }
    }
    remote_count = 0;
    for (uint32_t w = 0; w < count; w++)
    {
        if (!want_held(&wants[w], &remote_count))
        {
            continue;
        }
        NetPairedLink* link = find_link(links, wants[w].key);
        if (link == nullptr)
        {
            link = free_link(links);
            if (link == nullptr)
            {
                continue;   // all taken (more paired hosts on the LAN than places): left out
            }
            std::memcpy(link->key, wants[w].key, NET_KEY_SIZE);
            link->address = wants[w].address;
            link->beacon = wants[w].beacon;
            link->up = false;
            link->failed = false;
            link->retry_at = 0.0;
            link->refusals = 0;
            link->misses = 0;
            link->lost_at = -1.0;
        }
        if ((!net_address_equal(link->address, wants[w].address) || link->beacon != wants[w].beacon) && !link->up)
        {
            link->address = wants[w].address;
            link->beacon = wants[w].beacon;
            link->retry_at = 0.0;   // somewhere new: try there now
            link->refusals = 0;
            link->misses = 0;
        }
        if (!link->wanted)
        {
            link->retry_at = 0.0;   // held again: at once
            link->refusals = 0;
            link->misses = 0;
            link->lost_at = -1.0;
        }
        link->wanted = true;
    }
}

bool net_paired_links_up(NetPairedLinks* links, const uint8_t* key)
{
    std::lock_guard<std::mutex> guard(links->lock);
    NetPairedLink* link = find_link(links, key);
    return link != nullptr && link->wanted && link->up;
}

bool net_paired_links_reconnecting(NetPairedLinks* links, const uint8_t* key)
{
    std::lock_guard<std::mutex> guard(links->lock);
    NetPairedLink* link = find_link(links, key);
    return link != nullptr && link->wanted && !link->up && link->lost_at >= 0.0 &&
           net_seconds() - link->lost_at < NET_LINK_RECONNECTING_SECONDS;
}

bool net_paired_links_failed(NetPairedLinks* links, const uint8_t* key)
{
    std::lock_guard<std::mutex> guard(links->lock);
    NetPairedLink* link = find_link(links, key);
    return link != nullptr && link->wanted && !link->up && link->failed;
}

bool net_paired_links_remote(NetPairedLinks* links, const uint8_t* key)
{
    std::lock_guard<std::mutex> guard(links->lock);
    if (!links->presence_made || links->beacon.empty())
    {
        return false;
    }
    const NetClient* presence = &links->presence;
    int32_t device = net_trust_find(&presence->trust, key);
    return device >= 0 && static_cast<size_t>(device) < presence->online.size() &&
           presence->online[static_cast<size_t>(device)] != 0;
}

void net_paired_links_take_events(NetPairedLinks* links, std::vector<NetPairedLinkEvent>* events)
{
    std::lock_guard<std::mutex> guard(links->lock);
    events->clear();
    events->swap(links->events);
    links->events.reserve(NET_PAIRED_LINKS_EVENTS_MAX);
}
