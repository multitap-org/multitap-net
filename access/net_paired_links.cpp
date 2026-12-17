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

// Its client, made the first time a slot is used (its own socket); kept until
// stop, for whichever device the slot holds next.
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
    net_client_set_link(&link->client, true);   // (its timeouts are set at each try: LAN or the beacon)   // link_hello: no place on the host, invisible there
    link->made = true;
    return true;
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
        link->retry_at = now + (link->address.port == 0 ? NET_PAIRED_LINK_REMOTE_RETRY_SECONDS : NET_PAIRED_LINK_RETRY_SECONDS);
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
        // Let go (FORGET, the app left it out): closed politely, the client
        // stays for the slot's next device.
        if (client->state != NetClientState::idle)
        {
            net_client_close(client);
        }
        link->up = false;
        return;
    }
    bool remote = link->address.port == 0;
    if (client->state != NetClientState::idle || now < link->retry_at || (remote && link->beacon.empty()))
    {
        return;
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
        net_client_set_timeout(client, NET_PAIRED_LINK_PING_MS, NET_PAIRED_LINK_TIMEOUT_MS);
        started = net_client_connect(client, link->address, false);
    }
    if (!started)
    {
        link->failed = true;
        link->retry_at = now + (remote ? NET_PAIRED_LINK_REMOTE_RETRY_SECONDS : NET_PAIRED_LINK_RETRY_SECONDS);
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

// Every NET_PAIRED_LINKS_PRESENCE_SECONDS: the beacon asked which paired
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
        links->presence_next = now + NET_PAIRED_LINKS_PRESENCE_SECONDS;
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

// A slot for a new device: one never used, else one let go whose connection
// has closed.
static NetPairedLink* free_link(NetPairedLinks* links)
{
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        NetPairedLink* link = &links->links[i];
        if (!link->wanted && (!link->made || link->client.state == NetClientState::idle))
        {
            return link;
        }
    }
    return nullptr;
}

void net_paired_links_sync(NetPairedLinks* links, const NetPairedLinkWant* wants, uint32_t count)
{
    std::lock_guard<std::mutex> guard(links->lock);
    bool keep[NET_PAIRED_LINKS_MAX] = {};
    uint32_t remote_count = 0;
    for (uint32_t w = 0; w < count; w++)
    {
        if (wants[w].address.port == 0)
        {
            if (wants[w].beacon.empty() || remote_count == NET_PAIRED_LINKS_REMOTE_MAX)
            {
                continue;   // nowhere to reach it, or as many through the beacon as a browser holds
            }
            remote_count++;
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
        }
        if ((!net_address_equal(link->address, wants[w].address) || link->beacon != wants[w].beacon) && !link->up)
        {
            link->address = wants[w].address;
            link->beacon = wants[w].beacon;
            link->retry_at = 0.0;   // somewhere new: try there now
        }
        if (!link->wanted)
        {
            link->retry_at = 0.0;   // held again: at once
        }
        link->wanted = true;
        keep[static_cast<size_t>(link - links->links)] = true;
    }
    for (uint32_t i = 0; i < NET_PAIRED_LINKS_MAX; i++)
    {
        if (!keep[i])
        {
            links->links[i].wanted = false;   // the thread closes it
        }
    }
}

bool net_paired_links_up(NetPairedLinks* links, const uint8_t* key)
{
    std::lock_guard<std::mutex> guard(links->lock);
    NetPairedLink* link = find_link(links, key);
    return link != nullptr && link->wanted && link->up;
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
