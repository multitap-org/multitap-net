// The frontend's connection to another piccolo: LAN discovery, the connection's
// events and what the copies send, the thread that runs them, starting and
// stopping, connecting (by address, through the beacon, pairing), the status, the
// paired hosts and the calls into the share client.

#include "net_share_link.h"

#include <chrono>
#include <cstring>

#include "host_log.h"
#include "net_link.h"
#include "net_share_host.h"

// --- LAN discovery ----------------------------------------------------------

// With the lock held: asks the LAN now and then, keeps who answers
// (net_discovery_list.h).
static void discover(NetShareLink* link, double now)
{
    if (link->discovery_ready)
    {
        net_discovery_list_update(&link->lan, &link->discovery, now);
    }
}

// --- The connection ---------------------------------------------------------

// With the lock held: keeps `event` for net_share_link_take_events, the
// oldest dropped once the queue is full (the last events say how it ended).
static void keep_event(NetShareLink* link, const NetClientEvent* event)
{
    if (link->events.size() >= NET_SHARE_LINK_EVENTS_MAX)
    {
        link->events.erase(link->events.begin());
    }
    link->events.push_back(*event);
    link->events.back().data = nullptr;
    link->events.back().size = 0;
}

// With the lock held: is `event` one net_share_link_take_events hands over?
// Pairing's four and `caps` (the host changing what we may use, which a
// finished pair follows), of the connection asked for: while we close one (a
// new connect, disconnect) its events are no one's, except the host
// unpairing us (the news the user needs).
static bool event_kept(const NetShareLink* link, const NetClientEvent* event)
{
    bool pairing = event->type == NetClientEventType::code_needed || event->type == NetClientEventType::ready ||
                   event->type == NetClientEventType::refused || event->type == NetClientEventType::closed ||
                   event->type == NetClientEventType::caps;
    return pairing && (!link->closing || link->unpaired_by_host);
}

// With the lock held: the connection's events, then what the copies send.
static void poll_client(NetShareLink* link)
{
    NetClientEvent event;
    while (net_client_poll(&link->client, &event))
    {
        if (event_kept(link, &event))
        {
            keep_event(link, &event);
        }
        switch (event.type)
        {
        case NetClientEventType::ready:
            link->state = NetShareLinkState::ready;
            link->refusal = NetClientRefusal::none;
            link->newly_paired = event.newly_paired;
            link->code_needed = false;
            host_log(LogLevel::info, "Network: share: connected to %s", link->client.host.name);
            break;
        case NetClientEventType::code_needed:
            link->code_needed = true;
            link->code_retry = event.retry;
            break;
        case NetClientEventType::unpaired:
            // The host forgot us (the client dropped it from our list too);
            // its `closed` follows and must not turn this into a plain
            // "couldn't connect" (review n7): the user has to pair again.
            link->unpaired_by_host = true;
            link->refusal = NetClientRefusal::not_paired;
            host_log(LogLevel::info, "Network: share: %s unpaired us", link->client.host.name);
            break;
        case NetClientEventType::refused:
        case NetClientEventType::closed:
            net_share_client_disconnected(&link->share);
            link->state = NetShareLinkState::idle;
            link->code_needed = false;
            if (link->unpaired_by_host)
            {
                // Even if we were closing at the same time: being forgotten
                // is the news the user needs.
                link->unpaired_by_host = false;
                link->closing = false;
                link->refusal = NetClientRefusal::not_paired;
            }
            else if (link->closing)
            {
                link->closing = false;   // ours: not a failure
                link->refusal = NetClientRefusal::none;
            }
            else
            {
                link->refusal = event.type == NetClientEventType::refused ? event.refusal : NetClientRefusal::connection;
            }
            break;
        case NetClientEventType::message:
            net_share_client_handle(&link->share, event.data, event.size);
            break;
        default:
            break;
        }
    }
    if (link->connect_pending && link->client.state == NetClientState::idle)
    {
        link->connect_pending = false;
        link->closing = false;
        link->unpaired_by_host = false;
        link->code_needed = false;
        link->code_retry = false;
        bool started = false;
        if (!link->connect_beacon)
        {
            started = net_client_connect(&link->client, link->connect_address, link->connect_pair);
        }
        else
        {
            // The client looks the beacon's name up on its own thread
            // (`refused` beacon_unreachable if nothing can start).
            const char* name = link->connect_beacon_name.c_str();
            if (link->connect_device >= 0)
            {
                started = net_client_connect_beacon_named(&link->client, name,
                                                          static_cast<uint32_t>(link->connect_device));
            }
            else
            {
                // The code our user typed, shown by the other device in
                // GENERATE PAIRING CODE, which waits in the code's pairing room.
                started = net_client_pair_beacon_named(&link->client, name, link->connect_code.c_str());
            }
        }
        link->state = started ? NetShareLinkState::connecting : NetShareLinkState::idle;
        link->refusal = started ? NetClientRefusal::none : NetClientRefusal::connection;
        if (!started)
        {
            // No connection will end with an event of its own: the try ends here.
            NetClientEvent failed;
            failed.type = NetClientEventType::refused;
            failed.refusal = NetClientRefusal::connection;
            keep_event(link, &failed);
        }
    }
    if (link->state != NetShareLinkState::ready)
    {
        return;
    }
    for (;;)
    {
        bool may_send = net_client_pending(&link->client) < NET_SHARE_HOST_PENDING;
        NetChannel channel = NetChannel::control;
        size_t size = net_share_client_take(&link->share, may_send, link->out.data(), link->out.size(), &channel);
        if (size == 0)
        {
            break;
        }
        if (!net_client_send(&link->client, channel, link->out.data(), size))
        {
            net_share_client_cancel(&link->share);   // the host can't take files (an older build)
            break;
        }
    }
}

// --- The thread -------------------------------------------------------------

// With the lock held: something to send soon that no packet from the host
// would wake us for (a copy's chunks, a request, a connect or close under
// way)? Otherwise the thread waits up to NET_SHARE_LINK_IDLE_MS.
static bool busy(const NetShareLink* link)
{
    const NetShareClient* share = &link->share;
    return share->step != NetShareClientStep::idle || !share->queue.empty() || share->list_send ||
           share->list_waiting || !share->ops.empty() || share->cancel_due || share->engine_draining ||
           link->connect_pending || link->closing || link->state == NetShareLinkState::connecting;
}

static void run(NetShareLink* link)
{
    for (;;)
    {
        link->lock.lock();
        if (!link->running)
        {
            link->lock.unlock();
            return;
        }
        double now = net_seconds();
        if (!link->beacon.empty() && now >= link->presence_next)
        {
            link->presence_next = now + NET_SHARE_LINK_PRESENCE_SECONDS;
            if (link->presence_name != link->beacon)
            {
                std::string name = link->beacon;   // looked up without the lock (DNS blocks)
                link->lock.unlock();
                NetAddress servers[NET_BEACON_MAX_SERVERS];
                uint32_t count = net_address_resolve(name.c_str(), NET_BEACON_DEFAULT_PORT, servers);
                link->lock.lock();
                if (count > 0)
                {
                    // Remembered only when it resolved (review 2026-11-29,
                    // transport A7): a name remembered with no address stopped
                    // every later try, and an app that started offline never
                    // saw ONLINE marks until a restart. A name that fails is
                    // looked up again at the next presence round, every
                    // NET_SHARE_LINK_PRESENCE_SECONDS (20 s) and no oftener,
                    // so a host that stays offline costs one lookup per round.
                    link->presence_name = name;
                    link->presence_count = count;
                    for (uint32_t i = 0; i < count; i++)
                    {
                        link->presence_servers[i] = servers[i];
                    }
                }
            }
            net_client_ask_presence(&link->client, link->presence_servers, link->presence_count);
        }
        poll_client(link);
        discover(link, now);
        uint32_t wait = busy(link) ? NET_SHARE_LINK_BUSY_MS : NET_SHARE_LINK_IDLE_MS;
        link->lock.unlock();
        // The socket lives as long as the client (net_share_link_stop
        // destroys it after joining this thread), so it is waited on
        // without the lock.
        net_host_wait(&link->client.session.host, wait);
    }
}

// --- Start and stop ---------------------------------------------------------

bool net_share_link_start(NetShareLink* link, const NetKeypair* identity, const NetDeviceInfo* info,
                          const char* devices_path)
{
    if (link->running)
    {
        return true;
    }
    if (!net_client_create(&link->client, identity, info, devices_path))
    {
        net_client_destroy(&link->client);
        return false;
    }
    link->discovery_ready = net_host_create_client(&link->discovery);
    link->out.assign(NET_LINK_MAX_PAYLOAD, 0);
    net_share_client_start(&link->share, &link->folders);
    link->state = NetShareLinkState::idle;
    link->refusal = NetClientRefusal::none;
    link->lan = NetDiscoveryList{};
    net_discovery_list_set_own_key(&link->lan, link->client.our_key);
    link->running = true;
    link->thread = std::thread(run, link);
    return true;
}

void net_share_link_stop(NetShareLink* link)
{
    if (!link->thread.joinable())
    {
        return;
    }
    // Close politely first and let the thread see it through (briefly): the
    // host frees our slot now instead of when its timeout notices.
    link->lock.lock();
    link->connect_pending = false;
    if (link->client.state != NetClientState::idle && !link->closing)
    {
        net_client_close(&link->client);
        link->closing = true;
    }
    link->lock.unlock();
    for (int i = 0; i < 500; i++)
    {
        link->lock.lock();
        bool idle = link->client.state == NetClientState::idle;
        link->lock.unlock();
        if (idle)
        {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    link->lock.lock();
    link->running = false;
    link->lock.unlock();
    link->thread.join();
    net_share_client_disconnected(&link->share);
    net_share_client_stop(&link->share);
    net_client_close(&link->client);
    net_client_destroy(&link->client);
    if (link->discovery_ready)
    {
        net_host_destroy(&link->discovery);
        link->discovery_ready = false;
    }
    link->state = NetShareLinkState::off;
}

bool net_share_link_started(const NetShareLink* link)
{
    return link->thread.joinable();
}

void net_share_link_set_name(NetShareLink* link, const char* name)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (link->running)
    {
        net_client_set_name(&link->client, name);
    }
}

void net_share_link_set_folders(NetShareLink* link, const NetShareFolderPaths* paths)
{
    std::lock_guard<std::mutex> guard(link->lock);
    net_share_set_folders(&link->folders, paths);
}

// --- Connecting -------------------------------------------------------------

// With the lock held: closes the connection that runs, if any (and not
// already closing), and drops what the share client had on it.
static void close_current(NetShareLink* link)
{
    if (link->client.state != NetClientState::idle)
    {
        if (!link->closing)
        {
            net_client_close(&link->client);
            link->closing = true;
        }
        net_share_client_disconnected(&link->share);
    }
}

bool net_share_link_connect(NetShareLink* link, NetAddress address, bool pair)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running)
    {
        return false;
    }
    close_current(link);
    // Started by the thread once the client is idle (at its next poll, or
    // once the old connection is gone).
    link->newly_paired = false;
    link->events.clear();
    link->connect_pending = true;
    link->connect_beacon = false;
    link->connect_device = -1;
    link->connect_address = address;
    link->connect_pair = pair;
    link->connect_code.clear();
    link->state = NetShareLinkState::connecting;
    link->refusal = NetClientRefusal::none;
    return true;
}

// With the lock held: closes what runs, then a connect through `beacon` (the
// thread starts it once the client is idle; the client looks the name up).
static void connect_through_beacon(NetShareLink* link, const std::string* beacon)
{
    close_current(link);
    link->events.clear();
    link->connect_pending = true;
    link->connect_beacon = true;
    link->connect_beacon_name = *beacon;
    link->state = NetShareLinkState::connecting;
    link->refusal = NetClientRefusal::none;
}

void net_share_link_set_beacon(NetShareLink* link, const char* server)
{
    std::lock_guard<std::mutex> guard(link->lock);
    link->beacon = server != nullptr ? server : "";
}

bool net_share_link_connect_paired(NetShareLink* link, uint32_t device)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running || device >= link->client.trust.devices.size())
    {
        return false;
    }
    // The beacon it was last reached through (net_devices.cfg, review n17: a
    // device paired through a self-hosted beacon), else the setting.
    std::string beacon = link->client.trust.devices[device].beacon;
    if (beacon.empty())
    {
        beacon = link->beacon;
    }
    if (beacon.empty())
    {
        return false;
    }
    link->connect_device = static_cast<int32_t>(device);
    link->connect_code.clear();
    connect_through_beacon(link, &beacon);
    return true;
}

bool net_share_link_pair_beacon(NetShareLink* link, const char* code)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running || link->beacon.empty() || code == nullptr || !net_pair_code_valid(code))
    {
        return false;
    }
    link->connect_device = -1;
    link->connect_code = code;
    connect_through_beacon(link, &link->beacon);
    return true;
}

bool net_share_link_enter_code(NetShareLink* link, const char* code)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running || !link->code_needed || !net_client_enter_code(&link->client, code))
    {
        return false;
    }
    link->code_needed = false;
    return true;
}

void net_share_link_disconnect(NetShareLink* link)
{
    std::lock_guard<std::mutex> guard(link->lock);
    link->connect_pending = false;
    if (link->running && link->client.state != NetClientState::idle && !link->closing)
    {
        net_client_close(&link->client);
        link->closing = true;
    }
    net_share_client_disconnected(&link->share);
    link->state = link->running ? NetShareLinkState::idle : NetShareLinkState::off;
    link->refusal = NetClientRefusal::none;
}

void net_share_link_take_events(NetShareLink* link, std::vector<NetClientEvent>* events)
{
    std::lock_guard<std::mutex> guard(link->lock);
    events->clear();
    events->swap(link->events);
}

// --- Status -----------------------------------------------------------------

void net_share_link_status(NetShareLink* link, NetShareLinkStatus* status)
{
    std::lock_guard<std::mutex> guard(link->lock);
    bool ready = link->state == NetShareLinkState::ready;
    status->newly_paired = ready && link->newly_paired;
    std::memcpy(status->host_key, link->client.host_key, NET_KEY_SIZE);
    if (!ready)
    {
        std::memset(status->host_key, 0, NET_KEY_SIZE);
    }
    status->state = link->state;
    status->refusal = link->refusal;
    status->caps = ready ? link->client.caps : 0;
    status->code_needed = link->state == NetShareLinkState::connecting && link->code_needed;
    status->code_retry = status->code_needed && link->code_retry;
    status->host_name = ready || status->code_needed ? link->client.host.name : "";
    status->host_kind = link->client.host.kind;
    status->host_uses = link->client.host.uses;
    status->host_signed = link->client.host_signed;
    status->device = ready ? link->client.device : -1;
    status->paired_online = link->client.presence_answered &&
                                    link->client.online.size() == link->client.trust.devices.size()
                                ? link->client.online
                                : std::vector<uint8_t>();
    // Paired by key, never by name (every install may be called PICCOLO).
    net_discovery_list_mark_paired(&link->lan, &link->client.trust);
    status->found.clear();
    for (uint32_t i = 0; i < link->lan.count; i++)
    {
        status->found.push_back(link->lan.found[i]);
    }
    status->paired.clear();
    for (size_t i = 0; i < link->client.trust.devices.size(); i++)
    {
        status->paired.push_back(link->client.trust.devices[i].name);
    }
    status->paired_devices = link->client.trust.devices;
    status->trust_readable = link->client.trust_readable;
    status->forget_result = link->client.forget_result;
    status->forget_count = link->client.forget_count;
}

// --- Paired hosts -----------------------------------------------------------

bool net_share_link_set_grants(NetShareLink* link, uint32_t device, NetCaps grants)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running || device >= link->client.trust.devices.size())
    {
        return false;
    }
    link->newly_paired = false;   // the DONE screen's ticks are in
    net_client_set_grants(&link->client, device, grants);
    return true;
}

bool net_share_link_forget_host(NetShareLink* link, uint32_t device)
{
    std::lock_guard<std::mutex> guard(link->lock);
    return link->running && net_client_unpair(&link->client, device);
}

bool net_share_link_forget_host_reachable(NetShareLink* link, uint32_t device)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!link->running || device >= link->client.trust.devices.size())
    {
        return false;
    }
    // Where it answers on the LAN now, by its key (never by its last address
    // or its name): net_discovery_list.h.
    int32_t found = net_discovery_list_find_key(&link->lan, link->client.trust.devices[device].key);
    const NetAddress* address = found >= 0 ? &link->lan.found[found].address : nullptr;
    return net_client_unpair_when_reachable(&link->client, device, address);
}

// --- The share client's calls -----------------------------------------------

void net_share_link_list(NetShareLink* link, const char* path)
{
    std::lock_guard<std::mutex> guard(link->lock);
    net_share_client_list(&link->share, path);
}

bool net_share_link_listing(NetShareLink* link, std::string* path, NetShareStatus* status,
                            std::vector<NetShareEntry>* entries)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (!net_share_client_listing(&link->share, path, status, entries))
    {
        return false;
    }
    link->share.list_done = false;   // handed over once
    return true;
}

uint32_t net_share_link_copy(NetShareLink* link, bool to_remote, const char* local, const char* remote, uint64_t size,
                             uint64_t mtime, uint8_t flags)
{
    std::lock_guard<std::mutex> guard(link->lock);
    return net_share_client_copy(&link->share, to_remote, local, remote, size, mtime, flags);
}

void net_share_link_cancel(NetShareLink* link)
{
    std::lock_guard<std::mutex> guard(link->lock);
    net_share_client_cancel(&link->share);
}

void net_share_link_progress(NetShareLink* link, NetShareProgress* progress, NetShareClientCopy* copy,
                             uint32_t* queued)
{
    std::lock_guard<std::mutex> guard(link->lock);
    net_share_client_progress(&link->share, progress, copy, queued);
}

void net_share_link_take_done(NetShareLink* link, std::vector<NetShareClientDone>* done)
{
    std::lock_guard<std::mutex> guard(link->lock);
    done->clear();
    done->swap(link->share.done);
}

uint32_t net_share_link_op(NetShareLink* link, NetShareOpKind kind, const char* path, const char* to)
{
    std::lock_guard<std::mutex> guard(link->lock);
    if (link->state != NetShareLinkState::ready)
    {
        return 0;
    }
    return net_share_client_op(&link->share, kind, path, to);
}

void net_share_link_take_ops_done(NetShareLink* link, std::vector<NetShareClientOpDone>* done)
{
    std::lock_guard<std::mutex> guard(link->lock);
    done->clear();
    done->swap(link->share.ops_done);
}

void net_share_link_busy_paths(NetShareLink* link, std::vector<std::string>* paths)
{
    std::lock_guard<std::mutex> guard(link->lock);
    paths->clear();
    NetShareEngine* engine = &link->share.engine;
    std::lock_guard<std::mutex> engine_guard(engine->lock);
    if (engine->role != NetShareRole::none && !engine->finished)
    {
        paths->push_back(engine->path);
        if (!engine->target.empty())
        {
            paths->push_back(engine->target);
        }
    }
}
