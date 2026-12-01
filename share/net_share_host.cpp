#include "net_share_host.h"

#include <cstring>
#include <ctime>

#include "host_log.h"
#include "net_link.h"
#include "net_share_client.h"

// ---------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------

// What a job asks of the disk, on the worker's thread. Touches only the job
// (its own copy) and the worker's folders: never NetAccess, never the
// network thread's data.
static void job_run(NetShareHost* share, NetShareJob* job)
{
    NetShareFolders* folders = &share->work_folders;
    if (share->work_serial != job->folders_serial)
    {
        // The folders changed since the last job: the listing kept for the
        // next pages is of the old ones (net_share_set_folders clears it too).
        folders->listed_path.clear();
        folders->listed.clear();
        share->work_serial = job->folders_serial;
    }
    folders->roots = job->roots;
    folders->config_refused = job->config_refused;
    if (job->kind == NetShareJobKind::list)
    {
        job->reply.assign(NET_LINK_MAX_PAYLOAD, 0);
        size_t size = net_share_answer_list(folders, job->request.data(), job->request.size(), job->reply.data(),
                                            job->reply.size());
        job->reply.resize(size);
    }
    else if (job->kind == NetShareJobKind::get)
    {
        job->status = net_share_resolve_get(folders, job->path.c_str(), &job->real_path, &job->out_size,
                                            &job->out_mtime);
        if (job->status == NetShareStatus::ok && job->offset > job->out_size)
        {
            job->status = NetShareStatus::refused;   // more than the file has: not a part of it
        }
    }
    else if (job->kind == NetShareJobKind::op)
    {
        job->reply.assign(NET_LINK_MAX_PAYLOAD, 0);
        size_t size = net_share_answer_op(folders, job->request.data(), job->request.size(), &job->busy,
                                          job->reply.data(), job->reply.size());
        job->reply.resize(size);
    }
    else if (job->kind == NetShareJobKind::put)
    {
        job->status = net_share_begin_put(folders, job->path.c_str(), job->file_size, job->mtime, job->flags,
                                          &job->target, &job->real_path, &job->out_offset);
        if (job->status == NetShareStatus::ok)
        {
            // The part files together have a cap (share A9): its folder exists now.
            size_t slash = job->real_path.rfind('/');
            std::string folder = slash == std::string::npos ? std::string(".")
                                                            : job->real_path.substr(0, slash == 0 ? 1 : slash);
            job->status = net_share_check_parts(&share->parts, job->real_path.c_str(), job->file_size,
                                                net_share_parts_cap(folder.c_str()));
        }
    }
}

// With `jobs_lock` held: is a sweep of the part files due?
static bool sweep_due(const NetShareHost* share)
{
    if (share->sweep_roots.empty())
    {
        return false;
    }
    std::chrono::steady_clock::duration since = std::chrono::steady_clock::now() - share->swept_at;
    return share->sweep_wanted || since >= std::chrono::seconds(NET_SHARE_PART_SWEEP_INTERVAL);
}

// The worker's sweep of old part files (share A9), with `guard` (jobs_lock)
// held on entry and on return; the disk is walked without it. A part a copy
// is about to write is left: a put the worker prepared and the network thread
// hasn't begun yet, or one an engine receives into.
static void sweep_run(NetShareHost* share, std::unique_lock<std::mutex>* guard)
{
    std::vector<NetShareRoot> roots = share->sweep_roots;
    share->sweep_wanted = false;
    std::vector<std::string> busy;
    for (size_t i = 0; i < share->jobs.size(); i++)
    {
        const NetShareJob* job = &share->jobs[i];
        if (job->kind == NetShareJobKind::put && job->state == NetShareJobState::done)
        {
            busy.push_back(job->real_path);
        }
    }
    guard->unlock();
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        NetShareEngine* engine = &share->copies[i].engine;
        std::lock_guard<std::mutex> engine_guard(engine->lock);
        if (engine->role == NetShareRole::receiver)
        {
            busy.push_back(engine->path);
        }
    }
    std::vector<std::string> kept;
    net_share_sweep_parts(&roots, static_cast<uint64_t>(std::time(nullptr)), &busy, &kept);
    share->parts = kept;
    share->swept_at = std::chrono::steady_clock::now();
    guard->lock();
    share->sweeps++;
}

// With `jobs_lock` held: the oldest job nobody has taken, or nullptr.
static NetShareJob* job_next(NetShareHost* share)
{
    for (size_t i = 0; i < share->jobs.size(); i++)
    {
        if (share->jobs[i].state == NetShareJobState::queued)
        {
            return &share->jobs[i];
        }
    }
    return nullptr;
}

static void job_worker(NetShareHost* share)
{
    std::unique_lock<std::mutex> guard(share->jobs_lock);
    while (!share->quit)
    {
        if (sweep_due(share))
        {
            sweep_run(share, &guard);
            continue;
        }
        NetShareJob* next = job_next(share);
        if (next == nullptr)
        {
            if (share->sweep_roots.empty())
            {
                share->jobs_wake.wait(guard);
            }
            else
            {
                share->jobs_wake.wait_for(guard, std::chrono::seconds(NET_SHARE_PART_SWEEP_INTERVAL));
            }
            continue;
        }
        next->state = NetShareJobState::working;
        // Works on a copy: the network thread may erase the entry (its device
        // left) or the vector may move it while the disk is busy.
        NetShareJob work = *next;
        NetShareHostJobHook hook = share->hook;
        void* hook_user = share->hook_user;
        guard.unlock();
        if (hook != nullptr)
        {
            hook(hook_user);
        }
        job_run(share, &work);
        guard.lock();
        for (size_t i = 0; i < share->jobs.size(); i++)
        {
            if (share->jobs[i].serial == work.serial)
            {
                work.state = NetShareJobState::done;
                share->jobs[i] = work;
                break;
            }
        }
        // Not found: its device left meanwhile, the result is thrown away.
    }
}

void net_share_host_start(NetShareHost* share)
{
    share->out.assign(NET_LINK_MAX_PAYLOAD, 0);
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        net_share_engine_start(&share->copies[i].engine);
        share->copies[i].peer = NET_NO_PEER;
        share->copies[i].pending = false;
    }
    share->jobs.clear();
    share->quit = false;
    share->work_folders = NetShareFolders();
    share->work_serial = 0;
    share->sweep_roots = share->folders.roots;   // folders set before start: swept now
    share->sweep_wanted = !share->sweep_roots.empty();
    share->parts.clear();
    share->sweeps = 0;
    share->worker = std::thread(job_worker, share);
    share->started = true;
}

void net_share_host_stop(NetShareHost* share)
{
    if (share->started)
    {
        // Jobs not begun are skipped. One running is waited for: the worker
        // can't be interrupted inside the disk call (host_fs_list_directory is
        // one blocking call), so a hung network share holds this for as long
        // as that call takes, as the engines' workers do.
        {
            std::lock_guard<std::mutex> guard(share->jobs_lock);
            share->quit = true;
        }
        share->jobs_wake.notify_all();
        if (share->worker.joinable())
        {
            share->worker.join();
        }
        share->jobs.clear();
        for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
        {
            net_share_engine_stop(&share->copies[i].engine);
            share->copies[i].peer = NET_NO_PEER;
            share->copies[i].pending = false;
        }
        share->started = false;
    }
}

void net_share_host_set_folders(NetShareHost* share, const NetShareFolderPaths* paths)
{
    net_share_set_folders(&share->folders, paths);
    share->folders_serial++;   // jobs queued from now on carry the new ones
    {
        std::lock_guard<std::mutex> guard(share->jobs_lock);
        share->sweep_roots = share->folders.roots;
        share->sweep_wanted = true;
    }
    share->jobs_wake.notify_all();
}

void net_share_host_set_job_hook(NetShareHost* share, NetShareHostJobHook hook, void* user)
{
    std::lock_guard<std::mutex> guard(share->jobs_lock);
    share->hook = hook;
    share->hook_user = user;
}

// ---------------------------------------------------------------------------
// The network thread's side: queueing and answering
// ---------------------------------------------------------------------------

static void send_bytes(NetShareHost* share, NetAccess* access, uint32_t peer, const uint8_t* data, size_t size)
{
    if (size > 0)
    {
        share->answered++;
        net_access_send(access, peer, NetChannel::control, data, size);
    }
}

static void send_control(NetShareHost* share, NetAccess* access, uint32_t peer, size_t size)
{
    send_bytes(share, access, peer, share->out.data(), size);
}

// The copy `peer` runs (or nullptr).
static NetShareHostCopy* copy_of(NetShareHost* share, uint32_t peer)
{
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        if (share->copies[i].peer == peer && peer != NET_NO_PEER)
        {
            return &share->copies[i];
        }
    }
    return nullptr;
}

// An engine for a new copy of `peer`: its own if that one finished (cleared
// now), else a free one. nullptr = busy (its copy still runs, or all are taken).
static NetShareHostCopy* copy_for(NetShareHost* share, uint32_t peer)
{
    NetShareHostCopy* own = copy_of(share, peer);
    if (own != nullptr)
    {
        if (own->pending || !net_share_engine_clear(&own->engine))
        {
            return nullptr;
        }
        own->peer = NET_NO_PEER;
        return own;
    }
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        NetShareHostCopy* copy = &share->copies[i];
        if (copy->peer == NET_NO_PEER && net_share_engine_clear(&copy->engine))
        {
            return copy;
        }
    }
    return nullptr;
}

// A copy taken for a get / put whose job is not answered yet is let go.
static void reservation_release(NetShareHost* share, uint32_t peer)
{
    NetShareHostCopy* copy = copy_of(share, peer);
    if (copy != nullptr && copy->pending)
    {
        copy->peer = NET_NO_PEER;
        copy->pending = false;
    }
}

// Everything waiting for `peer`'s old device goes (it left, or another device
// took its slot): queued jobs are never run, a running one's result finds no
// job and is thrown away, and the generation changes so nothing made for the
// old device can be taken for the new one's.
static void peer_drop_jobs(NetShareHost* share, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS)
    {
        return;
    }
    {
        std::lock_guard<std::mutex> guard(share->jobs_lock);
        share->generation[peer]++;
        for (size_t i = share->jobs.size(); i > 0; i--)
        {
            if (share->jobs[i - 1].peer == peer)
            {
                share->jobs.erase(share->jobs.begin() + static_cast<std::ptrdiff_t>(i - 1));
                share->discarded++;
            }
        }
    }
    reservation_release(share, peer);
}

// Puts `job` (peer, generation, key, request) behind the worker's others;
// false if the peer or everyone has too many waiting.
static bool job_queue(NetShareHost* share, NetShareJob* job)
{
    {
        std::lock_guard<std::mutex> guard(share->jobs_lock);
        uint32_t of_peer = 0;
        for (size_t i = 0; i < share->jobs.size(); i++)
        {
            if (share->jobs[i].peer == job->peer)
            {
                of_peer++;
            }
        }
        if (of_peer >= NET_SHARE_HOST_PEER_JOBS || share->jobs.size() >= NET_SHARE_HOST_MAX_JOBS)
        {
            return false;
        }
        job->serial = share->next_serial++;
        share->jobs.push_back(*job);
    }
    share->jobs_wake.notify_all();
    return true;
}

// A job for the request in `event`, with the folders as they are now (this
// thread owns them, under the service lock; the worker gets its own copy).
static void job_make(NetShareHost* share, const NetAccessEvent* event, NetShareJobKind kind, uint32_t id,
                     NetShareJob* job)
{
    job->kind = kind;
    job->peer = event->peer;
    job->generation = share->generation[event->peer];
    std::memcpy(job->key, event->key, NET_KEY_SIZE);
    job->id = id;
    job->folders_serial = share->folders_serial;
    job->roots = share->folders.roots;
    job->config_refused = share->folders.config_refused;
}

// Is a job of this device still waiting for `peer`? Then an answer made now
// goes behind it, as a job that needs no disk, so a peer's answers keep the
// order of its requests.
static bool peer_waiting(NetShareHost* share, uint32_t peer)
{
    std::lock_guard<std::mutex> guard(share->jobs_lock);
    for (size_t i = 0; i < share->jobs.size(); i++)
    {
        if (share->jobs[i].peer == peer)
        {
            return true;
        }
    }
    return false;
}

// The answer in share->out: now if nothing of the peer waits, else behind what
// does. When even that is over the bounds it goes now: the answers are told
// apart by id, only the order is lost, and it is always a `busy`.
static void answer_send(NetShareHost* share, NetAccess* access, const NetAccessEvent* event, size_t size)
{
    if (size == 0)
    {
        return;
    }
    if (peer_waiting(share, event->peer))
    {
        NetShareJob job;
        job_make(share, event, NetShareJobKind::answer, 0, &job);
        job.roots.clear();
        job.config_refused.clear();
        job.state = NetShareJobState::done;
        job.reply.assign(share->out.begin(), share->out.begin() + static_cast<std::ptrdiff_t>(size));
        if (job_queue(share, &job))
        {
            return;
        }
    }
    send_control(share, access, event->peer, size);
}

static void handle_list(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    uint32_t id = 0;
    uint32_t start = 0;
    std::string path;
    if (!net_share_read_list_request(event->data, event->size, &id, &start, &path))
    {
        return;
    }
    NetShareJob job;
    job_make(share, event, NetShareJobKind::list, id, &job);
    job.request.assign(event->data, event->data + event->size);
    if (!job_queue(share, &job))
    {
        host_log(LogLevel::info, "Network: share: too many requests waiting from one device or in all: list answered busy");
        std::vector<NetShareEntry> none;
        answer_send(share, access, event,
                    net_share_write_list_result(share->out.data(), share->out.size(), id, NetShareStatus::busy, &none, 0));
    }
}

static void handle_get(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    uint32_t id = 0;
    uint64_t offset = 0;
    std::string path;
    if (!net_share_read_get_request(event->data, event->size, &id, &offset, &path))
    {
        return;
    }
    // The engine is taken now (so no other device or request takes it while
    // the worker checks the file); the worker's answer starts the copy.
    NetShareHostCopy* copy = copy_for(share, event->peer);
    if (copy != nullptr)
    {
        NetShareJob job;
        job_make(share, event, NetShareJobKind::get, id, &job);
        job.path = path;
        job.offset = offset;
        copy->peer = event->peer;
        copy->pending = true;
        if (!job_queue(share, &job))
        {
            host_log(LogLevel::info, "Network: share: too many requests waiting from one device or in all: get answered busy");
            reservation_release(share, event->peer);
            copy = nullptr;
        }
    }
    if (copy == nullptr)
    {
        answer_send(share, access, event,
                    net_share_write_get_ready(share->out.data(), share->out.size(), id, NetShareStatus::busy, 0, 0));
    }
}

static void handle_put(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    uint32_t id = 0;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    uint8_t flags = 0;
    std::string path;
    if (!net_share_read_put_request(event->data, event->size, &id, &file_size, &mtime, &flags, &path))
    {
        return;
    }
    NetShareHostCopy* copy = copy_for(share, event->peer);
    if (copy != nullptr)
    {
        NetShareJob job;
        job_make(share, event, NetShareJobKind::put, id, &job);
        job.path = path;
        job.file_size = file_size;
        job.mtime = mtime;
        job.flags = flags;
        copy->peer = event->peer;
        copy->pending = true;
        if (!job_queue(share, &job))
        {
            host_log(LogLevel::info, "Network: share: too many requests waiting from one device or in all: put answered busy");
            reservation_release(share, event->peer);
            copy = nullptr;
        }
    }
    if (copy == nullptr)
    {
        answer_send(share, access, event,
                    net_share_write_put_ready(share->out.data(), share->out.size(), id, NetShareStatus::busy, 0));
    }
}

// (A copy whose get / put the worker still prepares has no path yet: its
// put's target doesn't exist, and a get of a file renamed meanwhile is
// `not_found` there.)
void net_share_host_busy_paths(NetShareHost* share, std::vector<std::string>* busy)
{
    busy->clear();
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        NetShareEngine* engine = &share->copies[i].engine;
        std::lock_guard<std::mutex> guard(engine->lock);
        if (engine->role != NetShareRole::none && !engine->finished)
        {
            busy->push_back(engine->path);
            if (!engine->target.empty())
            {
                busy->push_back(engine->target);
            }
        }
    }
}

// A rename, delete or folder request: the worker does it and answers.
static void handle_op(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    uint32_t id = 0;
    std::string path;
    std::string to;
    bool read = net_share_read_rename_request(event->data, event->size, &id, &path, &to) ||
                net_share_read_delete_request(event->data, event->size, &id, &path) ||
                net_share_read_folder_request(event->data, event->size, &id, &path);
    if (!read)
    {
        return;
    }
    NetShareJob job;
    job_make(share, event, NetShareJobKind::op, id, &job);
    job.request.assign(event->data, event->data + event->size);
    net_share_host_busy_paths(share, &job.busy);
    if (!job_queue(share, &job))
    {
        host_log(LogLevel::info, "Network: share: too many requests waiting from one device or in all: answered busy");
        answer_send(share, access, event,
                    net_share_write_op_result(share->out.data(), share->out.size(), id, NetShareStatus::busy));
    }
}

// What arrives for a copy: to the one its peer runs.
static void handle_copy(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    NetShareHostCopy* copy = copy_of(share, event->peer);
    if (copy == nullptr || copy->pending)
    {
        return;   // none, or its get / put is still with the worker: nothing of it can arrive yet
    }
    NetShareEngine* engine = &copy->engine;
    uint32_t id = 0;
    bool broken = false;
    if (!net_share_engine_handle(engine, event->data, event->size, &id, &broken) &&
        event->data[0] == static_cast<uint8_t>(NetShareMessage::cancel))
    {
        if (net_share_read_cancel(event->data, event->size, &id))
        {
            NetShareProgress progress;
            net_share_engine_progress(engine, &progress);
            if (progress.id == id)
            {
                net_share_engine_cancel(engine);
            }
        }
    }
    if (broken)
    {
        // Not this copy's (late, after a cancel), or the device broke the
        // protocol: the engine already failed the copy in the second case.
        NetShareProgress progress;
        net_share_engine_progress(engine, &progress);
        if (progress.finished && progress.status == NetShareStatus::failed && progress.id == id)
        {
            send_control(share, access, event->peer, net_share_write_cancel(share->out.data(), share->out.size(), id));
            net_share_engine_cancel(engine);
        }
    }
}

bool net_share_host_handle(NetShareHost* share, NetAccess* access, const NetAccessEvent* event)
{
    // A device that leaves, or a new one in a slot: what waited for the old
    // one never reaches the new one.
    if (share->started && (event->type == NetAccessEventType::closed || event->type == NetAccessEventType::authorized ||
                           event->type == NetAccessEventType::paired || event->type == NetAccessEventType::guest_joined))
    {
        peer_drop_jobs(share, event->peer);
    }
    if (event->type != NetAccessEventType::message || event->size == 0 || !net_share_is_message(event->data[0]))
    {
        return false;
    }
    if (!share->started || event->peer >= NET_MAX_PEERS)
    {
        return true;   // ours, but not running: dropped
    }
    // Whatever NetAccess let through, this is the rule for serving files
    // (review 2026-11-29, access A1): the device must have SHARE now, must not
    // be a guest (guests have no capabilities, only the stream), and the
    // message must come on the channel it belongs to: requests, progress,
    // end, result and cancel on control, chunks on files. Dropped silently
    // (a flood would flood the log; NetAccess counts what it drops).
    NetChannel channel = net_share_channel(event->data[0]);
    if (event->guest || (event->caps & NET_CAP_SHARE) == 0 || event->channel != channel)
    {
        return true;
    }
    switch (static_cast<NetShareMessage>(event->data[0]))
    {
    case NetShareMessage::list_request:
        handle_list(share, access, event);
        break;
    case NetShareMessage::get_request:
        handle_get(share, access, event);
        break;
    case NetShareMessage::put_request:
        handle_put(share, access, event);
        break;
    case NetShareMessage::rename_request:
    case NetShareMessage::delete_request:
    case NetShareMessage::folder_request:
        handle_op(share, access, event);
        break;
    case NetShareMessage::op_result:
        break;   // the host's own answer: a device never sends it
    default:
        handle_copy(share, access, event);
        break;
    }
    return true;
}

// A get held back while the host streams (its chunks wait on purpose): not
// idle here, and the device hears it every NET_SHARE_HOLD_PING (its get_ready
// again), so neither side times it out. A put isn't held: the device sends,
// and our progress goes out while streaming too.
static void hold_copy(NetShareHost* share, NetShareHostCopy* copy, NetAccess* access, bool streaming)
{
    NetShareProgress progress;
    net_share_engine_progress(&copy->engine, &progress);
    if (!streaming || progress.role != NetShareRole::sender || progress.finished)
    {
        copy->held_ping = -1.0;
        return;
    }
    net_share_engine_hold(&copy->engine);
    double now = net_seconds();
    if (copy->held_ping >= 0.0 && now - copy->held_ping < NET_SHARE_HOLD_PING)
    {
        return;
    }
    copy->held_ping = now;
    send_control(share, access, copy->peer,
                 net_share_write_get_ready(share->out.data(), share->out.size(), progress.id, NetShareStatus::ok,
                                           progress.size, 0));
}

static void pump_copy(NetShareHost* share, NetShareHostCopy* copy, NetAccess* access, bool streaming)
{
    if ((net_access_peer_caps(access, copy->peer) & NET_CAP_SHARE) == 0)
    {
        // The device lost FILE TRANSFER while its copy runs (its grant was
        // taken back, or it unpaired): the copy stops. NetAccess already drops
        // its chunks; a put keeps its part file as on a disconnect (hidden,
        // never served, finished or removed by a later put of the same file).
        net_share_engine_cancel(&copy->engine);
    }
    hold_copy(share, copy, access, streaming);
    if (net_share_engine_check_idle(&copy->engine, net_seconds(), NET_SHARE_IDLE_TIMEOUT + NET_SHARE_HOST_IDLE_GRACE))
    {
        host_log(LogLevel::warning, "Network: share: copy %u stalled for %.0f s, stopped (timed out)",
                 copy->engine.id, NET_SHARE_IDLE_TIMEOUT + NET_SHARE_HOST_IDLE_GRACE);
    }
    for (;;)
    {
        bool may_send = !streaming && net_access_peer_pending(access, copy->peer) < NET_SHARE_HOST_PENDING;
        size_t size = net_share_engine_take(&copy->engine, may_send, share->out.data(), share->out.size());
        if (size == 0)
        {
            break;
        }
        NetChannel channel = net_share_channel(share->out[0]);
        if (!net_access_send(access, copy->peer, channel, share->out.data(), size))
        {
            // The device can't take files (an older build with three
            // channels, or it lost FILE TRANSFER): the copy can't go on.
            net_share_engine_cancel(&copy->engine);
            break;
        }
    }
    NetShareProgress progress;
    net_share_engine_progress(&copy->engine, &progress);
    if (progress.finished && net_share_engine_clear(&copy->engine))
    {
        host_log(LogLevel::info, "Network: share: copy %u finished (status %u)", progress.id,
                 static_cast<unsigned>(progress.status));
        copy->peer = NET_NO_PEER;
    }
}

// Is this job's device still the one in its slot, authorized (so not a guest),
// with SHARE now? The same rule as net_share_host_handle's, asked again at the
// time the answer would go out: the worker took its time.
static bool job_peer_current(const NetShareHost* share, const NetAccess* access, const NetShareJob* job)
{
    return job->peer < NET_MAX_PEERS && job->generation == share->generation[job->peer] &&
           access->peers[job->peer].state == NetAccessPeerState::authorized &&
           std::memcmp(access->peers[job->peer].key, job->key, NET_KEY_SIZE) == 0 &&
           (net_access_peer_caps(access, job->peer) & NET_CAP_SHARE) != 0;
}

// Jobs whose device left, changed or lost SHARE are dropped wherever they
// are (a queued one is never run). A copy waiting on a dropped get / put is
// let go. The worker's result for a running one finds no job.
static void jobs_drop_stale(NetShareHost* share, NetAccess* access)
{
    std::lock_guard<std::mutex> guard(share->jobs_lock);
    for (size_t i = share->jobs.size(); i > 0; i--)
    {
        const NetShareJob* job = &share->jobs[i - 1];
        if (!job_peer_current(share, access, job))
        {
            uint32_t peer = job->peer;
            bool copy_job = job->kind == NetShareJobKind::get || job->kind == NetShareJobKind::put;
            share->jobs.erase(share->jobs.begin() + static_cast<std::ptrdiff_t>(i - 1));
            share->discarded++;
            if (copy_job)
            {
                reservation_release(share, peer);
            }
        }
    }
}

// Another copy is receiving into `part` or `target` now (review 2026-11-29,
// share A9): two puts to one file would share its part file, the second
// resuming from the first's half and both ending in a mismatch.
static bool put_target_in_use(NetShareHost* share, const NetShareHostCopy* self, const std::string* part,
                              const std::string* target)
{
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        NetShareHostCopy* other = &share->copies[i];
        if (other == self || other->peer == NET_NO_PEER || other->pending)
        {
            continue;
        }
        NetShareEngine* engine = &other->engine;
        std::lock_guard<std::mutex> guard(engine->lock);   // (its worker ends the copy)
        if (engine->role == NetShareRole::receiver && !engine->finished &&
            (engine->path == *part || engine->target == *target))
        {
            return true;
        }
    }
    return false;
}

// The answer for a get or put the worker prepared: the engine begins now (the
// network thread owns it) and the device is told. `pending` copy of the peer.
static void job_finish_copy(NetShareHost* share, NetAccess* access, const NetShareJob* job)
{
    NetShareHostCopy* copy = copy_of(share, job->peer);
    if (copy == nullptr || !copy->pending)
    {
        return;   // let go meanwhile (dropped with its device): nothing to answer
    }
    NetShareStatus status = job->status;
    bool get = job->kind == NetShareJobKind::get;
    if (status == NetShareStatus::ok && !get && put_target_in_use(share, copy, &job->real_path, &job->target))
    {
        host_log(LogLevel::info, "Network: share: %s is being received already: put answered busy", job->path.c_str());
        status = NetShareStatus::busy;
    }
    if (status == NetShareStatus::ok)
    {
        bool begun = get ? net_share_engine_send(&copy->engine, job->id, job->real_path.c_str(), job->out_size, job->offset)
                         : net_share_engine_receive(&copy->engine, job->id, job->real_path.c_str(), job->target.c_str(),
                                                    job->file_size, job->mtime, job->out_offset);
        if (!begun)
        {
            status = NetShareStatus::busy;
        }
    }
    copy->pending = false;
    if (status == NetShareStatus::ok)
    {
        host_log(LogLevel::info, "Network: share: %s %s", get ? "sending" : "receiving", job->path.c_str());
    }
    else
    {
        copy->peer = NET_NO_PEER;
    }
    size_t size = get ? net_share_write_get_ready(share->out.data(), share->out.size(), job->id, status, job->out_size,
                                                  job->out_mtime)
                      : net_share_write_put_ready(share->out.data(), share->out.size(), job->id, status, job->out_offset);
    send_control(share, access, job->peer, size);
}

// The oldest finished jobs go out, in order; stops at the first one the worker
// still has, so no answer overtakes an earlier one of the same peer.
static void jobs_send_done(NetShareHost* share, NetAccess* access)
{
    for (;;)
    {
        NetShareJob job;
        {
            std::lock_guard<std::mutex> guard(share->jobs_lock);
            if (share->jobs.empty() || share->jobs[0].state != NetShareJobState::done)
            {
                return;
            }
            job = share->jobs[0];
            share->jobs.erase(share->jobs.begin());
        }
        bool copy_job = job.kind == NetShareJobKind::get || job.kind == NetShareJobKind::put;
        if (!job_peer_current(share, access, &job))
        {
            share->discarded++;
            if (copy_job)
            {
                reservation_release(share, job.peer);
            }
        }
        else if (copy_job)
        {
            job_finish_copy(share, access, &job);
        }
        else
        {
            send_bytes(share, access, job.peer, job.reply.data(), job.reply.size());
        }
    }
}

void net_share_host_pump(NetShareHost* share, NetAccess* access, bool streaming)
{
    if (!share->started)
    {
        return;
    }
    jobs_drop_stale(share, access);
    jobs_send_done(share, access);
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        if (share->copies[i].peer != NET_NO_PEER && !share->copies[i].pending)
        {
            pump_copy(share, &share->copies[i], access, streaming);
        }
    }
}

void net_share_host_peer_closed(NetShareHost* share, uint32_t peer)
{
    if (!share->started)
    {
        return;
    }
    peer_drop_jobs(share, peer);
    NetShareHostCopy* copy = copy_of(share, peer);
    if (copy != nullptr)
    {
        net_share_engine_cancel(&copy->engine);
    }
}
