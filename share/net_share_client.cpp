#include "net_share_client.h"

#include <chrono>
#include <cstring>
#include <thread>

#include "host_fs.h"
#include "host_log.h"
#include "net_wire.h"

void net_share_client_start(NetShareClient* client, const NetShareFolders* local)
{
    client->local = local;
    client->sweeper = NetPartSweeper();
    client->sweep_stop.store(false);
    net_share_engine_start(&client->engine);
    client->started = true;
}

void net_share_client_stop(NetShareClient* client)
{
    if (client->started)
    {
        client->sweep_stop.store(true);
        net_share_engine_stop(&client->engine);
        client->started = false;
    }
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

void net_share_client_list(NetShareClient* client, const char* path)
{
    client->list_path = path;
    client->list_id = client->next_id++;
    client->list_next = 0;
    client->list_send = true;
    client->list_waiting = false;
    client->list_done = false;
    client->list_status = NetShareStatus::ok;
    client->list_entries.clear();
}

bool net_share_client_listing(const NetShareClient* client, std::string* path, NetShareStatus* status,
                              std::vector<NetShareEntry>* entries)
{
    if (!client->list_done)
    {
        return false;
    }
    *path = client->list_path;
    *status = client->list_status;
    *entries = client->list_entries;
    return true;
}

// The listing ends with `status` (not ok) and no entries.
static void fail_listing(NetShareClient* client, NetShareStatus status)
{
    client->list_status = status;
    client->list_entries.clear();
    client->list_done = true;
}

static void handle_list_result(NetShareClient* client, const uint8_t* data, size_t size)
{
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    uint32_t start = 0;
    uint32_t total = 0;
    if (!net_share_read_list_result(data, size, &id, &status, &start, &total, &client->page) ||
        id != client->list_id || !client->list_waiting || start != client->list_next)
    {
        return;   // a page of a listing we've left
    }
    client->list_waiting = false;
    if (status != NetShareStatus::ok)
    {
        fail_listing(client, status);
        return;
    }
    // The host chooses `total` and the pages: a listing past the cap fails
    // instead of filling our memory.
    if (client->list_entries.size() + client->page.size() > NET_SHARE_LIST_MAX)
    {
        host_log(LogLevel::warning, "Network: share: the host's listing of %s is past %llu entries: refused",
                 client->list_path.c_str(), static_cast<unsigned long long>(NET_SHARE_LIST_MAX));
        fail_listing(client, NetShareStatus::failed);
        return;
    }
    for (size_t i = 0; i < client->page.size(); i++)
    {
        if (!client->page[i].name.empty())   // empty: unsafe, see net_share_read_list_result
        {
            client->list_entries.push_back(client->page[i]);
        }
    }
    // In 64 bits: start + page can't wrap and restart the listing. A next
    // below `total` fits 32 bits.
    uint64_t next = static_cast<uint64_t>(start) + client->page.size();
    if (next < total && !client->page.empty())
    {
        client->list_next = static_cast<uint32_t>(next);
        client->list_send = true;
    }
    else
    {
        client->list_done = true;
    }
}

// ---------------------------------------------------------------------------
// Copies
// ---------------------------------------------------------------------------

uint32_t net_share_client_copy(NetShareClient* client, bool to_remote, const char* local, const char* remote,
                               uint64_t size, uint64_t mtime, uint8_t flags)
{
    NetShareClientCopy copy;
    copy.id = client->next_id++;
    copy.to_remote = to_remote;
    copy.local = local;
    copy.remote = remote;
    copy.size = size;
    copy.mtime = mtime;
    copy.flags = flags;
    client->queue.push_back(copy);
    return copy.id;
}

uint32_t net_share_client_get_into(NetShareClient* client, const char* into, const char* local, const char* remote,
                                   uint64_t size, uint64_t mtime, uint8_t flags)
{
    uint32_t id = net_share_client_copy(client, false, local, remote, size, mtime, flags);
    client->queue.back().into = into;
    return id;
}

static void finish_current(NetShareClient* client, NetShareStatus status,
                           NetShareReason reason = NetShareReason::none)
{
    NetShareClientDone done;
    done.hashed = status == NetShareStatus::ok && client->step == NetShareClientStep::copying && client->received_hashed;
    std::memcpy(done.hash, client->received_hash, NET_SHARE_HASH_SIZE);
    done.copy = client->current;
    done.status = status;
    done.reason = reason;
    client->done.push_back(done);
    client->step = NetShareClientStep::idle;
    client->request_due = false;
    host_log(LogLevel::info, "Network: share: %s %s: status %u", client->current.to_remote ? "put" : "get",
             client->current.remote.c_str(), static_cast<unsigned>(status));
}

// The engine's worker: the walk begun by parts_swept.
static void sweep_task(void* user)
{
    NetShareClient* client = static_cast<NetShareClient*>(user);
    net_part_sweeper_finish(&client->sweeper, &client->sweep_roots, std::chrono::steady_clock::now(), nullptr,
                            &client->sweep_stop);
}

// Before a get, with no sweep running: the sweeper follows our shared folders
// (swept again when they changed, and daily). False: a sweep was due and
// begins now, on the engine's worker; the get waits for it.
static bool parts_swept(NetShareClient* client)
{
    const std::vector<NetShareRoot>* roots = &client->local->roots;
    bool same = roots->size() == client->sweeper.roots.size();
    for (size_t i = 0; same && i < roots->size(); i++)
    {
        same = (*roots)[i].path == client->sweeper.roots[i].path;
    }
    if (!same)
    {
        net_part_sweeper_folders_changed(&client->sweeper, roots);
    }
    if (!net_part_sweeper_begin(&client->sweeper, std::chrono::steady_clock::now(), &client->sweep_roots))
    {
        return true;
    }
    net_share_engine_run_task(&client->engine, sweep_task, client);
    return false;
}

// Where the current get goes, checked before anything is asked: in our shared
// folders, or in the folder the app named, taken as the only shared one.
static NetShareStatus begin_get(NetShareClient* client)
{
    const NetShareClientCopy* copy = &client->current;
    if (copy->into.empty())
    {
        NetShareStatus status = net_share_begin_put(client->local, copy->local.c_str(), copy->size, copy->mtime, copy->flags,
                                                    &client->target, &client->part, &client->offset);
        if (status == NetShareStatus::ok)
        {
            // The part files together have a cap, as a device's put on
            // our host does: its folder exists now.
            status = net_part_sweeper_check(&client->sweeper, client->part.c_str(), copy->size);
        }
        return status;
    }
    char folder[NET_WIRE_TEXT_MAX] = {};
    if (!host_fs_make_directories(copy->into.c_str()) || !host_fs_canonical(copy->into.c_str(), folder, sizeof(folder)))
    {
        return NetShareStatus::failed;
    }
    NetShareFolders own;
    NetShareRoot root;
    root.name = "INTO";
    root.path = folder;
    own.roots.push_back(root);
    own.config_refused = client->local->config_refused;
    std::string path = root.name + "/" + copy->local;
    return net_share_begin_put(&own, path.c_str(), copy->size, copy->mtime, copy->flags, &client->target, &client->part,
                               &client->offset);
}

// The next copy in the queue, checked on our side before anything is asked.
static void begin_next(NetShareClient* client)
{
    if (client->engine_draining)
    {
        if (!net_share_engine_clear(&client->engine))
        {
            return;   // the cancelled copy's worker hasn't let go yet: the queue waits
        }
        client->engine_draining = false;
    }
    while (client->step == NetShareClientStep::idle && !client->queue.empty())
    {
        // Swept before the part is looked at: an old part of this very file
        // swept now starts again at 0.
        if (net_share_engine_task_running(&client->engine) ||
            (client->local != nullptr && !client->queue.front().to_remote && client->queue.front().into.empty() &&
             !parts_swept(client)))
        {
            return;
        }
        client->current = client->queue.front();
        client->queue.erase(client->queue.begin());
        NetShareStatus status = NetShareStatus::ok;
        if (client->local == nullptr)
        {
            status = NetShareStatus::failed;
        }
        else if (client->current.to_remote)
        {
            status = net_share_resolve_get(client->local, client->current.local.c_str(), &client->real,
                                           &client->put_size, &client->put_mtime);
        }
        else
        {
            status = begin_get(client);
        }
        if (status != NetShareStatus::ok)
        {
            finish_current(client, status);
            continue;
        }
        client->step = NetShareClientStep::asked;
        client->request_due = true;
    }
}

void net_share_client_cancel(NetShareClient* client)
{
    client->queue.clear();
    if (client->step == NetShareClientStep::asked)
    {
        client->cancel_due = !client->request_due;   // the host may have started already
        finish_current(client, NetShareStatus::failed);
    }
    else if (client->step == NetShareClientStep::copying)
    {
        client->cancel_due = true;
        net_share_engine_cancel(&client->engine);   // finished in take, once the engine lets go
    }
}

static void handle_get_ready(NetShareClient* client, const uint8_t* data, size_t size)
{
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    if (!net_share_read_get_ready(data, size, &id, &status, &file_size, &mtime) || client->current.to_remote ||
        id != client->current.id)
    {
        return;
    }
    if (client->step == NetShareClientStep::copying)
    {
        // Again for the copy that runs: the host holds it back on purpose
        // (it plays remotely; NET_SHARE_HOLD_PING): not idle.
        net_share_engine_hold(&client->engine);
        return;
    }
    if (client->step != NetShareClientStep::asked)
    {
        return;
    }
    if (status == NetShareStatus::ok && client->offset > file_size)
    {
        status = NetShareStatus::failed;   // the file got shorter than our part: can't be its beginning
        client->cancel_due = true;
    }
    // What the host says now is not what we listed and checked the room for: a
    // host could list 1 byte and then stream a terabyte into our disk. The size
    // must be the listed one, and the room is checked again for it, with the
    // margin.
    if (status == NetShareStatus::ok && file_size != client->current.size)
    {
        host_log(LogLevel::warning, "Network: share: the host's get_ready says %llu bytes, listed %llu: refused",
                 static_cast<unsigned long long>(file_size), static_cast<unsigned long long>(client->current.size));
        status = NetShareStatus::failed;
        client->cancel_due = true;
    }
    if (status == NetShareStatus::ok)
    {
        status = net_share_check_space(client->part.c_str(), file_size, client->offset);
        client->cancel_due = status != NetShareStatus::ok;
    }
    if (status == NetShareStatus::ok &&
        !net_share_engine_receive(&client->engine, id, client->part.c_str(), client->target.c_str(), file_size, mtime,
                                  client->offset))
    {
        status = NetShareStatus::failed;
        client->cancel_due = true;
    }
    if (status != NetShareStatus::ok)
    {
        finish_current(client, status);
        return;
    }
    client->step = NetShareClientStep::copying;
}

static void handle_put_ready(NetShareClient* client, const uint8_t* data, size_t size)
{
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    uint64_t offset = 0;
    if (!net_share_read_put_ready(data, size, &id, &status, &offset) || client->step != NetShareClientStep::asked ||
        !client->current.to_remote || id != client->current.id)
    {
        return;
    }
    if (status == NetShareStatus::ok &&
        !net_share_engine_send(&client->engine, id, client->real.c_str(), client->put_size, offset))
    {
        status = NetShareStatus::failed;
        client->cancel_due = true;
    }
    if (status != NetShareStatus::ok)
    {
        finish_current(client, status);
        return;
    }
    client->step = NetShareClientStep::copying;
}

// What arrives for the copy running.
static void handle_copy(NetShareClient* client, const uint8_t* data, size_t size)
{
    if (client->step != NetShareClientStep::copying)
    {
        return;
    }
    uint32_t id = 0;
    bool broken = false;
    if (!net_share_engine_handle(&client->engine, data, size, &id, &broken) &&
        data[0] == static_cast<uint8_t>(NetShareMessage::cancel))
    {
        if (net_share_read_cancel(data, size, &id) && id == client->current.id)
        {
            net_share_engine_cancel(&client->engine);
        }
    }
    if (broken && id == client->current.id)
    {
        // The host broke the protocol: the engine failed the copy; tell it.
        client->cancel_due = true;
        net_share_engine_cancel(&client->engine);
    }
}

// ---------------------------------------------------------------------------
// The file manager's changes
// ---------------------------------------------------------------------------

uint32_t net_share_client_op(NetShareClient* client, NetShareOpKind kind, const char* path, const char* to)
{
    NetShareClientOp op;
    op.id = client->next_id++;
    op.kind = kind;
    op.path = path;
    op.to = to != nullptr ? to : "";
    client->ops.push_back(op);
    return op.id;
}

// The first change ends with `status`; the next one can be sent.
static void finish_op(NetShareClient* client, NetShareStatus status)
{
    NetShareClientOpDone done;
    done.op = client->ops[0];
    done.status = status;
    client->ops_done.push_back(done);
    client->ops.erase(client->ops.begin());
}

static void handle_op_result(NetShareClient* client, const uint8_t* data, size_t size)
{
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    if (!net_share_read_op_result(data, size, &id, &status) || client->ops.empty() || !client->ops[0].sent ||
        client->ops[0].id != id)
    {
        return;   // not the one asked (late, or the host broke the protocol)
    }
    finish_op(client, status);
}

// The next change's request, if none is waiting for its answer.
static size_t take_op(NetShareClient* client, uint8_t* out, size_t capacity)
{
    if (client->ops.empty() || client->ops[0].sent)
    {
        return 0;
    }
    NetShareClientOp* op = &client->ops[0];
    op->sent = true;
    op->sent_at = net_seconds();
    if (op->kind == NetShareOpKind::rename)
    {
        return net_share_write_rename_request(out, capacity, op->id, op->path.c_str(), op->to.c_str());
    }
    if (op->kind == NetShareOpKind::remove)
    {
        return net_share_write_delete_request(out, capacity, op->id, op->path.c_str());
    }
    return net_share_write_folder_request(out, capacity, op->id, op->path.c_str());
}

bool net_share_client_handle(NetShareClient* client, const uint8_t* data, size_t size)
{
    if (size == 0 || !net_share_is_message(data[0]))
    {
        return false;
    }
    if (!client->started)
    {
        return true;
    }
    switch (static_cast<NetShareMessage>(data[0]))
    {
    case NetShareMessage::list_result:
        handle_list_result(client, data, size);
        break;
    case NetShareMessage::get_ready:
        handle_get_ready(client, data, size);
        break;
    case NetShareMessage::put_ready:
        handle_put_ready(client, data, size);
        break;
    case NetShareMessage::op_result:
        handle_op_result(client, data, size);
        break;
    default:
        handle_copy(client, data, size);
        break;
    }
    return true;
}

// The page or the change asked for that the host left without an answer ends
// here, so what waits behind it goes on (NET_SHARE_REQUEST_TIMEOUT).
static void expire_requests(NetShareClient* client, double now)
{
    if (client->list_waiting && now - client->list_sent_at > NET_SHARE_REQUEST_TIMEOUT)
    {
        host_log(LogLevel::warning, "Network: share: the host didn't answer the listing of \"%s\"",
                 client->list_path.c_str());
        client->list_waiting = false;
        fail_listing(client, NetShareStatus::failed);
    }
    if (!client->ops.empty() && client->ops[0].sent && now - client->ops[0].sent_at > NET_SHARE_REQUEST_TIMEOUT)
    {
        host_log(LogLevel::warning, "Network: share: the host didn't answer the change of \"%s\"",
                 client->ops[0].path.c_str());
        finish_op(client, NetShareStatus::failed);
    }
}

size_t net_share_client_take(NetShareClient* client, bool may_send, uint8_t* out, size_t capacity,
                             NetChannel* channel)
{
    *channel = NetChannel::control;
    if (!client->started)
    {
        return 0;
    }
    expire_requests(client, net_seconds());
    if (client->cancel_due)
    {
        size_t why = net_share_engine_take_why(&client->engine, out, capacity);   // (the host broke the protocol)
        if (why > 0)
        {
            return why;
        }
        client->cancel_due = false;
        return net_share_write_cancel(out, capacity, client->current.id);
    }
    if (client->list_send)
    {
        client->list_send = false;
        client->list_waiting = true;
        client->list_sent_at = net_seconds();
        return net_share_write_list_request(out, capacity, client->list_id, client->list_next,
                                            client->list_path.c_str());
    }
    size_t op_size = take_op(client, out, capacity);
    if (op_size > 0)
    {
        return op_size;
    }
    begin_next(client);
    if (client->step == NetShareClientStep::asked && client->request_due)
    {
        client->request_due = false;
        if (client->current.to_remote)
        {
            return net_share_write_put_request(out, capacity, client->current.id, client->put_size, client->put_mtime,
                                               client->current.flags, client->current.remote.c_str());
        }
        return net_share_write_get_request(out, capacity, client->current.id, client->offset,
                                           client->current.remote.c_str());
    }
    if (client->step != NetShareClientStep::copying)
    {
        return 0;
    }
    if (net_share_engine_check_idle(&client->engine, net_seconds(), NET_SHARE_IDLE_TIMEOUT))
    {
        host_log(LogLevel::warning, "Network: share: %s stalled for %.0f s, stopped (timed out)",
                 client->current.remote.c_str(), NET_SHARE_IDLE_TIMEOUT);
    }
    size_t size = net_share_engine_take(&client->engine, may_send, out, capacity);
    if (size > 0)
    {
        *channel = net_share_channel(out[0]);
        return size;
    }
    NetShareProgress progress;
    net_share_engine_progress(&client->engine, &progress);
    if (progress.finished)
    {
        client->received_hashed = net_share_engine_received_hash(&client->engine, client->received_hash);
    }
    if (progress.finished && net_share_engine_clear(&client->engine))
    {
        finish_current(client, progress.status, progress.reason);
        return net_share_client_take(client, may_send, out, capacity, channel);   // the next copy may start now
    }
    return 0;
}

void net_share_client_progress(NetShareClient* client, NetShareProgress* progress, NetShareClientCopy* copy,
                               uint32_t* queued)
{
    net_share_engine_progress(&client->engine, progress);
    if (client->step == NetShareClientStep::asked)
    {
        progress->role = client->current.to_remote ? NetShareRole::sender : NetShareRole::receiver;
        progress->id = client->current.id;
        progress->size = client->current.to_remote ? client->put_size : client->current.size;
        progress->done = client->current.to_remote ? 0 : client->offset;
    }
    *copy = client->current;
    *queued = static_cast<uint32_t>(client->queue.size());
    if (client->step == NetShareClientStep::idle)
    {
        progress->role = NetShareRole::none;
    }
}

void net_share_client_disconnected(NetShareClient* client)
{
    client->queue.clear();
    for (size_t i = 0; i < client->ops.size(); i++)
    {
        NetShareClientOpDone done;
        done.op = client->ops[i];
        done.status = NetShareStatus::failed;
        client->ops_done.push_back(done);
    }
    client->ops.clear();
    client->list_send = false;
    client->list_waiting = false;
    client->list_done = false;
    client->cancel_due = false;
    if (client->step == NetShareClientStep::copying)
    {
        // The worker closes the file once it sees the cancel. Not waited for
        // here: this runs under the link's lock on the frontend's thread, and a
        // worker stuck in a slow disk held the UI for up to 5 s, then left the
        // engine taken for good. The next copy waits for the engine instead
        // (begin_next).
        net_share_engine_cancel(&client->engine);
        client->engine_draining = true;
    }
    if (client->step != NetShareClientStep::idle)
    {
        finish_current(client, NetShareStatus::failed);
    }
}
