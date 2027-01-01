#pragma once

// The client's side of piccolo-share (net_share.h): a piccolo with SHARE
// access on another one lists its shared folders and copies files both
// ways. No transport of its own: whoever owns the connection hands it the
// host's share messages (net_share_client_handle) and sends what it gives
// (net_share_client_take: control or files channel). The copy runs with one
// NetShareEngine, one file at a time from a queue.
//
// Local paths are virtual too: this piccolo's own shared folders
// (net_share_folders.h), so a copy only ever writes inside them, whichever
// way it goes. The one exception is the app's own: a get into a folder it
// names (net_share_client_get_into: piccolo's cache), with the same checks.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_host.h"
#include "net_share_engine.h"
#include "net_share_folders.h"

// The most entries a listing may have (a hostile host can answer pages
// forever); past it the listing fails.
constexpr size_t NET_SHARE_LIST_MAX = 200000;

// How long a listing's page or a rename / delete / new folder may wait for
// the host's answer: a host that never gives one (an older build that doesn't
// know the message) would hold every one asked after it. Past it, it ends
// `failed`; an answer that still comes is ignored.
constexpr double NET_SHARE_REQUEST_TIMEOUT = 60.0;   // seconds, as NET_SHARE_IDLE_TIMEOUT

struct NetShareClientCopy
{
    uint32_t    id = 0;
    bool        to_remote = true;   // a put (ours -> theirs); false: a get
    std::string local;              // virtual, in our shared folders
    std::string remote;             // virtual, in theirs
    uint8_t     flags = 0;          // NET_SHARE_PUT_REPLACE: an existing file may be replaced (either side)
    uint64_t    size = 0;           // a get: as listed (the host's get_ready must say the same)
    uint64_t    mtime = 0;          // a get: as listed (a file of this size and date here already is `same`)
    std::string into;               // a get: `local` is inside this host folder (net_share_client_get_into); "" = our shared folders
};

// A copy that ended, for the frontend to show.
struct NetShareClientDone
{
    NetShareClientCopy copy;
    NetShareStatus     status = NetShareStatus::ok;
    NetShareReason     reason = NetShareReason::none;   // why it stopped (ours, or the host's why); none if it didn't say
    bool               hashed = false;                  // a get that ended ok: `hash` is the file's
    uint8_t            hash[NET_SHARE_HASH_SIZE] = {};
};

// The file manager's changes on the host (net_share.h: rename / delete /
// folder requests), one at a time in the order asked.
enum class NetShareOpKind : uint8_t
{
    rename,        // `path` to `to`
    remove,        // `path`: a file or an empty folder
    make_folder,   // `path`
};

struct NetShareClientOp
{
    uint32_t       id = 0;
    NetShareOpKind kind = NetShareOpKind::rename;
    std::string    path;   // virtual, in theirs
    std::string    to;     // rename: the new path
    bool           sent = false;
    double         sent_at = 0.0;   // net_seconds(), once sent
};

struct NetShareClientOpDone
{
    NetShareClientOp op;
    NetShareStatus   status = NetShareStatus::ok;
};

enum class NetShareClientStep : uint8_t
{
    idle,
    asked,     // get_request / put_request sent, waiting for get_ready / put_ready
    copying,   // the engine runs
};

struct NetShareClient
{
    const NetShareFolders* local = nullptr;   // ours (the frontend's settings)
    NetShareEngine         engine;
    bool                   started = false;
    uint32_t               next_id = 1;

    // The listing asked for (one at a time: a new one replaces it).
    std::string                list_path;
    uint32_t                   list_id = 0;
    bool                       list_send = false;   // a list_request (from list_next) is due
    uint32_t                   list_next = 0;
    bool                       list_waiting = false;
    double                     list_sent_at = 0.0;   // list_waiting: net_seconds() when it was asked
    bool                       list_done = false;
    NetShareStatus             list_status = NetShareStatus::ok;
    std::vector<NetShareEntry> list_entries;
    std::vector<NetShareEntry> page;

    // Copies.
    std::vector<NetShareClientCopy> queue;
    NetShareClientCopy              current;
    NetShareClientStep              step = NetShareClientStep::idle;
    bool                            request_due = false;   // current's request not sent yet
    std::string                     part;    // a get: where it goes here
    std::string                     target;
    std::string                     real;    // a put: our file
    uint64_t                        offset = 0;
    uint64_t                        put_size = 0;
    uint64_t                        put_mtime = 0;
    bool                            received_hashed = false;   // the copy finished as a get: `received_hash` is its file's
    uint8_t                         received_hash[NET_SHARE_HASH_SIZE] = {};
    bool                            cancel_due = false;
    bool                            engine_draining = false;   // a copy cancelled by a disconnect: the engine is cleared before the next
    std::vector<NetShareClientDone> done;   // drained by the frontend

    // The part files in our shared folders (net_share_folders.h): a get's part
    // is held to the same cap as a device's put on our host (the sweep's parts
    // and each get's, net_part_sweeper_check). Swept before the first get,
    // when `local`'s folders changed and then daily. Walking them takes
    // seconds on a slow disk, so the engine's worker does it, on a copy of the
    // folders (`sweep_roots`), and the queue waits for it
    // (net_share_engine_task_running): while it runs, the sweeper is the
    // worker's, and no copy begins whose part file it could remove.
    NetPartSweeper                  sweeper;
    std::vector<NetShareRoot>       sweep_roots;
    std::atomic<bool>               sweep_stop{false};   // net_share_client_stop doesn't wait for the whole walk

    // The file manager's changes: the first is sent, the rest wait for its answer.
    std::vector<NetShareClientOp>     ops;
    std::vector<NetShareClientOpDone> ops_done;   // drained by the frontend
};

void net_share_client_start(NetShareClient* client, const NetShareFolders* local);
void net_share_client_stop(NetShareClient* client);

// The host's shared folder `path` ("" = the shared folders themselves).
// Pages are asked for until the whole listing is there; then
// net_share_client_listing gives it.
void net_share_client_list(NetShareClient* client, const char* path);
// True once the listing asked for is complete (or failed: `status`; `failed`
// too when the host doesn't answer, NET_SHARE_REQUEST_TIMEOUT).
bool net_share_client_listing(const NetShareClient* client, std::string* path, NetShareStatus* status,
                              std::vector<NetShareEntry>* entries);

// Queues a copy (its id is given here). Runs after the ones before it. A get
// whose part file would pass the part files' cap (with the others in our
// shared folders) ends `no_space` before anything is asked.
uint32_t net_share_client_copy(NetShareClient* client, bool to_remote, const char* local, const char* remote,
                               uint64_t size, uint64_t mtime, uint8_t flags);
// Queues a get into a folder of the app's own that isn't shared (its cache):
// `into` is a host path (made if it isn't there), `local` the file's path
// inside it. Everything a get checks is checked (safe parts, nothing outside
// `into`, the room, the hash). The part files' cap isn't: whoever owns the
// folder keeps its size, and its part files aren't swept.
uint32_t net_share_client_get_into(NetShareClient* client, const char* into, const char* local, const char* remote,
                                   uint64_t size, uint64_t mtime, uint8_t flags);
// Stops the copy running and drops the queue.
void net_share_client_cancel(NetShareClient* client);

// Queues a rename / delete / new folder on the host (its id is given here);
// its answer lands in `ops_done` (`failed` without one in
// NET_SHARE_REQUEST_TIMEOUT).
uint32_t net_share_client_op(NetShareClient* client, NetShareOpKind kind, const char* path, const char* to);

// A message from the host: true if it was piccolo-share's.
bool net_share_client_handle(NetShareClient* client, const uint8_t* data, size_t size);

// The next message to send (0 = nothing now) and its channel. Chunks only
// with `may_send` (little in flight, nobody streaming). Call until 0.
size_t net_share_client_take(NetShareClient* client, bool may_send, uint8_t* out, size_t capacity,
                             NetChannel* channel);

// The copy running (none: role none) and how many wait after it.
void net_share_client_progress(NetShareClient* client, NetShareProgress* progress, NetShareClientCopy* copy,
                               uint32_t* queued);

// The connection went away: the copy stops (a get keeps its part file), the
// queue and the listing are dropped; changes not answered end `failed`.
void net_share_client_disconnected(NetShareClient* client);
