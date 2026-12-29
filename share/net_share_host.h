#pragma once

// The host's side of piccolo-share (net_share.h), on the network thread
// (net_service): answers SHARE devices' listings, gets and puts from its
// shared folders (net_share_folders.h) and runs the copies, one NetShareEngine
// per connected device (Andrés, 2026-11-25), up to NET_SHARE_HOST_MAX_COPIES at
// once. A device runs one copy at a time; asking while its copy runs, or while
// every engine is taken, gets `busy` and asks again.
//
// Disk work: the network thread never touches the disk for a request. It checks
// the capability, channel and guest rule, then queues a job (list, get-begin,
// put-begin; the file manager's rename, delete and new folder) with a snapshot
// of the shared folders; the host's own worker thread (net_share_host.cpp: one
// std::thread, a mutex and a condition, the shape of the copy engines') does
// the canonical / stat / listing / make_directories / free-space calls and
// writes the answer's bytes or the facts for it. The network thread sends the
// answer on a later pump, in the order that peer's requests came, after
// checking again that the device in that slot is still the one that asked and
// still has SHARE. Answers are NEVER sent from the worker (NetAccess and the
// transport are for the network thread, under the service lock).
//
// Transport: requests and answers on the control channel, chunks on the
// files channel. Chunks leave only while little is in flight on the
// connection (NET_SHARE_HOST_PENDING) and nobody plays remotely (remote play
// first: piccolo-netcode, a full reliable queue makes ENet drop stream
// packets); the copy waits meanwhile.

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net_access.h"
#include "net_share_engine.h"
#include "net_share_folders.h"

constexpr size_t   NET_SHARE_HOST_PENDING = 128 * 1024;   // bytes in flight past which chunks wait
constexpr uint32_t NET_SHARE_HOST_MAX_COPIES = 4;         // devices copying at once (each its own engine)

// A copy where nothing moves ends `timed_out` (net_share_engine.h) after
// NET_SHARE_IDLE_TIMEOUT plus this on the host: the device, when it's still
// there, times out first and tells it (it reports TIMED OUT); this frees the
// engine of one that went quiet.
constexpr double NET_SHARE_HOST_IDLE_GRACE = 10.0;   // seconds

// A get the host holds back on purpose (it plays remotely: `streaming` in
// net_share_host_pump, so its chunks wait) is not idle on either side: the
// host counts the hold as moving (net_share_engine_hold) and repeats the
// copy's get_ready this often, which tells the device it's held (older
// devices ignore a get_ready for a copy that runs). Well under
// NET_SHARE_IDLE_TIMEOUT.
constexpr double NET_SHARE_HOLD_PING = 15.0;   // seconds

// Requests a peer may have waiting for the worker (queued, running, or done and
// not yet sent), and all peers together. Over either, the request is answered
// at once with `busy` (list_result / get_ready / put_ready: the device asks
// again); nothing is dropped silently. A device asks one thing at a time, so
// 4 is generous; 16 keeps a hostile one (or all of them) from piling up
// snapshots and listings in memory while a slow disk holds the worker.
constexpr uint32_t NET_SHARE_HOST_PEER_JOBS = 4;
constexpr uint32_t NET_SHARE_HOST_MAX_JOBS = 16;

struct NetShareHostCopy
{
    NetShareEngine engine;
    uint32_t       peer = NET_NO_PEER;   // whose copy runs on it, or whose get / put the worker is preparing
    bool           pending = false;      // taken for that get / put, its job not answered yet (the engine is idle)
    double         held_ping = -1.0;     // net_seconds() of the last NET_SHARE_HOLD_PING (-1: not held)
};

enum class NetShareJobKind : uint8_t
{
    list,    // answer a list_request
    get,     // resolve a file to send
    put,     // check and prepare where a file goes
    answer,  // nothing to do: a ready answer kept behind earlier jobs of the peer so the order holds
    op,      // answer a rename / delete / folder request (the file manager)
};

enum class NetShareJobState : uint8_t
{
    queued,
    working,   // the worker has a copy of it
    done,
};

struct NetShareJob
{
    uint64_t         serial = 0;
    NetShareJobKind  kind = NetShareJobKind::list;
    NetShareJobState state = NetShareJobState::queued;

    // Who asked: the answer goes only to this device in this slot.
    uint32_t peer = NET_NO_PEER;
    uint32_t generation = 0;
    uint8_t  key[NET_KEY_SIZE] = {};

    // What the worker needs: the request, and a copy of the folders as they
    // were when it arrived (the frontend may change them meanwhile, under a
    // lock the worker never takes).
    uint32_t                  folders_serial = 0;
    std::vector<NetShareRoot> roots;
    std::vector<std::string>  config_refused;
    std::vector<std::string>  own_folders;
    std::vector<uint8_t>      request;   // list, op: the message
    std::vector<std::string>  busy;      // op: the host paths the copies were using when it arrived
    uint32_t                  id = 0;
    std::string               path;
    uint64_t                  offset = 0;   // get
    uint64_t                  file_size = 0;   // put
    uint64_t                  mtime = 0;       // put
    uint8_t                   flags = 0;       // put

    // What the worker made.
    NetShareStatus       status = NetShareStatus::ok;
    std::vector<uint8_t> reply;   // list, answer: the whole message
    std::string         real_path;   // get: the file; put: the part
    std::string         target;      // put
    uint64_t            out_size = 0;    // get: the file's size
    uint64_t            out_mtime = 0;   // get: its date
    uint64_t            out_offset = 0;  // put: what the part already has
};

// For tests only: called by the worker before each job's disk work, without
// any lock; null in production.
typedef void (*NetShareHostJobHook)(void* user);

struct NetShareHost
{
    NetShareFolders      folders;
    NetShareHostCopy     copies[NET_SHARE_HOST_MAX_COPIES];
    std::vector<uint8_t> out;                  // messages we write (NET_LINK_MAX_PAYLOAD)
    bool                 started = false;

    // The worker. `jobs` is in arrival order and is guarded by `jobs_lock`
    // (with `quit`, `next_serial`, the hook); the worker works on a copy
    // outside the lock. Everything else above is the network thread's;
    // `folders` is the frontend's too, under the service lock, and only ever
    // copied into a job.
    std::mutex              jobs_lock;
    std::condition_variable jobs_wake;
    std::thread             worker;
    bool                    quit = false;
    std::vector<NetShareJob> jobs;
    uint64_t                next_serial = 1;
    uint32_t                folders_serial = 1;                  // changes with set_folders and as each put ends
    uint32_t                generation[NET_MAX_PEERS] = {};      // per slot, changes whenever its device does
    NetShareHostJobHook     hook = nullptr;
    void*                   hook_user = nullptr;

    // The worker's own: the folders its jobs ran against, with the listing
    // kept for the next pages (forgotten when the folders, or what is in
    // them, change).
    NetShareFolders         work_folders;
    uint32_t                work_serial = 0;

    // Part files left behind (net_share_folders.h). The worker sweeps the old
    // ones at start, whenever the folders change and every
    // NET_SHARE_PART_SWEEP_INTERVAL (NetPartSweeper). `sweeper.roots` and
    // `sweeper.wanted` are set under `jobs_lock` (net_share_host_start /
    // set_folders); the rest of it is the worker's: the part files it knows,
    // for the cap a put is held to.
    NetPartSweeper                        sweeper;
    uint32_t                              sweeps = 0;   // sweeps done (under `jobs_lock`), for tests

    // Counted on the network thread, for tests and the log.
    uint32_t                answered = 0;    // answers handed to NetAccess
    uint32_t                discarded = 0;   // answers dropped: the device left, changed or lost SHARE
};

void net_share_host_start(NetShareHost* share);
void net_share_host_stop(NetShareHost* share);

// The shared folders (the frontend's settings). A copy running isn't stopped.
// The worker then sweeps their old part files (net_share_sweep_parts).
void net_share_host_set_folders(NetShareHost* share, const NetShareFolderPaths* paths);
// The same with the folders already looked at (net_share_folders_lookup.h);
// NetShareFolders{} shares nothing.
void net_share_host_take_folders(NetShareHost* share, const NetShareFolders* folders);

// A message from an authorized peer: true if it was piccolo-share's (handled
// here, not for the frontend). NetAccess already dropped what a device below
// SHARE sent.
bool net_share_host_handle(NetShareHost* share, NetAccess* access, const NetAccessEvent* event);

// For tests only (see NetShareHostJobHook).
void net_share_host_set_job_hook(NetShareHost* share, NetShareHostJobHook hook, void* user);

// After each poll: the answers the worker finished go out (a request's answer
// comes a poll or more after it), then what the copy has to send, paced as above; a finished copy
// is cleared for the next one.
void net_share_host_pump(NetShareHost* share, NetAccess* access, bool streaming);

// The host paths the copies are reading or writing now, every device's, in
// place of what `busy` held (a rename or delete of them is `busy`): on the
// network thread, or under the service lock.
void net_share_host_busy_paths(NetShareHost* share, std::vector<std::string>* busy);

// The peer left: its copy stops (a put keeps its part file to resume) and
// its waiting requests are dropped; the worker's result for them is thrown away.
void net_share_host_peer_closed(NetShareHost* share, uint32_t peer);
