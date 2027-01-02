#pragma once

// One side of a file copy between piccolos (net_share.h), without the
// network: the side that has the file (sender) and the side that writes it
// (receiver) each run one. The network thread hands it what arrives and
// takes what to send; the disk is read and written on the engine's own
// worker thread, never on the network thread (piccolo-netcode: a slow SD
// card, a disk spinning up or a FUSE mount would stall input and remote play).
//
// Memory: one fixed ring of NET_SHARE_RING_SLOTS chunks, allocated at start;
// nothing is allocated per chunk. The sender's worker reads ahead into it,
// the network thread sends from it; the receiver's network thread copies
// chunks into it, the worker writes them out.
//
// Flow: besides the transport's own pacing (the caller's `may_send`: little
// in flight on the connection, nobody streaming), the sender keeps at most
// NET_SHARE_WINDOW bytes past what the receiver says it has written
// (progress, every NET_SHARE_PROGRESS_STEP bytes). That's what keeps a slow
// disk on the receiving side from overflowing its ring: chunks are reliable
// and can't be dropped.
//
// Hash: BLAKE2b-256 of the whole file, from byte 0. A resumed copy hashes the
// part already there first (sender: reading it without sending; receiver:
// reading its part file), so neither side reads the file twice.
//
// One copy at a time per engine: a client copying many files queues them.
// Threads: the net_share_engine_* calls are for one thread (the network's);
// the engine locks against its worker itself.

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net_share.h"

constexpr uint32_t NET_SHARE_RING_SLOTS = 16;
constexpr uint64_t NET_SHARE_WINDOW = NET_SHARE_RING_SLOTS * NET_SHARE_CHUNK;   // 256 KiB
constexpr uint64_t NET_SHARE_PROGRESS_STEP = 4 * NET_SHARE_CHUNK;               // 64 KiB

// A copy where nothing moves for this long ends `timed_out` (a device that
// asked for a copy and went quiet held one of the host's engines, and its part
// file, until it disconnected). "Moves": a copy message arrives from the other
// side, we send one, or our worker reads, writes or hashes the file. A copy held back
// on purpose (the host plays remotely, so its chunks wait) is not idle: the
// host counts the hold as moving and tells the device so (NET_SHARE_HOLD_PING,
// net_share_host.h; net_share_engine_hold). The client counts this; the host
// waits NET_SHARE_HOST_IDLE_GRACE longer (net_share_host.h), so while the
// device is there it is the one that says TIMED OUT and tells the host.
//
// A resumed copy has longer until the other side's first answer (a chunk, its
// progress or its end). Each side first hashes the part already there and
// sends nothing meanwhile, so the one with the faster disk would give up on
// the other: it also waits what a slow disk takes to read that part. From that
// answer on the limit is the usual one. A lost connection ends the copy at
// once, as always.
constexpr double NET_SHARE_IDLE_TIMEOUT = 60.0;   // seconds
constexpr double NET_SHARE_SLOW_DISK = 4.0 * 1024.0 * 1024.0;   // bytes per second

enum class NetShareRole : uint8_t
{
    none,
    sender,
    receiver,
};

struct NetShareSlot
{
    uint64_t offset = 0;
    uint32_t count = 0;
    bool     full = false;   // holds bytes the other thread hasn't taken yet
};

// Other disk work for the worker, between copies (net_share_engine_run_task).
typedef void (*NetShareEngineTask)(void* user);

struct NetShareEngine
{
    std::mutex              lock;
    std::condition_variable wake;    // the worker waits on it
    std::thread             worker;
    bool                    quit = false;
    NetShareEngineTask      task = nullptr;   // asked for or running (nullptr: none)
    void*                   task_user = nullptr;

    std::vector<uint8_t>      storage;   // NET_SHARE_RING_SLOTS * NET_SHARE_CHUNK
    std::vector<NetShareSlot> slots;
    uint32_t                  fill_index = 0;   // the next slot to fill (sender: worker, receiver: network)
    uint32_t                  take_index = 0;   // the next slot to take (sender: network, receiver: worker)

    // The copy.
    NetShareRole role = NetShareRole::none;
    uint32_t     id = 0;
    std::string  path;     // sender: the file; receiver: the part file
    std::string  target;   // receiver: where it goes once checked
    uint64_t     size = 0;
    uint64_t     mtime = 0;
    uint64_t     start = 0;       // resumed from here
    bool         started = false; // the worker picked the copy up
    bool         worker_busy = false;
    bool         cancelled = false;
    bool         answered = false;   // the other side's first chunk, progress or end came

    uint64_t disk = 0;       // sender: read into the ring; receiver: written to the part file
    uint64_t moved = 0;      // sender: handed to the network; receiver: accepted from it
    uint64_t acked = 0;      // sender: what the receiver says it wrote
    uint64_t reported = 0;   // receiver: the last progress sent
    uint8_t  hash[NET_SHARE_HASH_SIZE] = {};
    uint8_t  expected[NET_SHARE_HASH_SIZE] = {};
    bool     hashed = false;      // sender: whole file read and hashed
    bool     end_sent = false;
    bool     end_received = false;
    bool     finished = false;    // the copy is over: `status` says how
    bool     result_sent = false;
    NetShareStatus status = NetShareStatus::ok;
    NetShareReason reason = NetShareReason::none;   // why it stopped: ours, or the other side's (its why)
    bool           why_sent = false;                // ours told, before the result or cancel

    // The idle timeout (net_share_engine_check_idle): `activity` counts what
    // moved on the network thread's side, and the bytes of a resumed part as
    // the worker hashes them; `idle_mark` is it plus `disk` when
    // `idle_since` (net_seconds(), -1 = not looked at yet) was taken.
    uint64_t activity = 0;
    uint64_t idle_mark = 0;
    double   idle_since = -1.0;
};

// The worker thread and the ring. Call once.
void net_share_engine_start(NetShareEngine* engine);
// Cancels what runs (a receiver keeps its part file) and joins the worker. A
// task (below) is waited for: whoever gave it stops it first.
void net_share_engine_stop(NetShareEngine* engine);

// Runs `task(user)` once on the worker, without the engine's lock; no copy
// begins until it ended. One at a time, and only with no copy begun.
void net_share_engine_run_task(NetShareEngine* engine, NetShareEngineTask task, void* user);
// A task was given and hasn't ended. Once false, what it wrote can be read.
bool net_share_engine_task_running(NetShareEngine* engine);

// A copy begins (false while another hasn't been cleared, or a task runs). Sender: `path`
// from `offset` (what the receiver already has). Receiver: into `part`
// (net_share_begin_put), which already holds `offset` bytes, renamed over
// `target` with `mtime` once the whole file is there and its hash matches.
bool net_share_engine_send(NetShareEngine* engine, uint32_t id, const char* path, uint64_t file_size,
                           uint64_t offset);
bool net_share_engine_receive(NetShareEngine* engine, uint32_t id, const char* part, const char* target,
                              uint64_t file_size, uint64_t mtime, uint64_t offset);

// The next message to send, if any (0 = nothing now): the sender's chunks
// (only with `may_send`) and its end; the receiver's progress and result.
// Call until it returns 0.
size_t net_share_engine_take(NetShareEngine* engine, bool may_send, uint8_t* out, size_t capacity);

// What arrived for this copy. False: not this copy's, or the other side
// broke the protocol (a chunk out of order, past the file or the window):
// the copy fails (and the caller sends a cancel).
bool net_share_engine_on_chunk(NetShareEngine* engine, uint32_t id, uint64_t offset, const uint8_t* bytes,
                               size_t count);
bool net_share_engine_on_progress(NetShareEngine* engine, uint32_t id, uint64_t received);
bool net_share_engine_on_end(NetShareEngine* engine, uint32_t id, const uint8_t* hash);
bool net_share_engine_on_result(NetShareEngine* engine, uint32_t id, NetShareStatus status);
// The other side's why (before its result or cancel): kept unless this side
// already knows its own.
bool net_share_engine_on_why(NetShareEngine* engine, uint32_t id, NetShareReason reason);

// A copy message from the other side (`data[0]`, `size` >= 1): a chunk, progress,
// end, result or why is read and given to the engine. `*id` is the message's id (0
// if it didn't read) and `*broken` is true when it didn't read or the engine
// refused it (the same false as the on_* above). False for any other type:
// the caller handles it (a cancel is the callers' own).
bool net_share_engine_handle(NetShareEngine* engine, const uint8_t* data, size_t size, uint32_t* id, bool* broken);

// Ends the copy `timed_out` when nothing moved (NET_SHARE_IDLE_TIMEOUT) for
// `limit` seconds up to `now` (net_seconds()), longer until a resumed copy's
// first answer (NET_SHARE_SLOW_DISK). True the one time it ends it:
// the next take gives the cancel that tells the other side. Call it on each
// pump while a copy runs; a receiver keeps its part file.
bool net_share_engine_check_idle(NetShareEngine* engine, double now, double limit);

// The copy is held back on purpose (the host plays remotely, so its chunks
// wait; the device hears it from the host): counts as moving for
// net_share_engine_check_idle. Nothing else changes.
void net_share_engine_hold(NetShareEngine* engine);

// Stops the copy (cancel from the other side, or ours). A receiver keeps its
// part file, so a later try resumes. Its reason, if none was known yet:
// `stopped`.
void net_share_engine_cancel(NetShareEngine* engine);

// Before a cancel the caller sends itself (the copy failed: the other side
// broke the protocol): the why that goes first, if this side has one not
// told yet (0 = none).
size_t net_share_engine_take_why(NetShareEngine* engine, uint8_t* out, size_t capacity);

struct NetShareProgress
{
    NetShareRole   role = NetShareRole::none;
    uint32_t       id = 0;
    uint64_t       size = 0;
    uint64_t       done = 0;   // bytes the receiver has written (both sides)
    bool           finished = false;
    NetShareStatus status = NetShareStatus::ok;
    NetShareReason reason = NetShareReason::none;   // why it stopped (this side's, or the other's why)
};

void net_share_engine_progress(NetShareEngine* engine, NetShareProgress* progress);
// A receiver whose copy finished well (until net_share_engine_clear): the whole
// file's hash, checked against what was written. False for any other.
bool net_share_engine_received_hash(NetShareEngine* engine, uint8_t* hash);

// The host paths of the copy running, if one is (the file a sender reads; a
// receiver's part file and its target), added to `paths`.
void net_share_engine_busy_paths(NetShareEngine* engine, std::vector<std::string>* paths);

// Ready for the next copy once this one finished or was cancelled and the
// worker let go of it. False while the worker still closes the file.
bool net_share_engine_clear(NetShareEngine* engine);
