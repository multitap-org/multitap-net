#pragma once

// The host's side of net_share.h: its shared folders (the game folders,
// SAVES, STATES, SCREENSHOTS, RECORDINGS and CONFIG) as the virtual paths a
// SHARE device sees, listed, read and written without ever leaving them.
//
// CONFIG (Andrés, 2026-11-25) holds only configs that don't depend on the
// device (remaps, combos and macros, core options, per-core / per-game
// overrides). In CONFIG these names are never listed, read or written, at
// any depth: the device's identity and paired devices (net_identity.cfg,
// net_devices.cfg, net_hosts.cfg and its .old), cache/, and the names the
// frontend adds (its global settings file, recent games). As files (and
// their '.tmp' leftovers) they are never served or written from any root,
// judged by their real name.
//
// Every path a device sends goes through net_content_part_is_safe's rules
// (refused before the disk is touched), then host_fs_is_inside on what exists. Names
// starting with '.' are hidden and can't be written: the part files a put
// writes into are hidden ones, ".<name>.piccolo-part" next to the target,
// renamed over it only once the whole file is there and its hash matched
// (net_share_finish_put). Archives are plain files here.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_share.h"

struct NetShareRoot
{
    std::string  name;   // what the device sees ("ROMS", "ROMS 2", "SAVES", "STATES")
    std::string  path;   // canonical (host_fs_canonical)
    NetShareKind kind = NetShareKind::games;
};

// What to share ("" = not shared). `config_refused`: more names CONFIG never
// shows (the frontend's global settings file, its recent games list).
// `own_folders`: more folders this device needs where they are, besides
// `config` (the program's own; the settings folder when CONFIG isn't shared).
struct NetShareFolderPaths
{
    std::vector<std::string> games;
    std::string saves;
    std::string states;
    std::string screenshots;
    std::string recordings;
    std::string config;
    std::vector<std::string> config_refused;
    std::vector<std::string> own_folders;
};

struct NetShareFolders
{
    std::vector<NetShareRoot> roots;
    std::vector<std::string>  config_refused;   // net_share_set_folders: the built-in names + the frontend's
    // Canonical: `config` and `own_folders` of the paths. Neither they nor a
    // folder holding one is renamed, moved or deleted, even through a games
    // folder they are in: the identity and the pairings are found by path.
    std::vector<std::string>  own_folders;

    // The last folder listed, kept for its next pages (net_share_forget_listing).
    std::string                listed_path;
    std::vector<NetShareEntry> listed;
};

// The game folders, then SAVES, STATES, SCREENSHOTS, RECORDINGS and CONFIG.
// Folders that don't exist now are left out; call again when the settings
// change. A game folder whose name is already taken (names compare exactly: a
// "saves" folder stays "saves", a "SAVES" one becomes "SAVES 2") gets " 2", " 3".
void net_share_set_folders(NetShareFolders* folders, const NetShareFolderPaths* paths);

// What's in a virtual folder: "" = the shared folders (their kinds),
// otherwise folders first, then files, each sorted ignoring case.
// Hidden entries and symlinks leading out of the shared folders are left out.
NetShareStatus net_share_list(const NetShareFolders* folders, const char* path, std::vector<NetShareEntry>* entries);

// The host's whole answer to a list_request (the first page lists, the next
// ones reuse that listing, or list again if it was forgotten). Returns its
// size; 0 if the request isn't one.
size_t net_share_answer_list(NetShareFolders* folders, const uint8_t* request, size_t size, uint8_t* out,
                             size_t capacity);
// What is on the disk changed: the next page is read from it, not from the
// listing kept.
void net_share_forget_listing(NetShareFolders* folders);

// A file to send (get): its host path, size and date. Folders are refused.
NetShareStatus net_share_resolve_get(const NetShareFolders* folders, const char* path, std::string* real_path,
                                     uint64_t* file_size, uint64_t* mtime);

// Where a put goes, with everything checked before a byte arrives:
//   - every part safe, the last one not hidden;
//   - missing folders under the shared folder are created (the deepest one
//     that exists must be inside it: a symlink can't lead the new ones out);
//   - an existing target: a folder or symlink is refused, a file needs
//     NET_SHARE_PUT_REPLACE (otherwise `exists`, or `same` when it has
//     `file_size` and `mtime` already: piccolo's copies keep the date, so
//     that's the file copied before);
//   - enough free space for what's still to come (`no_space`).
// `*target` is the file's host path and `*part` the part file the bytes go
// into; `*offset` is how much of it is already there from an earlier try
// (a part longer than the file is thrown away and starts again at 0).
NetShareStatus net_share_begin_put(const NetShareFolders* folders, const char* path, uint64_t file_size,
                                   uint64_t mtime, uint8_t flags, std::string* target, std::string* part, uint64_t* offset);

// The room for `file_size - already` more bytes where `part` is (its folder
// exists), with the margin net_share_begin_put keeps: ok, no_space, or failed
// (the space can't be read). A get asks again once the host says the size.
NetShareStatus net_share_check_space(const char* part, uint64_t file_size, uint64_t already);

// The latest date a file is given (seconds since 1970, the start of 2100):
// what the other side sends is clamped to it.
constexpr uint64_t NET_SHARE_MTIME_MAX = 4102444800ull;

// The whole file arrived and its hash matched: the part replaces the target
// and takes `mtime` (0 = leave the date it has, above NET_SHARE_MTIME_MAX
// it is NET_SHARE_MTIME_MAX). False (logged) if the
// rename failed; the part is then left for a later try.
bool net_share_finish_put(const char* part, const char* target, uint64_t mtime);

// A put that won't be finished (mismatch): its part file goes. A cancelled
// put keeps it, so a later try resumes.
void net_share_discard_put(const char* part);

// The part file next to `target`: "/x/Game.sfc" -> "/x/.Game.sfc.piccolo-part".
std::string net_share_part_path(const char* target);

// --- Part files left behind -------------------------------------------------
// A cancelled or abandoned put keeps its hidden part file to resume, and
// nobody can see it to delete it. Two limits keep them from filling the disk:
// old ones are swept, and the part files together have a cap.

// A part file not written for this long is swept (seconds: 30 days).
constexpr uint64_t NET_SHARE_PART_MAX_AGE = 30ull * 24 * 60 * 60;
// How often the host's worker sweeps after the first time (at start and
// whenever the folders change); seconds: once a day.
constexpr uint64_t NET_SHARE_PART_SWEEP_INTERVAL = 24ull * 60 * 60;
// The part files together, plus the size a new put announces, stay under the
// smaller of this and NET_SHARE_PARTS_FREE_DIVISOR-th of the free space where
// the target goes (this alone when the free space can't be read).
constexpr uint64_t NET_SHARE_PARTS_CAP = 4ull * 1024 * 1024 * 1024;   // 4 GiB
constexpr uint64_t NET_SHARE_PARTS_FREE_DIVISOR = 4;                  // a quarter of the free space
// Folders deep under a shared folder the sweep doesn't go past.
constexpr uint32_t NET_SHARE_PART_SWEEP_DEPTH = 32;

// Is `name` (no folder part) a part file's: ".<name>.piccolo-part"?
bool net_share_is_part_name(const char* name);

// Walks every root (symlinks are not followed) and removes the part files
// last written more than NET_SHARE_PART_MAX_AGE before `now` (seconds since
// 1970), except the host paths in `busy` (a copy is about to write them).
// Only names net_share_is_part_name accepts, regular files, are touched.
// The part files left are added to `kept` (host paths, each once). Returns
// how many were removed (each logged). `stop` (may be null): set by another
// thread, the walk ends at the next file, `kept` incomplete.
uint32_t net_share_sweep_parts(const std::vector<NetShareRoot>* roots, uint64_t now,
                               const std::vector<std::string>* busy, std::vector<std::string>* kept,
                               const std::atomic<bool>* stop = nullptr);

// The cap for the part files when a put goes into `folder` (an existing
// folder): the smaller of NET_SHARE_PARTS_CAP and the free space there
// divided by NET_SHARE_PARTS_FREE_DIVISOR; NET_SHARE_PARTS_CAP if the free
// space can't be read.
uint64_t net_share_parts_cap(const char* folder);

// May a put of `file_size` bytes into `part` begin? `parts` is the part files
// the host knows (net_share_sweep_parts' `kept`, then every part a put
// began): the ones gone (finished, discarded) are dropped from it. The others'
// sizes now, plus `file_size`, must not pass `cap`; over it: `no_space`
// (logged; the device reports that it didn't fit). A put while no other part
// file exists is not held to the cap (the free-space check alone): one file
// bigger than the cap can still be copied. On `ok` the part joins `parts`.
NetShareStatus net_share_check_parts(std::vector<std::string>* parts, const char* part, uint64_t file_size,
                                     uint64_t cap);

// The sweep's schedule and the part files it found, for whoever writes part
// files into the shared folders (NetShareHost for a device's puts,
// NetShareClient for our gets, an app's own copies): a sweep when the folders
// change, then every NET_SHARE_PART_SWEEP_INTERVAL; the part files known, for
// the cap a new one is held to.
//
// Threads: `roots` and `wanted` are written by net_part_sweeper_folders_changed
// (under the caller's lock, if another thread sweeps); the rest belongs to
// the thread that sweeps. That thread either calls net_part_sweeper_update
// (all at once) or, to walk the disk without holding its lock, takes the
// roots under the lock with net_part_sweeper_begin and sweeps outside it with
// net_part_sweeper_finish.
struct NetPartSweeper
{
    std::vector<NetShareRoot>             roots;    // the shared folders to sweep
    bool                                  wanted = false;   // the folders changed: sweep at the next chance
    std::chrono::steady_clock::time_point swept_at{};       // the last sweep (never: due now)
    std::vector<std::string>              parts;    // the part files known (the sweep's, then each new one)
    uint32_t                              sweeps = 0;        // sweeps done, for tests and the log
};

// The shared folders are now `roots`: a sweep is due (none while empty).
void net_part_sweeper_folders_changed(NetPartSweeper* sweeper, const std::vector<NetShareRoot>* roots);
// Is a sweep due at `now`: the folders changed, or a day since the last?
// Never with no folders.
bool net_part_sweeper_due(const NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now);
// When the next daily sweep falls due, for a thread to sleep until then
// (nothing to wait for while `roots` is empty: sleep until woken).
std::chrono::steady_clock::time_point net_part_sweeper_next(const NetPartSweeper* sweeper);
// If a sweep is due at `now`, sweeps: old part files removed except the host
// paths in `busy` (may be null; net_share_sweep_parts), `parts` replaced by
// the ones left. True if it swept.
bool net_part_sweeper_update(NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now,
                             const std::vector<std::string>* busy);
// The two halves of net_part_sweeper_update. Begin (under the lock): false
// if no sweep is due; else `roots` gets the folders and the request is
// cleared. Finish (lock free): the sweep of `roots`, `parts` and `swept_at`
// (`now`) updated, `sweeps` counted; none of it if `stop`
// (net_share_sweep_parts) ended it early.
bool net_part_sweeper_begin(NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now,
                            std::vector<NetShareRoot>* roots);
void net_part_sweeper_finish(NetPartSweeper* sweeper, const std::vector<NetShareRoot>* roots,
                             std::chrono::steady_clock::time_point now, const std::vector<std::string>* busy,
                             const std::atomic<bool>* stop = nullptr);
// May a new part file `part` (a host path in an existing folder) of
// `file_size` bytes begin? net_share_check_parts against the parts known,
// with net_share_parts_cap of its folder: min(NET_SHARE_PARTS_CAP, free /
// NET_SHARE_PARTS_FREE_DIVISOR); a lone part over the cap is accepted.
// `no_space` (logged) when not; on `ok` the part joins `parts`.
NetShareStatus net_part_sweeper_check(NetPartSweeper* sweeper, const char* part, uint64_t file_size);

// --- The file manager (net_share.h: rename / delete / folder requests) ------
// Every path is checked as a get's or a put's: the one changed must exist
// inside a shared folder (not be one, not be a link), the new one follows a
// put's name rules, its folder must exist and nothing may have its name
// (`exists`). `busy`: the host paths the copies are reading or writing now
// (`busy` when the path is one of them or a folder holding one). A folder
// with this device's own files in it stays where it is (`refused`:
// NetShareFolders' own_folders). The same calls serve this piccolo's own file
// manager, on its own folders.

// A file or folder to another name or folder (`to` names the new one whole).
// Another disk: `failed` (std::filesystem can't rename across disks).
NetShareStatus net_share_rename(const NetShareFolders* folders, const char* from, const char* to,
                                const std::vector<std::string>* busy);
// A file, or an empty folder (hidden files count: `refused` if any).
NetShareStatus net_share_delete(const NetShareFolders* folders, const char* path,
                                const std::vector<std::string>* busy);
// One new folder in a folder that exists.
NetShareStatus net_share_make_folder(const NetShareFolders* folders, const char* path);

// The host's whole answer (op_result) to a rename / delete / folder request.
// Returns its size; 0 if the request isn't one. A change made forgets the
// listing kept.
size_t net_share_answer_op(NetShareFolders* folders, const uint8_t* request, size_t size,
                           const std::vector<std::string>* busy, uint8_t* out, size_t capacity);
