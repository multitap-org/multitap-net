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
struct NetShareFolderPaths
{
    std::vector<std::string> games;
    std::string saves;
    std::string states;
    std::string screenshots;
    std::string recordings;
    std::string config;
    std::vector<std::string> config_refused;
};

struct NetShareFolders
{
    std::vector<NetShareRoot> roots;
    std::vector<std::string>  config_refused;   // net_share_set_folders: the built-in names + the frontend's

    // The last folder listed, kept for its next pages.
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
// ones reuse that listing). Returns its size; 0 if the request isn't one.
size_t net_share_answer_list(NetShareFolders* folders, const uint8_t* request, size_t size, uint8_t* out,
                             size_t capacity);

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

// --- The file manager (net_share.h: rename / delete / folder requests) ------
// Every path is checked as a get's or a put's: the one changed must exist
// inside a shared folder (not be one, not be a link), the new one follows a
// put's name rules, its folder must exist and nothing may have its name
// (`exists`). `busy`: the host paths the copies are reading or writing now
// (`busy` when the path is one of them or a folder holding one). The same
// calls serve this piccolo's own file manager, on its own folders.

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
// Returns its size; 0 if the request isn't one.
size_t net_share_answer_op(const NetShareFolders* folders, const uint8_t* request, size_t size,
                           const std::vector<std::string>* busy, uint8_t* out, size_t capacity);
