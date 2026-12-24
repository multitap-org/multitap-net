// The host's shared folders for SHARE devices: the roots and their names, the
// rules that keep a virtual path inside them, listing, get and put.

#include "net_share_folders.h"

#include <algorithm>
#include <cstring>
#include <ctime>

#include "host_fs.h"
#include "host_log.h"
#include "net_content_path.h"
#include "net_wire.h"

// --- Constants --------------------------------------------------------------

// Kept free on the disk beyond the file itself, so a put never fills it to
// the last byte (other programs, the saves of the game being played).
static constexpr uint64_t FREE_SPACE_MARGIN = 64ull * 1024 * 1024;

static const char* const PART_SUFFIX = ".piccolo-part";

// Never shown in CONFIG: what makes this device this device.
static const char* const CONFIG_REFUSED[] = {"net_identity.cfg", "net_devices.cfg", "net_hosts.cfg",
                                             "net_hosts.cfg.old", "cache"};

// --- Shared folders ---------------------------------------------------------

// Adds a root if the folder exists now, named `base` or "base 2", "base 3"...
static void add_root(NetShareFolders* folders, const char* path, const std::string* base, NetShareKind kind)
{
    char canonical[NET_WIRE_TEXT_MAX] = {};
    if (path[0] == '\0')
    {
        return;   // not shared
    }
    if (!host_fs_canonical(path, canonical, sizeof(canonical)) || !host_fs_is_directory(canonical))
    {
        host_log(LogLevel::info, "Network: shared folder %s isn't there now, not offered", path);
        return;
    }
    NetShareRoot root;
    root.path = canonical;
    root.kind = kind;
    std::vector<std::string> taken;
    for (size_t i = 0; i < folders->roots.size(); i++)
    {
        taken.push_back(folders->roots[i].name);
    }
    root.name = net_content_unique_name(&taken, base);
    folders->roots.push_back(root);
}

// A folder this device needs where it is, if it exists now.
static void add_own_folder(NetShareFolders* folders, const char* path)
{
    char canonical[NET_WIRE_TEXT_MAX] = {};
    if (path[0] != '\0' && host_fs_canonical(path, canonical, sizeof(canonical)))
    {
        folders->own_folders.push_back(canonical);
    }
}

void net_share_set_folders(NetShareFolders* folders, const NetShareFolderPaths* paths)
{
    folders->roots.clear();
    net_share_forget_listing(folders);
    folders->config_refused.clear();
    for (size_t i = 0; i < sizeof(CONFIG_REFUSED) / sizeof(CONFIG_REFUSED[0]); i++)
    {
        folders->config_refused.push_back(CONFIG_REFUSED[i]);
    }
    for (size_t i = 0; i < paths->config_refused.size(); i++)
    {
        folders->config_refused.push_back(paths->config_refused[i]);
    }
    folders->own_folders.clear();
    add_own_folder(folders, paths->config.c_str());
    for (size_t i = 0; i < paths->own_folders.size(); i++)
    {
        add_own_folder(folders, paths->own_folders[i].c_str());
    }
    // The fixed folders are named first, so a game folder can't take their
    // names; they're listed after the game folders.
    std::string saves_name = "SAVES";
    std::string states_name = "STATES";
    std::string screenshots_name = "SCREENSHOTS";
    std::string recordings_name = "RECORDINGS";
    std::string config_name = "CONFIG";
    add_root(folders, paths->saves.c_str(), &saves_name, NetShareKind::saves);
    add_root(folders, paths->states.c_str(), &states_name, NetShareKind::states);
    add_root(folders, paths->screenshots.c_str(), &screenshots_name, NetShareKind::screenshots);
    add_root(folders, paths->recordings.c_str(), &recordings_name, NetShareKind::recordings);
    add_root(folders, paths->config.c_str(), &config_name, NetShareKind::config);
    size_t fixed = folders->roots.size();
    for (size_t i = 0; i < paths->games.size(); i++)
    {
        std::string base = net_content_folder_name(&paths->games[i]);
        add_root(folders, paths->games[i].c_str(), &base, NetShareKind::games);
    }
    std::rotate(folders->roots.begin(), folders->roots.begin() + static_cast<std::ptrdiff_t>(fixed),
                folders->roots.end());
}

// --- Paths ------------------------------------------------------------------

static std::string join(const std::string* folder, const std::string* name)
{
    if (!folder->empty() && folder->back() == '/')
    {
        return *folder + *name;
    }
    return *folder + "/" + *name;
}

static char lower_ascii(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

static bool same_ignoring_case(const std::string* a, const std::string* b)
{
    if (a->size() != b->size())
    {
        return false;
    }
    for (size_t i = 0; i < a->size(); i++)
    {
        char x = lower_ascii((*a)[i]);
        char y = lower_ascii((*b)[i]);
        if (x != y)
        {
            return false;
        }
    }
    return true;
}

// The root a virtual path's first part names, or nullptr (the last one if two
// are called the same).
static const NetShareRoot* find_root(const NetShareFolders* folders, const std::string* name)
{
    const NetShareRoot* root = nullptr;
    for (size_t i = 0; i < folders->roots.size(); i++)
    {
        if (folders->roots[i].name == *name)
        {
            root = &folders->roots[i];
        }
    }
    return root;
}

// A name CONFIG never shows (any depth), ignoring case (Windows' disks do).
static bool config_refused(const NetShareFolders* folders, const NetShareRoot* root, const std::string* name)
{
    if (root->kind != NetShareKind::config)
    {
        return false;
    }
    for (size_t i = 0; i < folders->config_refused.size(); i++)
    {
        if (same_ignoring_case(name, &folders->config_refused[i]))
        {
            return true;
        }
    }
    return false;
}

// A FILE name that is never served from any root: what config_refused hides in
// CONFIG, and what host_fs's atomic write leaves beside it ("<name>.tmp"),
// ignoring case. CONFIG is the settings folder, so a games folder that holds it
// (a home, a synced folder) would serve the identity key through its own path.
// Folders are not looked at: a games folder called "cache" is the user's.
static bool refused_file_name(const NetShareFolders* folders, const std::string* name)
{
    for (size_t i = 0; i < folders->config_refused.size(); i++)
    {
        std::string temporary = folders->config_refused[i] + ".tmp";
        if (same_ignoring_case(name, &folders->config_refused[i]) || same_ignoring_case(name, &temporary))
        {
            return true;
        }
    }
    return false;
}

// Judged by the real path (a symlink or a short name leading to a refused
// file has the refused name there): `canonical` is a file with such a name.
static bool real_file_refused(const NetShareFolders* folders, const char* canonical)
{
    if (host_fs_is_directory(canonical))
    {
        return false;
    }
    std::string path = canonical;
    size_t slash = path.rfind('/');
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    return refused_file_name(folders, &name);
}

// A virtual path split and checked: every part safe, the first naming a
// root, none a name CONFIG refuses. Nothing on disk is touched.
static NetShareStatus split_checked(const NetShareFolders* folders, const char* path, std::vector<std::string>* parts,
                                    const NetShareRoot** root)
{
    if (!net_content_split_checked(path, parts))
    {
        return NetShareStatus::refused;
    }
    *root = find_root(folders, &(*parts)[0]);
    if (*root == nullptr)
    {
        return NetShareStatus::not_found;
    }
    for (size_t i = 1; i < parts->size(); i++)
    {
        if (config_refused(folders, *root, &(*parts)[i]))
        {
            host_log(LogLevel::warning, "Network: share: \"%s\" isn't shared in CONFIG", path);
            return NetShareStatus::not_found;   // as if it weren't there
        }
    }
    return NetShareStatus::ok;
}

// An existing path inside the shared folders: its canonical host path, and
// (each may be null) the path as named, links not followed, and the root it
// is in.
static NetShareStatus resolve_existing(const NetShareFolders* folders, const char* path, std::string* real_path,
                                       std::string* disk_path, const NetShareRoot** in_root)
{
    std::vector<std::string> parts;
    const NetShareRoot* root = nullptr;
    NetShareStatus status = split_checked(folders, path, &parts, &root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string disk = root->path;
    for (size_t i = 1; i < parts.size(); i++)
    {
        if (parts[i][0] == '.')
        {
            return NetShareStatus::not_found;   // hidden: never listed, never reached
        }
        disk = join(&disk, &parts[i]);
    }
    if (!host_fs_exists(disk.c_str()))
    {
        return NetShareStatus::not_found;
    }
    // The parts were checked, so this is about symlinks.
    if (!host_fs_is_inside(root->path.c_str(), disk.c_str()))
    {
        host_log(LogLevel::warning, "Network: share: refused path \"%s\" (leads out of the shared folders)", path);
        return NetShareStatus::refused;
    }
    char canonical[NET_WIRE_TEXT_MAX] = {};
    if (!host_fs_canonical(disk.c_str(), canonical, sizeof(canonical)))
    {
        return NetShareStatus::not_found;
    }
    if (real_file_refused(folders, canonical))
    {
        host_log(LogLevel::warning, "Network: share: \"%s\" isn't shared (a file of this device)", path);
        return NetShareStatus::not_found;   // as if it weren't there
    }
    *real_path = canonical;
    if (disk_path != nullptr)
    {
        *disk_path = disk;
    }
    if (in_root != nullptr)
    {
        *in_root = root;
    }
    return NetShareStatus::ok;
}

// --- Listing ----------------------------------------------------------------

// Folders first, then by name ignoring ASCII case (then exactly, so the
// order is the same every time).
static bool entry_before(const NetShareEntry& a, const NetShareEntry& b)
{
    bool a_folder = a.kind == NetShareKind::folder;
    bool b_folder = b.kind == NetShareKind::folder;
    if (a_folder != b_folder)
    {
        return a_folder;
    }
    size_t length = a.name.size() < b.name.size() ? a.name.size() : b.name.size();
    for (size_t i = 0; i < length; i++)
    {
        char x = lower_ascii(a.name[i]);
        char y = lower_ascii(b.name[i]);
        if (x != y)
        {
            return static_cast<uint8_t>(x) < static_cast<uint8_t>(y);
        }
    }
    if (a.name.size() != b.name.size())
    {
        return a.name.size() < b.name.size();
    }
    return a.name < b.name;
}

NetShareStatus net_share_list(const NetShareFolders* folders, const char* path, std::vector<NetShareEntry>* entries)
{
    entries->clear();
    if (path[0] == '\0')
    {
        for (size_t i = 0; i < folders->roots.size(); i++)
        {
            NetShareEntry entry;
            entry.kind = folders->roots[i].kind;
            entry.name = folders->roots[i].name;
            entries->push_back(entry);
        }
        return NetShareStatus::ok;   // game folders in the settings' order, then the fixed ones
    }
    std::string real_path;
    const NetShareRoot* root = nullptr;   // what a symlink inside may lead to is checked against it
    NetShareStatus status = resolve_existing(folders, path, &real_path, nullptr, &root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (!host_fs_is_directory(real_path.c_str()))
    {
        return NetShareStatus::refused;   // not a folder
    }
    std::vector<HostFsEntry> listed;
    if (!host_fs_list_directory(real_path.c_str(), &listed))
    {
        return NetShareStatus::failed;
    }
    for (size_t i = 0; i < listed.size(); i++)
    {
        const HostFsEntry* item = &listed[i];
        if (item->name.empty() || item->name[0] == '.' || config_refused(folders, root, &item->name))
        {
            continue;   // hidden (part files included), or never shared in CONFIG
        }
        if (!item->is_directory && refused_file_name(folders, &item->name))
        {
            continue;   // a file of this device, wherever the folder is
        }
        if (item->is_symlink)
        {
            std::string item_path = join(&real_path, &item->name);
            if (!host_fs_is_inside(root->path.c_str(), item_path.c_str()))
            {
                continue;   // leads out: left out rather than shown and refused later
            }
            char target[NET_WIRE_TEXT_MAX] = {};
            if (host_fs_canonical(item_path.c_str(), target, sizeof(target)) && real_file_refused(folders, target))
            {
                continue;   // a link to one of them
            }
        }
        NetShareEntry entry;
        entry.kind = item->is_directory ? NetShareKind::folder : NetShareKind::file;
        entry.size = item->is_directory ? 0 : item->size;
        entry.mtime = item->is_directory ? 0 : item->mtime;
        entry.name = item->name;
        entries->push_back(entry);
    }
    std::sort(entries->begin(), entries->end(), entry_before);
    return NetShareStatus::ok;
}

void net_share_forget_listing(NetShareFolders* folders)
{
    folders->listed_path.clear();
    folders->listed.clear();
}

size_t net_share_answer_list(NetShareFolders* folders, const uint8_t* request, size_t size, uint8_t* out,
                             size_t capacity)
{
    uint32_t id = 0;
    uint32_t start = 0;
    std::string path;
    if (!net_share_read_list_request(request, size, &id, &start, &path))
    {
        return 0;
    }
    NetShareStatus status = NetShareStatus::ok;
    if (start == 0 || folders->listed.empty() || path != folders->listed_path)
    {
        status = net_share_list(folders, path.c_str(), &folders->listed);
        folders->listed_path = status == NetShareStatus::ok ? path : std::string();
        if (status != NetShareStatus::ok)
        {
            folders->listed.clear();
        }
    }
    if (status == NetShareStatus::ok && start > folders->listed.size())
    {
        start = static_cast<uint32_t>(folders->listed.size());
    }
    return net_share_write_list_result(out, capacity, id, status, &folders->listed, start);
}

// --- Get --------------------------------------------------------------------

NetShareStatus net_share_resolve_get(const NetShareFolders* folders, const char* path, std::string* real_path,
                                     uint64_t* file_size, uint64_t* mtime)
{
    std::string found;
    NetShareStatus status = resolve_existing(folders, path, &found, nullptr, nullptr);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (host_fs_is_directory(found.c_str()))
    {
        return NetShareStatus::refused;   // files only (a folder is its files, one by one)
    }
    if (!host_fs_file_info(found.c_str(), file_size, mtime))
    {
        return NetShareStatus::failed;
    }
    *real_path = found;
    return NetShareStatus::ok;
}

// --- Put --------------------------------------------------------------------

std::string net_share_part_path(const char* target)
{
    std::string path = target;
    size_t slash = path.rfind('/');
    size_t name_at = slash == std::string::npos ? 0 : slash + 1;
    return path.substr(0, name_at) + "." + path.substr(name_at) + PART_SUFFIX;
}

// Is there room in `folder` for `needed` more bytes, with the margin kept free?
static NetShareStatus space_status(const char* folder, uint64_t needed)
{
    uint64_t free_bytes = 0;
    if (!host_fs_free_space(folder, &free_bytes))
    {
        return NetShareStatus::failed;
    }
    if (free_bytes < needed || free_bytes - needed < FREE_SPACE_MARGIN)
    {
        return NetShareStatus::no_space;
    }
    return NetShareStatus::ok;
}

// The virtual path of a put, split and checked: a file inside a root, no
// hidden name.
static NetShareStatus put_parts(const NetShareFolders* folders, const char* path, std::vector<std::string>* parts,
                                const NetShareRoot** root)
{
    NetShareStatus status = split_checked(folders, path, parts, root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (parts->size() < 2)
    {
        return NetShareStatus::refused;   // a shared folder itself isn't a file
    }
    for (size_t i = 1; i < parts->size(); i++)
    {
        if ((*parts)[i][0] == '.')
        {
            host_log(LogLevel::warning, "Network: share: refused path \"%s\" (hidden name)", path);
            return NetShareStatus::refused;
        }
    }
    return NetShareStatus::ok;
}

// The folder a put writes into, as a host path: the deepest folder that
// exists must be inside the root (a symlink in the way would lead the new
// folders out); the missing ones are joined under it, not made yet.
static NetShareStatus put_folder(const NetShareRoot* root, const std::vector<std::string>* parts, const char* path,
                                 std::string* made)
{
    std::string folder = root->path;
    size_t existing = 1;
    while (existing < parts->size() - 1)
    {
        std::string next = join(&folder, &(*parts)[existing]);
        if (!host_fs_exists(next.c_str()))
        {
            break;
        }
        if (!host_fs_is_directory(next.c_str()))
        {
            return NetShareStatus::refused;   // a file where a folder should be
        }
        folder = next;
        existing++;
    }
    if (!host_fs_is_inside(root->path.c_str(), folder.c_str()))
    {
        host_log(LogLevel::warning, "Network: share: refused path \"%s\" (leads out of the shared folders)", path);
        return NetShareStatus::refused;
    }
    for (size_t i = existing; i < parts->size() - 1; i++)
    {
        folder = join(&folder, &(*parts)[i]);
    }
    *made = folder;
    return NetShareStatus::ok;
}

// The file a put writes, in `folder`: a name this device keeps is refused, and
// so is a target that is there already (unless it is the same file, or the put
// replaces).
static NetShareStatus put_target(const NetShareFolders* folders, const std::vector<std::string>* parts,
                                 const char* path, const std::string* folder, uint64_t file_size, uint64_t mtime,
                                 uint8_t flags, std::string* made)
{
    std::string file = join(folder, &parts->back());
    char file_real[NET_WIRE_TEXT_MAX] = {};
    bool refused = refused_file_name(folders, &parts->back());
    if (!refused && host_fs_canonical(file.c_str(), file_real, sizeof(file_real)))
    {
        refused = real_file_refused(folders, file_real);   // exists: its real name (a short name, say)
    }
    if (refused)
    {
        // Not writable from any root (the identity of a games folder that
        // holds the settings); its part file is derived from this name.
        host_log(LogLevel::warning, "Network: share: \"%s\" isn't shared (a file of this device)", path);
        return NetShareStatus::not_found;
    }

    if (host_fs_exists(file.c_str()) || host_fs_is_symlink(file.c_str()))
    {
        if (host_fs_is_symlink(file.c_str()) || host_fs_is_directory(file.c_str()))
        {
            return NetShareStatus::refused;
        }
        if ((flags & NET_SHARE_PUT_REPLACE) == 0)
        {
            uint64_t there_size = 0;
            uint64_t there_mtime = 0;
            bool same = mtime != 0 && host_fs_file_info(file.c_str(), &there_size, &there_mtime) &&
                        there_size == file_size && there_mtime == mtime;
            return same ? NetShareStatus::same : NetShareStatus::exists;
        }
    }
    *made = file;
    return NetShareStatus::ok;
}

// What an earlier try left. A part that isn't a plain file is refused; a
// part longer than the file can't be from it.
static NetShareStatus put_part(const std::string* file, uint64_t file_size, std::string* part_file, uint64_t* already)
{
    *part_file = net_share_part_path(file->c_str());
    *already = 0;
    if (host_fs_is_symlink(part_file->c_str()) || host_fs_is_directory(part_file->c_str()))
    {
        return NetShareStatus::refused;
    }
    uint64_t part_size = 0;
    uint64_t part_mtime = 0;
    if (host_fs_file_info(part_file->c_str(), &part_size, &part_mtime))
    {
        if (part_size <= file_size)
        {
            *already = part_size;
        }
        else if (!host_fs_remove_file(part_file->c_str()))
        {
            return NetShareStatus::failed;
        }
    }
    return NetShareStatus::ok;
}

NetShareStatus net_share_begin_put(const NetShareFolders* folders, const char* path, uint64_t file_size,
                                   uint64_t mtime, uint8_t flags, std::string* target, std::string* part, uint64_t* offset)
{
    std::vector<std::string> parts;
    const NetShareRoot* root = nullptr;
    NetShareStatus status = put_parts(folders, path, &parts, &root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string folder;
    status = put_folder(root, &parts, path, &folder);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string file;
    status = put_target(folders, &parts, path, &folder, file_size, mtime, flags, &file);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string part_file;
    uint64_t already = 0;
    status = put_part(&file, file_size, &part_file, &already);
    if (status != NetShareStatus::ok)
    {
        return status;
    }

    if (!host_fs_make_directories(folder.c_str()))
    {
        return NetShareStatus::failed;
    }
    // Made inside the root, from a folder already checked: still inside.
    NetShareStatus space = space_status(folder.c_str(), file_size - already);
    if (space != NetShareStatus::ok)
    {
        return space;
    }
    *target = file;
    *part = part_file;
    *offset = already;
    return NetShareStatus::ok;
}

NetShareStatus net_share_check_space(const char* part, uint64_t file_size, uint64_t already)
{
    std::string path = part;
    size_t slash = path.rfind('/');
    std::string folder = slash == std::string::npos ? std::string(".") : path.substr(0, slash == 0 ? 1 : slash);
    uint64_t needed = file_size > already ? file_size - already : 0;
    return space_status(folder.c_str(), needed);
}

bool net_share_finish_put(const char* part, const char* target, uint64_t mtime)
{
    if (!host_fs_rename(part, target))
    {
        return false;
    }
    if (mtime != 0)
    {
        // The date comes from the other side (put_request, get_ready): a huge
        // one overflows the file clock's 64-bit count in host_fs_set_mtime
        // (signed overflow). Clamped to 2100.
        if (mtime > NET_SHARE_MTIME_MAX)
        {
            mtime = NET_SHARE_MTIME_MAX;
        }
        host_fs_set_mtime(target, mtime);   // a date that can't be set isn't worth failing the copy
    }
    return true;
}

void net_share_discard_put(const char* part)
{
    host_fs_remove_file(part);
}

// --- Part files left behind -------------------------------------------------

bool net_share_is_part_name(const char* name)
{
    size_t length = std::strlen(name);
    size_t suffix = std::strlen(PART_SUFFIX);
    return length > suffix + 1 && name[0] == '.' && std::strcmp(name + length - suffix, PART_SUFFIX) == 0;
}

static bool path_listed(const std::vector<std::string>* paths, const std::string* path)
{
    for (size_t i = 0; i < paths->size(); i++)
    {
        if ((*paths)[i] == *path)
        {
            return true;
        }
    }
    return false;
}

// One folder of the sweep, and the ones inside it (links are not followed:
// one leading out, or back up, would be walked as if it were ours).
static void sweep_folder(const std::string* folder, uint32_t depth, uint64_t now,
                         const std::vector<std::string>* busy, std::vector<std::string>* kept, uint32_t* removed)
{
    std::vector<HostFsEntry> listed;
    if (depth > NET_SHARE_PART_SWEEP_DEPTH || !host_fs_list_directory(folder->c_str(), &listed))
    {
        return;
    }
    for (size_t i = 0; i < listed.size(); i++)
    {
        const HostFsEntry* item = &listed[i];
        if (item->is_symlink)
        {
            continue;
        }
        std::string path = join(folder, &item->name);
        if (item->is_directory)
        {
            sweep_folder(&path, depth + 1, now, busy, kept, removed);
            continue;
        }
        if (!net_share_is_part_name(item->name.c_str()) || path_listed(kept, &path))
        {
            continue;   // a file of the user's (or seen through another root)
        }
        bool old = item->mtime != 0 && item->mtime < now && now - item->mtime > NET_SHARE_PART_MAX_AGE;
        if (old && !path_listed(busy, &path) && host_fs_remove_file(path.c_str()))
        {
            host_log(LogLevel::info, "Network: share: removed %s (a copy left unfinished %llu days ago)", path.c_str(),
                     static_cast<unsigned long long>((now - item->mtime) / (24 * 60 * 60)));
            (*removed)++;
            continue;
        }
        kept->push_back(path);
    }
}

uint32_t net_share_sweep_parts(const std::vector<NetShareRoot>* roots, uint64_t now,
                               const std::vector<std::string>* busy, std::vector<std::string>* kept)
{
    uint32_t removed = 0;
    for (size_t i = 0; i < roots->size(); i++)
    {
        sweep_folder(&(*roots)[i].path, 0, now, busy, kept, &removed);
    }
    return removed;
}

uint64_t net_share_parts_cap(const char* folder)
{
    uint64_t free_bytes = 0;
    if (!host_fs_free_space(folder, &free_bytes))
    {
        return NET_SHARE_PARTS_CAP;
    }
    uint64_t share = free_bytes / NET_SHARE_PARTS_FREE_DIVISOR;
    return share < NET_SHARE_PARTS_CAP ? share : NET_SHARE_PARTS_CAP;
}

NetShareStatus net_share_check_parts(std::vector<std::string>* parts, const char* part, uint64_t file_size,
                                     uint64_t cap)
{
    uint64_t others = 0;
    bool any = false;
    bool listed = false;
    for (size_t i = parts->size(); i > 0; i--)
    {
        const std::string* known = &(*parts)[i - 1];
        uint64_t size = 0;
        uint64_t mtime = 0;
        if (!host_fs_file_info(known->c_str(), &size, &mtime))
        {
            parts->erase(parts->begin() + static_cast<std::ptrdiff_t>(i - 1));   // finished or discarded
            continue;
        }
        if (*known == part)
        {
            listed = true;   // this put's own, resumed: what it already has is in `file_size`
            continue;
        }
        any = true;
        others += size;
    }
    if (any && (others > cap || file_size > cap - others))
    {
        host_log(LogLevel::info,
                 "Network: share: %s refused: the unfinished copies (%llu bytes) and this one (%llu) pass the cap "
                 "for them (%llu)",
                 part, static_cast<unsigned long long>(others), static_cast<unsigned long long>(file_size),
                 static_cast<unsigned long long>(cap));
        return NetShareStatus::no_space;
    }
    if (!listed)
    {
        parts->push_back(part);
    }
    return NetShareStatus::ok;
}

// --- NetPartSweeper -----------------------------------------------------------

void net_part_sweeper_folders_changed(NetPartSweeper* sweeper, const std::vector<NetShareRoot>* roots)
{
    sweeper->roots = *roots;
    sweeper->wanted = !sweeper->roots.empty();
}

bool net_part_sweeper_due(const NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now)
{
    if (sweeper->roots.empty())
    {
        return false;
    }
    if (sweeper->wanted || sweeper->sweeps == 0)
    {
        return true;
    }
    return now - sweeper->swept_at >= std::chrono::seconds(NET_SHARE_PART_SWEEP_INTERVAL);
}

std::chrono::steady_clock::time_point net_part_sweeper_next(const NetPartSweeper* sweeper)
{
    return sweeper->swept_at + std::chrono::seconds(NET_SHARE_PART_SWEEP_INTERVAL);
}

bool net_part_sweeper_begin(NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now,
                            std::vector<NetShareRoot>* roots)
{
    if (!net_part_sweeper_due(sweeper, now))
    {
        return false;
    }
    *roots = sweeper->roots;
    sweeper->wanted = false;
    return true;
}

void net_part_sweeper_finish(NetPartSweeper* sweeper, const std::vector<NetShareRoot>* roots,
                             std::chrono::steady_clock::time_point now, const std::vector<std::string>* busy)
{
    std::vector<std::string> none;
    std::vector<std::string> kept;
    net_share_sweep_parts(roots, static_cast<uint64_t>(std::time(nullptr)), busy != nullptr ? busy : &none, &kept);
    sweeper->parts = kept;
    sweeper->swept_at = now;
    sweeper->sweeps++;
}

bool net_part_sweeper_update(NetPartSweeper* sweeper, std::chrono::steady_clock::time_point now,
                             const std::vector<std::string>* busy)
{
    std::vector<NetShareRoot> roots;
    if (!net_part_sweeper_begin(sweeper, now, &roots))
    {
        return false;
    }
    net_part_sweeper_finish(sweeper, &roots, now, busy);
    return true;
}

NetShareStatus net_part_sweeper_check(NetPartSweeper* sweeper, const char* part, uint64_t file_size)
{
    std::string path = part;
    size_t slash = path.rfind('/');
    std::string folder = slash == std::string::npos ? std::string(".") : path.substr(0, slash == 0 ? 1 : slash);
    return net_share_check_parts(&sweeper->parts, part, file_size, net_share_parts_cap(folder.c_str()));
}

// --- The file manager: rename, delete, make a folder -------------------------

// Is `path` (canonical) one of `paths`, or a folder holding one?
static bool path_holds(const std::vector<std::string>* paths, const std::string* path)
{
    for (size_t i = 0; i < paths->size(); i++)
    {
        const std::string* file = &(*paths)[i];
        bool inside = file->size() > path->size() && file->compare(0, path->size(), *path) == 0 &&
                      (*file)[path->size()] == '/';
        if (*file == *path || inside)
        {
            return true;
        }
    }
    return false;
}

// An existing file or folder the file manager may change: inside a root and
// not the root itself, not a link (a link is renamed or deleted as the user's
// link, not as what it points at: neither is offered), not in use, not a
// folder this device's own files are in.
static NetShareStatus resolve_change(const NetShareFolders* folders, const char* path,
                                     const std::vector<std::string>* busy, std::string* disk_path)
{
    std::vector<std::string> parts;
    const NetShareRoot* root = nullptr;
    NetShareStatus status = split_checked(folders, path, &parts, &root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (parts.size() < 2)
    {
        return NetShareStatus::refused;   // a shared folder is SETTINGS' to change
    }
    std::string real;
    std::string disk;
    status = resolve_existing(folders, path, &real, &disk, nullptr);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (host_fs_is_symlink(disk.c_str()))
    {
        return NetShareStatus::refused;
    }
    if (path_holds(&folders->own_folders, &real))
    {
        // Moved, the next start wouldn't find the identity: it would make a
        // new one, and every pairing would be lost.
        host_log(LogLevel::warning, "Network: share: \"%s\" holds this device's own files, it stays where it is", path);
        return NetShareStatus::refused;
    }
    if (path_holds(busy, &real) || path_holds(busy, &disk))
    {
        return NetShareStatus::busy;
    }
    *disk_path = disk;
    return NetShareStatus::ok;
}

// A name that doesn't exist yet (rename's target, a new folder): a put's rules
// for the name (safe, not hidden, nothing this device keeps), its folder there
// already and inside the root, nothing by that name there.
static NetShareStatus resolve_new(const NetShareFolders* folders, const char* path,
                                  const std::vector<std::string>* busy, std::string* disk_path)
{
    std::vector<std::string> parts;
    const NetShareRoot* root = nullptr;
    NetShareStatus status = put_parts(folders, path, &parts, &root);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (refused_file_name(folders, &parts.back()))
    {
        host_log(LogLevel::warning, "Network: share: \"%s\" isn't shared (a file of this device)", path);
        return NetShareStatus::refused;
    }
    std::string folder = root->path;
    for (size_t i = 1; i + 1 < parts.size(); i++)
    {
        folder = join(&folder, &parts[i]);
    }
    if (!host_fs_is_directory(folder.c_str()))
    {
        return NetShareStatus::not_found;
    }
    if (!host_fs_is_inside(root->path.c_str(), folder.c_str()))
    {
        host_log(LogLevel::warning, "Network: share: refused path \"%s\" (leads out of the shared folders)", path);
        return NetShareStatus::refused;
    }
    std::string target = join(&folder, &parts.back());
    if (host_fs_exists(target.c_str()) || host_fs_is_symlink(target.c_str()))
    {
        return NetShareStatus::exists;
    }
    if (path_holds(busy, &target))
    {
        return NetShareStatus::busy;   // a put is writing it (its part file is beside it)
    }
    *disk_path = target;
    return NetShareStatus::ok;
}

NetShareStatus net_share_rename(const NetShareFolders* folders, const char* from, const char* to,
                                const std::vector<std::string>* busy)
{
    std::string from_disk;
    NetShareStatus status = resolve_change(folders, from, busy, &from_disk);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string to_disk;
    status = resolve_new(folders, to, busy, &to_disk);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    std::string inside = from_disk + "/";
    if (to_disk.compare(0, inside.size(), inside) == 0)
    {
        return NetShareStatus::refused;   // a folder into itself
    }
    // Another disk: the system refuses (failed); the file manager copies then.
    if (!host_fs_rename(from_disk.c_str(), to_disk.c_str()))
    {
        return NetShareStatus::failed;
    }
    host_log(LogLevel::info, "Network: share: renamed %s to %s", from, to);
    return NetShareStatus::ok;
}

NetShareStatus net_share_delete(const NetShareFolders* folders, const char* path,
                                const std::vector<std::string>* busy)
{
    std::string disk;
    NetShareStatus status = resolve_change(folders, path, busy, &disk);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (host_fs_is_directory(disk.c_str()))
    {
        // Only an empty one: hidden files count (a part file is a copy to
        // resume), so the listing is the disk's, not the device's.
        std::vector<HostFsEntry> entries;
        if (!host_fs_list_entries(disk.c_str(), &entries))
        {
            return NetShareStatus::failed;
        }
        if (!entries.empty())
        {
            return NetShareStatus::refused;
        }
    }
    // host_fs_remove_file removes an empty folder too (std::filesystem::remove).
    if (!host_fs_remove_file(disk.c_str()))
    {
        return NetShareStatus::failed;
    }
    host_log(LogLevel::info, "Network: share: deleted %s", path);
    return NetShareStatus::ok;
}

NetShareStatus net_share_make_folder(const NetShareFolders* folders, const char* path)
{
    std::vector<std::string> none;
    std::string disk;
    NetShareStatus status = resolve_new(folders, path, &none, &disk);
    if (status != NetShareStatus::ok)
    {
        return status;
    }
    if (!host_fs_make_directories(disk.c_str()))
    {
        return NetShareStatus::failed;
    }
    host_log(LogLevel::info, "Network: share: made folder %s", path);
    return NetShareStatus::ok;
}

size_t net_share_answer_op(NetShareFolders* folders, const uint8_t* request, size_t size,
                           const std::vector<std::string>* busy, uint8_t* out, size_t capacity)
{
    if (size == 0)
    {
        return 0;
    }
    uint32_t id = 0;
    std::string path;
    std::string to;
    NetShareStatus status = NetShareStatus::ok;
    switch (static_cast<NetShareMessage>(request[0]))
    {
    case NetShareMessage::rename_request:
        if (!net_share_read_rename_request(request, size, &id, &path, &to))
        {
            return 0;
        }
        status = net_share_rename(folders, path.c_str(), to.c_str(), busy);
        break;
    case NetShareMessage::delete_request:
        if (!net_share_read_delete_request(request, size, &id, &path))
        {
            return 0;
        }
        status = net_share_delete(folders, path.c_str(), busy);
        break;
    case NetShareMessage::folder_request:
        if (!net_share_read_folder_request(request, size, &id, &path))
        {
            return 0;
        }
        status = net_share_make_folder(folders, path.c_str());
        break;
    default:
        return 0;
    }
    if (status == NetShareStatus::ok)
    {
        net_share_forget_listing(folders);
    }
    return net_share_write_op_result(out, capacity, id, status);
}
