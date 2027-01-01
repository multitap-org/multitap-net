// Checks net_share_folders.h (the host's shared folders for SHARE devices):
// the roots and their names, listings (hidden and part files left out, links
// leading out left out), gets and puts that never leave the shared folders
// ("..", backslashes, ':', hidden names, symlinks pointing out, a file where
// a folder should be), puts that refuse to overwrite unless asked, resume
// from a part file, and finishing / discarding a put. It also checks the
// share client (listed size, list cap), the host's handler gate and the
// link's presence lookup. One function per topic (test_*), run in this order
// by main on the same Fixture.
//
// Usage: multitap_net_share_folders_test <scratch folder>
// Exit code 0 = all checks passed. Each failure is printed.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <thread>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>   // symlink, truncate
#endif

#include "host_fs.h"
#include "monocypher.h"
#include "net_content.h"
#include "net_link.h"
#include "net_share_folders.h"
#include "net_share_folders_lookup.h"
#include "net_share_client.h"
#include "net_share_host.h"
#include "net_share_link.h"
#include "test_check.h"

static void write_text(const std::string* path, const char* text)
{
    host_fs_write_file(path->c_str(), text, std::strlen(text));
}

static bool has_entry(const std::vector<NetShareEntry>* entries, const char* name)
{
    for (size_t i = 0; i < entries->size(); i++)
    {
        if ((*entries)[i].name == name)
        {
            return true;
        }
    }
    return false;
}

// --- the host's worker ------------------------------------------------------

// A gate the worker waits at before each job's disk work (the test hook), so a
// "slow disk" lasts exactly as long as the test wants, with no sleeps.
struct JobGate
{
    std::mutex              lock;
    std::condition_variable wake;
    bool                    open = true;
    uint32_t                entered = 0;   // jobs that reached the gate
};

static void gate_hook(void* user)
{
    JobGate* gate = static_cast<JobGate*>(user);
    std::unique_lock<std::mutex> guard(gate->lock);
    gate->entered++;
    gate->wake.notify_all();
    // 20 s is only a failsafe against a test that forgot to open it.
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!gate->open && std::chrono::steady_clock::now() < deadline)
    {
        gate->wake.wait_for(guard, std::chrono::milliseconds(100));
    }
}

static void gate_set(JobGate* gate, bool open)
{
    {
        std::lock_guard<std::mutex> guard(gate->lock);
        gate->open = open;
    }
    gate->wake.notify_all();
}

static uint32_t gate_entered(JobGate* gate)
{
    std::lock_guard<std::mutex> guard(gate->lock);
    return gate->entered;
}

// Waits (up to 10 s) for `count` jobs to have reached the gate.
static bool gate_wait_entered(JobGate* gate, uint32_t count)
{
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::unique_lock<std::mutex> guard(gate->lock);
    while (gate->entered < count && std::chrono::steady_clock::now() < deadline)
    {
        gate->wake.wait_for(guard, std::chrono::milliseconds(50));
    }
    return gate->entered >= count;
}

// A NetAccess that was never created, with an authorized device in `peer`'s
// slot: enough for what the host asks of it (state, key, capabilities); what
// it sends goes nowhere (net_access_send fails), which the host's counters
// still count as an answer handed over.
static void fake_peer(NetAccess* access, uint32_t peer, uint8_t key_byte)
{
    if (access->paired.trust.devices.empty())
    {
        NetTrustedDevice device;
        device.grants = NET_CAPS_ALL;
        access->paired.trust.devices.push_back(device);
    }
    access->info.offers = NET_CAPS_ALL;
    NetAccessPeer* slot = &access->peers[peer];
    slot->state = NetAccessPeerState::authorized;
    slot->device = 0;
    slot->info.uses = NET_CAPS_ALL;
    std::memset(slot->key, key_byte, NET_KEY_SIZE);
}

static void event_for(NetAccessEvent* event, uint32_t peer, uint8_t key_byte, const uint8_t* data, size_t size)
{
    *event = NetAccessEvent();
    event->type = NetAccessEventType::message;
    event->peer = peer;
    std::memset(event->key, key_byte, NET_KEY_SIZE);
    event->data = data;
    event->size = size;
    event->channel = NetChannel::control;
    event->caps = NET_CAPS_ALL;
}

static bool request_list(NetShareHost* host, NetAccess* access, uint32_t peer, uint8_t key_byte, uint32_t id)
{
    uint8_t request[128];
    size_t size = net_share_write_list_request(request, sizeof(request), id, 0, "");
    NetAccessEvent event;
    event_for(&event, peer, key_byte, request, size);
    return net_share_host_handle(host, access, &event);
}

static bool request_get(NetShareHost* host, NetAccess* access, uint32_t peer, uint8_t key_byte, uint32_t id,
                        const char* path)
{
    uint8_t request[256];
    size_t size = net_share_write_get_request(request, sizeof(request), id, 0, path);
    NetAccessEvent event;
    event_for(&event, peer, key_byte, request, size);
    return net_share_host_handle(host, access, &event);
}

static size_t jobs_waiting(NetShareHost* host, uint32_t peer)
{
    std::lock_guard<std::mutex> guard(host->jobs_lock);
    size_t count = 0;
    for (size_t i = 0; i < host->jobs.size(); i++)
    {
        if (peer == NET_NO_PEER || host->jobs[i].peer == peer)
        {
            count++;
        }
    }
    return count;
}

// Pumps until nothing waits for the worker any more (10 s at most).
static bool pump_until_idle(NetShareHost* host, NetAccess* access)
{
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;)
    {
        net_share_host_pump(host, access, false);
        if (jobs_waiting(host, NET_NO_PEER) == 0)
        {
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

static void stop_host(NetShareHost* host, std::atomic<bool>* finished)
{
    net_share_host_stop(host);
    finished->store(true);
}

static bool copy_taken_by(const NetShareHost* host, uint32_t peer)
{
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        if (host->copies[i].peer == peer)
        {
            return true;
        }
    }
    return false;
}

// The progress of the copy running for `peer` (progress->id 0 when none).
static void copy_progress(NetShareHost* host, uint32_t peer, NetShareProgress* progress)
{
    *progress = {};
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        if (host->copies[i].peer == peer && peer != NET_NO_PEER)
        {
            net_share_engine_progress(&host->copies[i].engine, progress);
            return;
        }
    }
}

// What the checks share: a scratch folder with the folders and files they
// work on, and the roots made from them (net_share_set_folders).
struct Fixture
{
    std::string         base;
    std::string         roms;
    std::string         states;
    std::string         outside;
    std::string         game;
    std::string         old_part;
    std::string         secret;
    NetShareFolders     folders;
    NetShareFolderPaths paths;
    NetShareFolders     config_folders;   // made by test_config, read by test_windows_names
};

// Makes the scratch folder under `scratch` and what the checks work on.
static bool make_fixture(Fixture* fixture, const char* scratch)
{
    // A folder of its own per run (the links and files of an earlier run stay
    // behind), canonical so paths compare with the roots'.
    std::string run = std::string(scratch) + "/run-" + std::to_string(std::time(nullptr)) + "-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    char canonical_base[4096] = {};
    if (!host_fs_make_directories(run.c_str()) || !host_fs_canonical(run.c_str(), canonical_base, sizeof(canonical_base)))
    {
        std::printf("FAIL scratch folder\n");
        return false;
    }
    std::string base = canonical_base;
    std::string roms = base + "/roms";
    std::string roms2 = base + "/other/roms";
    std::string saves = base + "/saves";
    std::string states = base + "/states";
    std::string screenshots = base + "/screenshots";
    std::string outside = base + "/outside";
    host_fs_make_directories((roms + "/gba").c_str());
    host_fs_make_directories(roms2.c_str());
    host_fs_make_directories((saves + "/mGBA").c_str());
    host_fs_make_directories(states.c_str());
    host_fs_make_directories(screenshots.c_str());
    host_fs_make_directories(outside.c_str());
    std::string game = roms + "/gba/Metroid Fusion.gba";
    write_text(&game, "FUSION");
    std::string hidden = roms + "/gba/.hidden";
    write_text(&hidden, "x");
    std::string old_part = roms + "/gba/.Zero Mission.gba.piccolo-part";
    write_text(&old_part, "ZER");
    std::string secret = outside + "/secret.txt";
    write_text(&secret, "SECRET");
    std::string save = saves + "/mGBA/Metroid Fusion.srm";
    write_text(&save, "SRAM");
    host_fs_set_mtime(game.c_str(), 1700000000);
#if !defined(_WIN32)
    std::string link_out = roms + "/out";
    std::string link_file = roms + "/gba/secret.txt";
    std::string link_in = roms + "/same";
    check(symlink(outside.c_str(), link_out.c_str()) == 0, "symlink out made");
    check(symlink(secret.c_str(), link_file.c_str()) == 0, "file symlink out made");
    check(symlink((roms + "/gba").c_str(), link_in.c_str()) == 0, "symlink in made");
#endif

    fixture->paths.games.push_back(roms);
    fixture->paths.games.push_back(roms2);
    fixture->paths.games.push_back(base + "/missing");
    std::string named_saves = base + "/SAVES";
    host_fs_make_directories(named_saves.c_str());
    fixture->paths.games.push_back(named_saves);
    fixture->paths.saves = saves;
    fixture->paths.states = states;
    fixture->paths.screenshots = screenshots;
    net_share_set_folders(&fixture->folders, &fixture->paths);
    fixture->base = base;
    fixture->roms = roms;
    fixture->states = states;
    fixture->outside = outside;
    fixture->game = game;
    fixture->old_part = old_part;
    fixture->secret = secret;
    return true;
}

static void test_roots(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    check(folders->roots.size() == 6, "missing folders left out");
    check(folders->roots.size() == 6 && folders->roots[0].name == "roms" && folders->roots[1].name == "roms 2" &&
              folders->roots[2].name == "SAVES 2" && folders->roots[3].name == "SAVES" &&
              folders->roots[3].kind == NetShareKind::saves && folders->roots[4].name == "STATES" &&
              folders->roots[4].kind == NetShareKind::states && folders->roots[5].name == "SCREENSHOTS" &&
              folders->roots[5].kind == NetShareKind::screenshots,
          "roots: game folders first, SAVES / STATES / SCREENSHOTS keep their names");
}

// The same folders, looked at on their own thread.
static void test_lookup(Fixture* fixture)
{
    NetShareFoldersLookup lookup;
    NetShareFolders folders;
    check(!net_share_folders_lookup_take(&lookup, &folders), "lookup: nothing asked, nothing there");
    net_share_folders_lookup_start(&lookup, &fixture->paths);   // let go by the next one
    net_share_folders_lookup_start(&lookup, &fixture->paths);
    bool taken = false;
    for (int i = 0; i < 1000 && !taken; i++)
    {
        taken = net_share_folders_lookup_take(&lookup, &folders);
        if (!taken)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    bool same = taken && folders.roots.size() == fixture->folders.roots.size();
    for (size_t i = 0; same && i < folders.roots.size(); i++)
    {
        same = folders.roots[i].name == fixture->folders.roots[i].name && folders.roots[i].path == fixture->folders.roots[i].path;
    }
    check(same, "lookup: the same folders as looking at them here");
    check(!net_share_folders_lookup_take(&lookup, &folders), "lookup: taken once");
    net_share_folders_lookup_start(&lookup, &fixture->paths);
    net_share_folders_lookup_abandon(&lookup);
    check(!net_share_folders_lookup_take(&lookup, &folders), "lookup: let go, never there");
}

// Listing.
static void test_listing(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::vector<NetShareEntry> entries;
    check(net_share_list(folders, "", &entries) == NetShareStatus::ok && entries.size() == 6 &&
              entries[0].kind == NetShareKind::games && entries[3].kind == NetShareKind::saves &&
              entries[5].kind == NetShareKind::screenshots,
          "root listing with kinds");
    check(net_share_list(folders, "roms/gba", &entries) == NetShareStatus::ok, "folder listed");
    check(has_entry(&entries, "Metroid Fusion.gba") && !has_entry(&entries, ".hidden") &&
              !has_entry(&entries, ".Zero Mission.gba.piccolo-part"),
          "hidden and part files left out");
    for (size_t i = 0; i < entries.size(); i++)
    {
        if (entries[i].name == "Metroid Fusion.gba")
        {
            check(entries[i].size == 6 && entries[i].mtime == 1700000000, "size and date listed");
        }
    }
#if !defined(_WIN32)
    check(!has_entry(&entries, "secret.txt"), "file link leading out left out");
    check(net_share_list(folders, "roms", &entries) == NetShareStatus::ok && !has_entry(&entries, "out") &&
              has_entry(&entries, "same"),
          "folder link out left out, link inside kept");
    check(net_share_list(folders, "roms/out", &entries) == NetShareStatus::refused, "listing through a link out refused");
#endif
    check(net_share_list(folders, "roms/..", &entries) == NetShareStatus::refused, "\"..\" refused");
    check(net_share_list(folders, "roms/gba/Metroid Fusion.gba", &entries) == NetShareStatus::refused,
          "a file isn't listed");
    check(net_share_list(folders, "nope", &entries) == NetShareStatus::not_found, "unknown root");
}

// Paged answers.
static void test_paged(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::vector<NetShareEntry> entries;
    uint8_t request[256];
    static uint8_t out[NET_LINK_MAX_PAYLOAD];
    size_t size = net_share_write_list_request(request, sizeof(request), 5, 0, "roms/gba");
    size_t answer = net_share_answer_list(folders, request, size, out, sizeof(out));
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    uint32_t start = 0;
    uint32_t total = 0;
    check(answer > 0 && net_share_read_list_result(out, answer, &id, &status, &start, &total, &entries) && id == 5 &&
              status == NetShareStatus::ok && total == entries.size() && has_entry(&entries, "Metroid Fusion.gba"),
          "list answered");
}

// Get.
static void test_get(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::string real;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    check(net_share_resolve_get(folders, "roms/gba/Metroid Fusion.gba", &real, &file_size, &mtime) ==
                  NetShareStatus::ok &&
              file_size == 6 && mtime == 1700000000,
          "get resolved");
    check(net_share_resolve_get(folders, "roms/gba", &real, &file_size, &mtime) == NetShareStatus::refused,
          "get of a folder refused");
    check(net_share_resolve_get(folders, "roms/gba/.hidden", &real, &file_size, &mtime) == NetShareStatus::not_found,
          "hidden file can't be got");
    check(net_share_resolve_get(folders, "roms/gba/../../outside/secret.txt", &real, &file_size, &mtime) ==
              NetShareStatus::refused,
          "get with \"..\" refused");
    check(net_share_resolve_get(folders, "roms/gba\\..\\x", &real, &file_size, &mtime) == NetShareStatus::refused,
          "backslash refused");
    check(net_share_resolve_get(folders, "roms/C:x", &real, &file_size, &mtime) == NetShareStatus::refused,
          "':' refused");
#if !defined(_WIN32)
    check(net_share_resolve_get(folders, "roms/gba/secret.txt", &real, &file_size, &mtime) == NetShareStatus::refused,
          "get through a file link out refused");
    check(net_share_resolve_get(folders, "roms/out/secret.txt", &real, &file_size, &mtime) == NetShareStatus::refused,
          "get through a folder link out refused");
#endif
}

// Put.
static void test_put(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::string roms = fixture->roms;
    std::string states = fixture->states;
    std::string outside = fixture->outside;
    std::string game = fixture->game;
    std::string old_part = fixture->old_part;
    std::string target;
    std::string part;
    uint64_t offset = 99;
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba", 10, 0, 0, &target, &part, &offset) ==
              NetShareStatus::exists,
          "existing file not replaced unless asked");
    uint64_t there_size = 0;
    uint64_t there_mtime = 0;
    host_fs_file_info(game.c_str(), &there_size, &there_mtime);
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba", there_size, there_mtime, 0, &target, &part,
                              &offset) == NetShareStatus::same,
          "same size and date: nothing to copy");
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba", there_size, there_mtime + 1, 0, &target, &part,
                              &offset) == NetShareStatus::exists,
          "another date: exists");
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba", there_size, there_mtime, NET_SHARE_PUT_REPLACE,
                              &target, &part, &offset) == NetShareStatus::ok,
          "the same file is still replaced when asked");
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba", 10, 0, NET_SHARE_PUT_REPLACE, &target, &part,
                              &offset) == NetShareStatus::ok &&
              offset == 0 && target == game && part == roms + "/gba/.Metroid Fusion.gba.piccolo-part",
          "replace allowed when asked");
    check(net_share_begin_put(folders, "roms/gba/Zero Mission.gba", 8, 0, 0, &target, &part, &offset) ==
                  NetShareStatus::ok &&
              offset == 3 && part == old_part,
          "resume from the part file");
    check(net_share_begin_put(folders, "roms/gba/Zero Mission.gba", 2, 0, 0, &target, &part, &offset) ==
                  NetShareStatus::ok &&
              offset == 0 && !host_fs_exists(old_part.c_str()),
          "a part longer than the file starts again");
    check(net_share_begin_put(folders, "roms/gba", 8, 0, NET_SHARE_PUT_REPLACE, &target, &part, &offset) ==
              NetShareStatus::refused,
          "a folder can't be replaced");
    check(net_share_begin_put(folders, "roms", 8, 0, NET_SHARE_PUT_REPLACE, &target, &part, &offset) ==
              NetShareStatus::refused,
          "a root can't be written");
    check(net_share_begin_put(folders, "roms/gba/.evil", 8, 0, 0, &target, &part, &offset) == NetShareStatus::refused,
          "hidden names can't be written");
    check(net_share_begin_put(folders, "roms/../outside/x", 8, 0, 0, &target, &part, &offset) ==
              NetShareStatus::refused,
          "put with \"..\" refused");
    check(net_share_begin_put(folders, "roms/gba/Metroid Fusion.gba/x", 8, 0, 0, &target, &part, &offset) ==
              NetShareStatus::refused,
          "a file where a folder should be");
    check(net_share_begin_put(folders, "SAVES/mGBA/Golden Sun.srm", 8, 0, 0, &target, &part, &offset) ==
              NetShareStatus::ok,
          "put into SAVES");
    check(net_share_begin_put(folders, "STATES/mGBA/Golden Sun.state1", 8, 0, 0, &target, &part, &offset) ==
                  NetShareStatus::ok &&
              host_fs_is_directory((states + "/mGBA").c_str()),
          "missing core folder made");
    check(net_share_begin_put(folders, "roms/gba/Huge.gba", UINT64_MAX / 2, 0, 0, &target, &part, &offset) ==
              NetShareStatus::no_space,
          "no space for a huge file");
#if !defined(_WIN32)
    check(net_share_begin_put(folders, "roms/out/new/file.bin", 8, 0, 0, &target, &part, &offset) ==
                  NetShareStatus::refused &&
              !host_fs_exists((outside + "/new").c_str()),
          "put through a link out refused, nothing made outside");
    check(net_share_begin_put(folders, "roms/gba/secret.txt", 8, 0, NET_SHARE_PUT_REPLACE, &target, &part, &offset) ==
              NetShareStatus::refused,
          "a link target is never replaced");
    check(net_share_begin_put(folders, "roms/same/New.gba", 8, 0, 0, &target, &part, &offset) == NetShareStatus::ok,
          "put through a link inside allowed");
#endif
}

// Finish and discard.
static void test_finish(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::string secret = fixture->secret;
    std::string target;
    std::string part;
    uint64_t offset = 0;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    check(net_share_begin_put(folders, "roms/gba/New Game.gba", 4, 0, 0, &target, &part, &offset) == NetShareStatus::ok,
          "new put");
    write_text(&part, "NEW!");
    check(net_share_finish_put(part.c_str(), target.c_str(), 1600000000) && !host_fs_exists(part.c_str()),
          "finished: part renamed");
    check(host_fs_file_info(target.c_str(), &file_size, &mtime) && file_size == 4 && mtime == 1600000000,
          "finished file has its size and date");
    check(net_share_begin_put(folders, "roms/gba/Late.gba", 4, 0, 0, &target, &part, &offset) == NetShareStatus::ok,
          "a put with a date from the far future");
    write_text(&part, "LATE");
    check(net_share_finish_put(part.c_str(), target.c_str(), UINT64_MAX) &&
              host_fs_file_info(target.c_str(), &file_size, &mtime) && mtime == NET_SHARE_MTIME_MAX,
          "a date past the limit is clamped, not overflowed");
    check(net_share_begin_put(folders, "roms/gba/Bad.gba", 4, 0, 0, &target, &part, &offset) == NetShareStatus::ok,
          "another put");
    write_text(&part, "BAD!");
    net_share_discard_put(part.c_str());
    check(!host_fs_exists(part.c_str()) && !host_fs_exists(target.c_str()), "discarded: nothing left");
    uint8_t* data = nullptr;
    size_t data_size = 0;
    check(host_fs_read_file(secret.c_str(), &data, &data_size) && data_size == 6 && std::memcmp(data, "SECRET", 6) == 0,
          "the outside file is untouched");
    delete[] data;
}

// RECORDINGS and CONFIG (2026-11-25). CONFIG never shows what makes a
// device itself, at any depth, nor the frontend's own names.
static void test_config(Fixture* fixture)
{
    NetShareFolders* config_folders = &fixture->config_folders;
    std::string base = fixture->base;
    std::vector<NetShareEntry> entries;
    std::string target;
    std::string part;
    uint64_t offset = 0;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    std::string recordings = base + "/recordings";
    std::string config = base + "/config";
    std::string remap = config + "/remaps/mGBA/Metroid Fusion.rmp";
    write_text(&remap, "REMAP");
    std::string identity = config + "/net_identity.cfg";
    write_text(&identity, "secret = x");
    std::string devices = config + "/net_devices.cfg";
    write_text(&devices, "[device:x]");
    std::string cached = config + "/cache/thumbs.bin";
    write_text(&cached, "C");
    std::string nested = config + "/remaps/Net_Devices.CFG";
    write_text(&nested, "N");
    std::string global = config + "/piccolo.cfg";
    write_text(&global, "G");
    host_fs_make_directories(recordings.c_str());
    NetShareFolderPaths more;
    more.recordings = recordings;
    more.config = config;
    more.config_refused.push_back("piccolo.cfg");
    net_share_set_folders(config_folders, &more);
    check(config_folders->roots.size() == 2 && config_folders->roots[0].name == "RECORDINGS" &&
              config_folders->roots[0].kind == NetShareKind::recordings && config_folders->roots[1].name == "CONFIG" &&
              config_folders->roots[1].kind == NetShareKind::config,
          "RECORDINGS and CONFIG roots, with their kinds");
    check(net_share_list(config_folders, "CONFIG", &entries) == NetShareStatus::ok && entries.size() == 1 &&
              entries[0].name == "remaps",
          "CONFIG lists only what doesn't belong to the device (no identity, devices, cache, frontend file)");
    check(net_share_list(config_folders, "CONFIG/remaps", &entries) == NetShareStatus::ok &&
              has_entry(&entries, "mGBA") && !has_entry(&entries, "Net_Devices.CFG"),
          "refused names at any depth, ignoring case");
    std::string real_path;
    check(net_share_resolve_get(config_folders, "CONFIG/net_identity.cfg", &real_path, &file_size, &mtime) ==
              NetShareStatus::not_found,
          "the identity can't be read through CONFIG");
    check(net_share_resolve_get(config_folders, "CONFIG/remaps/mGBA/Metroid Fusion.rmp", &real_path, &file_size,
                                &mtime) == NetShareStatus::ok,
          "a remap can");
    check(net_share_begin_put(config_folders, "CONFIG/net_devices.cfg", 1, 0, NET_SHARE_PUT_REPLACE, &target, &part,
                              &offset) == NetShareStatus::not_found,
          "the paired devices can't be written through CONFIG");
    check(net_share_begin_put(config_folders, "CONFIG/cache/new.bin", 1, 0, 0, &target, &part, &offset) ==
              NetShareStatus::not_found,
          "nor anything in cache/");
    check(net_share_begin_put(config_folders, "CONFIG/piccolo.cfg", 1, 0, NET_SHARE_PUT_REPLACE, &target, &part,
                              &offset) == NetShareStatus::not_found,
          "nor the frontend's global settings");
}

// Typed names Windows would resolve to a refused file, and device names:
// refused on Windows only; elsewhere "Mario Bros." is an ordinary name.
static void test_windows_names(Fixture* fixture)
{
    NetShareFolders* config_folders = &fixture->config_folders;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    std::string real_path;
    const char* windows_names[] = {"net_identity.cfg.", "net_identity.cfg ", "net_identity.cfg. . ", "x ", "CON", "con",
                                   "Nul.txt", "aux.tar.gz", "COM1", "com9.x", "LPT5", "lpt1 .x", "PRN ", "Mario Bros."};
#if defined(_WIN32)
    bool windows = true;
#else
    bool windows = false;
#endif
    for (size_t i = 0; i < sizeof(windows_names) / sizeof(windows_names[0]); i++)
    {
        std::string name = windows_names[i];
        check(net_content_part_is_safe(&name) != windows,
              "a trailing dot or space and a device name: refused on Windows, ordinary elsewhere");
    }
    const char* unsafe_names[] = {".", "..", "", "a:b", "a\\b"};
    for (size_t i = 0; i < sizeof(unsafe_names) / sizeof(unsafe_names[0]); i++)
    {
        std::string name = unsafe_names[i];
        check(!net_content_part_is_safe(&name), "'.', '..', empty, ':' and '\\' are refused everywhere");
    }
    const char* safe_names[] = {"net_identity.cfg", "console.gba", "COM0", "COM10", "LPT", "nullable", "a.b", "Metroid Fusion.gba"};
    for (size_t i = 0; i < sizeof(safe_names) / sizeof(safe_names[0]); i++)
    {
        std::string name = safe_names[i];
        check(net_content_part_is_safe(&name), "ordinary names are still safe");
    }
    NetShareStatus typed = net_share_resolve_get(config_folders, "CONFIG/net_identity.cfg.", &real_path, &file_size,
                                                 &mtime);
    check(windows ? typed == NetShareStatus::refused : typed == NetShareStatus::not_found,
          "a typed name with a trailing dot: refused before the disk on Windows, simply not there elsewhere");
}

// A games folder that holds the settings folder doesn't serve the files
// of this device through its own path.
static void test_settings_inside_games(Fixture* fixture)
{
    std::string base = fixture->base;
    std::vector<NetShareEntry> entries;
    std::string target;
    std::string part;
    uint64_t offset = 0;
    uint64_t file_size = 0;
    uint64_t mtime = 0;
    std::string real_path;
    std::string config = base + "/config";
    std::string identity = config + "/net_identity.cfg";
    std::string identity_tmp = config + "/net_identity.cfg.tmp";
    write_text(&identity_tmp, "half");
    NetShareFolders holder;
    NetShareFolderPaths holder_paths;
    holder_paths.games.push_back(base);
    net_share_set_folders(&holder, &holder_paths);
    std::string holder_name = holder.roots.empty() ? std::string() : holder.roots[0].name;
    check(!holder_name.empty(), "the folder holding the settings is shared as a games folder");
    check(net_share_resolve_get(&holder, (holder_name + "/config/remaps/mGBA/Metroid Fusion.rmp").c_str(), &real_path,
                                &file_size, &mtime) == NetShareStatus::ok,
          "other files of that folder are served");
    check(net_share_resolve_get(&holder, (holder_name + "/config/net_identity.cfg").c_str(), &real_path, &file_size,
                                &mtime) == NetShareStatus::not_found,
          "the identity isn't served through a games folder");
    check(net_share_resolve_get(&holder, (holder_name + "/config/NET_Identity.CFG").c_str(), &real_path, &file_size,
                                &mtime) == NetShareStatus::not_found,
          "nor under another case");
    check(net_share_resolve_get(&holder, (holder_name + "/config/net_identity.cfg.tmp").c_str(), &real_path,
                                &file_size, &mtime) == NetShareStatus::not_found &&
              net_share_resolve_get(&holder, (holder_name + "/config/net_devices.cfg").c_str(), &real_path, &file_size,
                                    &mtime) == NetShareStatus::not_found,
          "nor its leftover, nor the paired devices");
    check(net_share_list(&holder, (holder_name + "/config").c_str(), &entries) == NetShareStatus::ok &&
              !has_entry(&entries, "net_identity.cfg") && !has_entry(&entries, "net_identity.cfg.tmp") &&
              !has_entry(&entries, "net_devices.cfg") && has_entry(&entries, "piccolo.cfg") &&
              has_entry(&entries, "cache"),
          "and they aren't listed (a folder called cache is)");
    check(net_share_begin_put(&holder, (holder_name + "/config/net_identity.cfg").c_str(), 1, 0, NET_SHARE_PUT_REPLACE,
                              &target, &part, &offset) == NetShareStatus::not_found &&
              net_share_begin_put(&holder, (holder_name + "/config/NET_IDENTITY.cfg").c_str(), 1, 0,
                                  NET_SHARE_PUT_REPLACE, &target, &part, &offset) == NetShareStatus::not_found,
          "the identity can't be overwritten through a games folder");
#if !defined(_WIN32)
    std::string disguise = config + "/innocent.txt";
    check(symlink(identity.c_str(), disguise.c_str()) == 0, "a link to the identity made");
    check(net_share_resolve_get(&holder, (holder_name + "/config/innocent.txt").c_str(), &real_path, &file_size,
                                &mtime) == NetShareStatus::not_found,
          "a link to it is judged by the real name, and refused");
    check(net_share_list(&holder, (holder_name + "/config").c_str(), &entries) == NetShareStatus::ok &&
              !has_entry(&entries, "innocent.txt"),
          "and left out of the listing");
#endif
}

// A folder this device's own files are in stays where it is, even through a
// games folder that holds it: renamed, the next start wouldn't find the
// identity and every pairing would be lost.
static void test_own_folders(Fixture* fixture)
{
    std::string games = fixture->base + "/portable";
    std::string settings = games + "/piccolo/settings";
    std::string cores = games + "/piccolo/cores";
    host_fs_make_directories((settings + "/remaps").c_str());
    host_fs_make_directories(cores.c_str());
    host_fs_make_directories((games + "/piccolo2").c_str());
    std::string identity = settings + "/net_identity.cfg";
    write_text(&identity, "secret = x");
    std::vector<std::string> none;
    NetShareFolderPaths paths;
    paths.games.push_back(games);
    paths.config = settings;
    paths.own_folders.push_back(cores);
    paths.own_folders.push_back(games + "/not-there");
    paths.own_folders.push_back("");
    NetShareFolders folders;
    net_share_set_folders(&folders, &paths);
    check(net_share_rename(&folders, "portable/piccolo", "portable/moved", &none) == NetShareStatus::refused,
          "the folder holding the settings isn't renamed");
    check(net_share_rename(&folders, "portable/piccolo/settings", "portable/settings", &none) == NetShareStatus::refused,
          "nor are the settings moved");
    check(host_fs_exists(identity.c_str()), "the identity is where it was");
    check(net_share_rename(&folders, "portable/piccolo/cores", "portable/piccolo/cores2", &none) ==
                  NetShareStatus::refused &&
              net_share_delete(&folders, "portable/piccolo/cores", &none) == NetShareStatus::refused &&
              host_fs_is_directory(cores.c_str()),
          "nor another folder this device needs, not even an empty one deleted");
    check(net_share_rename(&folders, "portable/piccolo2", "portable/piccolo3", &none) == NetShareStatus::ok,
          "a folder whose name only starts the same is renamed");
    check(net_share_rename(&folders, "CONFIG/remaps", "CONFIG/remaps2", &none) == NetShareStatus::ok &&
              net_share_delete(&folders, "CONFIG/remaps2", &none) == NetShareStatus::ok,
          "what is inside the settings is changed as before");

    // Through the host: the worker works on a copy of the folders, which must
    // carry the rule too.
    NetShareHost host;
    NetAccess access;
    fake_peer(&access, 1, 0x31);
    net_share_host_start(&host);
    net_share_host_set_folders(&host, &paths);
    uint8_t request[256];
    size_t size = net_share_write_rename_request(request, sizeof(request), 41, "portable/piccolo", "portable/moved");
    NetAccessEvent event;
    event_for(&event, 1, 0x31, request, size);
    net_share_host_handle(&host, &access, &event);
    check(pump_until_idle(&host, &access) && host.answered == 1 && host_fs_exists(identity.c_str()),
          "a device's rename of the folder holding the settings is answered and refused");
    net_share_host_stop(&host);
}

// Asks `folders` for one page and reads the answer.
static bool list_page(NetShareFolders* folders, const char* path, uint32_t start, uint32_t* total,
                      std::vector<NetShareEntry>* entries)
{
    static uint8_t out[NET_LINK_MAX_PAYLOAD];
    uint8_t request[256];
    size_t size = net_share_write_list_request(request, sizeof(request), 9, start, path);
    size_t answer = net_share_answer_list(folders, request, size, out, sizeof(out));
    uint32_t id = 0;
    uint32_t from = 0;
    NetShareStatus status = NetShareStatus::failed;
    return net_share_read_list_result(out, answer, &id, &status, &from, total, entries) &&
           status == NetShareStatus::ok && from == start;
}

// A listing's next pages are the folder as it is on the disk: the listing kept
// from the first page is forgotten once a change is made through us.
static void test_listing_after_change(Fixture* fixture)
{
    std::string folder = fixture->roms + "/paged";
    host_fs_make_directories(folder.c_str());
    for (int i = 0; i < 4; i++)
    {
        std::string file = folder + "/" + std::to_string(i) + ".gba";
        write_text(&file, "GAME");
    }
    NetShareFolders* folders = &fixture->folders;
    std::vector<std::string> none;
    std::vector<NetShareEntry> entries;
    uint32_t total = 0;
    uint8_t request[256];
    uint8_t answer[64];
    check(list_page(folders, "roms/paged", 0, &total, &entries) && total == 4, "paged: the first page");
    size_t size = net_share_write_delete_request(request, sizeof(request), 10, "roms/paged/3.gba");
    net_share_answer_op(folders, request, size, &none, answer, sizeof(answer));
    check(list_page(folders, "roms/paged", 1, &total, &entries) && total == 3 && !has_entry(&entries, "3.gba"),
          "paged: a file deleted isn't in the next page");
    size = net_share_write_rename_request(request, sizeof(request), 11, "roms/paged/2.gba", "roms/paged/9.gba");
    net_share_answer_op(folders, request, size, &none, answer, sizeof(answer));
    check(list_page(folders, "roms/paged", 1, &total, &entries) && has_entry(&entries, "9.gba") &&
              !has_entry(&entries, "2.gba"),
          "paged: nor a renamed one's old name");
    size = net_share_write_folder_request(request, sizeof(request), 12, "roms/paged/new");
    net_share_answer_op(folders, request, size, &none, answer, sizeof(answer));
    check(list_page(folders, "roms/paged", 1, &total, &entries) && total == 4, "paged: a new folder counts");
    // The shared folders themselves ("" is also what no listing kept looks like).
    net_share_forget_listing(folders);
    check(list_page(folders, "", 1, &total, &entries) && total == folders->roots.size(),
          "paged: a later page of the shared folders, with no listing kept");

    // A put that ends on the host.
    NetShareHost* host = new NetShareHost();
    NetAccess* access = new NetAccess();
    fake_peer(access, 0, 0x41);
    net_share_host_start(host);
    net_share_host_set_folders(host, &fixture->paths);
    NetAccessEvent event;
    size = net_share_write_put_request(request, sizeof(request), 20, 3, 0, 0, "roms/paged/put.gba");
    event_for(&event, 0, 0x41, request, size);
    net_share_host_handle(host, access, &event);
    check(pump_until_idle(host, access) && copy_taken_by(host, 0), "paged: a put begins");
    size = net_share_write_list_request(request, sizeof(request), 21, 0, "roms/paged");
    event_for(&event, 0, 0x41, request, size);
    net_share_host_handle(host, access, &event);
    pump_until_idle(host, access);
    check(!has_entry(&host->work_folders.listed, "put.gba") && host->work_folders.listed.size() == 4,
          "paged: listed while it runs, it isn't there");
    size = net_share_write_chunk(request, sizeof(request), 20, 0, reinterpret_cast<const uint8_t*>("PUT"), 3);
    event_for(&event, 0, 0x41, request, size);
    event.channel = NetChannel::files;
    net_share_host_handle(host, access, &event);
    uint8_t hash[NET_SHARE_HASH_SIZE];
    crypto_blake2b(hash, sizeof(hash), reinterpret_cast<const uint8_t*>("PUT"), 3);
    size = net_share_write_end(request, sizeof(request), 20, hash);
    event_for(&event, 0, 0x41, request, size);
    event.channel = NetChannel::files;
    net_share_host_handle(host, access, &event);
    // The device is a fake no answer reaches, and a copy that can't be answered stops: pumped
    // before the file has its name (Windows takes a while to close it), the host would drop it.
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    NetShareProgress progress;
    copy_progress(host, 0, &progress);
    while (!progress.finished && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        copy_progress(host, 0, &progress);
    }
    while (copy_taken_by(host, 0) && std::chrono::steady_clock::now() < deadline)
    {
        net_share_host_pump(host, access, false);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(host_fs_exists((folder + "/put.gba").c_str()), "paged: the put ended");
    size = net_share_write_list_request(request, sizeof(request), 22, 1, "roms/paged");
    event_for(&event, 0, 0x41, request, size);
    net_share_host_handle(host, access, &event);
    pump_until_idle(host, access);
    check(has_entry(&host->work_folders.listed, "put.gba"), "paged: the next page has the file that came in");
    net_share_host_stop(host);
    delete access;
    delete host;
}

// The client's take once its sweep of old part files, if this begins one, is
// over (a get waits for it: the engine's worker walks the folders).
static size_t take_swept(NetShareClient* client, uint8_t* wire, size_t capacity, NetChannel* channel)
{
    size_t size = net_share_client_take(client, true, wire, capacity, channel);
    if (size > 0)
    {
        return size;
    }
    for (int i = 0; i < 5000 && net_share_engine_task_running(&client->engine); i++)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return net_share_client_take(client, true, wire, capacity, channel);
}

// A host that never answers: the page or the change ends `failed` after
// NET_SHARE_REQUEST_TIMEOUT and what waits behind it goes on.
static void test_client_no_answer(Fixture* fixture)
{
    NetShareClient client;
    net_share_client_start(&client, &fixture->folders);
    uint8_t wire[256];
    NetChannel channel = NetChannel::control;
    uint32_t first = net_share_client_op(&client, NetShareOpKind::rename, "roms/a", "roms/b");
    uint32_t second = net_share_client_op(&client, NetShareOpKind::remove, "roms/c", nullptr);
    net_share_client_list(&client, "roms");
    check(net_share_client_take(&client, false, wire, sizeof(wire), &channel) > 0 && client.list_waiting,
          "no answer: the listing is asked");
    check(net_share_client_take(&client, false, wire, sizeof(wire), &channel) > 0 && client.ops[0].sent,
          "no answer: then the first change");
    // The time passes: both were asked that long ago.
    client.list_sent_at -= NET_SHARE_REQUEST_TIMEOUT - 1.0;
    client.ops[0].sent_at -= NET_SHARE_REQUEST_TIMEOUT - 1.0;
    check(net_share_client_take(&client, false, wire, sizeof(wire), &channel) == 0 && client.list_waiting &&
              client.ops.size() == 2,
          "no answer: both still wait just before the limit");
    client.list_sent_at -= 2.0;
    client.ops[0].sent_at -= 2.0;
    size_t size = net_share_client_take(&client, false, wire, sizeof(wire), &channel);
    std::string path;
    NetShareStatus status = NetShareStatus::ok;
    std::vector<NetShareEntry> entries;
    check(net_share_client_listing(&client, &path, &status, &entries) && status == NetShareStatus::failed &&
              path == "roms" && !client.list_waiting,
          "no answer: the listing ends failed");
    check(client.ops_done.size() == 1 && client.ops_done[0].op.id == first &&
              client.ops_done[0].status == NetShareStatus::failed,
          "no answer: the change ends failed");
    uint32_t id = 0;
    check(net_share_read_delete_request(wire, size, &id, &path) && id == second,
          "no answer: and the one behind it is sent");
    size = net_share_write_op_result(wire, sizeof(wire), first, NetShareStatus::ok);
    net_share_client_handle(&client, wire, size);
    check(client.ops_done.size() == 1 && client.ops.size() == 1, "no answer: an answer that comes late is ignored");
    net_share_client_disconnected(&client);
    net_share_client_stop(&client);
}

// The client holds the host to the size it listed: get_ready with another size
// ends the copy, with the same one the copy goes on.
static void test_client_listed_size(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    NetShareClient share_client;
    net_share_client_start(&share_client, folders);
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    uint32_t get_ids[2] = {0, 0};
    uint64_t get_sizes[2] = {99, 10};
    for (int i = 0; i < 2; i++)
    {
        get_ids[i] = net_share_client_copy(&share_client, false, i == 0 ? "roms/gba/Liar.gba" : "roms/gba/Honest.gba",
                                           "roms/x.gba", 10, 0, 0);
        check(take_swept(&share_client, wire, sizeof(wire), &wire_channel) > 0, "the get is asked");
        size_t ready = net_share_write_get_ready(wire, sizeof(wire), get_ids[i], NetShareStatus::ok, get_sizes[i], 0);
        check(net_share_client_handle(&share_client, wire, ready), "get_ready is the share's");
        if (i == 0)
        {
            check(share_client.done.size() == 1 && share_client.done[0].status == NetShareStatus::failed &&
                      share_client.step == NetShareClientStep::idle,
                  "a host that says another size than it listed: the copy fails");
            size_t cancel = net_share_client_take(&share_client, true, wire, sizeof(wire), &wire_channel);
            check(cancel > 0 && wire[0] == static_cast<uint8_t>(NetShareMessage::cancel), "and is told to stop");
        }
        else
        {
            check(share_client.done.size() == 1 && share_client.step == NetShareClientStep::copying,
                  "the listed size goes on");
        }
    }
    net_share_client_disconnected(&share_client);
    net_share_client_stop(&share_client);
}

// A host that answers pages without end: the listing stops at the cap.
static void test_client_list_cap(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    NetShareClient list_client;
    net_share_client_start(&list_client, folders);
    std::vector<NetShareEntry> endless(NET_SHARE_LIST_MAX + 10);
    for (size_t i = 0; i < endless.size(); i++)
    {
        endless[i].name = "f" + std::to_string(i);
    }
    net_share_client_list(&list_client, "");
    uint32_t pages = 0;
    while (!list_client.list_done && pages < 100000 &&
           net_share_client_take(&list_client, true, wire, sizeof(wire), &wire_channel) > 0)
    {
        size_t page = net_share_write_list_result(wire, sizeof(wire), list_client.list_id, NetShareStatus::ok, &endless,
                                                  list_client.list_next);
        net_share_client_handle(&list_client, wire, page);
        pages++;
    }
    check(list_client.list_done && list_client.list_status == NetShareStatus::failed && list_client.list_entries.empty(),
          "a listing past the cap fails, and keeps nothing");
    net_share_client_stop(&list_client);
}

// The host's handler serves only a device with SHARE, not a guest, on the
// channel the message belongs to. The test drives net_share_host_handle with
// events NetAccess would never make, as the second layer of the rule.
static void test_host_gate(Fixture* fixture)
{
    const NetShareFolderPaths* paths = &fixture->paths;
    NetShareHost share_host;
    NetAccess share_access;   // not created: no peer is authorized in it
    net_share_host_start(&share_host);
    net_share_host_set_folders(&share_host, paths);
    uint8_t put[256];
    size_t put_size = net_share_write_put_request(put, sizeof(put), 7, 10, 0, 0, "roms/gba/handler.gba");
    NetAccessEvent put_event;
    put_event.type = NetAccessEventType::message;
    put_event.data = put;
    put_event.size = put_size;
    put_event.channel = NetChannel::control;
    NetCaps put_caps[5] = {NET_CAPS_ALL & ~NET_CAP_SHARE, NET_CAPS_ALL, NET_CAPS_ALL, NET_CAPS_ALL, NET_CAPS_ALL};
    bool put_guest[5] = {false, true, false, false, false};
    NetChannel put_channel[5] = {NetChannel::control, NetChannel::control, NetChannel::input, NetChannel::files,
                                 NetChannel::control};
    for (uint32_t i = 0; i < 5; i++)
    {
        put_event.peer = i;
        put_event.caps = put_caps[i];
        put_event.guest = put_guest[i];
        put_event.channel = put_channel[i];
        bool taken = net_share_host_handle(&share_host, &share_access, &put_event);
        bool running = false;
        for (uint32_t c = 0; c < NET_SHARE_HOST_MAX_COPIES; c++)
        {
            running = running || share_host.copies[c].peer == i;
        }
        check(taken, "a share message is the share's, whoever sent it");
        check(running == (i == 4), "a put runs only for a device with SHARE, not a guest, on control");
    }
    // Chunks: right channel and SHARE, or nothing arrives at the copy.
    uint8_t chunk[NET_SHARE_CHUNK_HEADER + 4];
    const uint8_t bytes[4] = {1, 2, 3, 4};
    size_t chunk_size = net_share_write_chunk(chunk, sizeof(chunk), 7, 0, bytes, sizeof(bytes));
    put_event.data = chunk;
    put_event.size = chunk_size;
    put_event.peer = 4;
    put_event.channel = NetChannel::control;   // chunks belong on files
    net_share_host_handle(&share_host, &share_access, &put_event);
    NetShareProgress share_progress;
    copy_progress(&share_host, 4, &share_progress);
    check(share_progress.done == 0, "a chunk on the wrong channel isn't written");
    // The device loses SHARE (this NetAccess has no authorized peer: caps 0):
    // the next pump cancels its copy, and the engine's thread ends it soon
    // after (not at once: a loaded machine needs a few rounds).
    for (uint32_t round = 0; round < 100; round++)
    {
        net_share_host_pump(&share_host, &share_access, false);
        copy_progress(&share_host, 4, &share_progress);
        if (share_progress.id == 0)
        {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(share_progress.id == 0, "a device that lost SHARE has its copy stopped");
    net_share_host_stop(&share_host);
}

// The host's disk work runs on its worker. The worker is held at a gate before
// each job, as a slow disk would hold it; the network thread's calls must come
// back meanwhile.
static void test_worker(Fixture* fixture)
{
    const NetShareFolderPaths* paths = &fixture->paths;
    JobGate gate;
    gate_set(&gate, false);
    NetShareHost worker_host;
    NetAccess worker_access;
    net_share_host_start(&worker_host);
    net_share_host_set_folders(&worker_host, paths);
    net_share_host_set_job_hook(&worker_host, gate_hook, &gate);
    for (uint32_t peer = 0; peer < NET_MAX_PEERS; peer++)
    {
        fake_peer(&worker_access, peer, static_cast<uint8_t>(10 + peer));
    }

    // (b) A list request returns at once, with the worker stuck inside
    // its first job: nothing was answered, and other devices' messages
    // (and pumps) are handled meanwhile.
    check(request_list(&worker_host, &worker_access, 0, 10, 1), "a list request is the share's");
    check(gate_wait_entered(&gate, 1), "the worker took the list");
    check(worker_host.answered == 0, "and the answer isn't made on the network thread");
    check(request_list(&worker_host, &worker_access, 1, 11, 1), "another device's list request is taken while the first waits");
    uint8_t other[4] = {16, 0, 0, 0};   // not piccolo-share's
    NetAccessEvent other_event;
    event_for(&other_event, 2, 12, other, sizeof(other));
    check(!net_share_host_handle(&worker_host, &worker_access, &other_event),
          "a message that isn't the share's is left to the frontend meanwhile");
    net_share_host_pump(&worker_host, &worker_access, false);
    check(worker_host.answered == 0 && jobs_waiting(&worker_host, NET_NO_PEER) == 2,
          "pumping with the worker stuck sends nothing and keeps both requests");

    // (d) The bounds: NET_SHARE_HOST_PEER_JOBS for a device, then
    // NET_SHARE_HOST_MAX_JOBS in all; a request over either is answered
    // `busy` at once and not queued.
    uint32_t asked = 2;
    for (uint32_t peer = 0; peer < 4; peer++)
    {
        uint32_t already = peer < 2 ? 1 : 0;
        for (uint32_t k = already; k < NET_SHARE_HOST_PEER_JOBS + 2; k++)
        {
            request_list(&worker_host, &worker_access, peer, static_cast<uint8_t>(10 + peer), 100 + k);
            asked++;
        }
        check(jobs_waiting(&worker_host, peer) == NET_SHARE_HOST_PEER_JOBS, "a device has at most PEER_JOBS waiting");
    }
    uint32_t refused = asked - NET_SHARE_HOST_MAX_JOBS;
    check(jobs_waiting(&worker_host, NET_NO_PEER) == NET_SHARE_HOST_MAX_JOBS, "and all together at most MAX_JOBS");
    check(worker_host.answered == refused, "every request over the bounds got its busy answer");
    request_list(&worker_host, &worker_access, 4, 14, 1);
    check(jobs_waiting(&worker_host, NET_NO_PEER) == NET_SHARE_HOST_MAX_JOBS && worker_host.answered == refused + 1,
          "a device with nothing waiting is refused once the total is full");

    // (c) Device 0 leaves and another takes its slot; device 1's slot is
    // taken by another with no closed event at all: nothing queued for
    // the old ones is answered, the new ones get nothing.
    NetAccessEvent closed;
    event_for(&closed, 0, 10, nullptr, 0);
    closed.type = NetAccessEventType::closed;
    check(!net_share_host_handle(&worker_host, &worker_access, &closed), "closed isn't the share's");
    net_share_host_peer_closed(&worker_host, 0);
    fake_peer(&worker_access, 0, 90);
    check(jobs_waiting(&worker_host, 0) == 0, "a device that left has nothing waiting");
    std::memset(worker_access.peers[1].key, 91, NET_KEY_SIZE);   // another device, nobody told the host
    net_share_host_pump(&worker_host, &worker_access, false);
    check(jobs_waiting(&worker_host, 1) == 0, "a slot taken by another device drops what the old one asked");
    check(worker_host.discarded == 2 * NET_SHARE_HOST_PEER_JOBS, "those requests are counted as dropped");
    uint32_t answered_before = worker_host.answered;
    gate_set(&gate, true);
    check(pump_until_idle(&worker_host, &worker_access), "the rest are answered once the disk is back");
    check(worker_host.answered == answered_before + 2 * NET_SHARE_HOST_PEER_JOBS,
          "only the devices still there (2 and 3) get answers");
    check(gate_entered(&gate) == 1 + 2 * NET_SHARE_HOST_PEER_JOBS,
          "the dropped requests that hadn't begun never reached the disk");

    // A get taken by the worker holds its engine and is answered later;
    // one whose device is gone (slot reused) frees the engine and starts
    // no copy, another device's starts.
    gate_set(&gate, false);
    uint32_t entered_before = gate_entered(&gate);
    check(request_get(&worker_host, &worker_access, 5, 15, 7, "roms/gba/Metroid Fusion.gba"), "a get is the share's");
    check(copy_taken_by(&worker_host, 5), "a get takes an engine at once (nobody else can)");
    check(gate_wait_entered(&gate, entered_before + 1), "the worker took the get");
    check(request_get(&worker_host, &worker_access, 6, 16, 8, "roms/gba/Metroid Fusion.gba"), "a second get");
    uint32_t answered_get = worker_host.answered;
    std::memset(worker_access.peers[5].key, 95, NET_KEY_SIZE);
    net_share_host_pump(&worker_host, &worker_access, false);
    check(!copy_taken_by(&worker_host, 5), "the copy taken for a device that is gone is let go");
    gate_set(&gate, true);
    check(pump_until_idle(&worker_host, &worker_access), "the gets are done with");
    check(worker_host.answered == answered_get + 1, "only the device still there is answered");

    net_share_host_stop(&worker_host);
}

// (e) Stopping with a job in the worker: the job is waited for, the ones
// behind it are never run, nothing is left (the ASan run checks leaks).
static void test_stop_in_worker(Fixture* fixture)
{
    const NetShareFolderPaths* paths = &fixture->paths;
    JobGate gate;
    gate_set(&gate, false);
    NetShareHost stop_host_state;
    NetAccess stop_access;
    net_share_host_start(&stop_host_state);
    net_share_host_set_folders(&stop_host_state, paths);
    net_share_host_set_job_hook(&stop_host_state, gate_hook, &gate);
    fake_peer(&stop_access, 0, 10);
    for (uint32_t k = 0; k < NET_SHARE_HOST_PEER_JOBS; k++)
    {
        request_list(&stop_host_state, &stop_access, 0, 10, 1 + k);
    }
    check(gate_wait_entered(&gate, 1), "the worker is inside its first job");
    std::atomic<bool> stopped(false);
    std::thread stopper(stop_host, &stop_host_state, &stopped);
    bool quitting = false;
    std::chrono::steady_clock::time_point quit_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!quitting && std::chrono::steady_clock::now() < quit_deadline)
    {
        {
            std::lock_guard<std::mutex> guard(stop_host_state.jobs_lock);
            quitting = stop_host_state.quit;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(quitting, "stop asks the worker to end");
    check(!stopped.load(), "and waits for the job the disk is busy with");
    gate_set(&gate, true);
    std::chrono::steady_clock::time_point stop_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!stopped.load() && std::chrono::steady_clock::now() < stop_deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(stopped.load(), "stop returns once that job is over");
    stopper.join();
    check(gate_entered(&gate) == 1 && stop_host_state.jobs.empty() && !stop_host_state.started,
          "the jobs behind it never ran and none is kept");
}

// The presence lookup doesn't remember a name that didn't resolve: its first
// round is at once, then it waits NET_CLIENT_PRESENCE_LOOKUP_SECONDS and looks
// it up again. The final dot keeps a search domain from completing it (a
// wildcard one would resolve it). (Fails before the fix when DNS answers within
// the time given here, as it does offline.)
static void test_link_presence(Fixture* fixture)
{
    std::string base = fixture->base;
    if (net_init())
    {
        NetShareLink* presence_link = new NetShareLink();
        NetKeypair presence_identity;
        net_keypair_generate(&presence_identity);
        NetDeviceInfo presence_info;
        net_device_info_set_name(&presence_info, "Presence test");
        std::string presence_devices = base + "/presence_devices.cfg";
        net_share_link_set_beacon(presence_link, "no-such-host.invalid.");
        check(net_share_link_start(presence_link, &presence_identity, &presence_info, presence_devices.c_str()),
              "the link starts");
        bool asked = false;
        for (int i = 0; i < 100 && !asked; i++)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            presence_link->lock.lock();
            asked = presence_link->client.presence_lookup_next > 0.0;   // the first lookup started
            presence_link->lock.unlock();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        presence_link->lock.lock();
        check(asked && !net_beacon_lookup_pending(&presence_link->client.presence_lookup) &&
                  presence_link->client.presence_server_count == 0,
              "a beacon name that didn't resolve isn't remembered (it is looked up again)");
        presence_link->lock.unlock();
        net_share_link_stop(presence_link);
        delete presence_link;
        net_shutdown();
    }
}

// Two devices putting the same new file at once: the second is answered busy
// instead of sharing the first's part file.
static void test_put_same_target(Fixture* fixture)
{
    NetShareHost* host = new NetShareHost();
    NetAccess* access = new NetAccess();
    net_share_host_start(host);
    net_share_host_set_folders(host, &fixture->paths);
    fake_peer(access, 0, 30);
    fake_peer(access, 1, 31);
    uint8_t request[256];
    for (uint32_t peer = 0; peer < 2; peer++)
    {
        size_t size = net_share_write_put_request(request, sizeof(request), 40 + peer, 1000, 0, 0, "roms/gba/same.bin");
        NetAccessEvent event;
        event_for(&event, peer, static_cast<uint8_t>(30 + peer), request, size);
        check(net_share_host_handle(host, access, &event), "same target: a put is the share's");
        check(pump_until_idle(host, access), "same target: the put is answered");
    }
    check(copy_taken_by(host, 0), "same target: the first put receives");
    check(!copy_taken_by(host, 1), "same target: the second is answered busy, its engine let go");
    net_share_host_stop(host);
    delete access;
    delete host;
}

// A disconnect while the copy's worker is stuck in the disk: it returns at once
// (it runs under the link's lock, on the UI thread), and the next copy starts
// once the worker let go (the engine isn't left taken for good).
static void test_client_disconnect_busy(Fixture* fixture)
{
    NetShareClient* share_client = new NetShareClient();
    net_share_client_start(share_client, &fixture->folders);
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    uint32_t id = net_share_client_copy(share_client, false, "roms/gba/Busy.gba", "roms/x.gba", 10, 0, 0);
    take_swept(share_client, wire, sizeof(wire), &wire_channel);
    size_t ready = net_share_write_get_ready(wire, sizeof(wire), id, NetShareStatus::ok, 10, 0);
    net_share_client_handle(share_client, wire, ready);
    check(share_client->step == NetShareClientStep::copying, "busy disconnect: copying");
    // The worker stuck in a slow disk, as the engine sees it: its copy ended
    // (cancelled here), and it still reads as busy.
    net_share_engine_cancel(&share_client->engine);
    bool worker_idle = false;
    for (int i = 0; i < 200 && !worker_idle; i++)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        std::lock_guard<std::mutex> guard(share_client->engine.lock);
        worker_idle = share_client->engine.finished && !share_client->engine.worker_busy;
    }
    check(worker_idle, "busy disconnect: the copy's worker is done");
    {
        std::lock_guard<std::mutex> guard(share_client->engine.lock);
        share_client->engine.worker_busy = true;
    }
    std::chrono::steady_clock::time_point before = std::chrono::steady_clock::now();
    net_share_client_disconnected(share_client);
    double waited = std::chrono::duration<double>(std::chrono::steady_clock::now() - before).count();
    check(waited < 0.5, "busy disconnect: returns at once, the worker not waited for");
    check(share_client->step == NetShareClientStep::idle, "busy disconnect: the copy is over for the frontend");
    uint32_t next = net_share_client_copy(share_client, false, "roms/gba/Next.gba", "roms/y.gba", 10, 0, 0);
    check(net_share_client_take(share_client, true, wire, sizeof(wire), &wire_channel) == 0,
          "busy disconnect: the next copy waits while the engine is held");
    {
        std::lock_guard<std::mutex> guard(share_client->engine.lock);
        share_client->engine.worker_busy = false;   // the disk came back
    }
    size_t asked = net_share_client_take(share_client, true, wire, sizeof(wire), &wire_channel);
    check(asked > 0 && wire[0] == static_cast<uint8_t>(NetShareMessage::get_request) &&
              share_client->current.id == next,
          "busy disconnect: then it starts (the engine was cleared)");
    net_share_client_disconnected(share_client);
    net_share_client_stop(share_client);
    delete share_client;
}

// A get the host holds back while it plays remotely (copy-timeout-remote):
// not idle on either side. The host counts the hold as moving and repeats
// the get_ready (NET_SHARE_HOLD_PING); the device takes that repeat as "held,
// not stuck" and its count starts again. A copy nobody holds still times out.
static void test_held_copy(Fixture* fixture)
{
    // The host: streaming, its get's engine moves on every pump and the
    // device is told (once per NET_SHARE_HOLD_PING).
    NetShareHost held_host;
    NetAccess held_access;
    net_share_host_start(&held_host);
    net_share_host_set_folders(&held_host, &fixture->paths);
    fake_peer(&held_access, 0, 40);
    check(request_get(&held_host, &held_access, 0, 40, 3, "roms/gba/Metroid Fusion.gba"), "held: a get is the share's");
    NetShareProgress progress;
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    do
    {
        net_share_host_pump(&held_host, &held_access, true);
        copy_progress(&held_host, 0, &progress);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (progress.role != NetShareRole::sender && std::chrono::steady_clock::now() < deadline);
    check(progress.role == NetShareRole::sender && !progress.finished, "held: the get runs while the host streams");
    NetShareHostCopy* copy = nullptr;
    for (uint32_t i = 0; i < NET_SHARE_HOST_MAX_COPIES; i++)
    {
        copy = held_host.copies[i].peer == 0 ? &held_host.copies[i] : copy;
    }
    uint64_t activity_before = 0;
    double ping = -1.0;
    if (copy != nullptr)
    {
        {
            std::lock_guard<std::mutex> guard(copy->engine.lock);
            activity_before = copy->engine.activity;
        }
        ping = copy->held_ping;
        net_share_host_pump(&held_host, &held_access, true);
        std::lock_guard<std::mutex> guard(copy->engine.lock);
        check(copy->engine.activity > activity_before, "held: each pump while streaming counts as moving");
    }
    check(copy != nullptr && ping >= 0.0 && copy->held_ping == ping,
          "held: the device was told, and not again before NET_SHARE_HOLD_PING");
    copy_progress(&held_host, 0, &progress);
    check(!progress.finished, "held: nothing sent, nothing ended");
    net_share_host_stop(&held_host);

    // The device: the repeated get_ready restarts its count, so a hold longer
    // than NET_SHARE_IDLE_TIMEOUT doesn't end the copy; once the repeats stop,
    // it ends past the limit. (Its own take isn't called: the times are made up.)
    NetShareClient* share_client = new NetShareClient();
    net_share_client_start(share_client, &fixture->folders);
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    uint32_t id = net_share_client_copy(share_client, false, "roms/gba/Held.gba", "roms/held.gba", 10, 0, 0);
    take_swept(share_client, wire, sizeof(wire), &wire_channel);
    size_t ready = net_share_write_get_ready(wire, sizeof(wire), id, NetShareStatus::ok, 10, 0);
    net_share_client_handle(share_client, wire, ready);
    check(share_client->step == NetShareClientStep::copying, "held device: copying");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));   // its worker opens the part file
    NetShareEngine* engine = &share_client->engine;
    double now = 1000.0;
    check(!net_share_engine_check_idle(engine, now, NET_SHARE_IDLE_TIMEOUT), "held device: the count starts");
    for (int i = 0; i < 4; i++)   // four holds of most of the limit: well past it in all
    {
        now += NET_SHARE_IDLE_TIMEOUT - 1.0;
        net_share_client_handle(share_client, wire, ready);   // the host's repeat
        check(!net_share_engine_check_idle(engine, now, NET_SHARE_IDLE_TIMEOUT), "held device: still running");
    }
    check(share_client->step == NetShareClientStep::copying, "held device: the repeat starts nothing new");
    check(net_share_engine_check_idle(engine, now + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
          "held device: no repeat for the limit: timed out");
    net_share_client_disconnected(share_client);
    net_share_client_stop(share_client);
    delete share_client;
}

// The file manager (2026-12-01): rename, delete, new folder, on disk, through
// the host's worker and through the client's queue. In roms/fm, a folder of
// its own.
static void test_file_manager(Fixture* fixture)
{
    NetShareFolders* folders = &fixture->folders;
    std::vector<std::string> none;
    std::string fm = fixture->roms + "/fm";

    // New folder.
    check(net_share_make_folder(folders, "roms/fm") == NetShareStatus::ok && host_fs_is_directory(fm.c_str()),
          "new folder made");
    check(net_share_make_folder(folders, "roms/fm") == NetShareStatus::exists, "a new folder's name taken: exists");
    check(net_share_make_folder(folders, "roms/nowhere/x") == NetShareStatus::not_found,
          "a new folder needs its parent there");
    check(net_share_make_folder(folders, "roms/.hidden-folder") == NetShareStatus::refused, "no hidden new folder");
#if defined(_WIN32)
    check(net_share_make_folder(folders, "roms/CON") == NetShareStatus::refused, "no device name on Windows");
#endif
    check(net_share_make_folder(folders, "roms") == NetShareStatus::refused, "a shared folder isn't made here");
    check(net_share_make_folder(folders, "nope/x") == NetShareStatus::not_found, "no such shared folder");
#if !defined(_WIN32)
    check(net_share_make_folder(folders, "roms/out/x") == NetShareStatus::refused, "not through a link out");
#endif

    // Rename and move.
    std::string a = fm + "/a.sav";
    write_text(&a, "A");
    check(net_share_rename(folders, "roms/fm/a.sav", "roms/fm/b.sav", &none) == NetShareStatus::ok &&
              !host_fs_exists(a.c_str()) && host_fs_exists((fm + "/b.sav").c_str()),
          "renamed");
    write_text(&a, "A");
    check(net_share_rename(folders, "roms/fm/a.sav", "roms/fm/b.sav", &none) == NetShareStatus::exists &&
              host_fs_exists(a.c_str()),
          "never over a name that exists");
    check(net_share_rename(folders, "roms/fm/gone.sav", "roms/fm/c.sav", &none) == NetShareStatus::not_found,
          "renaming what isn't there: not_found");
    check(net_share_rename(folders, "roms/fm/a.sav", "roms/fm/.a.sav", &none) == NetShareStatus::refused,
          "not to a hidden name");
    check(net_share_rename(folders, "roms/fm/a.sav", "roms/fm/net_identity.cfg", &none) == NetShareStatus::refused,
          "not to a name this device keeps");
    check(net_share_rename(folders, "roms", "roms/x", &none) == NetShareStatus::refused, "a shared folder stays");
    check(net_share_rename(folders, "roms/fm", "roms/fm/inner", &none) == NetShareStatus::refused,
          "a folder not into itself");
    check(net_share_rename(folders, "roms/fm/a.sav", "SAVES/a.sav", &none) == NetShareStatus::ok &&
              host_fs_exists((fixture->paths.saves + "/a.sav").c_str()) && !host_fs_exists(a.c_str()),
          "moved to another shared folder");
#if !defined(_WIN32)
    check(net_share_rename(folders, "roms/same", "roms/same2", &none) == NetShareStatus::refused,
          "a link isn't renamed");
#endif

    // Busy: a copy uses the file, or a file in the folder.
    std::string b = fm + "/b.sav";
    std::vector<std::string> busy;
    busy.push_back(b);
    check(net_share_rename(folders, "roms/fm/b.sav", "roms/fm/c.sav", &busy) == NetShareStatus::busy,
          "a file a copy uses isn't renamed");
    check(net_share_delete(folders, "roms/fm/b.sav", &busy) == NetShareStatus::busy,
          "a file a copy uses isn't deleted");
    check(net_share_rename(folders, "roms/fm", "roms/fm2", &busy) == NetShareStatus::busy,
          "a folder holding a file in use isn't renamed");
    std::vector<std::string> busy_target;
    busy_target.push_back(fm + "/coming.sav");
    check(net_share_rename(folders, "roms/fm/b.sav", "roms/fm/coming.sav", &busy_target) == NetShareStatus::busy,
          "not onto a file a put is writing");

    // Delete.
    check(net_share_delete(folders, "roms/fm", &none) == NetShareStatus::refused, "a folder with files stays");
    check(net_share_delete(folders, "roms/fm/b.sav", &none) == NetShareStatus::ok && !host_fs_exists(b.c_str()),
          "a file deleted");
    std::string part = fm + "/.x.sav.piccolo-part";
    write_text(&part, "X");
    check(net_share_delete(folders, "roms/fm", &none) == NetShareStatus::refused,
          "a folder with only hidden files isn't empty");
    host_fs_remove_file(part.c_str());
    check(net_share_delete(folders, "roms/fm/gone.sav", &none) == NetShareStatus::not_found, "deleting nothing");
    check(net_share_delete(folders, "roms", &none) == NetShareStatus::refused, "a shared folder isn't deleted");
#if !defined(_WIN32)
    check(net_share_delete(folders, "roms/gba/secret.txt", &none) == NetShareStatus::refused &&
              host_fs_exists(fixture->secret.c_str()),
          "a link isn't deleted (nor what it points at)");
#endif
    check(net_share_delete(folders, "roms/fm", &none) == NetShareStatus::ok && !host_fs_exists(fm.c_str()),
          "an empty folder deleted");

    // The whole answer.
    uint8_t request[256];
    uint8_t answer[64];
    size_t size = net_share_write_folder_request(request, sizeof(request), 31, "roms/fm");
    size_t answered = net_share_answer_op(folders, request, size, &none, answer, sizeof(answer));
    uint32_t id = 0;
    NetShareStatus status = NetShareStatus::failed;
    check(net_share_read_op_result(answer, answered, &id, &status) && id == 31 && status == NetShareStatus::ok,
          "op_result answers a folder request");
    size = net_share_write_list_request(request, sizeof(request), 32, 0, "");
    check(net_share_answer_op(folders, request, size, &none, answer, sizeof(answer)) == 0,
          "a list request isn't an op");

    // Through the host: queued for its worker, done there, answered.
    NetShareHost host;
    NetAccess access;
    fake_peer(&access, 2, 0x22);
    net_share_host_start(&host);
    net_share_host_set_folders(&host, &fixture->paths);
    uint32_t before = host.answered;
    size = net_share_write_folder_request(request, sizeof(request), 33, "roms/fm/by-host");
    NetAccessEvent event;
    event_for(&event, 2, 0x22, request, size);
    check(net_share_host_handle(&host, &access, &event), "a folder request is the share's");
    check(pump_until_idle(&host, &access), "the worker answered it");
    check(host.answered == before + 1 && host_fs_is_directory((fm + "/by-host").c_str()),
          "the host made the folder and answered");
    event.caps = NET_CAPS_ALL & ~NET_CAP_SHARE;
    size = net_share_write_delete_request(request, sizeof(request), 34, "roms/fm/by-host");
    event.data = request;
    event.size = size;
    net_share_host_handle(&host, &access, &event);
    pump_until_idle(&host, &access);
    check(host_fs_is_directory((fm + "/by-host").c_str()), "without SHARE nothing is deleted");
    net_share_host_stop(&host);

    // The client: one change at a time, in order; a disconnect ends the rest.
    NetShareClient client;
    net_share_client_start(&client, folders);
    uint32_t first = net_share_client_op(&client, NetShareOpKind::rename, "roms/a", "roms/b");
    uint32_t second = net_share_client_op(&client, NetShareOpKind::remove, "roms/c", nullptr);
    uint8_t out[256];
    NetChannel channel = NetChannel::files;
    size = net_share_client_take(&client, false, out, sizeof(out), &channel);
    std::string from;
    std::string to;
    check(net_share_read_rename_request(out, size, &id, &from, &to) && id == first && from == "roms/a" &&
              to == "roms/b" && channel == NetChannel::control,
          "the client sends the first change");
    check(net_share_client_take(&client, false, out, sizeof(out), &channel) == 0,
          "the second waits for the first's answer");
    size = net_share_write_op_result(answer, sizeof(answer), second, NetShareStatus::ok);
    net_share_client_handle(&client, answer, size);
    check(client.ops_done.empty(), "an answer to what wasn't asked is ignored");
    size = net_share_write_op_result(answer, sizeof(answer), first, NetShareStatus::exists);
    check(net_share_client_handle(&client, answer, size), "op_result is the share's");
    check(client.ops_done.size() == 1 && client.ops_done[0].op.id == first &&
              client.ops_done[0].status == NetShareStatus::exists,
          "the first's answer is kept");
    size = net_share_client_take(&client, false, out, sizeof(out), &channel);
    check(net_share_read_delete_request(out, size, &id, &from) && id == second && from == "roms/c",
          "then the second is sent");
    net_share_client_disconnected(&client);
    check(client.ops.empty() && client.ops_done.size() == 2 && client.ops_done[1].status == NetShareStatus::failed,
          "a disconnect ends the unanswered one as failed");
    net_share_client_stop(&client);
}

// --- Part files left behind -------------------------------------------------

static bool path_in(const std::vector<std::string>* paths, const std::string* path)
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

// The sweep removes old part files only: a young one, a busy one and the
// user's files with a similar name stay, and links are not followed.
static void test_part_sweep(Fixture* fixture)
{
    std::string root_path = fixture->base + "/sweep";
    std::string deep = root_path + "/a/b";
    std::string elsewhere = fixture->base + "/sweep-elsewhere";
    host_fs_make_directories(deep.c_str());
    host_fs_make_directories(elsewhere.c_str());
    uint64_t now = static_cast<uint64_t>(std::time(nullptr));
    uint64_t old = now - NET_SHARE_PART_MAX_AGE - 24 * 60 * 60;
    uint64_t young = now - NET_SHARE_PART_MAX_AGE + 24 * 60 * 60;
    std::string old_part = root_path + "/.Old.gba.piccolo-part";
    std::string deep_part = deep + "/.Deep.gba.piccolo-part";
    std::string young_part = root_path + "/.Young.gba.piccolo-part";
    std::string busy_part = root_path + "/.Busy.gba.piccolo-part";
    // The upper-case one has a name of its own: on a file system that ignores
    // case (Windows, macOS) ".Old.gba.PICCOLO-PART" is the old part file
    // itself, renamed by writing it.
    const char* user_names[] = {"Old.gba.piccolo-part", ".Old.gba.piccolo-part.bak", ".piccolo-part",
                                ".Old.gba.piccolo-part2", ".User.gba.PICCOLO-PART"};
    std::vector<std::string> user_files;
    for (size_t i = 0; i < sizeof(user_names) / sizeof(user_names[0]); i++)
    {
        user_files.push_back(root_path + "/" + user_names[i]);
    }
    std::string user_folder = root_path + "/.Folder.piccolo-part";
    host_fs_make_directories(user_folder.c_str());
    std::string out_part = elsewhere + "/.Out.gba.piccolo-part";
    const std::string* olds[] = {&old_part, &deep_part, &busy_part, &out_part};
    for (size_t i = 0; i < sizeof(olds) / sizeof(olds[0]); i++)
    {
        write_text(olds[i], "PART");
        host_fs_set_mtime(olds[i]->c_str(), old);
    }
    write_text(&young_part, "PART");
    host_fs_set_mtime(young_part.c_str(), young);
    for (size_t i = 0; i < user_files.size(); i++)
    {
        write_text(&user_files[i], "USER");
        host_fs_set_mtime(user_files[i].c_str(), old);
    }
#if !defined(_WIN32)
    std::string link = root_path + "/elsewhere";
    check(symlink(elsewhere.c_str(), link.c_str()) == 0, "sweep: symlink out made");
#endif

    check(net_share_is_part_name(".Game.sfc.piccolo-part"), "part name: a part file's");
    check(!net_share_is_part_name(".piccolo-part") && !net_share_is_part_name("Game.piccolo-part") &&
              !net_share_is_part_name(".Game.piccolo-part.bak"),
          "part name: the user's similar names are not");

    std::vector<NetShareRoot> roots(1);
    char canonical[4096] = {};
    host_fs_canonical(root_path.c_str(), canonical, sizeof(canonical));
    roots[0].path = canonical;
    roots[0].name = "SWEEP";
    std::vector<std::string> busy(1, busy_part);
    std::vector<std::string> kept;
    uint32_t removed = net_share_sweep_parts(&roots, now, &busy, &kept);
    check(removed == 2, "sweep: two old part files removed");
    check(!host_fs_exists(old_part.c_str()), "sweep: an old part file is removed");
    check(!host_fs_exists(deep_part.c_str()), "sweep: an old part file deeper down is removed");
    check(host_fs_exists(young_part.c_str()) && path_in(&kept, &young_part), "sweep: a young part file is kept");
    check(host_fs_exists(busy_part.c_str()) && path_in(&kept, &busy_part), "sweep: a busy part file is kept");
    bool users_kept = host_fs_is_directory(user_folder.c_str());
    for (size_t i = 0; i < user_files.size(); i++)
    {
        users_kept = users_kept && host_fs_exists(user_files[i].c_str()) && !path_in(&kept, &user_files[i]);
    }
    check(users_kept, "sweep: the user's files with similar names are never touched");
    check(host_fs_exists(out_part.c_str()), "sweep: a link out of the folder is not followed");
    check(kept.size() == 2, "sweep: only the part files are kept as parts");

    // The same root twice (overlapping shared folders): each part once.
    roots.push_back(roots[0]);
    kept.clear();
    net_share_sweep_parts(&roots, now, &busy, &kept);
    check(kept.size() == 2, "sweep: a part seen through two roots counts once");
}

// The cap on the part files together.
static void test_parts_cap(Fixture* fixture)
{
    std::string folder = fixture->base + "/capped";
    host_fs_make_directories(folder.c_str());
    std::string first = folder + "/.First.bin.piccolo-part";
    std::string second = folder + "/.Second.bin.piccolo-part";
    std::string gone = folder + "/.Gone.bin.piccolo-part";
    std::string hundred(100, 'x');
    write_text(&first, hundred.c_str());
    std::vector<std::string> parts;
    parts.push_back(first);
    parts.push_back(gone);
    check(net_share_check_parts(&parts, second.c_str(), 50, 120) == NetShareStatus::no_space,
          "cap: the parts there and the new one's size passing it are refused");
    check(!path_in(&parts, &gone), "cap: a part file gone is dropped from the list");
    check(!path_in(&parts, &second), "cap: a refused put's part is not added");
    check(net_share_check_parts(&parts, second.c_str(), 20, 120) == NetShareStatus::ok && path_in(&parts, &second),
          "cap: under it, the put begins and its part is counted");
    check(net_share_check_parts(&parts, first.c_str(), 100, 101) == NetShareStatus::ok,
          "cap: a resumed put's own part is not counted twice");
    std::vector<std::string> none;
    check(net_share_check_parts(&none, second.c_str(), 1000, 120) == NetShareStatus::ok,
          "cap: with no other part file, one file bigger than the cap still goes");
    uint64_t cap = net_share_parts_cap(folder.c_str());
    check(cap > 0 && cap <= NET_SHARE_PARTS_CAP, "cap: at most 4 GiB");
    uint64_t free_bytes = 0;
    if (host_fs_free_space(folder.c_str(), &free_bytes))
    {
        check(cap <= free_bytes / NET_SHARE_PARTS_FREE_DIVISOR, "cap: at most a quarter of the free space");
    }
    check(net_share_parts_cap((folder + "/missing").c_str()) == NET_SHARE_PARTS_CAP,
          "cap: free space unknown, 4 GiB");
}

// NetPartSweeper: a sweep when the folders change, then once a day; the
// parts it found count for the cap.
static void test_part_sweeper(Fixture* fixture)
{
    std::string folder = fixture->base + "/sweeper";
    host_fs_make_directories(folder.c_str());
    std::string old_part = folder + "/.Old.bin.piccolo-part";
    std::string young_part = folder + "/.Young.bin.piccolo-part";
    std::string later_part = folder + "/.Later.bin.piccolo-part";
    uint64_t now_wall = static_cast<uint64_t>(std::time(nullptr));
    write_text(&old_part, "PART");
    host_fs_set_mtime(old_part.c_str(), now_wall - NET_SHARE_PART_MAX_AGE - 60);
    write_text(&young_part, "PART");

    NetPartSweeper sweeper;
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
    check(!net_part_sweeper_due(&sweeper, now) && !net_part_sweeper_update(&sweeper, now, nullptr),
          "sweeper: no folders, no sweep");
    std::vector<NetShareRoot> roots(1);
    char canonical[4096] = {};
    host_fs_canonical(folder.c_str(), canonical, sizeof(canonical));
    roots[0].path = canonical;
    roots[0].name = "SWEEPER";
    net_part_sweeper_folders_changed(&sweeper, &roots);
    check(net_part_sweeper_update(&sweeper, now, nullptr) && sweeper.sweeps == 1,
          "sweeper: the folders set, a sweep");
    check(!host_fs_exists(old_part.c_str()), "sweeper: an old part removed");
    check(sweeper.parts.size() == 1 && path_in(&sweeper.parts, &young_part), "sweeper: the young part known");
    check(!net_part_sweeper_update(&sweeper, now + std::chrono::hours(23), nullptr),
          "sweeper: no second sweep within the day");
    check(net_part_sweeper_next(&sweeper) == now + std::chrono::seconds(NET_SHARE_PART_SWEEP_INTERVAL),
          "sweeper: the next one a day after");
    write_text(&later_part, "PART");
    check(net_part_sweeper_update(&sweeper, now + std::chrono::hours(25), nullptr) && sweeper.sweeps == 2 &&
              sweeper.parts.size() == 2,
          "sweeper: a day later, swept again");
    net_part_sweeper_folders_changed(&sweeper, &roots);
    check(net_part_sweeper_due(&sweeper, now + std::chrono::hours(25)), "sweeper: the folders changed, due again");
    std::vector<NetShareRoot> taken;
    check(net_part_sweeper_begin(&sweeper, now + std::chrono::hours(25), &taken) && taken.size() == 1 &&
              !sweeper.wanted,
          "sweeper: begin takes the folders and clears the request");
    std::vector<std::string> busy;
    net_part_sweeper_finish(&sweeper, &taken, now + std::chrono::hours(25), &busy);
    check(sweeper.sweeps == 3, "sweeper: finish counts the sweep");

    // The cap: the parts known (8 bytes) count for a new one.
    std::string next_part = folder + "/.Next.bin.piccolo-part";
    uint64_t cap = net_share_parts_cap(canonical);
    check(net_part_sweeper_check(&sweeper, next_part.c_str(), cap) == NetShareStatus::no_space,
          "sweeper: a part passing the cap with the others is refused");
    check(net_part_sweeper_check(&sweeper, next_part.c_str(), 10) == NetShareStatus::ok &&
              path_in(&sweeper.parts, &next_part),
          "sweeper: under it, ok and counted");
    host_fs_remove_file(young_part.c_str());
    host_fs_remove_file(later_part.c_str());
    sweeper.parts.clear();
    check(net_part_sweeper_check(&sweeper, next_part.c_str(), cap + 1) == NetShareStatus::ok,
          "sweeper: a lone part over the cap is accepted");
}

// A walk told to stop (the client stopping) removes nothing more, and leaves
// the sweeper as it was.
static void test_part_sweep_stopped(Fixture* fixture)
{
    std::string folder = fixture->base + "/sweep-stopped";
    host_fs_make_directories(folder.c_str());
    std::string old_part = folder + "/.Old.gba.piccolo-part";
    write_text(&old_part, "PART");
    host_fs_set_mtime(old_part.c_str(), static_cast<uint64_t>(std::time(nullptr)) - NET_SHARE_PART_MAX_AGE - 60);
    std::vector<NetShareRoot> roots(1);
    roots[0].name = "GAMES";
    roots[0].path = folder;
    NetPartSweeper sweeper;
    net_part_sweeper_folders_changed(&sweeper, &roots);
    std::atomic<bool> stop{true};
    net_part_sweeper_finish(&sweeper, &roots, std::chrono::steady_clock::now(), nullptr, &stop);
    check(host_fs_exists(old_part.c_str()) && sweeper.sweeps == 0 && sweeper.parts.empty(),
          "sweep stopped: nothing removed, nothing recorded");
    stop.store(false);
    net_part_sweeper_finish(&sweeper, &roots, std::chrono::steady_clock::now(), nullptr, &stop);
    check(!host_fs_exists(old_part.c_str()) && sweeper.sweeps == 1, "sweep not stopped: the old part goes");
}

static uint32_t sweeps_done(NetShareHost* host)
{
    std::lock_guard<std::mutex> guard(host->jobs_lock);
    return host->sweeps;
}

// The host: its worker sweeps when the folders are set, and a put that would
// pass the cap is refused (the device is answered no_space).
static void test_host_parts(Fixture* fixture)
{
    std::string old_part = fixture->roms + "/gba/.Forgotten.gba.piccolo-part";
    write_text(&old_part, "PART");
    host_fs_set_mtime(old_part.c_str(), static_cast<uint64_t>(std::time(nullptr)) - NET_SHARE_PART_MAX_AGE - 60);
    // A big part file left behind, sparse (no room taken on the disk; not on
    // Windows, where NTFS would reserve it).
    std::string big_part = fixture->roms + "/gba/.Huge.iso.piccolo-part";
    bool big_made = false;
#if !defined(_WIN32)
    write_text(&big_part, "x");
    big_made = truncate(big_part.c_str(), static_cast<off_t>(NET_SHARE_PARTS_CAP + 1)) == 0;
#endif

    NetShareHost* host = new NetShareHost();
    NetAccess* access = new NetAccess();
    net_share_host_start(host);
    net_share_host_set_folders(host, &fixture->paths);
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (sweeps_done(host) == 0 && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(sweeps_done(host) >= 1, "host sweep: the worker sweeps when the folders are set");
    check(!host_fs_exists(old_part.c_str()), "host sweep: an old part file in a shared folder is removed");

    fake_peer(access, 0, 30);
    uint8_t request[256];
    NetAccessEvent event;
    if (big_made)
    {
        size_t size = net_share_write_put_request(request, sizeof(request), 50, 1000, 0, 0, "roms/gba/Capped.bin");
        event_for(&event, 0, 30, request, size);
        check(net_share_host_handle(host, access, &event), "host cap: the put is the share's");
        check(pump_until_idle(host, access), "host cap: the put is answered");
        check(!copy_taken_by(host, 0), "host cap: the parts passing the cap, the put is refused");
    }
    else
    {
        std::printf("note: no sparse file here, the host cap check is skipped\n");
    }
    host_fs_remove_file(big_part.c_str());
    size_t size = net_share_write_put_request(request, sizeof(request), 51, 1000, 0, 0, "roms/gba/Capped.bin");
    event_for(&event, 0, 30, request, size);
    check(net_share_host_handle(host, access, &event), "host cap: the second put is the share's");
    check(pump_until_idle(host, access), "host cap: the second put is answered");
    check(copy_taken_by(host, 0), "host cap: the big part gone, the put begins");
    net_share_host_stop(host);
    delete access;
    delete host;
}

// Keeps the engine's worker until the flag (`user`) goes, as a slow walk does.
static void hold_worker(void* user)
{
    std::atomic<bool>* held = static_cast<std::atomic<bool>*>(user);
    while (held->load())
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

// The client: a get from another device is held to the same cap as a put on
// our host: the parts in our folders, swept on the first get, plus the new one;
// a lone part over the cap still goes.
static void test_client_parts(Fixture* fixture)
{
    // A shared folder of its own: no part file from the other tests.
    std::string games = fixture->base + "/client-parts";
    host_fs_make_directories(games.c_str());
    NetShareFolderPaths paths;
    paths.games.push_back(games);
    NetShareFolders folders;
    net_share_set_folders(&folders, &paths);
    std::string old_part = games + "/.Stale.gba.piccolo-part";
    write_text(&old_part, "PART");
    host_fs_set_mtime(old_part.c_str(), static_cast<uint64_t>(std::time(nullptr)) - NET_SHARE_PART_MAX_AGE - 60);
    std::string big_part = games + "/.Enormous.iso.piccolo-part";
    bool big_made = false;
#if !defined(_WIN32)
    write_text(&big_part, "x");
    big_made = truncate(big_part.c_str(), static_cast<off_t>(NET_SHARE_PARTS_CAP + 1)) == 0;
#endif
    std::string root = folders.roots.empty() ? std::string() : folders.roots[0].name;
    std::string local = root + "/Capped.gba";
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    NetShareClient* client = new NetShareClient();
    net_share_client_start(client, &folders);

    // The walk isn't on this thread: with the engine's worker held (its lock,
    // as the walk begins), the take returns and the get waits in the queue.
    net_share_client_copy(client, false, local.c_str(), "roms/wait.gba", 1000, 0, 0);
    std::atomic<bool> worker_held{true};
    net_share_engine_run_task(&client->engine, hold_worker, &worker_held);
    check(net_share_client_take(client, true, wire, sizeof(wire), &wire_channel) == 0 && client->queue.size() == 1 &&
              client->sweeper.sweeps == 0 && host_fs_exists(old_part.c_str()),
          "client sweep: while the worker is busy, the take returns and the get waits");
    net_share_client_cancel(client);
    check(client->queue.empty(), "client sweep: a get waiting can be cancelled");
    worker_held.store(false);
    for (int i = 0; i < 5000 && net_share_engine_task_running(&client->engine); i++)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    // A put reads our files: it needs no sweep.
    std::string ours = games + "/Ours.gba";
    std::string ours_virtual = root + "/Ours.gba";
    write_text(&ours, "OURS");
    net_share_client_copy(client, true, ours_virtual.c_str(), "roms/ours.gba", 0, 0, 0);
    check(net_share_client_take(client, true, wire, sizeof(wire), &wire_channel) > 0 && client->sweeper.sweeps == 0,
          "client sweep: a put is asked at once, nothing swept");
    net_share_client_cancel(client);
    net_share_client_take(client, true, wire, sizeof(wire), &wire_channel);   // its cancel
    client->done.clear();
    if (big_made)
    {
        net_share_client_copy(client, false, local.c_str(), "roms/x.gba", 1000, 0, 0);
        check(take_swept(client, wire, sizeof(wire), &wire_channel) == 0, "client cap: nothing is asked");
        check(client->done.size() == 1 && client->done[0].status == NetShareStatus::no_space,
              "client cap: a get passing the cap with the parts there ends no_space");
        check(!host_fs_exists(old_part.c_str()) && client->sweeper.sweeps == 1,
              "client cap: the first get swept our folders' old parts");
    }
    else
    {
        std::printf("note: no sparse file here, the client cap check is skipped\n");
    }
    host_fs_remove_file(big_part.c_str());
    uint64_t huge = NET_SHARE_PARTS_CAP + 1;
    uint64_t free_bytes = 0;
    bool room = host_fs_free_space(games.c_str(), &free_bytes) && free_bytes > huge + huge / 4;
    uint32_t id = net_share_client_copy(client, false, local.c_str(), "roms/x.gba", room ? huge : 1000, 0, 0);
    check(take_swept(client, wire, sizeof(wire), &wire_channel) > 0 && client->step == NetShareClientStep::asked &&
              client->current.id == id,
          "client cap: alone (no other part), the get is asked even over the cap");
    check(!host_fs_exists(old_part.c_str()), "client cap: the old part is gone");
    net_share_client_disconnected(client);
    net_share_client_stop(client);
    delete client;
}

// Sends `text` as the whole file of the get `id`, with its hash or a wrong one,
// and waits for the copy's end.
static void answer_get(NetShareClient* client, uint32_t id, const char* text, bool right_hash)
{
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    const uint8_t* bytes = static_cast<const uint8_t*>(static_cast<const void*>(text));
    size_t length = std::strlen(text);
    size_t size = net_share_write_get_ready(wire, sizeof(wire), id, NetShareStatus::ok, length, 1700000000);
    net_share_client_handle(client, wire, size);
    size = net_share_write_chunk(wire, sizeof(wire), id, 0, bytes, length);
    net_share_client_handle(client, wire, size);
    uint8_t hash[NET_SHARE_HASH_SIZE];
    crypto_blake2b(hash, sizeof(hash), bytes, length);
    hash[0] = static_cast<uint8_t>(right_hash ? hash[0] : hash[0] ^ 1);
    size = net_share_write_end(wire, sizeof(wire), id, hash);
    net_share_client_handle(client, wire, size);
    for (int i = 0; i < 5000 && client->done.empty(); i++)
    {
        net_share_client_take(client, true, wire, sizeof(wire), &wire_channel);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

// A get into a folder of the app's own (its cache): it isn't shared and isn't
// swept, the file lands inside it with its hash told, and the checks of any
// other get hold.
static void test_client_get_into(Fixture* fixture)
{
    std::string cache = fixture->base + "/cache/0123456789abcdef";   // not there yet
    std::string landed = cache + "/gba/Fusion.gba";
    uint8_t wire[NET_LINK_MAX_PAYLOAD];
    NetChannel wire_channel = NetChannel::control;
    NetShareClient* client = new NetShareClient();
    net_share_client_start(client, &fixture->folders);

    uint32_t id = net_share_client_get_into(client, cache.c_str(), "gba/Fusion.gba", "roms/gba/Fusion.gba", 6,
                                            1700000000, 0);
    check(net_share_client_take(client, true, wire, sizeof(wire), &wire_channel) > 0 && client->sweeper.sweeps == 0,
          "get into: asked at once, no sweep of the shared folders");
    answer_get(client, id, "FUSION", true);
    uint8_t expected[NET_SHARE_HASH_SIZE];
    crypto_blake2b(expected, sizeof(expected), static_cast<const uint8_t*>(static_cast<const void*>("FUSION")), 6);
    check(client->done.size() == 1 && client->done[0].status == NetShareStatus::ok && client->done[0].copy.id == id &&
              host_fs_exists(landed.c_str()),
          "get into: the file is in the app's folder");
    check(client->done.size() == 1 && client->done[0].hashed &&
              std::memcmp(client->done[0].hash, expected, sizeof(expected)) == 0,
          "get into: with the file's hash");
    client->done.clear();

    id = net_share_client_get_into(client, cache.c_str(), "gba/Broken.gba", "roms/gba/Broken.gba", 6, 1700000000, 0);
    net_share_client_take(client, true, wire, sizeof(wire), &wire_channel);
    answer_get(client, id, "BROKEN", false);
    check(client->done.size() == 1 && client->done[0].status == NetShareStatus::mismatch && !client->done[0].hashed &&
              !host_fs_exists((cache + "/gba/Broken.gba").c_str()),
          "get into: a damaged file isn't kept, and no hash is told");
    client->done.clear();

    const char* outside[4] = {"../Escaped.gba", "gba/../../Escaped.gba", "/Escaped.gba", ""};
    for (size_t i = 0; i < 4; i++)
    {
        net_share_client_get_into(client, cache.c_str(), outside[i], "roms/x.gba", 6, 0, 0);
        check(net_share_client_take(client, true, wire, sizeof(wire), &wire_channel) == 0 && client->done.size() == 1 &&
                  client->done[0].status != NetShareStatus::ok,
              "get into: a path leading out of the folder is refused");
        client->done.clear();
    }
    check(!host_fs_exists((fixture->base + "/cache/Escaped.gba").c_str()), "get into: nothing was written outside");
    net_share_client_disconnected(client);
    net_share_client_stop(client);
    delete client;
}

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        std::printf("FAIL no scratch folder given\n");
        return 1;
    }
    Fixture fixture;
    if (!make_fixture(&fixture, argv[1]))
    {
        return 1;
    }
    test_roots(&fixture);
    test_lookup(&fixture);
    test_listing(&fixture);
    test_paged(&fixture);
    test_get(&fixture);
    test_put(&fixture);
    test_finish(&fixture);
    test_config(&fixture);
    test_windows_names(&fixture);
    test_settings_inside_games(&fixture);
    test_own_folders(&fixture);
    test_listing_after_change(&fixture);
    test_client_no_answer(&fixture);
    test_client_listed_size(&fixture);
    test_client_list_cap(&fixture);
    test_client_disconnect_busy(&fixture);
    test_held_copy(&fixture);
    test_host_gate(&fixture);
    test_worker(&fixture);
    test_stop_in_worker(&fixture);
    test_put_same_target(&fixture);
    test_part_sweep(&fixture);
    test_parts_cap(&fixture);
    test_part_sweeper(&fixture);
    test_part_sweep_stopped(&fixture);
    test_host_parts(&fixture);
    test_client_parts(&fixture);
    test_client_get_into(&fixture);
    test_link_presence(&fixture);
    test_file_manager(&fixture);

    return test_result("net share folders");
}
