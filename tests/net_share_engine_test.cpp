// Checks net_share_engine.h (one side of a file copy, disk on its own
// thread): two engines joined by an in-memory wire copy files into a shared
// folder (net_share_folders.h) and the copy is byte for byte the same, with
// its date; the window is never passed (the receiver's ring never overflows);
// nothing is sent while the transport says no; a copy cancelled halfway
// resumes from its part file; a byte changed on the way is caught by the hash
// (the part thrown away, nothing put in place); a file shorter than announced
// fails the sender; chunks out of order are refused; empty files copy; a
// copy where nothing moves for the idle limit ends `timed_out` on the side
// that counts it, which then cancels the other (and anything moving restarts
// the count, and so does a hold: net_share_engine_hold); the part a resumed
// copy hashes first counts as moving, and hashing it stops at once; a resumed
// copy waits longer for a slow other side, until its first answer.
//
// Usage: multitap_net_share_engine_test <scratch folder>
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>   // truncate
#endif

#include "host_fs.h"
#include "net_link.h"
#include "net_share_client.h"
#include "net_share_engine.h"
#include "net_share_folders.h"
#include "test_check.h"

// What travels from one side to the other, in order (a reliable channel).
struct Wire
{
    std::deque<std::vector<uint8_t>> to_receiver;
    std::deque<std::vector<uint8_t>> to_sender;
};

struct Run
{
    uint64_t max_outstanding = 0;    // chunk bytes sent past the receiver's progress
    uint64_t chunk_bytes = 0;        // all chunk bytes sent
    uint64_t receiver_progress = 0;  // the last progress the sender got
    bool     refused_chunk = false;  // the receiver refused a chunk (window or order)
    bool     sender_cancelled = false;
    int32_t  corrupt_chunk = -1;     // this chunk (counting from 0) gets one byte changed on the way
    int32_t  chunks_seen = 0;
    bool     end_first = false;      // the end overtakes the chunks still on the way (two channels)
};

static void deliver_to_receiver(NetShareEngine* receiver, std::vector<uint8_t>* message, Run* run)
{
    const uint8_t* data = message->data();
    size_t size = message->size();
    uint32_t id = 0;
    if (data[0] == static_cast<uint8_t>(NetShareMessage::chunk))
    {
        uint64_t offset = 0;
        const uint8_t* bytes = nullptr;
        size_t count = 0;
        if (net_share_read_chunk(data, size, &id, &offset, &bytes, &count) &&
            !net_share_engine_on_chunk(receiver, id, offset, bytes, count))
        {
            run->refused_chunk = true;
        }
    }
    else if (data[0] == static_cast<uint8_t>(NetShareMessage::end))
    {
        uint8_t hash[NET_SHARE_HASH_SIZE];
        if (net_share_read_end(data, size, &id, hash))
        {
            net_share_engine_on_end(receiver, id, hash);
        }
    }
    else if (data[0] == static_cast<uint8_t>(NetShareMessage::cancel))
    {
        run->sender_cancelled = true;
        net_share_engine_cancel(receiver);
    }
}

static void deliver_to_sender(NetShareEngine* sender, std::vector<uint8_t>* message, Run* run)
{
    const uint8_t* data = message->data();
    size_t size = message->size();
    uint32_t id = 0;
    if (data[0] == static_cast<uint8_t>(NetShareMessage::progress))
    {
        uint64_t received = 0;
        if (net_share_read_progress(data, size, &id, &received))
        {
            run->receiver_progress = received;
            net_share_engine_on_progress(sender, id, received);
        }
    }
    else if (data[0] == static_cast<uint8_t>(NetShareMessage::result))
    {
        NetShareStatus status = NetShareStatus::failed;
        if (net_share_read_result(data, size, &id, &status))
        {
            net_share_engine_on_result(sender, id, status);
        }
    }
    else if (data[0] == static_cast<uint8_t>(NetShareMessage::why))
    {
        bool broken = false;
        net_share_engine_handle(sender, data, size, &id, &broken);
    }
}

// One round: each side sends what it has, then gets what arrived. Up to
// `budget` messages travel each way per round (a slow link holds the rest).
static void pump(NetShareEngine* sender, NetShareEngine* receiver, Wire* wire, Run* run, bool may_send,
                 size_t budget)
{
    static uint8_t out[NET_LINK_MAX_PAYLOAD];
    for (;;)
    {
        size_t size = net_share_engine_take(sender, may_send, out, sizeof(out));
        if (size == 0)
        {
            break;
        }
        std::vector<uint8_t> message(out, out + size);
        if (out[0] == static_cast<uint8_t>(NetShareMessage::chunk))
        {
            uint32_t id = 0;
            uint64_t offset = 0;
            const uint8_t* bytes = nullptr;
            size_t count = 0;
            net_share_read_chunk(out, size, &id, &offset, &bytes, &count);
            run->chunk_bytes += count;
            uint64_t outstanding = offset + count - run->receiver_progress;
            if (outstanding > run->max_outstanding)
            {
                run->max_outstanding = outstanding;
            }
            if (run->chunks_seen == run->corrupt_chunk)
            {
                message[NET_SHARE_CHUNK_HEADER] ^= 0x5A;
            }
            run->chunks_seen++;
        }
        if (run->end_first && out[0] == static_cast<uint8_t>(NetShareMessage::end))
        {
            wire->to_receiver.push_front(message);
        }
        else
        {
            wire->to_receiver.push_back(message);
        }
    }
    for (;;)
    {
        size_t size = net_share_engine_take(receiver, true, out, sizeof(out));
        if (size == 0)
        {
            break;
        }
        wire->to_sender.push_back(std::vector<uint8_t>(out, out + size));
    }
    for (size_t i = 0; i < budget && !wire->to_receiver.empty(); i++)
    {
        deliver_to_receiver(receiver, &wire->to_receiver.front(), run);
        wire->to_receiver.pop_front();
    }
    for (size_t i = 0; i < budget && !wire->to_sender.empty(); i++)
    {
        deliver_to_sender(sender, &wire->to_sender.front(), run);
        wire->to_sender.pop_front();
    }
}

// Pumps until both sides finished (or `rounds` run out, or `stop_at` bytes
// were written on the receiving side when it isn't 0).
static bool pump_until_done(NetShareEngine* sender, NetShareEngine* receiver, Wire* wire, Run* run, size_t budget,
                            uint64_t stop_at)
{
    for (int round = 0; round < 200000; round++)
    {
        pump(sender, receiver, wire, run, true, budget);
        NetShareProgress a;
        NetShareProgress b;
        net_share_engine_progress(sender, &a);
        net_share_engine_progress(receiver, &b);
        if (a.finished && b.finished && wire->to_receiver.empty() && wire->to_sender.empty())
        {
            return true;
        }
        if (stop_at != 0 && b.done >= stop_at)
        {
            return false;
        }
        if (round % 64 == 63)
        {
            std::this_thread::sleep_for(std::chrono::microseconds(200));   // let the workers catch up
        }
    }
    return false;
}

static void make_file(const std::string* path, size_t size, uint32_t seed)
{
    std::vector<uint8_t> data(size);
    uint32_t x = seed;
    for (size_t i = 0; i < size; i++)
    {
        x = x * 1664525u + 1013904223u;
        data[i] = static_cast<uint8_t>(x >> 24);
    }
    host_fs_write_file(path->c_str(), data.data(), data.size());
}

static bool same_files(const std::string* a, const std::string* b)
{
    uint8_t* x = nullptr;
    uint8_t* y = nullptr;
    size_t x_size = 0;
    size_t y_size = 0;
    bool same = host_fs_read_file(a->c_str(), &x, &x_size) && host_fs_read_file(b->c_str(), &y, &y_size) &&
                x_size == y_size && std::memcmp(x, y, x_size) == 0;
    delete[] x;
    delete[] y;
    return same;
}

// Sets both engines up for `virtual_path`, from `source`. False if the put
// wasn't accepted.
static bool begin_copy(NetShareFolders* folders, NetShareEngine* sender, NetShareEngine* receiver, uint32_t id,
                       const std::string* source, uint64_t announced, const char* virtual_path, uint64_t mtime,
                       std::string* target, std::string* part, uint64_t* offset)
{
    if (net_share_begin_put(folders, virtual_path, announced, 0, 0, target, part, offset) != NetShareStatus::ok)
    {
        return false;
    }
    return net_share_engine_receive(receiver, id, part->c_str(), target->c_str(), announced, mtime, *offset) &&
           net_share_engine_send(sender, id, source->c_str(), announced, *offset);
}

static void clear_both(NetShareEngine* sender, NetShareEngine* receiver)
{
    for (int i = 0; i < 2000; i++)
    {
        bool a = net_share_engine_clear(sender);
        bool b = net_share_engine_clear(receiver);
        if (a && b)
        {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    check(false, "engines cleared");
}

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        std::printf("FAIL no scratch folder given\n");
        return 1;
    }
    std::string run_folder = std::string(argv[1]) + "/run-" + std::to_string(std::time(nullptr)) + "-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    char canonical[4096] = {};
    if (!host_fs_make_directories(run_folder.c_str()) ||
        !host_fs_canonical(run_folder.c_str(), canonical, sizeof(canonical)))
    {
        std::printf("FAIL scratch folder\n");
        return 1;
    }
    std::string base = canonical;
    std::string local = base + "/local";
    std::string games = base + "/games";
    host_fs_make_directories(local.c_str());
    host_fs_make_directories(games.c_str());
    std::string saves = base + "/saves";
    std::string states = base + "/states";
    host_fs_make_directories(saves.c_str());
    host_fs_make_directories(states.c_str());
    NetShareFolders folders;
    NetShareFolderPaths paths;
    paths.games.push_back(games);
    paths.saves = saves;
    paths.states = states;
    net_share_set_folders(&folders, &paths);

    NetShareEngine sender;
    NetShareEngine receiver;
    net_share_engine_start(&sender);
    net_share_engine_start(&receiver);
    std::string target;
    std::string part;
    uint64_t offset = 0;

    // A whole copy over a slow link (a few messages a round).
    {
        std::string source = local + "/big.bin";
        size_t size = 5 * 1024 * 1024 + 12345;
        make_file(&source, size, 1);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 1, &source, size, "games/big.bin", 1600000000, &target, &part,
                         &offset) && offset == 0,
              "copy begins");
        check(pump_until_done(&sender, &receiver, &wire, &run, 3, 0), "copy finishes");
        NetShareProgress a;
        NetShareProgress b;
        net_share_engine_progress(&sender, &a);
        net_share_engine_progress(&receiver, &b);
        check(a.status == NetShareStatus::ok && b.status == NetShareStatus::ok && a.done == size && b.done == size,
              "both sides ok, all bytes");
        check(same_files(&source, &target), "the copy is the same, byte for byte");
        uint64_t got_size = 0;
        uint64_t got_mtime = 0;
        check(host_fs_file_info(target.c_str(), &got_size, &got_mtime) && got_mtime == 1600000000, "with its date");
        check(!host_fs_exists(part.c_str()), "no part file left");
        check(!run.refused_chunk && run.max_outstanding <= NET_SHARE_WINDOW, "the window is never passed");
        check(run.chunk_bytes == size, "every byte sent once");
        clear_both(&sender, &receiver);
    }

    // The end before the last chunks (an older build sends it on control,
    // ordered apart from the chunks; WebRTC's backlog made it every copy):
    // kept, and the file checked once it's all there.
    {
        std::string source = local + "/early-end.bin";
        size_t size = 3 * 1024 * 1024 + 777;
        make_file(&source, size, 9);
        Wire wire;
        Run run;
        run.end_first = true;
        check(begin_copy(&folders, &sender, &receiver, 9, &source, size, "games/early-end.bin", 0, &target, &part,
                         &offset),
              "early end: copy begins");
        check(pump_until_done(&sender, &receiver, &wire, &run, 3, 0), "early end: copy finishes");
        NetShareProgress a;
        NetShareProgress b;
        net_share_engine_progress(&sender, &a);
        net_share_engine_progress(&receiver, &b);
        check(a.status == NetShareStatus::ok && b.status == NetShareStatus::ok, "early end: both sides ok");
        check(same_files(&source, &target), "early end: the copy is the same, byte for byte");
        clear_both(&sender, &receiver);
    }
    check(net_share_channel(static_cast<uint8_t>(NetShareMessage::end)) == NetChannel::files &&
              net_share_channel(static_cast<uint8_t>(NetShareMessage::chunk)) == NetChannel::files &&
              net_share_channel(static_cast<uint8_t>(NetShareMessage::progress)) == NetChannel::control,
          "a copy's end goes on the chunks' channel, after the last one");

    // Nothing while the transport says no.
    {
        std::string source = local + "/held.bin";
        make_file(&source, 100000, 2);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 2, &source, 100000, "games/held.bin", 0, &target, &part,
                         &offset),
              "held copy begins");
        for (int i = 0; i < 200; i++)
        {
            pump(&sender, &receiver, &wire, &run, false, 100);
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        check(run.chunk_bytes == 0, "no chunk while may_send is false");
        check(pump_until_done(&sender, &receiver, &wire, &run, 100, 0) && same_files(&source, &target),
              "and it goes once allowed");
        clear_both(&sender, &receiver);
    }

    // Cancelled halfway, then resumed from the part file.
    {
        std::string source = local + "/resume.bin";
        size_t size = 3 * 1024 * 1024;
        make_file(&source, size, 3);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 3, &source, size, "SAVES/core/resume.bin", 0, &target, &part,
                         &offset),
              "copy into SAVES begins (core folder made)");
        pump_until_done(&sender, &receiver, &wire, &run, 4, size / 2);
        net_share_engine_cancel(&sender);
        net_share_engine_cancel(&receiver);
        clear_both(&sender, &receiver);
        check(host_fs_exists(part.c_str()) && !host_fs_exists(target.c_str()), "cancelled: part kept, nothing in place");

        Wire again;
        Run second;
        check(begin_copy(&folders, &sender, &receiver, 4, &source, size, "SAVES/core/resume.bin", 0, &target, &part,
                         &offset) && offset >= size / 2 && offset < size,
              "resumed from the part file");
        check(pump_until_done(&sender, &receiver, &again, &second, 8, 0) && same_files(&source, &target),
              "resumed copy is whole");
        check(second.chunk_bytes == size - offset, "only the rest was sent");
        check(sender.activity >= offset && receiver.activity >= offset,
              "the part hashed first counts as moving, on both sides");
        clear_both(&sender, &receiver);
    }

    // A byte changed on the way.
    {
        std::string source = local + "/bad.bin";
        make_file(&source, 200000, 4);
        Wire wire;
        Run run;
        run.corrupt_chunk = 5;
        check(begin_copy(&folders, &sender, &receiver, 5, &source, 200000, "games/bad.bin", 0, &target, &part,
                         &offset),
              "corrupted copy begins");
        pump_until_done(&sender, &receiver, &wire, &run, 50, 0);
        NetShareProgress a;
        NetShareProgress b;
        net_share_engine_progress(&sender, &a);
        net_share_engine_progress(&receiver, &b);
        check(b.status == NetShareStatus::mismatch && a.status == NetShareStatus::mismatch, "mismatch on both sides");
        // The receiver's why reaches the sender before its result.
        check(b.reason == NetShareReason::damaged && a.reason == NetShareReason::damaged,
              "the receiver's reason (damaged) reaches the sender");
        check(!host_fs_exists(target.c_str()) && !host_fs_exists(part.c_str()), "nothing kept");
        clear_both(&sender, &receiver);
    }

    // The file is shorter than announced (it changed meanwhile).
    {
        std::string source = local + "/short.bin";
        make_file(&source, 50000, 5);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 6, &source, 80000, "games/short.bin", 0, &target, &part,
                         &offset),
              "short copy begins");
        pump_until_done(&sender, &receiver, &wire, &run, 50, 0);
        NetShareProgress a;
        net_share_engine_progress(&sender, &a);
        check(a.finished && a.status == NetShareStatus::failed && run.sender_cancelled,
              "sender fails and cancels");
        check(!host_fs_exists(target.c_str()), "nothing put in place");
        clear_both(&sender, &receiver);
        net_share_discard_put(part.c_str());
    }

    // An empty file, and a chunk out of order.
    {
        std::string source = local + "/empty.bin";
        host_fs_write_file(source.c_str(), "", 0);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 7, &source, 0, "games/empty.bin", 0, &target, &part, &offset) &&
                  pump_until_done(&sender, &receiver, &wire, &run, 10, 0) && host_fs_exists(target.c_str()),
              "empty file copied");
        clear_both(&sender, &receiver);

        check(net_share_begin_put(&folders, "games/order.bin", 100, 0, 0, &target, &part, &offset) == NetShareStatus::ok &&
                  net_share_engine_receive(&receiver, 8, part.c_str(), target.c_str(), 100, 0, 0),
              "receiver for the order check");
        uint8_t bytes[10] = {};
        check(!net_share_engine_on_chunk(&receiver, 9, 0, bytes, 10), "another copy's chunk refused");
        check(!net_share_engine_on_chunk(&receiver, 8, 10, bytes, 10), "a chunk out of order refused");
        NetShareProgress b;
        net_share_engine_progress(&receiver, &b);
        check(b.finished && b.status == NetShareStatus::failed, "and the copy fails");
        clear_both(&sender, &receiver);
        net_share_discard_put(part.c_str());
    }

    // Nothing moves (the sender is held back): the receiver times out.
    {
        std::string source = local + "/stall.bin";
        make_file(&source, 100000, 6);
        Wire wire;
        Run run;
        check(begin_copy(&folders, &sender, &receiver, 10, &source, 100000, "games/stall.bin", 0, &target, &part,
                         &offset),
              "stalled copy begins");
        pump(&sender, &receiver, &wire, &run, true, 1);   // one chunk through
        std::this_thread::sleep_for(std::chrono::milliseconds(100));   // the receiver's worker writes it
        check(!net_share_engine_check_idle(&receiver, 1000.0, NET_SHARE_IDLE_TIMEOUT), "the count starts");
        check(!net_share_engine_check_idle(&receiver, 1000.0 + NET_SHARE_IDLE_TIMEOUT - 1.0, NET_SHARE_IDLE_TIMEOUT),
              "not timed out before the limit");
        pump(&sender, &receiver, &wire, &run, true, 1);   // something moves: the count starts again
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        double moved_at = 1000.0 + NET_SHARE_IDLE_TIMEOUT - 1.0;
        check(!net_share_engine_check_idle(&receiver, moved_at, NET_SHARE_IDLE_TIMEOUT), "a chunk restarts the count");
        check(!net_share_engine_check_idle(&receiver, moved_at + NET_SHARE_IDLE_TIMEOUT - 1.0, NET_SHARE_IDLE_TIMEOUT),
              "counted from the last chunk");
        check(net_share_engine_check_idle(&receiver, moved_at + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "nothing moved for the limit: timed out");
        check(!net_share_engine_check_idle(&receiver, moved_at + 2 * NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "only once");
        NetShareProgress b;
        net_share_engine_progress(&receiver, &b);
        check(b.finished && b.status == NetShareStatus::timed_out, "the receiver's copy ends timed_out");
        uint8_t out[NET_LINK_MAX_PAYLOAD];
        size_t size = 0;
        bool told = false;
        while ((size = net_share_engine_take(&receiver, true, out, sizeof(out))) > 0)
        {
            told = told || out[0] == static_cast<uint8_t>(NetShareMessage::cancel);
            check(out[0] != static_cast<uint8_t>(NetShareMessage::result), "no result after a timeout");
        }
        check(told, "the receiver tells the sender with a cancel");
        net_share_engine_cancel(&sender);
        clear_both(&sender, &receiver);
        check(host_fs_exists(part.c_str()) && !host_fs_exists(target.c_str()), "timed out: part kept to resume");
        net_share_discard_put(part.c_str());
    }

    // The receiver goes quiet: the sender times out and cancels.
    {
        std::string source = local + "/quiet.bin";
        make_file(&source, 100000, 7);
        Wire wire;
        check(begin_copy(&folders, &sender, &receiver, 11, &source, 100000, "games/quiet.bin", 0, &target, &part,
                         &offset),
              "quiet copy begins");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));   // the sender's worker reads the file
        check(!net_share_engine_check_idle(&sender, 50.0, NET_SHARE_IDLE_TIMEOUT), "sender: the count starts");
        check(net_share_engine_check_idle(&sender, 50.0 + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "sender: timed out");
        uint8_t out[NET_LINK_MAX_PAYLOAD];
        size_t size = net_share_engine_take(&sender, true, out, sizeof(out));
        uint32_t why_id = 0;
        NetShareReason why = NetShareReason::none;
        check(size > 0 && net_share_read_why(out, size, &why_id, &why) && why == NetShareReason::stalled,
              "the sender says why first (stalled)");
        size = net_share_engine_take(&sender, true, out, sizeof(out));
        check(size > 0 && out[0] == static_cast<uint8_t>(NetShareMessage::cancel), "the sender cancels");
        NetShareProgress a;
        net_share_engine_progress(&sender, &a);
        check(a.finished && a.status == NetShareStatus::timed_out, "the sender's copy ends timed_out");
        net_share_engine_cancel(&receiver);
        clear_both(&sender, &receiver);
        net_share_discard_put(part.c_str());
    }

    // Held back on purpose (net_share_engine_hold, copy-timeout-remote): a
    // hold restarts the count, so a hold past the limit doesn't end it; once
    // the holds stop, it ends.
    {
        std::string source = local + "/hold.bin";
        make_file(&source, 100000, 8);
        Wire wire;
        check(begin_copy(&folders, &sender, &receiver, 12, &source, 100000, "games/hold.bin", 0, &target, &part,
                         &offset),
              "held copy begins");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));   // the sender's worker reads ahead
        double now = 500.0;
        check(!net_share_engine_check_idle(&sender, now, NET_SHARE_IDLE_TIMEOUT), "hold: the count starts");
        for (int i = 0; i < 3; i++)
        {
            now += NET_SHARE_IDLE_TIMEOUT - 1.0;
            net_share_engine_hold(&sender);
            check(!net_share_engine_check_idle(&sender, now, NET_SHARE_IDLE_TIMEOUT), "hold: not idle");
        }
        check(net_share_engine_check_idle(&sender, now + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "hold: no hold for the limit: timed out");
        net_share_engine_cancel(&receiver);
        clear_both(&sender, &receiver);
        net_share_discard_put(part.c_str());
    }

    // A resumed copy: the other side may still be hashing the part on a slow
    // disk, so it has longer, but only until it answers. Each side alone: the
    // other never sends anything here.
    {
        uint64_t size = 1024 * 1024;
        uint64_t start = size - 2 * NET_SHARE_CHUNK;
        double longer = NET_SHARE_IDLE_TIMEOUT + static_cast<double>(start) / NET_SHARE_SLOW_DISK;
        std::string source = local + "/slow.bin";
        make_file(&source, static_cast<size_t>(size), 8);
        check(net_share_engine_send(&sender, 15, source.c_str(), size, start), "slow peer: the sender begins");
        std::vector<uint8_t> message(NET_SHARE_CHUNK + 64);
        for (int wait = 0; wait < 5000 && sender.moved < size; wait++)
        {
            net_share_engine_take(&sender, true, message.data(), message.size());
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        check(sender.moved == size, "slow peer: the sender sent all it may");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        net_share_engine_take(&sender, true, message.data(), message.size());   // the end
        check(!net_share_engine_check_idle(&sender, 1000.0, NET_SHARE_IDLE_TIMEOUT), "slow peer: the count starts");
        check(!net_share_engine_check_idle(&sender, 1000.0 + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "slow peer: the sender waits longer for the first progress");
        check(net_share_engine_on_progress(&sender, 15, start + NET_SHARE_CHUNK), "slow peer: progress");
        check(!net_share_engine_check_idle(&sender, 2000.0, NET_SHARE_IDLE_TIMEOUT), "slow peer: the count starts again");
        check(net_share_engine_check_idle(&sender, 2000.0 + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "slow peer: after the first progress, the usual limit");

        target = games + "/slow.bin";
        part = net_share_part_path(target.c_str());
        make_file(&part, static_cast<size_t>(start), 8);
        check(net_share_engine_receive(&receiver, 15, part.c_str(), target.c_str(), size, 0, start),
              "slow peer: the receiver begins");
        for (int wait = 0; wait < 5000 && receiver.activity < start; wait++)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        check(!net_share_engine_check_idle(&receiver, 1000.0, NET_SHARE_IDLE_TIMEOUT), "slow peer: the count starts");
        check(!net_share_engine_check_idle(&receiver, 1000.0 + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "slow peer: the receiver waits longer for the first chunk");
        check(net_share_engine_check_idle(&receiver, 1000.0 + longer, NET_SHARE_IDLE_TIMEOUT),
              "slow peer: but not for ever");
        net_share_engine_cancel(&sender);
        net_share_engine_cancel(&receiver);
        clear_both(&sender, &receiver);
        net_share_discard_put(part.c_str());
        host_fs_remove_file(source.c_str());
    }

#if !defined(_WIN32)
    // A resumed copy whose part takes long to hash (sparse: a second or so of
    // work): each side stops within a chunk, cancelled or stopped, and the
    // part is still whole for the next try.
    {
        uint64_t size = 1024ull * 1024 * 1024;
        std::string source = local + "/long.bin";
        target = games + "/long.bin";
        part = net_share_part_path(target.c_str());
        host_fs_write_file(source.c_str(), "x", 1);
        host_fs_write_file(part.c_str(), "x", 1);
        check(truncate(source.c_str(), static_cast<off_t>(size)) == 0 &&
                  truncate(part.c_str(), static_cast<off_t>(size - 1)) == 0,
              "long hash: files made");
        check(net_share_engine_send(&sender, 13, source.c_str(), size, size - 1) &&
                  net_share_engine_receive(&receiver, 13, part.c_str(), target.c_str(), size, 0, size - 1),
              "long hash: both begin");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        check(!net_share_engine_check_idle(&receiver, 1000.0, NET_SHARE_IDLE_TIMEOUT), "long hash: the count starts");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        check(!net_share_engine_check_idle(&receiver, 1000.0 + NET_SHARE_IDLE_TIMEOUT, NET_SHARE_IDLE_TIMEOUT),
              "long hash: not idle while it hashes");
        net_share_engine_cancel(&sender);
        net_share_engine_cancel(&receiver);
        uint64_t hashed[2] = {0, 0};
        NetShareEngine* engines[2] = {&sender, &receiver};
        for (int i = 0; i < 2; i++)
        {
            bool busy = true;
            for (int wait = 0; wait < 5000 && busy; wait++)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                std::lock_guard<std::mutex> guard(engines[i]->lock);
                busy = engines[i]->worker_busy;
                hashed[i] = engines[i]->activity;
            }
            check(!busy && hashed[i] < size - 1, "long hash: cancelled before the end of the part");
        }
        NetShareProgress b;
        net_share_engine_progress(&receiver, &b);
        check(b.status == NetShareStatus::failed && b.reason == NetShareReason::stopped,
              "long hash: it ends as stopped, not as a file that can't be read");
        clear_both(&sender, &receiver);
        uint64_t left = 0;
        uint64_t left_mtime = 0;
        check(host_fs_file_info(part.c_str(), &left, &left_mtime) && left == size - 1, "long hash: the part is kept whole");

        check(net_share_engine_receive(&receiver, 14, part.c_str(), target.c_str(), size, 0, size - 1),
              "long hash: again");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        net_share_engine_stop(&receiver);
        check(receiver.activity < size - 1, "long hash: stopping doesn't wait for the whole part");
        check(host_fs_file_info(part.c_str(), &left, &left_mtime) && left == size - 1 && !host_fs_exists(target.c_str()),
              "long hash: stopped: the part is kept whole");
        net_share_discard_put(part.c_str());
        host_fs_remove_file(source.c_str());
    }
#endif

    net_share_engine_stop(&sender);
    net_share_engine_stop(&receiver);
    return test_result("net share engine");
}
