// Checks access to a device: pairing codes, capabilities, the paired-devices
// file (trust files, an unreadable list), pairing and access end to end over
// loopback (NetAccess and NetClient), the limit on unpaired devices
// waiting, and netplay rooms (the host against bare guest sessions, and a
// guest client's events), and LAN rooms: the host listed on the LAN, a
// NetClient's ask accepted, refused, timed out and banned, a link's guest
// still in at once, and public rooms (their guests asked about, what
// strangers are told). The transport under them is checked in net_test.cpp.
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#if !defined(_WIN32)
#include <sys/stat.h>   // chmod
#include <unistd.h>     // geteuid
#endif

#include "net_access.h"
#include "net_client.h"
#include "net_client_internal.h"   // net_client_on_guest_control: a guest's events without a beacon
#include "net_discovery_list.h"
#include "net_room_list.h"
#include "net_rollback.h"
#include "net_share_link.h"
#include "net_trust.h"
#include "host_fs.h"
#include "net_test_info.h"
#include "test_check.h"

// Pairing codes: nine digits, all of them random (the first three are the
// beacon slot: always 000 would put every pairing in one room).
static void test_pair_codes()
{
    bool valid = true;
    bool slots_vary = false;
    char first_slot[NET_PAIR_SLOT_DIGITS + 1] = {};
    for (int32_t i = 0; i < 64; i++)
    {
        char code[NET_PAIR_CODE_DIGITS + 1];
        valid = valid && net_pair_code_generate(code) && net_pair_code_valid(code);
        if (i == 0)
        {
            std::memcpy(first_slot, code, NET_PAIR_SLOT_DIGITS);
        }
        else if (std::memcmp(first_slot, code, NET_PAIR_SLOT_DIGITS) != 0)
        {
            slots_vary = true;
        }
    }
    check(valid, "codes are 9 digits");
    check(slots_vary, "the slot digits are random too");
}

// Capabilities: independent bits, the message ranges, their names, the old
// ladder's migration, and the messages that carry them.
static void test_caps()
{
    check(net_message_required_cap(16) == NET_CAP_GAMEPAD && net_message_required_cap(63) == NET_CAP_GAMEPAD,
          "16..63 need GAMEPAD");
    check(net_message_required_cap(64) == NET_CAP_STREAM && net_message_required_cap(127) == NET_CAP_STREAM,
          "64..127 need STREAM");
    check(net_message_required_cap(128) == NET_CAP_SETTINGS && net_message_required_cap(191) == NET_CAP_SETTINGS,
          "128..191 need SETTINGS");
    check(net_message_required_cap(NET_MESSAGE_FIRST_SHARE) == NET_CAP_SHARE && net_message_required_cap(255) == NET_CAP_SHARE,
          "192..255 need SHARE");
    check(!net_caps_allow(NET_CAP_STREAM, 16), "STREAM doesn't imply GAMEPAD (independent bits)");
    check(net_caps_allow(NET_CAP_GAMEPAD, NET_MESSAGE_FIRST_ACTION) && net_caps_allow(NET_CAP_STREAM, 18) &&
              net_caps_allow(NET_CAP_SETTINGS, NET_MESSAGE_LAST_ACTION),
          "the action messages (17..19) pass with any of GAMEPAD, STREAM or SETTINGS");
    check(!net_caps_allow(NET_CAP_SHARE, NET_MESSAGE_FIRST_ACTION) && !net_caps_allow(0, 18) &&
              !net_caps_allow(NET_CAP_STREAM, NET_MESSAGE_FIRST_ACTION - 1) &&
              !net_caps_allow(NET_CAP_STREAM, NET_MESSAGE_LAST_ACTION + 1),
          "SHARE or nothing doesn't pass them, and 16 and 20 still need GAMEPAD");
    check(!net_caps_allow(NET_CAP_SETTINGS, NET_MESSAGE_FIRST_SHARE), "SETTINGS doesn't include SHARE");
    check(net_caps_allow(NET_CAP_GAMEPAD | NET_CAP_SHARE, 200) && !net_caps_allow(NET_CAP_GAMEPAD | NET_CAP_SHARE, 130),
          "a set allows exactly its bits");
    check(net_caps_allow(NET_CAPS_ALL, 16) && net_caps_allow(NET_CAPS_ALL, 70) && net_caps_allow(NET_CAPS_ALL, 130) &&
              net_caps_allow(NET_CAPS_ALL, 250),
          "all four allow every range");

    check(net_caps_name(NET_CAP_SHARE | NET_CAP_SETTINGS) == "settings,share", "names in bit order");
    check(net_caps_name(0).empty(), "nothing is an empty list");
    NetCaps parsed = 0;
    check(net_caps_parse("share, gamepad", &parsed) && parsed == (NET_CAP_SHARE | NET_CAP_GAMEPAD), "a list parses");
    check(net_caps_parse("", &parsed) && parsed == 0, "an empty list is nothing");
    parsed = NET_CAP_STREAM;
    check(!net_caps_parse("gamepad,boss", &parsed) && parsed == NET_CAP_STREAM, "an unknown name refuses the list");
    NetCaps old = 0;
    check(net_caps_from_level("gamepad", &old) && old == NET_CAP_GAMEPAD, "old gamepad: GAMEPAD");
    check(net_caps_from_level("stream", &old) && old == (NET_CAP_GAMEPAD | NET_CAP_STREAM), "old stream: + GAMEPAD");
    check(net_caps_from_level("share", &old) && old == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SHARE),
          "old share: the levels below it + SHARE (not SETTINGS)");
    check(net_caps_from_level("full", &old) && old == NET_CAPS_ALL, "old full: everything");
    check(net_caps_from_level("owner", &old) && old == NET_CAPS_ALL, "old owner: everything");
    check(!net_caps_from_level("boss", &old), "an unknown level isn't one");
    NetAppKind kind = NetAppKind::piccolo;
    check(net_app_kind_parse("piccolino", &kind) && kind == NetAppKind::piccolino &&
              std::strcmp(net_app_kind_name(NetAppKind::piccoletto), "piccoletto") == 0,
          "kinds by name");

    NetDeviceInfo host = make_info("HOST", NetAppKind::piccolino, NET_CAP_SHARE | NET_CAP_SETTINGS, 0);
    const char* record = "app=piccolino\nversion=0.4.0\n";
    std::memcpy(host.record, record, std::strlen(record));
    host.record_size = static_cast<uint16_t>(std::strlen(record));
    host.signature_size = 3;
    std::memcpy(host.signature, "sig", 3);
    uint8_t message[NET_PAIR_MAX_MESSAGE] = {};
    size_t size = net_message_write_welcome(message, sizeof(message), NET_CAP_SHARE, &host);
    NetCaps told = 0;
    NetDeviceInfo read;
    check(size > 0 && net_message_read_welcome(message, size, &told, &read) && told == NET_CAP_SHARE &&
              std::strcmp(read.name, "HOST") == 0 && read.kind == NetAppKind::piccolino &&
              read.offers == (NET_CAP_SHARE | NET_CAP_SETTINGS) && read.record_size == host.record_size &&
              std::memcmp(read.record, record, host.record_size) == 0 && read.signature_size == 3,
          "welcome carries the caps and the host's info (build proof included)");
    message[1] = 0x10;   // a bit past the four
    check(!net_message_read_welcome(message, size, &told, &read), "welcome with an unknown bit refused");
    size = net_message_write_hello(message, sizeof(message), &host);
    check(size > 0 && net_message_read_hello(message, size, &read) && std::strcmp(read.name, "HOST") == 0, "hello round trip");
    check(!net_message_read_hello(message, size - 1, &read), "hello cut short refused");
    message[1 + 1 + 4] = 9;   // the kind byte, after the name
    check(!net_message_read_hello(message, size, &read), "hello with an unknown kind refused");
    // A name with a line break and a control byte (written raw, as a hostile
    // device would) reads clean; UTF-8 stays.
    std::snprintf(host.name, sizeof(host.name), "Bad\nName\x01" "end \xC3\xA9");
    size = net_message_write_hello(message, sizeof(message), &host);
    check(size > 0 && net_message_read_hello(message, size, &read) && std::strcmp(read.name, "Bad_Name_end \xC3\xA9") == 0,
          "hello name: line break and control byte replaced, UTF-8 kept");
    check(net_name_clean("a\r\nb").compare("a__b") == 0, "net_name_clean: CR LF");
    NetTrust key_trust;
    uint8_t key_a[NET_KEY_SIZE] = {};
    uint8_t key_b[NET_KEY_SIZE] = {};
    key_a[0] = 1;
    key_b[0] = 2;
    net_trust_add(&key_trust, key_a, "A");
    check(net_trust_has_key_id(&key_trust, key_a) && !net_trust_has_key_id(&key_trust, key_b),
          "net_trust_has_key_id: a trusted key's first bytes");
    size = net_message_write_grant(message, sizeof(message), NET_CAP_GAMEPAD | NET_CAP_STREAM);
    check(size == 5 && net_message_read_grant(message, size, &told) && told == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
          "grant round trip");
    check(net_message_write_pair_ask(message, sizeof(message)) == 1 && net_message_read_pair_ask(message, 1), "pair_ask");
}

struct PairLoop
{
    NetAccess host;
    NetClient client;
    NetClientEvent client_event;   // the last outcome (ready / refused)
    bool client_got = false;
    NetAccessEventType host_last = NetAccessEventType::none;
    uint32_t host_events = 0;
    bool host_got_message = false;
    bool host_got_stream_message = false;
    uint8_t host_last_key[NET_KEY_SIZE] = {};   // the key of the last pad packet's event
    uint32_t host_messages[NET_CHANNEL_COUNT] = {};   // message events that reached the frontend, per channel
    bool host_got_pad_packet = false;   // an input-channel packet of 2 bytes {1, 'p'} reached the frontend
    bool client_got_message = false;
    bool client_got_caps = false;
    bool client_closed = false;
    bool client_unpaired = false;
    bool host_unpaired = false;
    std::string host_unpaired_name;
    bool host_paired = false;
    bool host_got_granted = false;
    NetCaps host_granted = 0;
    bool host_code_expired = false;
    bool host_code_ended = false;   // code_ended: too many wrong guesses at the shown code
    bool host_request_expired = false;   // request_expired
    uint32_t host_expired_peer = NET_NO_PEER;
    // The host's user, played by the test: sees each request's code (and may
    // change the ticks, or refuse).
    bool host_refuses = false;
    bool host_sets_grants = false;
    NetCaps host_grants = 0;
    uint32_t host_requests = 0;
    uint32_t host_retries = 0;
    NetAccessEvent host_request;     // the last pairing_requested
    bool host_request_fresh = false; // its code not typed yet
    // The client's user: types the code the host shows (the request's, or the
    // shown one), mistyping the first `client_mistypes`; or doesn't type.
    bool client_types = true;
    uint32_t client_mistypes = 0;
    uint32_t client_code_needed = 0;
    uint32_t client_retries = 0;
    NetClientEvent client_code_event;
};

static void wrong_code(const char* code, char* out)
{
    std::snprintf(out, NET_PAIR_CODE_DIGITS + 1, "%s", code);
    out[8] = out[8] == '9' ? '0' : static_cast<char>(out[8] + 1);   // the last digit: the slot stays
}

static void pair_pump(PairLoop* loop)
{
    NetAccessEvent host_event;
    while (net_access_poll(&loop->host, &host_event))
    {
        loop->host_last = host_event.type;
        loop->host_events++;
        if (host_event.type == NetAccessEventType::pairing_requested)
        {
            loop->host_requests++;
            loop->host_retries += host_event.retry ? 1 : 0;
            loop->host_request = host_event;
            loop->host_request_fresh = true;
            if (loop->host_refuses)
            {
                net_access_refuse_pairing(&loop->host, host_event.peer);
            }
            else if (loop->host_sets_grants)
            {
                net_access_set_pairing_grants(&loop->host, host_event.peer, loop->host_grants);
            }
        }
        if (host_event.type == NetAccessEventType::paired)
        {
            loop->host_paired = true;
        }
        if (host_event.type == NetAccessEventType::granted)
        {
            loop->host_got_granted = true;
            loop->host_granted = host_event.caps;
        }
        if (host_event.type == NetAccessEventType::code_expired)
        {
            loop->host_code_expired = true;
        }
        if (host_event.type == NetAccessEventType::code_ended)
        {
            loop->host_code_ended = true;
        }
        if (host_event.type == NetAccessEventType::request_expired)
        {
            loop->host_request_expired = true;
            loop->host_expired_peer = host_event.peer;
        }
        if (host_event.type == NetAccessEventType::unpaired)
        {
            loop->host_unpaired = true;
            loop->host_unpaired_name = host_event.info.name;
        }
        if (host_event.type == NetAccessEventType::message)
        {
            loop->host_messages[static_cast<size_t>(host_event.channel)]++;
        }
        if (host_event.type == NetAccessEventType::message && host_event.channel == NetChannel::input &&
            host_event.size == 2 && host_event.data[0] == 1 && host_event.data[1] == 'p')
        {
            loop->host_got_pad_packet = true;
            std::memcpy(loop->host_last_key, host_event.key, NET_KEY_SIZE);
        }
        if (host_event.type == NetAccessEventType::message && host_event.channel == NetChannel::control &&
            host_event.size == 2 && host_event.data[0] == NET_MESSAGE_FIRST_STREAM)
        {
            loop->host_got_stream_message = true;
        }
        if (host_event.type == NetAccessEventType::message && host_event.channel == NetChannel::control &&
            host_event.size == 2 && host_event.data[0] == NET_MESSAGE_FIRST_APP && host_event.data[1] == 'x')
        {
            loop->host_got_message = true;
            const uint8_t reply[] = {9, 9, 9};
            net_access_send(&loop->host, host_event.peer, NetChannel::input, reply, sizeof(reply));
        }
    }
    NetClientEvent event;
    while (net_client_poll(&loop->client, &event))
    {
        if (event.type == NetClientEventType::message && event.channel == NetChannel::input && event.size == 3)
        {
            loop->client_got_message = true;
        }
        else if (event.type == NetClientEventType::closed)
        {
            loop->client_closed = true;
        }
        else if (event.type == NetClientEventType::caps)
        {
            loop->client_got_caps = true;
        }
        else if (event.type == NetClientEventType::unpaired)
        {
            loop->client_unpaired = true;
        }
        else if (event.type == NetClientEventType::code_needed)
        {
            loop->client_code_needed++;
            loop->client_retries += event.retry ? 1 : 0;
            loop->client_code_event = event;
        }
        else
        {
            loop->client_event = event;
            loop->client_got = true;
        }
    }
    // The client's user types what the host's screen shows, once it's asked.
    // (Like a person, only a code that's on the screen now: after a wrong one,
    // the request's new code.)
    if (loop->client_types && loop->client.state == NetClientState::code_wait &&
        (loop->host.showing || loop->host_request_fresh))
    {
        const char* shown = loop->host.showing ? loop->host.shown_code : loop->host_request.code;
        loop->host_request_fresh = false;
        if (net_pair_code_valid(shown))
        {
            char typed[NET_PAIR_CODE_DIGITS + 1];
            std::snprintf(typed, sizeof(typed), "%s", shown);
            if (loop->client_mistypes > 0)
            {
                wrong_code(shown, typed);
                loop->client_mistypes--;
            }
            net_client_enter_code(&loop->client, typed);
        }
    }
}

// Connects and waits for the client's outcome.
static NetClientEvent pair_attempt(PairLoop* loop, NetAddress address, bool pair)
{
    loop->client_got = false;
    loop->client_event = {};
    loop->host_request = {};
    loop->host_request_fresh = false;
    if (!net_client_connect(&loop->client, address, pair))
    {
        check(false, "client connect started");
        return loop->client_event;
    }
    for (int i = 0; i < 300 && !loop->client_got; i++)
    {
        pair_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return loop->client_event;
}

static void pump_for(PairLoop* loop, int milliseconds)
{
    for (int i = 0; i < milliseconds / 10; i++)
    {
        pair_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// Closes the client's connection and waits until both sides saw it close (a
// new connection right away can meet the old one still closing).
static void close_and_wait(PairLoop* loop)
{
    loop->client_closed = false;
    loop->host_last = NetAccessEventType::none;
    net_client_close(&loop->client);
    for (int i = 0; i < 300 && !(loop->client_closed && loop->host_last == NetAccessEventType::closed); i++)
    {
        pair_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    pump_for(loop, 100);
}

static void pump_while(PairLoop* loop, const bool* flag, bool want)
{
    for (int i = 0; i < 200 && *flag != want; i++)
    {
        pair_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// The build check the frontend provides: a record reading "signed" passes.
static bool test_verify_build(void* user, const NetDeviceInfo* info)
{
    (void)user;
    return info->record_size == 6 && std::memcmp(info->record, "signed", 6) == 0;
}

static NetTrustedDevice* host_record(PairLoop* loop, uint32_t index)
{
    return index < loop->host.paired.trust.devices.size() ? &loop->host.paired.trust.devices[index] : nullptr;
}

static void test_trust_files(const char* folder)
{
    // Old lists migrate: the ladder's names become the sets they covered.
    std::string old_list = std::string(folder) + "/old_devices.cfg";
    const char* old_text = "[device:0101010101010101010101010101010101010101010101010101010101010101]\nname = A\nown = true\n"
                           "[device:0202020202020202020202020202020202020202020202020202020202020202]\nname = B\n"
                           "[device:0303030303030303030303030303030303030303030303030303030303030303]\nname = C\naccess = share\n"
                           "[device:0404040404040404040404040404040404040404040404040404040404040404]\nname = D\naccess = stream\n";
    host_fs_write_file(old_list.c_str(), old_text, std::strlen(old_text));
    NetTrust old_trust;
    net_trust_load(&old_trust, old_list.c_str());
    check(old_trust.devices.size() == 4 && old_trust.devices[0].grants == NET_CAPS_ALL &&
              old_trust.devices[1].grants == 0 &&
              old_trust.devices[2].grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SHARE) &&
              old_trust.devices[3].grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
          "old lists migrate: own -> all, nothing -> nothing, share and stream -> what they covered");
    check(net_trust_save(&old_trust, old_list.c_str()), "a migrated list saves");
    NetTrust saved;
    net_trust_load(&saved, old_list.c_str());
    check(saved.devices.size() == 4 && saved.devices[2].grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SHARE),
          "and reads back as grants");
    std::string text;
    uint8_t* bytes = nullptr;
    size_t byte_count = 0;
    if (host_fs_read_file(old_list.c_str(), &bytes, &byte_count))
    {
        text.assign(reinterpret_cast<const char*>(bytes), byte_count);
        delete[] bytes;
    }
    check(text.find("access") == std::string::npos && text.find("grants = gamepad,stream,share") != std::string::npos,
          "saved with grants, no access key");

    // One record per device: the old hosts list merges in, then is renamed.
    std::string devices = std::string(folder) + "/merge_devices.cfg";
    std::string hosts = std::string(folder) + "/merge_hosts.cfg";
    const char* devices_text = "[device:0101010101010101010101010101010101010101010101010101010101010101]\nname = A\n"
                               "grants = gamepad\n";
    const char* hosts_text = "[device:0101010101010101010101010101010101010101010101010101010101010101]\nname = A\n"
                             "access = gamepad\n"
                             "[device:0505050505050505050505050505050505050505050505050505050505050505]\nname = E\n"
                             "access = gamepad\n";
    host_fs_write_file(devices.c_str(), devices_text, std::strlen(devices_text));
    host_fs_write_file(hosts.c_str(), hosts_text, std::strlen(hosts_text));
    std::remove((hosts + ".old").c_str());
    NetTrust merged;
    net_trust_load(&merged, devices.c_str());
    check(net_trust_merge_old_hosts(&merged, devices.c_str(), hosts.c_str()), "the old hosts list merges");
    check(merged.devices.size() == 2 && merged.devices[0].grants == NET_CAP_GAMEPAD && merged.devices[1].name == "E" &&
              merged.devices[1].grants == 0,
          "a device in both keeps its record; a host only we went to may use nothing here");
    check(!host_fs_exists(hosts.c_str()) && host_fs_exists((hosts + ".old").c_str()), "the old file is renamed .old");
    net_trust_load(&saved, devices.c_str());
    check(saved.devices.size() == 2, "the merged list is saved");
}

// Removes an empty folder (std::remove only does on POSIX; host_fs_remove_file
// does on every platform).
static void remove_folder(const char* path)
{
    host_fs_remove_file(path);
}

// A paired-devices file that is there but can't be read (a folder stands in
// for it: opening it fails) is not an empty list: the copy in memory stays,
// nothing is saved over it (a save, even a failed one, advances
// net_trust_generation), and a missing file is still empty.
static void test_unreadable_trust(const char* folder)
{
    std::string path = std::string(folder) + "/unreadable_devices.cfg";
    std::remove(path.c_str());
    remove_folder(path.c_str());   // what an earlier run that failed may have left
    NetTrust list;
    uint8_t key[NET_KEY_SIZE] = {7};
    net_trust_add(&list, key, "Ana");
    check(net_trust_load(&list, path.c_str()) && list.devices.empty(), "a missing file is an empty list");
    net_trust_add(&list, key, "Ana");
    check(net_trust_save(&list, path.c_str()), "a list saved for the next checks");
    NetDeviceInfo info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetKeypair identity;
    net_keypair_generate(&identity);
    NetAccess* access = new NetAccess();
    NetClient* client = new NetClient();
    check(net_access_create(access, 0, &info, &identity, path.c_str()), "host created");
    check(net_client_create(client, &identity, &info, path.c_str()), "client created");
    check(access->paired.trust.devices.size() == 1 && client->paired.trust.devices.size() == 1, "both read the list");

    std::remove(path.c_str());
    check(host_fs_make_directories(path.c_str()), "the file is replaced by something unreadable");
    check(!net_trust_load(&list, path.c_str()) && list.devices.size() == 1, "an unreadable file: false, list kept");
    uint32_t generation = net_trust_generation();
    net_access_set_grants(access, 0, NET_CAP_GAMEPAD);
    net_client_set_grants(client, 0, NET_CAP_SHARE);
    check(access->paired.trust.devices.size() == 1 && access->paired.trust.devices[0].grants == NET_CAP_GAMEPAD &&
              client->paired.trust.devices.size() == 1,
          "the host and the client keep their devices when the load fails");
    check(net_trust_generation() == generation, "and nothing is saved over the file");
    check(!access->paired.readable && !client->paired.readable, "they remember it was unreadable");

    remove_folder(path.c_str());
    NetTrust back;
    net_trust_add(&back, key, "Ana");
    check(net_trust_save(&back, path.c_str()), "the file is back");
    net_access_set_grants(access, 0, NET_CAP_STREAM);
    check(access->paired.readable && net_trust_generation() != generation, "a good load saves again");
    net_access_destroy(access);
    net_client_destroy(client);
    delete access;
    delete client;
}

// The share link says when its paired-devices file couldn't be read: PAIR can
// tell the user with networking off, when there is no NetAccess.
static void test_link_trust_unreadable(const char* folder)
{
    std::string path = std::string(folder) + "/link_unreadable_devices.cfg";
    std::remove(path.c_str());
    remove_folder(path.c_str());
    NetKeypair key;
    net_keypair_generate(&key);
    NetDeviceInfo info = make_info("LINK", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetShareLinkStatus status;

    NetShareLink* link = new NetShareLink();
    check(net_share_link_start(link, &key, &info, path.c_str()), "trust status: link started");
    net_share_link_status(link, &status);
    check(status.trust_readable, "trust status: a missing file reads (an empty list)");
    net_share_link_stop(link);
    delete link;

    check(host_fs_make_directories(path.c_str()), "trust status: the file is something unreadable");
    link = new NetShareLink();
    check(net_share_link_start(link, &key, &info, path.c_str()), "trust status: link started again");
    net_share_link_status(link, &status);
    check(!status.trust_readable, "trust status: an unreadable file is said");
    net_share_link_stop(link);
    delete link;
    remove_folder(path.c_str());
}

// net_open_identity: the identity made once and found again, the old hosts list
// merged into the paired list, never into an unreadable one.
static void test_open_identity(const char* folder)
{
    std::string dir = std::string(folder) + "/open_identity";
    host_fs_make_directories(dir.c_str());
    std::string devices = dir + "/net_devices.cfg";
    std::string hosts = dir + "/net_hosts.cfg";
    std::remove((dir + "/net_identity.cfg").c_str());
    std::remove(devices.c_str());
    remove_folder(devices.c_str());
    std::remove((hosts + ".old").c_str());
    const char* hosts_text = "[device:0505050505050505050505050505050505050505050505050505050505050505]\nname = E\n";
    host_fs_write_file(hosts.c_str(), hosts_text, std::strlen(hosts_text));

    // An unreadable paired list (a folder in its place): no merge.
    check(host_fs_make_directories(devices.c_str()), "open identity: the list is unreadable");
    NetKeypair first;
    std::string devices_path;
    check(net_open_identity(dir.c_str(), &first, &devices_path) && devices_path == devices,
          "open identity: made, and the list's path given");
    check(host_fs_exists(hosts.c_str()), "open identity: the old hosts list waits for a readable list");
    remove_folder(devices.c_str());

    NetKeypair again;
    check(net_open_identity(dir.c_str(), &again, &devices_path), "open identity: opened again");
    check(std::memcmp(first.public_key, again.public_key, NET_KEY_SIZE) == 0, "open identity: the same key");
    NetKeypair third;
    std::string third_path;
    check(net_identity_open(dir.c_str(), &third, &third_path) == NetIdentityLoad::loaded &&
              third_path == devices && std::memcmp(first.public_key, third.public_key, NET_KEY_SIZE) == 0,
          "open identity: the one call says the key was loaded");
    NetTrust trust;
    check(net_trust_load(&trust, devices.c_str()) && trust.devices.size() == 1 && trust.devices[0].name == "E",
          "open identity: the old hosts list merged into the paired list");
    check(!host_fs_exists(hosts.c_str()) && host_fs_exists((hosts + ".old").c_str()),
          "open identity: and renamed .old");
}

// The paired list's per-device address and beacon: written only when known,
// read back; a file without them (older builds) reads as before; a host name in
// `address` is not looked up.
static void test_trust_reach(const char* folder)
{
    std::string path = std::string(folder) + "/reach_devices.cfg";
    NetTrust trust;
    uint8_t a[NET_KEY_SIZE] = {0xa};
    uint8_t b[NET_KEY_SIZE] = {0xb};
    uint8_t c[NET_KEY_SIZE] = {0xc};
    net_trust_add(&trust, a, "A");
    net_trust_add(&trust, b, "B");
    net_trust_add(&trust, c, "C");
    net_address_from_text("192.168.1.10", 55420, &trust.devices[0].address);
    trust.devices[0].beacon = "beacon.example.org:55430";
    net_address_from_text("2001:db8::5", 55421, &trust.devices[1].address);
    check(net_trust_save(&trust, path.c_str()), "reach: saved");
    NetTrust back;
    check(net_trust_load(&back, path.c_str()) && back.devices.size() == 3, "reach: read back");
    check(net_address_equal(back.devices[0].address, trust.devices[0].address) &&
              back.devices[0].beacon == "beacon.example.org:55430",
          "reach: an IPv4 address and a beacon");
    check(net_address_equal(back.devices[1].address, trust.devices[1].address) && back.devices[1].beacon.empty(),
          "reach: an IPv6 address, no beacon");
    check(back.devices[2].address.port == 0 && back.devices[2].beacon.empty(), "reach: neither");
    std::string text;
    uint8_t* bytes = nullptr;
    size_t byte_count = 0;
    if (host_fs_read_file(path.c_str(), &bytes, &byte_count))
    {
        text.assign(reinterpret_cast<const char*>(bytes), byte_count);
        delete[] bytes;
    }
    size_t c_section = text.find("[device:0c");
    check(c_section != std::string::npos && text.find("address", c_section) == std::string::npos &&
              text.find("beacon", c_section) == std::string::npos,
          "reach: nothing written for a device with neither");

    const char* old_text = "[device:0101010101010101010101010101010101010101010101010101010101010101]\nname = OLD\n"
                           "grants = gamepad\n"
                           "[device:0202020202020202020202020202020202020202020202020202020202020202]\nname = NAME\n"
                           "address = example.invalid\nport = 55420\n";
    host_fs_write_file(path.c_str(), old_text, std::strlen(old_text));
    check(net_trust_load(&back, path.c_str()) && back.devices.size() == 2 && back.devices[0].address.port == 0 &&
              back.devices[0].grants == NET_CAP_GAMEPAD,
          "reach: an older file reads as before");
    check(back.devices[1].address.port == 0, "reach: a name in address is not looked up");
}

static void test_pairing(const char* folder)
{
    std::string host_trust = std::string(folder) + "/host_devices.cfg";
    std::string client_trust = std::string(folder) + "/client_devices.cfg";
    std::string identity_path = std::string(folder) + "/identity.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    std::remove(identity_path.c_str());

    NetKeypair host_key;
    NetKeypair client_key;
    check(net_identity_load_or_create(identity_path.c_str(), &host_key), "identity created");
    NetKeypair again;
    check(net_identity_load_or_create(identity_path.c_str(), &again), "identity loaded");
    check(std::memcmp(host_key.public_key, again.public_key, NET_KEY_SIZE) == 0, "the same identity comes back");
    net_keypair_generate(&client_key);

    // A piccolo (offers everything, uses FILE TRANSFER and SETTINGS) and a
    // piccoletto (offers nothing, uses GAMEPAD, STREAM and SETTINGS).
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL,
                                        NET_CAP_SHARE | NET_CAP_SETTINGS);
    NetDeviceInfo client_info = make_info("Ana's phone", NetAppKind::piccoletto, 0,
                                          NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS);
    PairLoop* loop = new PairLoop();
    check(net_access_create(&loop->host, 0, &host_info, &host_key, host_trust.c_str()), "access host created");
    check(net_client_create(&loop->client, &client_key, &client_info, client_trust.c_str()), "client created");
    net_access_set_verify_build(&loop->host, test_verify_build, nullptr);
    net_client_set_verify_build(&loop->client, test_verify_build, nullptr);
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&loop->host.session.host), &address);

    NetClientEvent result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::not_paired,
          "not paired, not asking: refused (not_paired)");

    // The host's user refuses: refused, and that device isn't asked about again.
    loop->host_refuses = true;
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::refused,
          "the host refuses: refused (refused)");
    check(loop->host_requests == 1 && std::strcmp(loop->host_request.info.name, "Ana's phone") == 0 &&
              loop->host_request.info.kind == NetAppKind::piccoletto && net_pair_code_valid(loop->host_request.code),
          "the host saw the request: the device's name and kind, and a code of its own to show");
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::pairing_closed &&
              loop->host_requests == 1,
          "refused once: not asked again (pairing_closed)");
    loop->host_refuses = false;
    loop->host.refused_keys.clear();   // as a new NetAccess (restart) would be

    // Refused after the code was typed: the client's answer, already on its
    // way when the refusal leaves, pairs nothing.
    loop->client_got = false;
    check(net_client_connect(&loop->client, address, true), "connect to pair, refused late");
    uint32_t late = NET_NO_PEER;
    for (int i = 0; i < 400 && late == NET_NO_PEER; i++)
    {
        pair_pump(loop);
        for (uint32_t p = 0; p < NET_MAX_PEERS && late == NET_NO_PEER; p++)
        {
            late = loop->host.peers[p].state == NetAccessPeerState::pairing ? p : NET_NO_PEER;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    check(late != NET_NO_PEER, "refused late: the code was typed");
    if (late != NET_NO_PEER)
    {
        net_access_refuse_pairing(&loop->host, late);
    }
    pump_for(loop, 1500);
    check(!loop->host_paired && loop->host.paired.trust.devices.empty() && loop->client.state == NetClientState::idle,
          "refused late: nothing is paired");
    loop->host.refused_keys.clear();
    loop->client_got = false;

    // Closed by us while it connected through the beacon: it ends there, no
    // WebRTC through the signaling.
    NetAddress nobody;
    net_address_from_text("127.0.0.1", 9, &nobody);
    check(net_client_connect(&loop->client, nobody, false), "cancelled: connecting");
    loop->client.via_beacon = true;
    net_client_set_signal(&loop->client, "ws://127.0.0.1:9/", "");
    net_client_close(&loop->client);
    bool signaled = false;
    for (int i = 0; i < 20; i++)
    {
        NetClientEvent event;
        net_client_poll(&loop->client, &event);
        signaled = signaled || loop->client.via_signal;
    }
    check(loop->client.state == NetClientState::idle && !signaled, "cancelled: it stays cancelled");
    net_client_set_signal(&loop->client, "", "");
    loop->client_got = false;

    // Nobody types: the request waits, with the default ticks; going away closes it.
    loop->client_types = false;
    loop->client_got = false;
    loop->client_code_needed = 0;
    check(net_client_connect(&loop->client, address, true), "connect to pair");
    pump_for(loop, 400);
    check(!loop->client_got && loop->client_code_needed == 1 &&
              std::strcmp(loop->client_code_event.host.name, "Living room") == 0,
          "the client is asked for the code, with the host's name to show");
    check(std::memcmp(loop->client_code_event.host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "code_needed carries the host's key");
    check(loop->host_request.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
          "default ticks: what it uses and we offer, without SETTINGS for an unsigned build");
    check(!loop->host_request.signed_build, "an unsigned build is reported unsigned");
    net_client_close(&loop->client);
    pump_for(loop, 200);
    check(loop->host_last == NetAccessEventType::closed, "a request that goes: closed (the dialog closes)");

    // Nobody types for 5 minutes: request_expired (PAIRING TIMED OUT there),
    // then the request's closed; the client is closed.
    loop->client_got = false;
    loop->host_request = {};
    check(net_client_connect(&loop->client, address, true), "connect to pair, nobody types");
    pump_for(loop, 400);
    uint32_t asking = loop->host_request.peer;
    check(asking < NET_MAX_PEERS && loop->host.peers[asking].state == NetAccessPeerState::requested,
          "the request waits");
    if (asking < NET_MAX_PEERS)
    {
        loop->host_request_expired = false;
        loop->host_last = NetAccessEventType::none;
        loop->host.peers[asking].since -= NET_ACCESS_REQUEST_SECONDS + 1.0;
        pump_while(loop, &loop->host_request_expired, true);
        check(loop->host_request_expired && loop->host_expired_peer == asking,
              "a request that waited 5 minutes: request_expired, for its peer");
        pump_for(loop, 300);
        check(loop->host_last == NetAccessEventType::closed, "then its closed (the dialog closes)");
        check(loop->client_got && loop->client_event.type == NetClientEventType::refused &&
                  loop->client.state == NetClientState::idle,
              "the client is closed");
    }
    loop->client_types = true;

    // Mistyped twice, then right: the host makes a new code each time; the
    // same connection pairs, with the ticks the host's user set.
    loop->client_mistypes = 2;
    loop->host_requests = 0;
    loop->host_retries = 0;
    loop->client_retries = 0;
    loop->host_sets_grants = true;
    loop->host_grants = NET_CAP_GAMEPAD | NET_CAP_SETTINGS | NET_CAP_SHARE;   // SHARE: not something it uses
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::ready && result.newly_paired, "right code at the third try: paired");
    check(loop->host_retries == 2 && loop->host_requests == 3 && loop->client_retries == 2,
          "two wrong codes: two new codes on the host, the client asked twice more");
    check(result.caps == (NET_CAP_GAMEPAD | NET_CAP_SETTINGS) && loop->client.caps == result.caps,
          "the client may use what the host's user ticked, kept to what it uses");
    check(std::strcmp(result.host.name, "Living room") == 0 && result.host.kind == NetAppKind::piccolo &&
              result.host.offers == NET_CAPS_ALL,
          "the client knows the host's name, kind and offers");
    check(std::memcmp(result.host_key, host_key.public_key, NET_KEY_SIZE) == 0, "ready carries the host's key");
    pump_for(loop, 100);
    check(loop->host_paired, "host reported the new device");
    NetTrustedDevice* record = host_record(loop, 0);
    check(loop->host.paired.trust.devices.size() == 1 && record != nullptr && record->name == "Ana's phone" &&
              record->kind == NetAppKind::piccoletto && record->grants == (NET_CAP_GAMEPAD | NET_CAP_SETTINGS),
          "host keeps the device: name, kind, grants");
    check(record != nullptr && std::memcmp(record->key, client_key.public_key, NET_KEY_SIZE) == 0,
          "host trusts the client's key");
    check(loop->client.paired.trust.devices.size() == 1 && loop->client.paired.trust.devices[0].name == "Living room" &&
              loop->client.paired.trust.devices[0].granted == (NET_CAP_GAMEPAD | NET_CAP_SETTINGS) &&
              loop->client.paired.trust.devices[0].grants == 0,
          "client keeps the host: what it was granted, nothing granted back yet");
    loop->host_sets_grants = false;

    // The client's last screen: what the host may use on it, told at once.
    net_client_set_grants(&loop->client, 0, NET_CAP_SHARE);
    pump_while(loop, &loop->host_got_granted, true);
    check(loop->host_got_granted && loop->host_granted == NET_CAP_SHARE, "the host is told what it may use there");
    check(host_record(loop, 0) != nullptr && host_record(loop, 0)->granted == NET_CAP_SHARE,
          "and keeps it in the same record");
    NetTrust saved;
    net_trust_load(&saved, host_trust.c_str());
    check(saved.devices.size() == 1 && saved.devices[0].granted == NET_CAP_SHARE &&
              saved.devices[0].grants == (NET_CAP_GAMEPAD | NET_CAP_SETTINGS),
          "both directions on disk, one record");

    const uint8_t hello[] = {NET_MESSAGE_FIRST_APP, 'x'};
    check(net_client_send(&loop->client, NetChannel::control, hello, sizeof(hello)), "app message sent");
    pump_while(loop, &loop->client_got_message, true);
    check(loop->host_got_message && loop->client_got_message, "app messages both ways");
    const uint8_t sneaky[] = {static_cast<uint8_t>(NetMessage::welcome), 0};
    check(!net_client_send(&loop->client, NetChannel::control, sneaky, sizeof(sneaky)),
          "the app can't send pairing messages");

    // Reconnecting under a new name: the host's record follows it.
    net_client_close(&loop->client);
    pump_for(loop, 200);
    net_device_info_set_name(&loop->client.info, "ANA'S NEW PHONE");
    loop->host_got_granted = false;
    result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::ready && !result.newly_paired, "paired device welcomed without pairing");
    check(result.caps == (NET_CAP_GAMEPAD | NET_CAP_SETTINGS), "welcomed with what it was given");
    pump_for(loop, 100);
    check(host_record(loop, 0) != nullptr && host_record(loop, 0)->name == "ANA'S NEW PHONE",
          "the device's new name replaces the old one");
    check(loop->host_got_granted && loop->host_granted == NET_CAP_SHARE, "its grant comes again at every connection");

    // A STREAM message without STREAM is dropped; given it, it goes through.
    const uint8_t stream_message[] = {NET_MESSAGE_FIRST_STREAM, 's'};
    check(net_client_send(&loop->client, NetChannel::control, stream_message, sizeof(stream_message)),
          "stream message sent");
    pump_for(loop, 200);
    check(!loop->host_got_stream_message && loop->host.dropped_by_access == 1, "no STREAM: stream message dropped");
    loop->client_got_caps = false;
    net_access_set_grants(&loop->host, 0, NET_CAPS_ALL);
    pump_while(loop, &loop->client_got_caps, true);
    check(loop->client_got_caps && loop->client.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS),
          "the client is told: everything granted, kept to what it uses (no SHARE)");
    net_client_send(&loop->client, NetChannel::control, stream_message, sizeof(stream_message));
    pump_while(loop, &loop->host_got_stream_message, true);
    check(loop->host_got_stream_message, "with STREAM: stream message delivered");
    net_trust_load(&saved, host_trust.c_str());
    check(saved.devices.size() == 1 && saved.devices[0].grants == NET_CAPS_ALL, "grants saved");

    // The input channel needs GAMEPAD too: a pad packet from a device granted
    // no GAMEPAD is dropped and counted; granted it, it goes through. The
    // message carries the device's key (the index may change under a reader).
    uint32_t dropped_before = loop->host.dropped_by_access;
    loop->client_got_caps = false;
    net_access_set_grants(&loop->host, 0, NET_CAP_SETTINGS | NET_CAP_STREAM);
    pump_while(loop, &loop->client_got_caps, true);
    const uint8_t pad_packet[] = {1, 'p'};
    loop->host_got_pad_packet = false;
    check(net_client_send(&loop->client, NetChannel::input, pad_packet, sizeof(pad_packet)), "pad packet sent");
    pump_for(loop, 200);
    check(!loop->host_got_pad_packet && loop->host.dropped_by_access == dropped_before + 1,
          "no GAMEPAD: pad packet dropped and counted");
    loop->client_got_caps = false;
    net_access_set_grants(&loop->host, 0, NET_CAPS_ALL);
    pump_while(loop, &loop->client_got_caps, true);
    net_client_send(&loop->client, NetChannel::input, pad_packet, sizeof(pad_packet));
    pump_while(loop, &loop->host_got_pad_packet, true);
    check(loop->host_got_pad_packet, "with GAMEPAD: pad packet delivered");
    check(std::memcmp(loop->host_last_key, client_key.public_key, NET_KEY_SIZE) == 0,
          "the message event carries the device's key");

    // Every channel is gated, not only input and control. This device uses no
    // SHARE (so its effective caps never include it), but has GAMEPAD, STREAM
    // and SETTINGS: a share request, a share chunk and a stream message on
    // input, stream and files are dropped and counted; on control the share
    // request is, the stream message isn't.
    const uint8_t share_request[] = {192, 0, 0, 0, 0};
    const uint8_t share_chunk[] = {198, 0, 0, 0, 0};
    const uint8_t stream_start[] = {NET_MESSAGE_FIRST_STREAM, 's'};
    const uint8_t* probes[3] = {share_request, share_chunk, stream_start};
    const size_t probe_sizes[3] = {sizeof(share_request), sizeof(share_chunk), sizeof(stream_start)};
    const NetChannel gated[3] = {NetChannel::input, NetChannel::stream, NetChannel::files};
    pump_for(loop, 100);
    for (size_t c = 0; c < 3; c++)
    {
        for (size_t m = 0; m < 3; m++)
        {
            uint32_t before = loop->host.dropped_by_access;
            uint32_t got = loop->host_messages[static_cast<size_t>(gated[c])];
            net_client_send(&loop->client, gated[c], probes[m], probe_sizes[m]);
            pump_for(loop, 100);
            check(loop->host_messages[static_cast<size_t>(gated[c])] == got && loop->host.dropped_by_access == before + 1,
                  "no SHARE: a share or stream message on input / stream / files is dropped and counted");
        }
    }
    uint32_t control_before = loop->host_messages[static_cast<size_t>(NetChannel::control)];
    net_client_send(&loop->client, NetChannel::control, share_request, sizeof(share_request));
    pump_for(loop, 100);
    check(loop->host_messages[static_cast<size_t>(NetChannel::control)] == control_before,
          "no SHARE: a share request on control is dropped");

    // With SHARE (the device now uses it, reconnected): the share request goes
    // through on control, the chunk on files; on the other channels they still don't.
    net_client_close(&loop->client);
    pump_for(loop, 200);
    NetCaps uses_before = loop->client.info.uses;
    loop->client.info.uses = NET_CAPS_ALL;
    result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::ready && (result.caps & NET_CAP_SHARE) != 0, "reconnected with SHARE");
    pump_for(loop, 100);
    uint32_t input_before = loop->host_messages[static_cast<size_t>(NetChannel::input)];
    uint32_t stream_before = loop->host_messages[static_cast<size_t>(NetChannel::stream)];
    uint32_t files_before = loop->host_messages[static_cast<size_t>(NetChannel::files)];
    control_before = loop->host_messages[static_cast<size_t>(NetChannel::control)];
    net_client_send(&loop->client, NetChannel::control, share_request, sizeof(share_request));
    net_client_send(&loop->client, NetChannel::files, share_chunk, sizeof(share_chunk));
    net_client_send(&loop->client, NetChannel::files, stream_start, sizeof(stream_start));   // not a share type
    net_client_send(&loop->client, NetChannel::input, share_request, sizeof(share_request));
    net_client_send(&loop->client, NetChannel::stream, share_chunk, sizeof(share_chunk));
    pump_for(loop, 200);
    check(loop->host_messages[static_cast<size_t>(NetChannel::control)] == control_before + 1,
          "with SHARE: the share request on control is delivered");
    check(loop->host_messages[static_cast<size_t>(NetChannel::files)] == files_before + 1,
          "with SHARE: the chunk on files is delivered, a stream message on files is not");
    check(loop->host_messages[static_cast<size_t>(NetChannel::input)] == input_before &&
              loop->host_messages[static_cast<size_t>(NetChannel::stream)] == stream_before,
          "with SHARE: share messages on input and stream are still dropped");
    loop->client.info.uses = uses_before;

    loop->client_closed = false;
    net_access_remove_device(&loop->host, 0);
    pump_while(loop, &loop->client_closed, true);
    check(loop->client_closed, "removing the device closes its connection");
    check(loop->client_unpaired && loop->client.paired.trust.devices.empty(),
          "a connected device is told: it forgets the host too");
    pump_for(loop, 100);
    check(loop->host_last == NetAccessEventType::closed, "and the host reports it closed (its pads can go)");
    result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::not_paired,
          "a removed device is refused");

    // A host that knows our key but whose key we don't know (an impostor
    // that copied the list, say): refused even though it welcomes us.
    NetTrust impostor;
    net_trust_add(&impostor, client_key.public_key, "Ana's phone");
    impostor.devices[0].grants = NET_CAP_GAMEPAD;
    net_trust_save(&impostor, host_trust.c_str());
    result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::unknown_host,
          "unknown host refused");
    // Its connection closes first (the client closes it): both sides closing
    // at once leaves ENet peers stuck until they time out.
    pump_for(loop, 300);
    impostor.devices.clear();
    net_trust_save(&impostor, host_trust.c_str());
    pump_for(loop, 50);

    // GENERATE PAIRING CODE: the host shows a code first; the client types it
    // and pairs with no request, granted the shown ticks ∩ what it uses.
    char shown[NET_PAIR_CODE_DIGITS + 1];
    check(net_access_show_code(&loop->host, NET_CAPS_ALL, shown) && net_pair_code_valid(shown), "a code is shown");
    loop->host_requests = 0;
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::ready && result.newly_paired, "the shown code pairs");
    check(loop->host_requests == 0, "no request dialog: the user already sees the code");
    check(!loop->host.showing, "one code, one device: it ends once a device paired with it");
    check(result.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
          "shown ticks ∩ what it uses, FILE TRANSFER and SETTINGS off for an unsigned build");
    close_and_wait(loop);

    // Unpairing from the client, connected: the host forgets it too.
    result = pair_attempt(loop, address, false);
    check(result.type == NetClientEventType::ready, "reconnected");
    pump_for(loop, 100);
    check(loop->host.paired.trust.devices.size() == 1 && loop->client.paired.trust.devices.size() == 1, "both lists have it");
    loop->client_closed = false;
    loop->host_unpaired = false;
    check(net_client_unpair(&loop->client, 0), "client unpairs");
    check(loop->client.paired.trust.devices.empty(), "the client forgot the host at once");
    for (int i = 0; i < 200 && !(loop->host_unpaired && loop->host_last == NetAccessEventType::closed); i++)
    {
        pair_pump(loop);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(loop->host_unpaired && loop->host_unpaired_name == "ANA'S NEW PHONE", "the host is told who unpaired");
    check(loop->host.paired.trust.devices.empty(), "and forgets it");
    net_trust_load(&saved, host_trust.c_str());
    check(saved.devices.empty(), "the host's list on disk too");

    // A signed build: SETTINGS is ticked by default (only FILE TRANSFER is
    // what it doesn't use).
    const char* proof = "signed";
    std::memcpy(loop->client.info.record, proof, 6);
    loop->client.info.record_size = 6;
    loop->client_types = false;
    loop->host_request = {};
    check(net_client_connect(&loop->client, address, true), "a signed build asks");
    pump_for(loop, 300);
    check(loop->host_request.signed_build && loop->host_request.caps == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS),
          "a signed build: reported signed, SETTINGS ticked by default");
    net_client_close(&loop->client);
    pump_for(loop, 200);
    loop->client_types = true;
    loop->client.info.record_size = 0;

    // Five wrong codes on one connection: refused (wrong_code).
    loop->client_mistypes = NET_PAIRING_MAX_FAILURES;
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::wrong_code,
          "five wrong codes: refused (wrong_code)");
    loop->client_mistypes = 0;
    pump_for(loop, 200);

    // A shown code ends after NET_PAIR_SHOWN_CODE_MAX_FAILURES wrong attempts
    // in total, over every connection: the limit of 5 per connection alone let
    // a device connect again for 5 more.
    char guessed[NET_PAIR_CODE_DIGITS + 1];
    check(net_access_show_code(&loop->host, NET_CAPS_ALL, guessed), "a code is shown to be guessed at");
    loop->host_code_ended = false;
    loop->client_mistypes = NET_PAIRING_MAX_FAILURES;
    result = pair_attempt(loop, address, true);
    check(result.type == NetClientEventType::refused && result.refusal == NetClientRefusal::wrong_code,
          "shown code, first connection: five wrong guesses, refused");
    pump_for(loop, 300);
    check(loop->host.showing && loop->host.shown_attempts == NET_PAIRING_MAX_FAILURES && !loop->host_code_ended,
          "five guesses counted against the shown code, which still stands");
    loop->client_mistypes = NET_PAIRING_MAX_FAILURES;
    result = pair_attempt(loop, address, true);   // a new connection: five more, the tenth ends the code
    pump_for(loop, 300);
    check(loop->host_code_ended, "the tenth wrong guess, on another connection, ends the code and reports code_ended");
    check(!loop->host.showing && loop->host.shown_attempts == 0 && !net_pair_code_valid(loop->host.shown_code),
          "the code is gone and the counter with it");
    loop->client_mistypes = 0;
    check(loop->host.paired.trust.devices.empty(), "nobody paired");
    // The ended code is not accepted any more: a device that asks now is a
    // request of its own, with a new code of its own (not the shown one).
    loop->client_types = false;
    loop->host_requests = 0;
    loop->host_request = {};
    check(net_client_connect(&loop->client, address, true), "a device asks after the code ended");
    pump_for(loop, 400);
    check(loop->host_requests == 1 && !loop->host_request.retry && std::strcmp(loop->host_request.code, guessed) != 0,
          "it is asked for a request code, not the ended one");
    net_client_close(&loop->client);
    pump_for(loop, 300);
    loop->client_types = true;
    check(net_access_show_code(&loop->host, NET_CAPS_ALL, guessed), "another code is shown");
    check(loop->host.shown_attempts == 0, "a new shown code starts from 0");
    loop->host_code_ended = false;
    loop->client_mistypes = NET_PAIRING_MAX_FAILURES;
    result = pair_attempt(loop, address, true);
    pump_for(loop, 300);
    check(loop->host.shown_attempts == NET_PAIRING_MAX_FAILURES && loop->host.showing && !loop->host_code_ended,
          "the new code counts from 0: five guesses, still shown, no code_ended");
    loop->client_mistypes = 0;
    net_access_end_code(&loop->host);
    pump_for(loop, 200);

    // A device waiting with the shown code takes the ticks as they are now,
    // and ends with the code: the user unticks after it connected; then
    // cancels, or the code is replaced.
    char first_code[NET_PAIR_CODE_DIGITS + 1];
    char second_code[NET_PAIR_CODE_DIGITS + 1];
    loop->client_types = false;
    for (int round = 0; round < 2; round++)
    {
        check(net_access_show_code(&loop->host, NET_CAPS_ALL, first_code), "a code shown for a waiting device");
        check(net_client_connect(&loop->client, address, true), "a device asks while the code is shown");
        pump_for(loop, 300);
        NetAccessPeer* waiting = nullptr;
        for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
        {
            if (loop->host.peers[i].shown_code && loop->host.peers[i].state == NetAccessPeerState::requested)
            {
                waiting = &loop->host.peers[i];
            }
        }
        check(waiting != nullptr && waiting->grants == (NET_CAP_GAMEPAD | NET_CAP_STREAM),
              "it waits with the ticks as they were");
        if (waiting == nullptr)
        {
            break;
        }
        net_access_set_shown_grants(&loop->host, NET_CAP_GAMEPAD);
        check(waiting->grants == NET_CAP_GAMEPAD, "the user's new ticks reach the device already waiting");
        if (round == 0)
        {
            net_access_end_code(&loop->host);
        }
        else
        {
            check(net_access_show_code(&loop->host, NET_CAPS_ALL, second_code), "the code is replaced");
        }
        check(waiting->state == NetAccessPeerState::none && !waiting->shown_code,
              "the pairing that took the old code ends with it");
        pump_for(loop, 300);
        check(loop->host.paired.trust.devices.empty(), "nothing was stored for it");
        net_client_close(&loop->client);
        pump_for(loop, 300);
        net_access_end_code(&loop->host);
    }
    loop->client_types = true;

    // The shown code's time runs out (5 minutes): it's gone.
    loop->host_code_expired = false;
    check(net_access_show_code(&loop->host, NET_CAP_GAMEPAD, shown), "another code shown");
    loop->host.shown_since -= NET_ACCESS_REQUEST_SECONDS + 1.0;
    pump_while(loop, &loop->host_code_expired, true);
    check(loop->host_code_expired && !loop->host.showing, "the shown code expires after 5 minutes");
    check(NET_ACCESS_REQUEST_SECONDS == 300.0, "requests and shown codes wait 5 minutes");
    check(NET_PAIR_WAIT_SECONDS == 300 && NET_ACCESS_REQUEST_SECONDS == NET_PAIR_WAIT_SECONDS,
          "every pairing wait is the one constant");

    net_client_destroy(&loop->client);
    net_access_destroy(&loop->host);
    delete loop;
}

// Devices that are not paired never cost a paired one its place. Many clients,
// each with its own key: the first ones unpaired (they ask to pair and wait),
// the others paired (their keys are in the host's file, the host's key in
// theirs). The transport has NET_MAX_PEERS places (32: paired links don't take
// one of the 8 sessions'); bare ENet connections that never finish their
// handshake fill it up to the last ones.
constexpr uint32_t WAIT_CLIENTS = 12;
constexpr uint32_t WAIT_FILLERS = NET_MAX_PEERS;

struct WaitLoop
{
    NetAccess host;
    NetClient* clients[WAIT_CLIENTS] = {};
    NetKeypair keys[WAIT_CLIENTS];
    NetClientEvent last[WAIT_CLIENTS];   // the last event that was not a code request
    bool ready[WAIT_CLIENTS] = {};
    bool closed[WAIT_CLIENTS] = {};
    uint32_t host_requests = 0;
    NetHost fillers[WAIT_FILLERS];   // bare ENet clients: they hold a place, never a session
    uint32_t filler_count = 0;
};

static void wait_pump(WaitLoop* loop, int milliseconds)
{
    for (int step = 0; step < milliseconds / 10; step++)
    {
        NetAccessEvent host_event;
        while (net_access_poll(&loop->host, &host_event))
        {
            loop->host_requests += host_event.type == NetAccessEventType::pairing_requested ? 1u : 0u;
        }
        for (uint32_t i = 0; i < WAIT_CLIENTS; i++)
        {
            NetClientEvent event;
            while (net_client_poll(loop->clients[i], &event))
            {
                if (event.type == NetClientEventType::ready)
                {
                    loop->ready[i] = true;
                }
                if (event.type == NetClientEventType::closed || event.type == NetClientEventType::refused)
                {
                    loop->closed[i] = true;
                }
                if (event.type != NetClientEventType::code_needed)
                {
                    loop->last[i] = event;
                }
            }
        }
        for (uint32_t i = 0; i < loop->filler_count; i++)
        {
            NetEvent event;
            while (net_host_poll(&loop->fillers[i], &event))
            {
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

static uint32_t wait_count(const WaitLoop* loop)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeerState state = loop->host.peers[i].state;
        count += (!loop->host.peers[i].closing &&
                  (state == NetAccessPeerState::unpaired || state == NetAccessPeerState::requested ||
                   state == NetAccessPeerState::pairing))
                     ? 1u
                     : 0u;
    }
    return count;
}

static void wait_connect(WaitLoop* loop, uint32_t client, NetAddress address, bool pair, int milliseconds)
{
    loop->ready[client] = false;
    loop->closed[client] = false;
    loop->last[client] = {};
    check(net_client_connect(loop->clients[client], address, pair), "a client starts connecting");
    wait_pump(loop, milliseconds);
}

static void wait_close_all(WaitLoop* loop)
{
    for (uint32_t i = 0; i < WAIT_CLIENTS; i++)
    {
        net_client_close(loop->clients[i]);
    }
    for (int i = 0; i < 100 && net_host_free_slots(&loop->host.session.host) < NET_MAX_PEERS; i++)
    {
        wait_pump(loop, 100);
    }
}

// What the waiting test sees, printed so a failure on another platform says
// where it stood (Windows CI).
static void wait_say(WaitLoop* loop, const char* when)
{
    std::printf("     %s: %u free, %u waiting, fillers %u, client 0 state %d, client 1 state %d\n", when,
                static_cast<unsigned>(net_host_free_slots(&loop->host.session.host)), static_cast<unsigned>(wait_count(loop)),
                static_cast<unsigned>(loop->filler_count), static_cast<int>(loop->clients[0]->state),
                static_cast<int>(loop->clients[1]->state));
}

// Bare connections until `free_places` are left on the host (they sit in the
// handshake: the test makes its deadline long).
static void wait_fill(WaitLoop* loop, NetAddress address, uint32_t free_places)
{
    for (int i = 0; i < 100 && net_host_free_slots(&loop->host.session.host) > free_places; i++)
    {
        uint32_t want = net_host_free_slots(&loop->host.session.host) - free_places;
        for (uint32_t f = 0; f < want && loop->filler_count < WAIT_FILLERS; f++)
        {
            NetHost* filler = &loop->fillers[loop->filler_count];
            uint32_t peer = NET_NO_PEER;
            if (net_host_create_client(filler) && net_host_connect(filler, address, &peer))
            {
                loop->filler_count++;
            }
        }
        wait_pump(loop, 100);
    }
}

static void wait_unfill(WaitLoop* loop)
{
    for (uint32_t i = 0; i < loop->filler_count; i++)
    {
        net_host_destroy(&loop->fillers[i]);
        loop->fillers[i] = NetHost{};
    }
    loop->filler_count = 0;
}

static void test_waiting_limits(const char* folder)
{
    std::string host_trust = std::string(folder) + "/wait_host_devices.cfg";
    std::string identity_path = std::string(folder) + "/wait_identity.cfg";
    std::remove(host_trust.c_str());
    std::remove(identity_path.c_str());
    NetKeypair host_key;
    check(net_identity_load_or_create(identity_path.c_str(), &host_key), "waiting limits: identity created");
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE | NET_CAP_SETTINGS);
    NetDeviceInfo client_info = make_info("Phone", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    WaitLoop* loop = new WaitLoop();
    // Clients 0..3 are not paired; 4..11 are (the host's file knows them all).
    NetTrust host_list;
    for (uint32_t i = 0; i < WAIT_CLIENTS; i++)
    {
        net_keypair_generate(&loop->keys[i]);
        std::string path = std::string(folder) + "/wait_client_" + std::to_string(i) + ".cfg";
        std::remove(path.c_str());
        loop->clients[i] = new NetClient();
        check(net_client_create(loop->clients[i], &loop->keys[i], &client_info, path.c_str()), "waiting limits: client created");
        if (i >= 4)
        {
            uint32_t device = net_trust_add(&host_list, loop->keys[i].public_key, "Phone");
            host_list.devices[device].grants = NET_CAP_GAMEPAD | NET_CAP_STREAM;
            NetTrust client_list;
            uint32_t host_device = net_trust_add(&client_list, host_key.public_key, "Living room");
            client_list.devices[host_device].grants = NET_CAP_GAMEPAD;
            net_trust_save(&client_list, path.c_str());
            net_trust_load(&loop->clients[i]->paired.trust, path.c_str());
        }
    }
    net_trust_save(&host_list, host_trust.c_str());
    check(net_access_create(&loop->host, 0, &host_info, &host_key, host_trust.c_str()), "waiting limits: host created");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&loop->host.session.host), &address);
    check(net_host_free_slots(&loop->host.session.host) == NET_MAX_PEERS, "waiting limits: every place is free at first");

    // (a) At most NET_MAX_WAITING_PEERS unpaired devices at once: the third is
    // refused as it arrives, the first two keep waiting.
    check(NET_MAX_WAITING_PEERS == 2, "two unpaired devices may wait at once");
    wait_connect(loop, 0, address, true, 500);
    wait_connect(loop, 1, address, true, 500);
    check(wait_count(loop) == 2 && loop->clients[0]->state == NetClientState::code_wait &&
              loop->clients[1]->state == NetClientState::code_wait,
          "two unpaired devices wait for their code");
    wait_connect(loop, 2, address, true, 700);
    check(loop->last[2].type == NetClientEventType::refused && loop->last[2].refusal == NetClientRefusal::pairing_closed,
          "a third unpaired device is refused with a clean answer (pairing_closed)");
    check(wait_count(loop) == 2 && loop->clients[0]->state == NetClientState::code_wait &&
              loop->clients[1]->state == NetClientState::code_wait && loop->host_requests == 2,
          "the first two are still waiting, the third never asked the host's user");
    // One leaves: its place waits for another unpaired device again.
    net_client_close(loop->clients[0]);
    wait_pump(loop, 700);
    wait_connect(loop, 3, address, true, 600);
    check(wait_count(loop) == 2 && loop->clients[3]->state == NetClientState::code_wait,
          "when one leaves, another unpaired device may wait");
    wait_close_all(loop);
    check(net_host_free_slots(&loop->host.session.host) == NET_MAX_PEERS, "everyone left: every place is free again");

    // (b) Seven paired devices are in, and handshakes that never finish take
    // the transport's places but one: an unpaired device that takes it is
    // closed (waiting never holds the last place), and the eighth paired
    // device gets in.
    loop->host.session.handshake_seconds = 120.0;
    loop->host_requests = 0;
    for (uint32_t i = 4; i < 11; i++)
    {
        wait_connect(loop, i, address, false, 100);
    }
    wait_pump(loop, 600);
    bool seven = true;
    for (uint32_t i = 4; i < 11; i++)
    {
        seven = seven && loop->ready[i];
    }
    wait_fill(loop, address, 1);
    check(seven && net_host_free_slots(&loop->host.session.host) == 1, "seven paired devices are connected, one place is left");
    wait_connect(loop, 0, address, true, 700);
    check(loop->host_requests == 0 && wait_count(loop) == 0 && loop->clients[0]->state != NetClientState::code_wait,
          "an unpaired device that took the last place is closed (no request reached the host's user)");
    for (int i = 0; i < 50 && net_host_free_slots(&loop->host.session.host) < 1; i++)
    {
        wait_pump(loop, 100);
    }
    wait_connect(loop, 11, address, false, 600);
    check(loop->ready[11], "the eighth paired device gets in");
    wait_unfill(loop);
    wait_close_all(loop);

    // (c) Six paired devices, then two unpaired ones: the second takes the last
    // place, so the older one (the first) is closed and the second stays.
    for (uint32_t i = 4; i < 10; i++)
    {
        wait_connect(loop, i, address, false, 100);
    }
    wait_pump(loop, 600);
    wait_fill(loop, address, 2);
    wait_connect(loop, 0, address, true, 500);
    wait_say(loop, "(c) after the first unpaired one");
    check(loop->clients[0]->state == NetClientState::code_wait && wait_count(loop) == 1,
          "with two places left, one unpaired device waits");
    wait_connect(loop, 1, address, true, 700);
    wait_say(loop, "(c) after the second unpaired one");
    check(loop->clients[1]->state == NetClientState::code_wait && wait_count(loop) == 1 &&
              loop->clients[0]->state != NetClientState::code_wait,
          "the second one took the last place: the oldest waiting one was closed, the newer stays");
    for (int i = 0; i < 50 && net_host_free_slots(&loop->host.session.host) < 1; i++)
    {
        wait_pump(loop, 100);
    }
    wait_connect(loop, 10, address, false, 600);
    check(loop->ready[10], "and a paired device gets in");
    wait_unfill(loop);
    wait_close_all(loop);

    for (uint32_t i = 0; i < WAIT_CLIENTS; i++)
    {
        net_client_destroy(loop->clients[i]);
        delete loop->clients[i];
    }
    net_access_destroy(&loop->host);
    delete loop;
}

// Polls the host (as its frontend would) for `milliseconds`, or until the
// link's status says `state`.
static void link_pump_until(NetAccess* host, NetShareLink* link, NetShareLinkState state, int milliseconds,
                            NetShareLinkStatus* status)
{
    for (int i = 0; i < milliseconds / 10; i++)
    {
        NetAccessEvent event;
        while (net_access_poll(host, &event))
        {
        }
        net_share_link_status(link, status);
        if (status->state == state)
        {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// The host unpairs a connected link: the link's refusal is not_paired after the
// connection closes, not "connection".
static void test_link_unpaired(const char* folder)
{
    std::string host_trust = std::string(folder) + "/link_host_devices.cfg";
    std::string client_trust = std::string(folder) + "/link_client_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    // Paired already, both ways.
    NetTrust trust;
    net_trust_add(&trust, client_key.public_key, "LINK CLIENT");
    trust.devices[0].grants = NET_CAP_SHARE;
    check(net_trust_save(&trust, host_trust.c_str()), "link: host list written");
    trust.devices.clear();
    net_trust_add(&trust, host_key.public_key, "LINK HOST");
    check(net_trust_save(&trust, client_trust.c_str()), "link: client list written");

    NetDeviceInfo host_info = make_info("LINK HOST", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetDeviceInfo client_info = make_info("LINK CLIENT", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetAccess* host = new NetAccess();
    NetShareLink* link = new NetShareLink();
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "link: host created");
    check(net_share_link_start(link, &client_key, &client_info, client_trust.c_str()), "link: started");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &address);
    NetShareLinkStatus status;
    net_share_link_set_name(link, "LINK RENAMED");   // SETTINGS after the link started
    check(net_share_link_connect(link, address, false), "link: connect asked");
    link_pump_until(host, link, NetShareLinkState::ready, 3000, &status);
    check(status.state == NetShareLinkState::ready, "link: connected to the paired host");
    link_pump_until(host, link, NetShareLinkState::off, 200, &status);
    check(host->paired.trust.devices.size() == 1 && host->paired.trust.devices[0].name == "LINK RENAMED",
          "link: the host sees the name set after the link started");
    // The status' lists are copied only when they changed: a mark left in them
    // stays until then. (A reply from the LAN between the two calls is a change.)
    net_share_link_status(link, &status);
    uint32_t lists_revision = status.lists_revision;
    if (status.paired_devices.size() == 1)
    {
        status.paired_devices[0].name = "MARK";
        net_share_link_status(link, &status);
        check(status.paired_devices[0].name == "MARK" || status.lists_revision != lists_revision,
              "link: lists that didn't change aren't copied again");
        check(net_share_link_set_grants(link, 0, NET_CAP_SHARE), "link: the host's grants changed");
        net_share_link_status(link, &status);
        check(status.lists_revision != lists_revision && status.paired_devices.size() == 1 &&
                  status.paired_devices[0].name == "LINK HOST" && status.paired_devices[0].grants == NET_CAP_SHARE,
              "link: and lists that did are");
    }
    net_share_link_set_name(link, "RENAMED AGAIN");
    link->lock.lock();
    check(std::strcmp(link->client.info.name, "LINK RENAMED") == 0,
          "link: a name set while connected waits for the next connection");
    link->lock.unlock();
    link->lock.lock();
    check(link->client.paired.trust.devices.size() == 1 &&
              net_address_equal(link->client.paired.trust.devices[0].address, address) &&
              link->client.paired.trust.devices[0].beacon.empty(),
          "link: the host's record keeps the address it was reached at");
    link->lock.unlock();
    NetTrust on_disk;
    check(net_trust_load(&on_disk, client_trust.c_str()) && on_disk.devices.size() == 1 &&
              net_address_equal(on_disk.devices[0].address, address),
          "link: and so does the file");

    net_access_remove_device(host, 0);
    link_pump_until(host, link, NetShareLinkState::idle, 3000, &status);
    check(status.state == NetShareLinkState::idle && status.refusal == NetClientRefusal::not_paired,
          "link: unpaired by the host while connected: not_paired, kept over the close");
    check(status.paired.empty(), "link: and the host is gone from our list");
    link_pump_until(host, link, NetShareLinkState::off, 300, &status);
    check(status.refusal == NetClientRefusal::not_paired, "link: still not_paired later");

    // A paired device's own beacon: used when the setting is empty.
    NetTrust beacon_list;
    net_trust_add(&beacon_list, host_key.public_key, "LINK HOST");
    beacon_list.devices[0].beacon = "beacon.invalid.";
    check(net_trust_save(&beacon_list, client_trust.c_str()), "link: a record with its beacon");
    link_pump_until(host, link, NetShareLinkState::off, 100, &status);
    check(status.paired.size() == 1, "link: it reloaded the list");
    check(net_share_link_connect_paired(link, 0), "link: connects through the device's own beacon, none set");
    net_share_link_disconnect(link);

    net_share_link_stop(link);
    net_access_destroy(host);
    delete link;
    delete host;
}

// The host's side of test_link_events: its frontend, played by the test.
struct LinkEventsHost
{
    NetAccess* access = nullptr;
    bool       refuses = false;   // refuses each request (else waits)
    char       code[NET_PAIR_CODE_DIGITS + 1] = {};   // the last request's code
    bool       code_fresh = false;
};

// What the host's frontend does with its events: notes each request's code,
// refuses it if told to.
static void link_events_host_poll(LinkEventsHost* host)
{
    NetAccessEvent event;
    while (net_access_poll(host->access, &event))
    {
        if (event.type == NetAccessEventType::pairing_requested)
        {
            std::snprintf(host->code, sizeof(host->code), "%s", event.code);
            host->code_fresh = true;
            if (host->refuses)
            {
                net_access_refuse_pairing(host->access, event.peer);
            }
        }
    }
}

// Polls the host until it has a fresh code, or `milliseconds` passed. The
// client's code_needed can come before the host's test loop has polled the
// request that made it (another thread): the code is only known then.
static bool link_events_wait_code(LinkEventsHost* host, int milliseconds)
{
    std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
    link_events_host_poll(host);
    while (!host->code_fresh && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        link_events_host_poll(host);
    }
    return host->code_fresh;
}

// Polls the host and takes the link's events into `events` (appended) for
// `milliseconds`, or until there are `want` of them.
static void link_events_pump(LinkEventsHost* host, NetShareLink* link, std::vector<NetClientEvent>* events,
                             size_t want, int milliseconds)
{
    std::vector<NetClientEvent> taken;
    std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
    while (events->size() < want && std::chrono::steady_clock::now() < deadline)
    {
        link_events_host_poll(host);
        net_share_link_take_events(link, &taken);
        for (size_t j = 0; j < taken.size(); j++)
        {
            events->push_back(taken[j]);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// net_share_link_take_events: the connection's pairing events in order, with
// the host's key; none for a close we asked for; cleared by a connect; bounded.
static void test_link_events(const char* folder)
{
    std::string host_trust = std::string(folder) + "/events_host_devices.cfg";
    std::string client_trust = std::string(folder) + "/events_client_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    NetDeviceInfo host_info = make_info("EVENTS HOST", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetDeviceInfo client_info = make_info("EVENTS CLIENT", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    LinkEventsHost host;
    host.access = new NetAccess();
    NetShareLink* link = new NetShareLink();
    check(net_access_create(host.access, 0, &host_info, &host_key, host_trust.c_str()), "events: host created");
    check(net_share_link_start(link, &client_key, &client_info, client_trust.c_str()), "events: link started");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&host.access->session.host), &address);
    std::vector<NetClientEvent> events;

    // Pairing on the LAN, one wrong code: code_needed, code_needed (retry), ready.
    check(net_share_link_connect(link, address, true), "events: connect to pair");
    link_events_pump(&host, link, &events, 1, 10000);
    check(events.size() == 1 && events[0].type == NetClientEventType::code_needed && !events[0].retry &&
              std::strcmp(events[0].host.name, "EVENTS HOST") == 0 &&
              std::memcmp(events[0].host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "events: code_needed, with the host's name and key");
    // A full queue drops its oldest: fill it to the brim, then one more comes.
    link->lock.lock();
    for (uint32_t i = 1; i < NET_SHARE_LINK_EVENTS_MAX; i++)
    {
        NetClientEvent filler;
        filler.type = NetClientEventType::caps;
        link->events.push_back(filler);
    }
    link->lock.unlock();
    check(link_events_wait_code(&host, 10000), "events: the host shows a code");
    char typed[NET_PAIR_CODE_DIGITS + 1];
    wrong_code(host.code, typed);
    host.code_fresh = false;
    check(net_share_link_enter_code(link, typed), "events: a wrong code typed");
    std::vector<NetClientEvent> full;
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline)
    {
        link_events_host_poll(&host);
        link->lock.lock();
        bool more = link->events.size() == NET_SHARE_LINK_EVENTS_MAX &&
                    link->events.back().type == NetClientEventType::code_needed;
        link->lock.unlock();
        if (more)
        {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    net_share_link_take_events(link, &full);
    check(full.size() == NET_SHARE_LINK_EVENTS_MAX && full[0].type == NetClientEventType::caps &&
              full.back().type == NetClientEventType::code_needed && full.back().retry,
          "events: bounded, the oldest dropped, the newest kept");
    events.clear();
    check(link_events_wait_code(&host, 10000), "events: the host shows the new code");
    check(net_share_link_enter_code(link, host.code), "events: the right code typed");
    link_events_pump(&host, link, &events, 1, 10000);
    check(events.size() == 1 && events[0].type == NetClientEventType::ready && events[0].newly_paired &&
              std::memcmp(events[0].host_key, host_key.public_key, NET_KEY_SIZE) == 0,
          "events: ready, newly paired, with the host's key");

    // The host changes what we may use: caps comes through too (a finished
    // pair follows it, net_pair_try_take).
    net_access_set_grants(host.access, 0, NET_CAP_SHARE);
    events.clear();
    link_events_pump(&host, link, &events, 1, 10000);
    check(events.size() == 1 && events[0].type == NetClientEventType::caps && events[0].caps == NET_CAP_SHARE,
          "events: caps, when the host changes the grants");

    // Our own close: nothing.
    events.clear();
    net_share_link_disconnect(link);
    link_events_pump(&host, link, &events, 1, 500);
    check(events.empty(), "events: a close we asked for gives none");

    // The host forgets us and its user refuses the new request: refused.
    net_access_remove_device(host.access, 0);
    host.refuses = true;
    check(net_share_link_connect(link, address, true), "events: connect to pair again");
    link_events_pump(&host, link, &events, 2, 10000);
    check(events.size() == 2 && events[0].type == NetClientEventType::code_needed &&
              events[1].type == NetClientEventType::refused && events[1].refusal == NetClientRefusal::refused,
          "events: code_needed, then refused (refused)");

    // Left untaken, the last try's events go with the next connect.
    events.clear();
    check(net_share_link_connect(link, address, true), "events: and again");
    NetShareLinkStatus status;
    link_pump_until(host.access, link, NetShareLinkState::idle, 10000, &status);
    check(net_share_link_connect(link, address, true), "events: once more, the last one's not taken");
    link_events_pump(&host, link, &events, 1, 10000);
    link_events_pump(&host, link, &events, 2, 300);
    check(events.size() == 1 && events[0].type == NetClientEventType::refused &&
              events[0].refusal == NetClientRefusal::pairing_closed,
          "events: only the last connect's (refused once: pairing_closed)");

    net_share_link_stop(link);
    net_access_destroy(host.access);
    delete link;
    delete host.access;
}

// Every refusal has its own key and English words; none has none.
static void test_refusal_keys()
{
    const uint32_t count = static_cast<uint32_t>(NetClientRefusal::guest_other_host) + 1;
    bool all = true;
    bool distinct = true;
    for (uint32_t i = 1; i < count; i++)
    {
        NetClientRefusal refusal = static_cast<NetClientRefusal>(i);
        const char* key = net_client_refusal_key(refusal);
        all = all && std::strncmp(key, "net_refused_", 12) == 0 && net_client_refusal_english(refusal)[0] != '\0';
        for (uint32_t j = 1; j < i; j++)
        {
            distinct = distinct && std::strcmp(key, net_client_refusal_key(static_cast<NetClientRefusal>(j))) != 0;
        }
    }
    check(all, "every refusal has a key and English words");
    check(distinct, "no two refusals share a key");
    check(net_client_refusal_key(NetClientRefusal::none)[0] == '\0' &&
              net_client_refusal_english(NetClientRefusal::none)[0] == '\0',
          "none has no key");
    check(std::strcmp(net_client_refusal_english(NetClientRefusal::not_paired), "DEVICE UNPAIRED, PAIR AGAIN") == 0 &&
              std::strcmp(net_client_refusal_english(NetClientRefusal::wrong_code),
                          "TOO MANY WRONG PAIRING ATTEMPTS") == 0,
          "Andrés's words for not_paired and wrong_code");
}

// What each kind offers and uses, and the English words.
static void test_kind_tables()
{
    check(net_app_kind_offers(NetAppKind::piccolo) == NET_CAPS_ALL &&
              net_app_kind_uses(NetAppKind::piccolo) == (NET_CAP_SHARE | NET_CAP_SETTINGS),
          "piccolo offers everything, uses FILE TRANSFER and SETTINGS");
    check(net_app_kind_offers(NetAppKind::piccoletto) == 0 &&
              net_app_kind_uses(NetAppKind::piccoletto) == (NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS),
          "piccoletto offers nothing, uses GAMEPAD, REMOTE PLAY and SETTINGS");
    check(net_app_kind_offers(NetAppKind::piccolino) == (NET_CAP_SHARE | NET_CAP_SETTINGS) &&
              net_app_kind_uses(NetAppKind::piccolino) == 0,
          "piccolino offers FILE TRANSFER and SETTINGS, uses nothing");
    check(std::strcmp(net_app_kind_label(NetAppKind::piccoletto), "PICCOLETTO") == 0, "kind label");
    check(std::strcmp(net_cap_label(NET_CAP_STREAM), "REMOTE PLAY") == 0 &&
              std::strcmp(net_cap_label(NET_CAP_SHARE), "FILE TRANSFER") == 0 &&
              std::strcmp(net_cap_label(NET_CAP_GAMEPAD | NET_CAP_STREAM), "-") == 0,
          "one capability's label; more than one bit is none");
    check(net_caps_label(NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS) == "GAMEPAD, REMOTE PLAY, SETTINGS" &&
              net_caps_label(0) == "-",
          "a set's label in bit order, '-' for none");
}

// FORGET tells a host that isn't connected but answers: the client connects,
// tells it and forgets it, and none of that connection's events reach the
// caller; a host that doesn't answer is forgotten here only.
static void test_unpair_when_reachable(const char* folder)
{
    std::string host_trust = std::string(folder) + "/reach_host_devices.cfg";
    std::string client_trust = std::string(folder) + "/reach_client_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    NetTrust trust;
    net_trust_add(&trust, client_key.public_key, "REACH CLIENT");
    trust.devices[0].grants = NET_CAP_GAMEPAD;
    check(net_trust_save(&trust, host_trust.c_str()), "reach: host list written");
    trust.devices.clear();
    net_trust_add(&trust, host_key.public_key, "REACH HOST");
    uint8_t other_key[NET_KEY_SIZE] = {9};
    net_trust_add(&trust, other_key, "OFF");
    check(net_trust_save(&trust, client_trust.c_str()), "reach: client list written");

    NetDeviceInfo host_info = make_info("REACH HOST", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetDeviceInfo client_info = make_info("REACH CLIENT", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD);
    NetAccess* host = new NetAccess();
    NetClient* client = new NetClient();
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "reach: host created");
    check(net_client_create(client, &client_key, &client_info, client_trust.c_str()), "reach: client created");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &address);

    check(net_client_unpair_when_reachable(client, 0, &address) && net_client_unpairing(client),
          "reach: FORGET connects to tell the host");
    check(!net_client_connect(client, address, false), "reach: the client is busy meanwhile");
    uint32_t caller_events = 0;
    for (int i = 0; i < 300 && (net_client_unpairing(client) || !host->paired.trust.devices.empty()); i++)
    {
        NetAccessEvent host_event;
        while (net_access_poll(host, &host_event))
        {
        }
        NetClientEvent event;
        while (net_client_poll(client, &event))
        {
            caller_events++;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(!net_client_unpairing(client) && client->state == NetClientState::idle, "reach: done, the client idle");
    check(host->paired.trust.devices.empty(), "reach: the host was told and forgot us");
    check(client->forget_result == NetClientForget::told && client->forget_count == 1, "reach: the result says told");
    check(client->paired.trust.devices.size() == 1 && client->paired.trust.devices[0].name == "OFF", "reach: forgotten here too");
    check(caller_events == 0, "reach: none of FORGET's events reached the caller");

    // A host that doesn't answer (nothing listens there): only here.
    NetAddress nobody;
    net_address_from_text("127.0.0.1", 9, &nobody);
    check(net_client_unpair_when_reachable(client, 0, &nobody), "reach: FORGET of a host that doesn't answer");
    for (int i = 0; i < 1000 && net_client_unpairing(client); i++)
    {
        NetClientEvent event;
        while (net_client_poll(client, &event))
        {
            caller_events++;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(!net_client_unpairing(client) && client->paired.trust.devices.empty() && caller_events == 0,
          "reach: no answer: forgotten here only, silently");
    check(client->forget_result == NetClientForget::here_only && client->forget_count == 2,
          "reach: the result says only here when it doesn't answer");
    check(net_client_unpair_when_reachable(client, 0, nullptr) == false, "reach: no such host");

    // Through the link: the host's LAN address comes from the discovery
    // list, by its key (here put in by hand: the host listens on no default port).
    trust.devices.clear();
    net_trust_add(&trust, client_key.public_key, "REACH CLIENT");
    check(net_trust_save(&trust, host_trust.c_str()), "reach: host list written again");
    trust.devices.clear();
    net_trust_add(&trust, host_key.public_key, "REACH HOST");
    check(net_trust_save(&trust, client_trust.c_str()), "reach: client list written again");
    NetShareLink* link = new NetShareLink();
    check(net_share_link_start(link, &client_key, &client_info, client_trust.c_str()), "reach: link started");
    link->lock.lock();
    link->lan.count = 1;
    link->lan.found[0] = NetFoundDevice{};
    link->lan.found[0].address = address;
    std::memcpy(link->lan.found[0].key_id, host_key.public_key, NET_DISCOVERY_KEY_ID_SIZE);
    link->lan.found[0].key_id_known = true;
    link->lan.found[0].seen_at = 1e12;   // never expires in this test
    link->lock.unlock();
    for (int i = 0; i < 50 && host->paired.trust.devices.size() != 1; i++)
    {
        NetAccessEvent host_event;
        while (net_access_poll(host, &host_event))
        {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(net_share_link_forget_host_reachable(link, 0), "reach: the link's FORGET");
    for (int i = 0; i < 300 && !host->paired.trust.devices.empty(); i++)
    {
        NetAccessEvent host_event;
        while (net_access_poll(host, &host_event))
        {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(host->paired.trust.devices.empty(), "reach: the link told the host, found by key in the LAN list");
    NetShareLinkStatus link_status;
    net_share_link_status(link, &link_status);
    check(link_status.forget_result == NetClientForget::told && link_status.forget_count == 1,
          "reach: the link's status says told");
    check(link_status.paired.empty() && link_status.refusal == NetClientRefusal::none,
          "reach: forgotten here too, and the link shows no failure");
    net_share_link_stop(link);
    delete link;

    // The client destroyed while a FORGET is telling its host, then created
    // again: the next connection's events are the caller's, and that host stays.
    net_client_destroy(client);
    trust.devices.clear();
    net_trust_add(&trust, client_key.public_key, "REACH CLIENT");
    check(net_trust_save(&trust, host_trust.c_str()), "reach: host list written for the restart");
    trust.devices.clear();
    net_trust_add(&trust, host_key.public_key, "REACH HOST");
    check(net_trust_save(&trust, client_trust.c_str()), "reach: client list written for the restart");
    check(net_client_create(client, &client_key, &client_info, client_trust.c_str()) &&
              net_client_unpair_when_reachable(client, 0, &nobody),
          "reach: a FORGET runs");
    net_client_destroy(client);
    check(net_client_create(client, &client_key, &client_info, client_trust.c_str()) && !net_client_unpairing(client),
          "reach: created again: no FORGET");
    check(net_client_connect(client, address, false), "reach: created again: it connects");
    bool ready = false;
    for (int i = 0; i < 300 && !ready; i++)
    {
        NetAccessEvent host_event;
        while (net_access_poll(host, &host_event))
        {
        }
        NetClientEvent event;
        while (net_client_poll(client, &event))
        {
            ready = ready || event.type == NetClientEventType::ready;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(ready, "reach: created again: the connection's events reach the caller");
    check(client->paired.trust.devices.size() == 1 && host->paired.trust.devices.size() == 1,
          "reach: created again: nobody was forgotten");

    net_client_destroy(client);
    net_access_destroy(host);
    delete client;
    delete host;
}

// A code typed for a beacon isn't left in memory once its pairing is over
// before it met anyone.
static void test_codes_wiped(const char* folder)
{
    std::string client_trust = std::string(folder) + "/wiped_client_devices.cfg";
    std::remove(client_trust.c_str());
    NetKeypair key;
    net_keypair_generate(&key);
    NetDeviceInfo info = make_info("WIPED", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD);
    NetClient* client = new NetClient();
    check(net_client_create(client, &key, &info, client_trust.c_str()), "wiped: client created");
    NetAddress nobody;
    net_address_from_text("127.0.0.1", 9, &nobody);
    check(net_client_pair_beacon(client, &nobody, 1, "123456789") && client->code[0] == '1', "wiped: a pairing meets");
    net_client_close(client);
    check(client->state == NetClientState::idle && client->code[0] == '\0' && !client->has_code,
          "wiped: closed while meeting: the code is gone");
    check(net_client_pair_beacon_named(client, "127.0.0.1", "123456789"), "wiped: a pairing by name");
    net_client_close(client);
    check(client->named_code[0] == '\0' && client->code[0] == '\0', "wiped: closed: its code is gone too");
    net_client_destroy(client);
    delete client;
}

// A discovery reply from `ip`:`port` as the client's host reports it.
static NetEvent discovery_event(const char* ip, uint16_t port, const char* name, const uint8_t* key, uint8_t version)
{
    NetEvent event;
    event.type = NetEventType::discovered;
    net_address_from_text(ip, 40000, &event.address);
    event.discovered.version = version;
    event.discovered.port = port;
    event.discovered.kind = static_cast<uint8_t>(NetAppKind::piccolo);
    event.discovered.offers = NET_CAPS_ALL;
    std::snprintf(event.discovered.name, sizeof(event.discovered.name), "%s", name);
    if (key != nullptr && version >= 3)
    {
        std::memcpy(event.discovered.key_id, key, NET_DISCOVERY_KEY_ID_SIZE);
        event.discovered.key_id_known = true;
    }
    return event;
}

// The LAN list: kept by address, our own reply dropped, a v2 reply after a v3
// one keeps the key id, a paired device is paired by key id wherever it answers
// from (DHCP), never by address or name, gone after
// NET_DISCOVERY_LIST_GONE_SECONDS.
static void test_discovery_list()
{
    uint8_t own[NET_KEY_SIZE] = {1, 1, 1, 1, 1, 1, 1, 1, 1};
    uint8_t paired_key[NET_KEY_SIZE] = {2, 2, 2, 2, 2, 2, 2, 2, 2};
    uint8_t other_key[NET_KEY_SIZE] = {3, 3, 3, 3, 3, 3, 3, 3, 3};
    NetTrust trust;
    net_trust_add(&trust, paired_key, "PICCOLO");
    NetDiscoveryList* list = new NetDiscoveryList();
    net_discovery_list_set_own_key(list, own);

    NetEvent event = discovery_event("192.168.1.5", 55420, "PICCOLO", own, 3);
    check(!net_discovery_list_take(list, &event, 1.0) && list->count == 0, "list: our own reply isn't listed");
    event = discovery_event("192.168.1.10", 55420, "PICCOLO", paired_key, 3);
    check(net_discovery_list_take(list, &event, 1.0) && list->count == 1, "list: a reply is kept");
    event = discovery_event("192.168.1.10", 55420, "PICCOLO", nullptr, 2);
    net_discovery_list_take(list, &event, 1.5);
    check(list->count == 1 && list->found[0].key_id_known, "list: its v2 reply keeps the key id of the v3 one");
    event = discovery_event("192.168.1.11", 55420, "PICCOLO", other_key, 3);
    net_discovery_list_take(list, &event, 2.0);
    net_discovery_list_mark_paired(list, &trust);
    check(list->count == 2 && list->found[0].paired && !list->found[1].paired,
          "list: paired by key id, not by name (both are PICCOLO)");
    NetAddress at;
    net_address_from_text("192.168.1.11", 55420, &at);
    check(net_discovery_list_find_address(list, &at) == 1, "list: found by address");
    check(net_discovery_list_find_key(list, paired_key) == 0, "list: a paired device's entry by its key");

    // DHCP: the paired device now answers from another address, and the
    // other device took its old one.
    event = discovery_event("192.168.1.20", 55420, "PICCOLO", paired_key, 3);
    net_discovery_list_take(list, &event, 9.0);
    event = discovery_event("192.168.1.10", 55420, "PICCOLO", other_key, 3);
    net_discovery_list_take(list, &event, 9.0);
    net_discovery_list_mark_paired(list, &trust);
    check(list->found[0].paired == false && list->found[2].paired, "list: the old address isn't paired any more, the new one is");
    check(net_discovery_list_find_key(list, paired_key) == 2, "list: the paired device's entry follows its key");

    net_discovery_list_expire(list, 2.0 + NET_DISCOVERY_LIST_GONE_SECONDS + 0.5);
    check(list->count == 2 && net_discovery_list_find_address(list, &at) == -1,
          "list: a device not heard from for the gone time is dropped");
    delete list;
}

// LOCAL NETWORK's list: one row for a host that answers from two addresses
// (the LAN's and Tailscale's), which keeps the first while it answers from it.
static void test_room_list()
{
    NetRoomList list;
    NetEvent event;
    event.type = NetEventType::room;
    event.room.port = 25600;
    event.room.mode = 1;
    event.room.seats = 3;
    event.room.seats_free = 3;
    event.room.key_id[0] = 7;
    NetAddress lan;
    NetAddress other;
    net_address_from_text("192.168.1.10", 25600, &lan);
    net_address_from_text("100.64.0.10", 25600, &other);
    event.address = lan;
    check(net_room_list_take(&list, &event, 1.0) && list.count == 1, "rooms list: a room is kept");
    event.address = other;
    event.room.seats_free = 2;
    net_room_list_take(&list, &event, 3.0);
    check(list.count == 1 && list.found[0].room.seats_free == 2 && net_address_equal(list.found[0].address, lan),
          "rooms list: its host's other address refreshes the same row");
    net_room_list_expire(&list, 3.0 + NET_ROOM_LIST_GONE_SECONDS - 0.5);
    check(list.count == 1, "rooms list: heard from the other address, it stays");
    net_room_list_take(&list, &event, 1.5 + NET_ROOM_LIST_GONE_SECONDS);
    check(list.count == 1 && net_address_equal(list.found[0].address, other),
          "rooms list: it takes the address that still answers");
    event.address = lan;
    event.room.key_id[0] = 8;
    net_room_list_take(&list, &event, 2.0 + NET_ROOM_LIST_GONE_SECONDS);
    check(list.count == 2, "rooms list: another host is another row");
    net_room_list_expire(&list, 2.0 + 2.0 * NET_ROOM_LIST_GONE_SECONDS + 0.5);
    check(list.count == 0, "rooms list: rooms not heard from for the gone time are dropped");
}

// Files without read permission (save-permission): a paired list or a key in
// a folder that can't be entered, or a key file chmod'ed 0, is unreadable,
// never "nobody paired yet" or "no key yet"; nothing is written over it.
// POSIX only, and not as root (root reads anything).
#if !defined(_WIN32)
static std::string file_text(const char* path)
{
    uint8_t* data = nullptr;
    size_t size = 0;
    std::string text;
    if (host_fs_read_file(path, &data, &size))
    {
        text.assign(reinterpret_cast<const char*>(data), size);
        delete[] data;
    }
    return text;
}

static void test_permission_trust(const char* folder)
{
    if (geteuid() == 0)
    {
        std::printf("note: running as root, the permission checks are skipped\n");
        return;
    }
    std::string closed = std::string(folder) + "/closed_trust";
    host_fs_make_directories(closed.c_str());
    chmod(closed.c_str(), 0700);   // an earlier run that failed may have left it closed
    std::string devices = closed + "/net_devices.cfg";
    std::string identity_path = closed + "/net_identity.cfg";
    std::remove(identity_path.c_str());
    NetTrust saved;
    uint8_t key[NET_KEY_SIZE] = {9};
    net_trust_add(&saved, key, "Bea");
    check(net_trust_save(&saved, devices.c_str()), "permission: a paired list saved");
    NetKeypair made;
    check(net_identity_open_file(identity_path.c_str(), &made) == NetIdentityLoad::created,
          "permission: a missing key is made");
    NetKeypair loaded;
    check(net_identity_open_file(identity_path.c_str(), &loaded) == NetIdentityLoad::loaded &&
              std::memcmp(made.public_key, loaded.public_key, NET_KEY_SIZE) == 0,
          "permission: and read back");

    chmod(closed.c_str(), 0);
    NetTrust list;
    net_trust_add(&list, key, "Bea");
    check(!net_trust_load(&list, devices.c_str()) && list.devices.size() == 1,
          "permission: a list in a folder that can't be entered is unreadable, not empty; list kept");
    NetDeviceInfo info = make_info("Closed", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetAccess* access = new NetAccess();
    check(net_access_create(access, 0, &info, &made, devices.c_str()), "permission: host created");
    check(!access->paired.readable, "permission: the host knows its list is unreadable");
    net_access_destroy(access);
    delete access;
    NetKeypair other;
    check(net_identity_open_file(identity_path.c_str(), &other) == NetIdentityLoad::unreadable,
          "permission: a key in a folder that can't be entered is unreadable, not missing");
    check(!net_identity_load_or_create(identity_path.c_str(), &other), "permission: and no new key is made");
    std::string unset_path;
    check(net_identity_open(closed.c_str(), &other, &unset_path) == NetIdentityLoad::unreadable &&
              unset_path.empty(),
          "permission: net_identity_open says unreadable, no list path");
    chmod(closed.c_str(), 0700);

    chmod(identity_path.c_str(), 0);
    check(net_identity_open_file(identity_path.c_str(), &other) == NetIdentityLoad::unreadable,
          "permission: a key file without read permission is unreadable");
    chmod(identity_path.c_str(), 0600);
    check(net_identity_open_file(identity_path.c_str(), &loaded) == NetIdentityLoad::loaded &&
              std::memcmp(made.public_key, loaded.public_key, NET_KEY_SIZE) == 0,
          "permission: the key was never written over");
    NetTrust back;
    check(net_trust_load(&back, devices.c_str()) && back.devices.size() == 1, "permission: the list was kept");

    // The list itself without read permission, in a folder that can be
    // written: a save would work, and must not happen, from either side.
    access = new NetAccess();
    NetClient* client = new NetClient();
    check(net_access_create(access, 0, &info, &made, devices.c_str()) &&
              net_client_create(client, &made, &info, devices.c_str()),
          "permission: a host and a client on the list");
    std::string before = file_text(devices.c_str());
    chmod(devices.c_str(), 0);
    net_access_set_grants(access, 0, NET_CAP_GAMEPAD);
    chmod(devices.c_str(), 0600);
    check(!before.empty() && file_text(devices.c_str()) == before && !access->paired.readable,
          "permission: the host doesn't save over a list it can't read");
    chmod(devices.c_str(), 0);
    net_client_set_grants(client, 0, NET_CAP_SHARE);
    chmod(devices.c_str(), 0600);
    check(file_text(devices.c_str()) == before && !client->paired.readable,
          "permission: the client doesn't save over a list it can't read");
    net_client_set_grants(client, 0, NET_CAP_SHARE);
    check(file_text(devices.c_str()) != before && client->paired.readable,
          "permission: and saves again once it reads");
    net_access_set_grants(access, 0, NET_CAP_GAMEPAD);
    check(access->paired.readable && access->paired.trust.devices.size() == 1 && net_trust_load(&back, devices.c_str()) &&
              back.devices.size() == 1 && back.devices[0].grants == NET_CAP_GAMEPAD,
          "permission: so does the host");
    net_access_destroy(access);
    net_client_destroy(client);
    delete access;
    delete client;
}
#endif

// Two piccolos, each with its NetAccess and its NetClient on one file of its
// own (as piccolo runs them), both unsigned builds (Andrés's X1 and desktop,
// 2026-12-04): the X1 asks, the desktop's user ticks SETTINGS and FILE
// TRANSFER on the request, the X1's user ticks them on its last screen. Both
// rights must reach both files, the X1's welcome and, later, the desktop's
// welcome when it connects to the X1.
struct TwoDevices
{
    NetAccess desktop_access;
    NetClient desktop_client;
    NetAccess x1_access;
    NetClient x1_client;
    NetCaps desktop_ticks = 0;          // the desktop's user, on the request
    NetAccessEvent desktop_request;
    bool desktop_requested = false;
    bool desktop_granted = false;       // the X1's grant reached the desktop
    NetCaps desktop_granted_caps = 0;
    bool x1_code_needed = false;
    bool x1_ready = false;
    NetCaps x1_ready_caps = 0;
    bool desktop_ready = false;
    NetCaps desktop_ready_caps = 0;
};

static void two_pump(TwoDevices* two)
{
    NetAccessEvent access_event;
    while (net_access_poll(&two->desktop_access, &access_event))
    {
        if (access_event.type == NetAccessEventType::pairing_requested)
        {
            two->desktop_request = access_event;
            two->desktop_requested = true;
            net_access_set_pairing_grants(&two->desktop_access, access_event.peer, two->desktop_ticks);
        }
        if (access_event.type == NetAccessEventType::granted)
        {
            two->desktop_granted = true;
            two->desktop_granted_caps = access_event.caps;
        }
    }
    while (net_access_poll(&two->x1_access, &access_event))
    {
    }
    NetClientEvent client_event;
    while (net_client_poll(&two->x1_client, &client_event))
    {
        if (client_event.type == NetClientEventType::code_needed)
        {
            two->x1_code_needed = true;
        }
        if (client_event.type == NetClientEventType::ready)
        {
            two->x1_ready = true;
            two->x1_ready_caps = client_event.caps;
        }
    }
    while (net_client_poll(&two->desktop_client, &client_event))
    {
        if (client_event.type == NetClientEventType::ready)
        {
            two->desktop_ready = true;
            two->desktop_ready_caps = client_event.caps;
        }
    }
    // The X1's user types the code the desktop's request shows.
    if (two->x1_code_needed && two->desktop_requested && two->x1_client.state == NetClientState::code_wait)
    {
        two->x1_code_needed = false;
        net_client_enter_code(&two->x1_client, two->desktop_request.code);
    }
}

static void two_pump_until(TwoDevices* two, const bool* flag)
{
    for (int i = 0; i < 300 && !*flag; i++)
    {
        two_pump(two);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

static void two_pump_for(TwoDevices* two, int milliseconds)
{
    for (int i = 0; i < milliseconds / 10; i++)
    {
        two_pump(two);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// The one device a file holds: both directions as saved.
static bool two_saved(const char* path, NetCaps grants, NetCaps granted)
{
    NetTrust trust;
    return net_trust_load(&trust, path) && trust.devices.size() == 1 && trust.devices[0].grants == grants &&
           trust.devices[0].granted == granted;
}

static void test_two_devices(const char* folder)
{
    std::string desktop_trust = std::string(folder) + "/two_desktop_devices.cfg";
    std::string x1_trust = std::string(folder) + "/two_x1_devices.cfg";
    std::remove(desktop_trust.c_str());
    std::remove(x1_trust.c_str());
    NetKeypair desktop_key;
    NetKeypair x1_key;
    net_keypair_generate(&desktop_key);
    net_keypair_generate(&x1_key);
    NetCaps both = NET_CAP_SETTINGS | NET_CAP_SHARE;
    NetDeviceInfo desktop_info = make_info("PC (piccolo)", NetAppKind::piccolo, NET_CAPS_ALL, both);
    NetDeviceInfo x1_info = make_info("PICCOLO", NetAppKind::piccolo, NET_CAPS_ALL, both);
    TwoDevices* two = new TwoDevices();
    two->desktop_ticks = both;   // after GRANT ANYWAY, twice
    check(net_access_create(&two->desktop_access, 0, &desktop_info, &desktop_key, desktop_trust.c_str()) &&
              net_client_create(&two->desktop_client, &desktop_key, &desktop_info, desktop_trust.c_str()) &&
              net_access_create(&two->x1_access, 0, &x1_info, &x1_key, x1_trust.c_str()) &&
              net_client_create(&two->x1_client, &x1_key, &x1_info, x1_trust.c_str()),
          "two piccolos: a NetAccess and a NetClient each");
    NetAddress desktop_address;
    net_address_from_text("127.0.0.1", net_host_port(&two->desktop_access.session.host), &desktop_address);
    NetAddress x1_address;
    net_address_from_text("127.0.0.1", net_host_port(&two->x1_access.session.host), &x1_address);

    check(net_client_connect(&two->x1_client, desktop_address, true), "the X1 asks the desktop");
    two_pump_until(two, &two->x1_ready);
    check(two->x1_ready && two->x1_ready_caps == both, "the X1 is welcomed with both of the desktop's ticks");
    check(!two->desktop_request.signed_build && two->desktop_request.caps == 0,
          "an unsigned build: nothing ticked by default on the request");
    // The X1's last screen (pairing_apply_ticks): by key, as piccolo does.
    int32_t desktop_on_x1 = net_trust_find(&two->x1_client.paired.trust, desktop_key.public_key);
    check(desktop_on_x1 >= 0, "the X1 keeps the desktop");
    if (desktop_on_x1 >= 0)
    {
        net_client_set_grants(&two->x1_client, static_cast<uint32_t>(desktop_on_x1), both);
    }
    two_pump_until(two, &two->desktop_granted);
    check(two->desktop_granted && two->desktop_granted_caps == both, "the desktop is told both of the X1's ticks");
    check(two_saved(desktop_trust.c_str(), both, both), "the desktop's file: both rights, both ways");
    check(two_saved(x1_trust.c_str(), both, both), "the X1's file: both rights, both ways");

    // Later the desktop connects to the X1 (FILE TRANSFER there): the X1's
    // NetAccess welcomes it with what the X1's NetClient stored.
    net_client_close(&two->x1_client);
    two_pump_for(two, 300);
    check(net_client_connect(&two->desktop_client, x1_address, false), "the desktop connects to the X1");
    two_pump_until(two, &two->desktop_ready);
    check(two->desktop_ready && two->desktop_ready_caps == both, "the X1 welcomes the desktop with both rights");
    two_pump_for(two, 200);
    check(two_saved(desktop_trust.c_str(), both, both) && two_saved(x1_trust.c_str(), both, both),
          "both files unchanged by the second connection");
    net_client_close(&two->desktop_client);
    two_pump_for(two, 300);
    net_client_destroy(&two->desktop_client);
    net_client_destroy(&two->x1_client);
    net_access_destroy(&two->desktop_access);
    net_access_destroy(&two->x1_access);
    delete two;
}

// --- netplay rooms ----------------------------------------------------------

// A guest as bare as it gets: a session of its own that says what the test
// tells it (net_client joins only through a beacon). What it gets is kept.
struct RawGuest
{
    NetSession session;
    NetKeypair key;
    uint32_t   peer = NET_NO_PEER;
    bool       secured = false;
    bool       closed = false;
    uint8_t    handshake_hash[NET_HASH_SIZE] = {};
    std::vector<std::vector<uint8_t>> control;   // every control message, in order
    std::vector<std::vector<uint8_t>> link;      // every link frame
    std::vector<std::vector<uint8_t>> fast;      // every one on input
};

struct NetplayLoop
{
    NetAccess host;
    NetGuestLink link;
    NetAddress address;
    RawGuest* guests[12] = {};
    std::vector<NetAccessEvent> events;   // the host's (their data not kept)
    std::vector<std::vector<uint8_t>> host_link;   // link frames that reached the host
    std::vector<std::vector<uint8_t>> host_fast;   // and the unreliable ones
    const NetGuestGame* game = nullptr;   // what the raw guests say they have
};

static void netplay_pump(NetplayLoop* loop, int milliseconds)
{
    for (int round = 0; round < milliseconds / 5; round++)
    {
        NetAccessEvent event;
        while (net_access_poll(&loop->host, &event))
        {
            if (event.type == NetAccessEventType::message && event.channel == NetChannel::link)
            {
                loop->host_link.push_back(std::vector<uint8_t>(event.data, event.data + event.size));
            }
            else if (event.type == NetAccessEventType::message && event.channel == NetChannel::input)
            {
                loop->host_fast.push_back(std::vector<uint8_t>(event.data, event.data + event.size));
            }
            event.data = nullptr;
            loop->events.push_back(event);
        }
        for (uint32_t i = 0; i < 12; i++)
        {
            RawGuest* guest = loop->guests[i];
            if (guest == nullptr)
            {
                continue;
            }
            NetSessionEvent session_event;
            while (net_session_poll(&guest->session, &session_event))
            {
                if (session_event.type == NetSessionEventType::secured)
                {
                    guest->secured = true;
                    std::memcpy(guest->handshake_hash, session_event.handshake_hash, NET_HASH_SIZE);
                }
                else if (session_event.type == NetSessionEventType::message)
                {
                    std::vector<uint8_t> data(session_event.data, session_event.data + session_event.size);
                    if (session_event.channel == NetChannel::control)
                    {
                        guest->control.push_back(data);
                    }
                    else if (session_event.channel == NetChannel::link)
                    {
                        guest->link.push_back(data);
                    }
                    else if (session_event.channel == NetChannel::input)
                    {
                        guest->fast.push_back(data);
                    }
                }
                else if (session_event.type == NetSessionEventType::closed)
                {
                    guest->closed = true;
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

static void raw_send(RawGuest* guest, NetChannel channel, const uint8_t* data, size_t size)
{
    net_session_send(&guest->session, guest->peer, channel, data, size);
}

// Connects guest `index` with `link`'s token, as `key` (nullptr: a new one);
// says `app` after its hello unless `say_app` is false. Waits a little for the answer.
static RawGuest* raw_join_link(NetplayLoop* loop, uint32_t index, const NetGuestLink* link, const NetKeypair* key,
                               NetAppKind app, bool say_app)
{
    RawGuest* guest = new RawGuest();
    loop->guests[index] = guest;
    net_keypair_generate(&guest->key);
    if (key != nullptr)
    {
        guest->key = *key;
    }
    net_session_create_client(&guest->session, &guest->key);
    net_session_connect(&guest->session, loop->address, &guest->peer);
    for (int i = 0; i < 200 && !guest->secured && !guest->closed; i++)
    {
        netplay_pump(loop, 5);
    }
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(link, false, guest->handshake_hash, mac);
    uint8_t hello[NET_GUEST_MAX_MESSAGE];
    raw_send(guest, NetChannel::control, hello, net_guest_write_hello(hello, sizeof(hello), mac, "Guest"));
    if (say_app)
    {
        uint8_t message[NET_GUEST_NETPLAY_MAX_APP];
        raw_send(guest, NetChannel::control, message,
                 net_guest_write_netplay_app(message, sizeof(message), app, loop->game));
    }
    netplay_pump(loop, 150);
    return guest;
}

// The same with the loop's own link.
static RawGuest* raw_join(NetplayLoop* loop, uint32_t index, NetAppKind app, bool say_app)
{
    return raw_join_link(loop, index, &loop->link, nullptr, app, say_app);
}

static void raw_leave(NetplayLoop* loop, uint32_t index)
{
    RawGuest* guest = loop->guests[index];
    if (guest == nullptr)
    {
        return;
    }
    net_session_destroy(&guest->session);
    delete guest;
    loop->guests[index] = nullptr;
}

// The guest's netplay messages of `kind`, and the last one of them.
static uint32_t raw_count(const RawGuest* guest, NetGuestNetplay kind, std::vector<uint8_t>* last)
{
    uint32_t count = 0;
    for (size_t i = 0; i < guest->control.size(); i++)
    {
        const std::vector<uint8_t>* message = &guest->control[i];
        if (net_guest_netplay_kind(message->data(), message->size()) == static_cast<uint8_t>(kind))
        {
            count++;
            if (last != nullptr)
            {
                *last = *message;
            }
        }
    }
    return count;
}

static bool raw_got_bye(const RawGuest* guest, NetGuestBye want)
{
    for (size_t i = 0; i < guest->control.size(); i++)
    {
        NetGuestBye bye = NetGuestBye::none;
        if (net_guest_read_bye(guest->control[i].data(), guest->control[i].size(), &bye) && bye == want)
        {
            return true;
        }
    }
    return false;
}

static bool raw_got_type(const RawGuest* guest, uint8_t type)
{
    for (size_t i = 0; i < guest->control.size(); i++)
    {
        if (!guest->control[i].empty() && guest->control[i][0] == type)
        {
            return true;
        }
    }
    return false;
}

// The room's seat the guest was given (0: none).
static uint8_t raw_seat(const RawGuest* guest)
{
    std::vector<uint8_t> room;
    if (raw_count(guest, NetGuestNetplay::room, &room) == 0)
    {
        return 0;
    }
    NetGuestNetplayRoom read;
    uint8_t seat = 0;
    return net_guest_read_netplay_room(room.data(), room.size(), &read, &seat) ? seat : 0;
}

// The host's events of `type` since `from`, the last one in `last`.
static uint32_t host_count(const NetplayLoop* loop, NetAccessEventType type, size_t from, NetAccessEvent* last)
{
    uint32_t count = 0;
    for (size_t i = from; i < loop->events.size(); i++)
    {
        if (loop->events[i].type == type)
        {
            count++;
            if (last != nullptr)
            {
                *last = loop->events[i];
            }
        }
    }
    return count;
}

static void raw_send_core(RawGuest* guest, const char* name, const char* version, const char* build)
{
    NetGuestCore core;
    net_guest_core_set(&core, name, version, build);
    uint8_t message[NET_GUEST_NETPLAY_MAX_MESSAGE];
    raw_send(guest, NetChannel::control, message, net_guest_write_netplay_core(message, sizeof(message), &core));
}

static void raw_send_frame(RawGuest* guest, uint16_t from, uint16_t to, const char* text)
{
    uint8_t frame[64];
    size_t size = net_guest_write_netplay_frame(frame, sizeof(frame), from, to, reinterpret_cast<const uint8_t*>(text),
                                                std::strlen(text));
    raw_send(guest, NetChannel::link, frame, size);
}

static void test_netplay_host(const char* folder)
{
    std::string host_trust = std::string(folder) + "/netplay_host_devices.cfg";
    std::remove(host_trust.c_str());
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetplayLoop* loop = new NetplayLoop();
    check(net_access_create(&loop->host, 0, &host_info, &host_key, host_trust.c_str()), "netplay: host created");
    net_address_from_text("127.0.0.1", net_host_port(&loop->host.session.host), &loop->address);
    check(net_guest_link_make(&loop->link), "netplay: a link");
    net_access_guest_open(&loop->host, &loop->link, 2, 2);
    NetGuestNetplayRoom room;
    check(net_guest_core_set(&room.core, "mGBA", "0.10.3", "a1b2c3"), "netplay: the host's core");
    check(room.seats == NET_GUEST_NETPLAY_SEATS && NET_GUEST_NETPLAY_SEATS == 3, "netplay: 3 seats by default");
    net_access_guest_set_netplay(&loop->host, &room);

    // Three piccolos take seats 1, 2, 3: the welcome, then the room.
    for (uint32_t i = 0; i < 3; i++)
    {
        size_t from = loop->events.size();
        RawGuest* guest = raw_join(loop, i, NetAppKind::piccolo, true);
        NetAccessEvent joined;
        check(host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 && joined.netplay_seat == i + 1 &&
                  joined.guest_level == NetGuestLevel::watch,
              "netplay: a piccolo joins with the lowest free seat, at WATCH");
        check(raw_seat(guest) == i + 1 && !guest->control.empty(), "netplay: the room tells it its seat");
        size_t welcome_at = guest->control.size();
        size_t room_at = guest->control.size();
        for (size_t m = 0; m < guest->control.size(); m++)
        {
            const std::vector<uint8_t>* got = &guest->control[m];
            if (welcome_at == guest->control.size() && (*got)[0] == static_cast<uint8_t>(NetGuestMessage::welcome))
            {
                welcome_at = m;
            }
            if (net_guest_netplay_kind(got->data(), got->size()) == static_cast<uint8_t>(NetGuestNetplay::room))
            {
                room_at = m;
            }
        }
        check(welcome_at < room_at && room_at < guest->control.size(), "netplay: the welcome first, then the room");
        std::vector<uint8_t> room_message;
        raw_count(guest, NetGuestNetplay::room, &room_message);
        NetGuestNetplayRoom read;
        uint8_t seat = 0;
        check(net_guest_read_netplay_room(room_message.data(), room_message.size(), &read, &seat) && read.seats == 3 &&
                  std::strcmp(read.core.library_name, "mGBA") == 0 && std::strcmp(read.core.build, "a1b2c3") == 0,
              "netplay: the room says the seats and the host's core");
    }
    NetGuestSeats seats = net_access_guest_seats(&loop->host);
    check(seats.players == 3 && seats.player_seats == 3 && seats.spectator_seats == 0 && net_guest_seats_full(&seats),
          "netplay: the seats count as players, and it's full");

    // A fourth: guest_full, before it ever picks a game.
    size_t from = loop->events.size();
    RawGuest* fourth = raw_join(loop, 3, NetAppKind::piccolo, true);
    netplay_pump(loop, 100);
    check(raw_got_type(fourth, static_cast<uint8_t>(NetGuestMessage::full)) && fourth->closed &&
              host_count(loop, NetAccessEventType::guest_full, from, nullptr) == 1,
          "netplay: a full room says guest_full and closes");
    raw_leave(loop, 3);

    // A piccoletto: bye netplay_app, closed, before any welcome.
    from = loop->events.size();
    RawGuest* phone = raw_join(loop, 4, NetAppKind::piccoletto, true);
    netplay_pump(loop, 100);
    NetAccessEvent refused;
    check(raw_got_bye(phone, NetGuestBye::netplay_app) && phone->closed &&
              !raw_got_type(phone, static_cast<uint8_t>(NetGuestMessage::welcome)) &&
              host_count(loop, NetAccessEventType::netplay_refused, from, &refused) == 1 &&
              refused.guest_bye == NetGuestBye::netplay_app && std::strcmp(refused.info.name, "Guest") == 0,
          "netplay: a piccoletto is refused (bye netplay_app)");
    raw_leave(loop, 4);

    // Something else than its app after the hello: closed, nothing reported.
    from = loop->events.size();
    RawGuest* old = raw_join(loop, 5, NetAppKind::piccolo, false);
    const uint8_t start[1] = {70};
    raw_send(old, NetChannel::control, start, sizeof(start));
    netplay_pump(loop, 150);
    check(old->closed && !raw_got_type(old, static_cast<uint8_t>(NetGuestMessage::welcome)) &&
              loop->events.size() == from,
          "netplay: anything but its app after the hello is closed");
    raw_leave(loop, 5);

    // Seat 2 leaves: its closed says seat 2, and a newcomer gets seat 2.
    uint32_t peer2 = net_access_guest_netplay_peer(&loop->host, 2);
    check(peer2 != NET_NO_PEER && net_access_guest_netplay_seat(&loop->host, peer2) == 2, "netplay: seat 2's peer");
    from = loop->events.size();
    net_session_close(&loop->guests[1]->session, loop->guests[1]->peer);
    netplay_pump(loop, 300);
    NetAccessEvent closed;
    check(host_count(loop, NetAccessEventType::closed, from, &closed) == 1 && closed.guest && closed.netplay_seat == 2 &&
              closed.peer == peer2,
          "netplay: a guest that leaves frees its seat (closed says which)");
    raw_leave(loop, 1);
    RawGuest* again = raw_join(loop, 1, NetAppKind::piccolo, true);
    check(raw_seat(again) == 2, "netplay: the freed seat is the next guest's");

    // The build check. Seat 1: the same build.
    RawGuest* one = loop->guests[0];
    RawGuest* two = loop->guests[1];
    RawGuest* three = loop->guests[2];
    uint32_t peer1 = net_access_guest_netplay_peer(&loop->host, 1);
    uint32_t peer3 = net_access_guest_netplay_peer(&loop->host, 3);
    // Not checked yet: no link either way.
    from = loop->events.size();
    size_t host_frames = loop->host_link.size();
    uint32_t dropped = loop->host.dropped_by_access;
    raw_send_frame(one, 1, NET_GUEST_NETPLAY_BROADCAST, "early");
    netplay_pump(loop, 100);
    uint8_t frame[16];
    size_t frame_size = net_guest_write_netplay_frame(frame, sizeof(frame), 0, 1, reinterpret_cast<const uint8_t*>("x"), 1);
    check(loop->host_link.size() == host_frames && loop->host.dropped_by_access > dropped &&
              !net_access_send(&loop->host, peer1, NetChannel::link, frame, frame_size) &&
              !net_access_guest_netplay_ready(&loop->host, peer1),
          "netplay: a seated guest whose core isn't checked neither sends nor gets link");

    raw_send_core(one, "mGBA", "0.10.3", "A1B2C3");   // the same build, in capitals
    netplay_pump(loop, 150);
    NetAccessEvent ok;
    std::vector<uint8_t> ok_message;
    bool unverified = true;
    check(host_count(loop, NetAccessEventType::netplay_core_ok, from, &ok) == 1 && ok.peer == peer1 &&
              ok.netplay_seat == 1 && ok.netplay_check == NetGuestCoreCheck::same_build &&
              raw_count(one, NetGuestNetplay::core_ok, &ok_message) == 1 &&
              net_guest_read_netplay_core_ok(ok_message.data(), ok_message.size(), &unverified) && !unverified,
          "netplay: the same build passes");
    // Seat 3: no build id, the same version: passes, flagged.
    raw_send_core(three, "mGBA", "0.10.3", "");
    netplay_pump(loop, 150);
    check(host_count(loop, NetAccessEventType::netplay_core_ok, from, &ok) == 2 && ok.peer == peer3 &&
              ok.netplay_check == NetGuestCoreCheck::unverified &&
              raw_count(three, NetGuestNetplay::core_ok, &ok_message) == 1 &&
              net_guest_read_netplay_core_ok(ok_message.data(), ok_message.size(), &unverified) && unverified,
          "netplay: an empty build id with the same version passes, flagged");

    // Link: seat 1 broadcasts, claiming to be seat 7: the host sees seat 1.
    raw_send_frame(one, 7, NET_GUEST_NETPLAY_BROADCAST, "hello");
    netplay_pump(loop, 150);
    uint16_t frame_from = 0;
    uint16_t frame_to = 0;
    const uint8_t* packet = nullptr;
    size_t packet_size = 0;
    NetAccessEvent link_event;
    check(loop->host_link.size() == host_frames + 1 &&
              net_guest_read_netplay_frame(loop->host_link.back().data(), loop->host_link.back().size(), &frame_from,
                                           &frame_to, &packet, &packet_size) &&
              frame_from == 1 && frame_to == NET_GUEST_NETPLAY_BROADCAST && packet_size == 5 &&
              std::memcmp(packet, "hello", 5) == 0 &&
              host_count(loop, NetAccessEventType::message, from, &link_event) >= 1 &&
              link_event.channel == NetChannel::link && link_event.netplay_seat == 1,
          "netplay: a frame's from is the sender's seat, whatever it wrote");
    uint16_t seated[NET_GUEST_NETPLAY_MAX_SEATS];
    uint32_t seated_count = net_access_guest_netplay_seated(&loop->host, seated);
    check(seated_count == 2 && ((seated[0] == 1 && seated[1] == 3) || (seated[0] == 3 && seated[1] == 1)),
          "netplay: the seats that take link traffic (checked ones)");
    check(net_access_send(&loop->host, peer1, NetChannel::link, frame, frame_size), "netplay: the host sends to seat 1");
    netplay_pump(loop, 100);
    check(!one->link.empty() && one->link.back().size() == frame_size, "netplay: seat 1 gets it on link");
    check(!net_access_send(&loop->host, peer1, NetChannel::link, frame, 3), "netplay: never less than a frame's header");

    // The unreliable frames, both ways: the same seat, and only for a checked one.
    uint8_t fast[32];
    size_t fast_size = net_guest_write_netplay_fast(fast, sizeof(fast), 9, 0, reinterpret_cast<const uint8_t*>("pads"), 4);
    raw_send(one, NetChannel::input, fast, fast_size);
    netplay_pump(loop, 100);
    check(loop->host_fast.size() == 1 &&
              net_guest_read_netplay_fast(loop->host_fast.back().data(), loop->host_fast.back().size(), &frame_from,
                                          &frame_to, &packet, &packet_size) &&
              frame_from == 1 && frame_to == 0 && packet_size == 4 && std::memcmp(packet, "pads", 4) == 0,
          "netplay: an unreliable frame reaches the host, its from rewritten");
    check(net_access_send(&loop->host, peer1, NetChannel::input, fast, fast_size) &&
              !net_access_send(&loop->host, peer2, NetChannel::input, fast, fast_size) &&
              !net_access_send(&loop->host, peer1, NetChannel::input, fast, NET_GUEST_NETPLAY_FAST_HEADER - 1),
          "netplay: the host sends one to a checked seat only");
    netplay_pump(loop, 100);
    check(one->fast.size() == 1 && one->fast.back().size() == fast_size, "netplay: seat 1 gets it on input");

    // ROLLBACK's state, in chunks over link: whole, in order.
    std::vector<uint8_t> state(300 * 1000 + 7);
    for (size_t i = 0; i < state.size(); i++)
    {
        state[i] = static_cast<uint8_t>(i * 7 + i / 251);
    }
    NetRollbackStart round;
    round.epoch = 4;
    round.state_size = static_cast<uint32_t>(state.size());
    round.packed_size = static_cast<uint32_t>(state.size());
    NetRollbackReceive receive;
    net_rollback_receive_begin(&receive, &round);
    size_t link_before = one->link.size();
    std::vector<uint8_t> chunk(NET_ROLLBACK_CHUNK + 64);
    std::vector<uint8_t> chunk_frame(chunk.size() + NET_GUEST_NETPLAY_FRAME_HEADER);
    for (size_t at = 0; at < state.size(); at += NET_ROLLBACK_CHUNK)
    {
        size_t count = state.size() - at < NET_ROLLBACK_CHUNK ? state.size() - at : NET_ROLLBACK_CHUNK;
        size_t size = net_rollback_write_chunk(chunk.data(), chunk.size(), 4, static_cast<uint32_t>(at),
                                               state.data() + at, count);
        size = net_guest_write_netplay_frame(chunk_frame.data(), chunk_frame.size(), 0, 1, chunk.data(), size);
        check(net_access_send(&loop->host, peer1, NetChannel::link, chunk_frame.data(), size), "rollback: a chunk goes out");
    }
    netplay_pump(loop, 1000);
    NetRollbackReceived received = NetRollbackReceived::more;
    for (size_t i = link_before; i < one->link.size(); i++)
    {
        uint32_t epoch = 0;
        uint32_t offset = 0;
        const uint8_t* bytes = nullptr;
        size_t count = 0;
        if (net_guest_read_netplay_frame(one->link[i].data(), one->link[i].size(), &frame_from, &frame_to, &packet,
                                         &packet_size) &&
            net_rollback_read_chunk(packet, packet_size, &epoch, &offset, &bytes, &count))
        {
            received = net_rollback_receive_chunk(&receive, epoch, offset, bytes, count);
        }
    }
    check(received == NetRollbackReceived::done && receive.packed == state, "rollback: the state arrives whole");

    // A bad frame (less than its header): closed. Seat 3 is that one; seat 2
    // gets the other core.
    raw_send_core(two, "melonDS DS", "0.10.3", "ffff");
    netplay_pump(loop, 200);
    NetAccessEvent core_refused;
    check(host_count(loop, NetAccessEventType::netplay_refused, from, &core_refused) == 1 &&
              core_refused.guest_bye == NetGuestBye::netplay_core && core_refused.netplay_seat == 2 &&
              core_refused.netplay_check == NetGuestCoreCheck::other_core && raw_got_bye(two, NetGuestBye::netplay_core) &&
              two->closed,
          "netplay: another core is refused (bye netplay_core) and closed");
    check(net_access_guest_netplay_peer(&loop->host, 2) == NET_NO_PEER, "netplay: its seat is free at once");
    raw_leave(loop, 1);
    size_t builds_from = loop->events.size();
    RawGuest* other_build = raw_join(loop, 1, NetAppKind::piccolo, true);
    raw_send_core(other_build, "mGBA", "0.10.3", "ffff");
    netplay_pump(loop, 200);
    NetAccessEvent build_taken;
    check(raw_seat(other_build) == 2 && !other_build->closed &&
              host_count(loop, NetAccessEventType::netplay_core_ok, builds_from, &build_taken) == 1 &&
              build_taken.netplay_check == NetGuestCoreCheck::other_build,
          "netplay: another build of the core is let in, and the host knows");
    net_session_close(&other_build->session, other_build->peer);
    netplay_pump(loop, 200);
    raw_leave(loop, 1);
    RawGuest* other_version = raw_join(loop, 1, NetAppKind::piccolo, true);
    raw_send_core(other_version, "mGBA", "0.11.0", "");
    netplay_pump(loop, 200);
    check(raw_seat(other_version) == 2 && !other_version->closed && raw_count(other_version, NetGuestNetplay::core_ok, nullptr) == 1,
          "netplay: another version of the core is let in");
    net_session_close(&other_version->session, other_version->peer);
    netplay_pump(loop, 200);
    raw_leave(loop, 1);

    // Malformed: a core message one byte short is closed.
    RawGuest* bad = raw_join(loop, 1, NetAppKind::piccolo, true);
    uint8_t core_message[NET_GUEST_NETPLAY_MAX_MESSAGE];
    NetGuestCore core;
    net_guest_core_set(&core, "mGBA", "0.10.3", "a1b2c3");
    size_t core_size = net_guest_write_netplay_core(core_message, sizeof(core_message), &core);
    raw_send(bad, NetChannel::control, core_message, core_size - 1);
    netplay_pump(loop, 200);
    check(bad->closed, "netplay: a malformed core message closes the guest");
    raw_leave(loop, 1);
    RawGuest* short_frame = raw_join(loop, 1, NetAppKind::piccolo, true);
    raw_send(short_frame, NetChannel::control, core_message, core_size);
    netplay_pump(loop, 150);
    const uint8_t three_bytes[3] = {1, 0, 0};
    raw_send(short_frame, NetChannel::link, three_bytes, sizeof(three_bytes));
    netplay_pump(loop, 200);
    check(short_frame->closed, "netplay: a link frame shorter than its header closes its sender");
    raw_leave(loop, 1);

    // The host's game starts over: seats 1 and 3 hear the room again, with
    // their seats, and nothing crosses until each says its core again.
    size_t rooms_one = raw_count(one, NetGuestNetplay::room, nullptr);
    size_t rooms_three = raw_count(three, NetGuestNetplay::room, nullptr);
    net_access_guest_netplay_restart(&loop->host);
    check(!net_access_guest_netplay_ready(&loop->host, peer1) && !net_access_guest_netplay_ready(&loop->host, peer3),
          "netplay: a restart takes every console off the link");
    netplay_pump(loop, 150);
    check(raw_count(one, NetGuestNetplay::room, nullptr) == rooms_one + 1 &&
              raw_count(three, NetGuestNetplay::room, nullptr) == rooms_three + 1 && raw_seat(one) == 1 &&
              raw_seat(three) == 3,
          "netplay: a restart says the room again, the seats stay");
    raw_send_core(one, "mGBA", "0.10.3", "a1b2c3");
    raw_send_core(three, "mGBA", "0.10.3", "a1b2c3");
    netplay_pump(loop, 150);
    check(net_access_guest_netplay_ready(&loop->host, peer1) && net_access_guest_netplay_ready(&loop->host, peer3),
          "netplay: and their cores put them back on");

    // Seat 1's game stops: no link from it until its next core.
    from = loop->events.size();
    uint8_t stopped[2];
    raw_send(one, NetChannel::control, stopped, net_guest_write_netplay_stopped(stopped, sizeof(stopped)));
    netplay_pump(loop, 150);
    host_frames = loop->host_link.size();
    raw_send_frame(one, 1, 0, "late");
    netplay_pump(loop, 100);
    check(host_count(loop, NetAccessEventType::netplay_stopped, from, nullptr) == 1 &&
              !net_access_guest_netplay_ready(&loop->host, peer1) && loop->host_link.size() == host_frames,
          "netplay: a stopped game sends no link");

    // A kick frees the seat at once.
    net_access_guest_kick(&loop->host, peer3);
    check(net_access_guest_netplay_peer(&loop->host, 3) == NET_NO_PEER && net_access_guest_netplay_seated(&loop->host, seated) == 0,
          "netplay: a kick frees the seat at once");
    netplay_pump(loop, 200);

    // A paired device never uses link; a room set to none is a guest session again.
    net_access_guest_set_netplay(&loop->host, nullptr);
    RawGuest* plain = raw_join(loop, 6, NetAppKind::piccoletto, true);
    check(raw_got_type(plain, static_cast<uint8_t>(NetGuestMessage::welcome)) && raw_seat(plain) == 0 && !plain->closed,
          "netplay: outside a netplay room a piccoletto joins as before, no room");

    for (uint32_t i = 0; i < 12; i++)
    {
        raw_leave(loop, i);
    }
    net_access_destroy(&loop->host);
    delete loop;
}

// `text` is somewhere in what the host sent this guest.
static bool raw_heard(const RawGuest* guest, const char* text)
{
    size_t length = std::strlen(text);
    const std::vector<std::vector<uint8_t>>* heard[] = {&guest->control, &guest->link};
    for (size_t k = 0; k < 2; k++)
    {
        for (size_t i = 0; i < heard[k]->size(); i++)
        {
            const std::vector<uint8_t>* message = &(*heard[k])[i];
            for (size_t at = 0; at + length <= message->size(); at++)
            {
                if (std::memcmp(message->data() + at, text, length) == 0)
                {
                    return true;
                }
            }
        }
    }
    return false;
}

// The players a guest heard last. False if it heard none, or they don't read.
static bool raw_players(const RawGuest* guest, NetGuestPlayers* players)
{
    std::vector<uint8_t> last;
    *players = {};
    return raw_count(guest, NetGuestNetplay::players, &last) > 0 &&
           net_guest_read_netplay_players(last.data(), last.size(), players);
}

// The guest's last players: the host's name, how many are in, and whether seat 1 is ready.
static bool raw_room_is(const RawGuest* guest, const char* host_name, uint32_t count, bool ready)
{
    NetGuestPlayers players;
    return raw_players(guest, &players) && std::strcmp(players.players[0].name, host_name) == 0 &&
           players.players[0].ready && players.count == count && players.players[1].seat == 1 &&
           players.players[1].ready == ready && std::strcmp(players.players[1].name, "Guest") == 0;
}

// The guests' games on the host, and who is in the room on the guests.
static void test_netplay_who(const char* folder)
{
    const char* DEVICE = "Secret laptop";
    const char* LAN = "Living room";
    std::string host_trust = std::string(folder) + "/who_host_devices.cfg";
    std::remove(host_trust.c_str());
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetDeviceInfo host_info = make_info(DEVICE, NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetplayLoop* loop = new NetplayLoop();
    NetAccess* host = &loop->host;
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "who: host created");
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &loop->address);
    net_guest_link_make(&loop->link);
    net_access_guest_open(host, &loop->link, 2, 2);
    NetGuestNetplayRoom room;
    net_guest_core_set(&room.core, "mGBA", "0.10.3", "a1b2c3");
    net_guest_game_set(&room.game, 11, 22, "Emerald");
    net_access_guest_set_netplay(host, &room);

    // Seat 1 comes with a game: the host has it, and the guest hears the room
    // and right behind it who is there. With no LAN room the host has no name.
    NetGuestGame game;
    net_guest_game_set(&game, 33, 44, "Ruby");
    loop->game = &game;
    size_t from = loop->events.size();
    RawGuest* one = raw_join(loop, 0, NetAppKind::piccolo, true);
    NetAccessEvent joined;
    check(host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 && joined.guest_game.crc == 33 &&
              joined.guest_game.size == 44 && std::strcmp(joined.guest_game.name, "Ruby") == 0,
          "who: guest_joined has the guest's game");
    uint32_t peer1 = joined.peer;
    check(std::strcmp(host->peers[peer1].guest_game.name, "Ruby") == 0, "who: and its peer keeps it");
    size_t players_at = 0;
    for (size_t i = 1; i < one->control.size(); i++)
    {
        if (net_guest_netplay_kind(one->control[i - 1].data(), one->control[i - 1].size()) ==
                static_cast<uint8_t>(NetGuestNetplay::room) &&
            net_guest_netplay_kind(one->control[i].data(), one->control[i].size()) ==
                static_cast<uint8_t>(NetGuestNetplay::players))
        {
            players_at = i;
        }
    }
    check(players_at != 0, "who: the players come right behind the room");
    std::vector<uint8_t> room_message;
    raw_count(one, NetGuestNetplay::room, &room_message);
    NetGuestNetplayRoom read;
    uint8_t seat = 0;
    check(net_guest_read_netplay_room(room_message.data(), room_message.size(), &read, &seat) && read.game.crc == 11 &&
              read.game.size == 22 && std::strcmp(read.game.name, "Emerald") == 0,
          "who: a LINK room says the host's game");
    check(raw_room_is(one, "", 2, false), "who: no name for the host, seat 1 isn't ready");
    net_access_guest_set_lan_room(host, LAN, "Emerald");
    netplay_pump(loop, 50);
    check(raw_room_is(one, LAN, 2, false), "who: a LAN room's host name");

    // Seat 2, with the short app: no game, and both hear of it.
    loop->game = nullptr;
    from = loop->events.size();
    RawGuest* two = raw_join(loop, 1, NetAppKind::piccolo, true);
    check(host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 && joined.guest_game.crc == 0 &&
              joined.guest_game.size == 0 && joined.guest_game.name[0] == '\0',
          "who: the short app has no game");
    check(raw_room_is(one, LAN, 3, false) && raw_room_is(two, LAN, 3, false), "who: a join is told to everyone in");
    uint32_t heard = raw_count(one, NetGuestNetplay::players, nullptr);
    netplay_pump(loop, 100);
    check(raw_count(one, NetGuestNetplay::players, nullptr) == heard, "who: nothing changes, nothing is said");

    // Ready, and not.
    raw_send_core(one, "mGBA", "0.10.3", "a1b2c3");
    netplay_pump(loop, 100);
    check(raw_room_is(one, LAN, 3, true) && raw_room_is(two, LAN, 3, true), "who: a core that passes makes its seat ready");
    uint8_t stopped[2];
    raw_send(one, NetChannel::control, stopped, net_guest_write_netplay_stopped(stopped, sizeof(stopped)));
    netplay_pump(loop, 100);
    check(raw_room_is(two, LAN, 3, false), "who: a stopped game isn't");
    raw_send_core(one, "mGBA", "0.10.3", "a1b2c3");
    netplay_pump(loop, 100);
    net_access_guest_netplay_restart(host);
    netplay_pump(loop, 100);
    check(raw_room_is(one, LAN, 3, false) && raw_room_is(two, LAN, 3, false) &&
              raw_count(one, NetGuestNetplay::room, nullptr) == 2,
          "who: a restart leaves nobody ready");

    // Only the host says who is in: a guest that does changes nothing.
    NetGuestPlayers lie;
    lie.count = 1;
    std::snprintf(lie.players[0].name, sizeof(lie.players[0].name), "%s", "Nobody");
    uint8_t message[NET_GUEST_NETPLAY_MAX_PLAYERS_MESSAGE];
    raw_send(two, NetChannel::control, message, net_guest_write_netplay_players(message, sizeof(message), &lie));
    netplay_pump(loop, 100);
    check(raw_room_is(one, LAN, 3, false) && !raw_heard(one, "Nobody") && !two->closed, "who: a guest's players are dropped");

    // Kicked, and gone by itself: the others hear it.
    net_access_guest_kick(host, net_access_guest_netplay_peer(host, 2));
    netplay_pump(loop, 200);
    check(raw_room_is(one, LAN, 2, false) && two->closed && raw_room_is(two, LAN, 3, false),
          "who: a kick is told to those who stay");
    raw_leave(loop, 1);
    two = raw_join(loop, 1, NetAppKind::piccolo, true);
    check(raw_room_is(one, LAN, 3, false) && raw_room_is(two, LAN, 3, false), "who: the seat taken again");
    net_session_close(&two->session, two->peer);
    netplay_pump(loop, 300);
    check(raw_room_is(one, LAN, 2, false), "who: a guest that leaves is told");
    raw_leave(loop, 1);

    // A public room opens: from then on only the name the beacon gives it.
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    BeaconRoomInfo info;
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    std::snprintf(info.core_name, sizeof(info.core_name), "%s", "lotus");
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(host, owner, &info, 2, 1), "who: a public room");
    netplay_pump(loop, 50);
    check(raw_room_is(one, "", 2, false), "who: before the beacon names it, no name");
    std::snprintf(host->signal.listing.name, sizeof(host->signal.listing.name), "%s", "Lively Lynx");   // (the beacon's)
    netplay_pump(loop, 50);
    check(raw_room_is(one, "Lively Lynx", 2, false), "who: then the public room's");
    host->session.host.loopback_is_remote = true;
    loop->game = &game;
    from = loop->events.size();
    RawGuest* stranger = raw_join_link(loop, 1, &listed, nullptr, NetAppKind::piccolo, true);
    NetAccessEvent asked;
    check(host_count(loop, NetAccessEventType::guest_asking, from, &asked) == 1 && asked.guest_public &&
              asked.guest_game.crc == 33 && std::strcmp(asked.guest_game.name, "Ruby") == 0,
          "who: a public guest asks with its game");
    const char* made_up = net_access_guest_asking(host, asked.peer)->guest_name;
    const char* space = std::strchr(made_up, ' ');
    check(std::strcmp(made_up, "Guest") != 0 && std::strcmp(made_up, "Lively Lynx") != 0 && space != nullptr &&
              space[1] == made_up[0] && std::strcmp(asked.info.name, made_up) == 0,
          "who: by a made-up name, not its own nor the room's");
    check(raw_count(stranger, NetGuestNetplay::players, nullptr) == 0, "who: asking, it isn't told who is in");
    check(net_access_guest_answer(host, asked.peer, asked.key, true), "who: ACCEPT");
    netplay_pump(loop, 150);
    check(raw_room_is(stranger, "Lively Lynx", 3, false) && raw_room_is(one, "Lively Lynx", 3, false),
          "who: in, it hears the public room's name");
    // Closed with the stranger still in: the device stays unknown to it.
    net_access_public_close(host);
    raw_send_core(one, "mGBA", "0.10.3", "a1b2c3");
    netplay_pump(loop, 150);
    check(raw_room_is(stranger, "Lively Lynx", 3, true), "who: the public room closed, its guest keeps the name it had");
    net_access_guest_kick(host, asked.peer);
    netplay_pump(loop, 200);
    check(!raw_heard(stranger, DEVICE) && !raw_heard(stranger, LAN), "who: a public guest never got the device's name");
    check(raw_room_is(one, LAN, 2, true), "who: with no stranger in, the LAN room's name again");

    net_access_guest_close(host);
    netplay_pump(loop, 150);
    check(host->netplay_players.count == 0, "who: the session's end forgets them");
    for (uint32_t i = 0; i < 12; i++)
    {
        raw_leave(loop, i);
    }
    net_access_destroy(host);
    delete loop;
}

// A guest client's side: the room, the core's answer and the byes, fed to
// its control handling as the host would send them.
static void test_netplay_client(const char* folder)
{
    std::string trust = std::string(folder) + "/netplay_client_devices.cfg";
    std::remove(trust.c_str());
    NetKeypair key;
    net_keypair_generate(&key);
    NetDeviceInfo info = make_info("Piccolo", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    NetClient* client = new NetClient();
    check(net_client_create(client, &key, &info, trust.c_str()), "netplay client: created");
    NetGuestLink link;
    net_guest_link_make(&link);
    client->guest = true;
    client->guest_link = link;
    client->state = NetClientState::waiting;
    for (uint32_t i = 0; i < NET_HASH_SIZE; i++)
    {
        client->handshake_hash[i] = static_cast<uint8_t>(i);
    }
    uint8_t mac[NET_GUEST_MAC_SIZE];
    net_guest_mac(&link, true, client->handshake_hash, mac);
    uint8_t message[NET_GUEST_NETPLAY_MAX_MESSAGE + NET_GUEST_MAX_MESSAGE];
    NetClientEvent event;
    net_client_on_guest_control(client, message,
                                net_guest_write_welcome(message, sizeof(message), mac, NetGuestLevel::watch), &event);
    check(event.type == NetClientEventType::ready && client->state == NetClientState::ready, "netplay client: welcomed");
    NetGuestCore core;
    net_guest_core_set(&core, "mGBA", "0.10.3", "a1b2c3");
    check(!net_client_guest_send_core(client, &core), "netplay client: no core before the room");

    NetGuestNetplayRoom room;
    room.core = core;
    event = {};
    net_client_on_guest_control(client, message, net_guest_write_netplay_room(message, sizeof(message), &room, 2), &event);
    check(event.type == NetClientEventType::netplay_room && event.netplay_seat == 2 && event.netplay_room.seats == 3 &&
              std::strcmp(event.netplay_room.core.library_name, "mGBA") == 0 && client->netplay &&
              client->netplay_seat == 2,
          "netplay client: the room and its seat");
    NetGuestPlayers players;
    players.count = 2;
    std::snprintf(players.players[0].name, sizeof(players.players[0].name), "%s", "Lively Lynx");
    players.players[1].seat = 2;
    size_t players_size = net_guest_write_netplay_players(message, sizeof(message), &players);
    event = {};
    net_client_on_guest_control(client, message, players_size - 1, &event);
    check(event.type == NetClientEventType::none && client->netplay_players.count == 0,
          "netplay client: players that don't read are ignored");
    net_client_on_guest_control(client, message, players_size, &event);
    check(event.type == NetClientEventType::netplay_players && event.guest && client->netplay_players.count == 2 &&
              std::strcmp(client->netplay_players.players[0].name, "Lively Lynx") == 0 &&
              client->netplay_players.players[1].seat == 2,
          "netplay client: who is in the room");
    const uint8_t frame[4] = {2, 0, 0, 0};
    check(!net_client_send(client, NetChannel::link, frame, sizeof(frame)), "netplay client: no link before core_ok");
    const uint8_t fast[5] = {NET_GUEST_NETPLAY_FAST_TYPE, 2, 0, 0, 0};
    check(!net_client_send(client, NetChannel::input, fast, sizeof(fast)), "netplay client: nor an unreliable frame");
    event = {};
    net_client_on_guest_control(client, message, net_guest_write_netplay_core_ok(message, sizeof(message), true), &event);
    check(event.type == NetClientEventType::netplay_core_ok && event.netplay_unverified && client->netplay_core_ok,
          "netplay client: core_ok, flagged");
    event = {};
    const uint8_t future[3] = {static_cast<uint8_t>(NetGuestMessage::netplay), 99, 0};
    net_client_on_guest_control(client, future, sizeof(future), &event);
    check(event.type == NetClientEventType::none && client->state == NetClientState::ready,
          "netplay client: a netplay message it doesn't know is ignored");
    event = {};
    net_client_on_guest_control(client, message, net_guest_write_bye(message, sizeof(message), NetGuestBye::netplay_build),
                                &event);
    check(client->guest_bye == NetGuestBye::netplay_build, "netplay client: a bye once in is kept for closed");

    // Before the welcome, a bye is the refusal.
    const NetGuestBye byes[3] = {NetGuestBye::netplay_app, NetGuestBye::netplay_core, NetGuestBye::netplay_build};
    const NetClientRefusal refusals[3] = {NetClientRefusal::guest_netplay_app, NetClientRefusal::guest_netplay_core,
                                          NetClientRefusal::guest_netplay_build};
    for (uint32_t i = 0; i < 3; i++)
    {
        client->guest = true;
        client->guest_link = link;
        client->state = NetClientState::waiting;
        event = {};
        net_client_on_guest_control(client, message, net_guest_write_bye(message, sizeof(message), byes[i]), &event);
        check(event.type == NetClientEventType::refused && event.refusal == refusals[i] && !client->netplay &&
                  client->netplay_players.count == 0,
              "netplay client: a netplay bye before the welcome is its refusal");
    }
    client->state = NetClientState::idle;
    net_client_destroy(client);
    delete client;
}

// --- LAN rooms --------------------------------------------------------------

struct LanLoop
{
    NetplayLoop* netplay = nullptr;        // the host, and raw guests with the link
    NetClient*   clients[3] = {};
    std::vector<NetClientEvent> client_events[3];   // their data not kept
    NetHost      scanner;                  // a guest's room list socket
    NetRoomList  rooms;
};

static void lan_pump(LanLoop* loop, int milliseconds)
{
    for (int round = 0; round < milliseconds / 5; round++)
    {
        netplay_pump(loop->netplay, 5);
        for (uint32_t i = 0; i < 3; i++)
        {
            NetClient* client = loop->clients[i];
            if (client == nullptr)
            {
                continue;
            }
            NetClientEvent event;
            while (net_client_poll(client, &event))
            {
                event.data = nullptr;
                loop->client_events[i].push_back(event);
            }
        }
        NetEvent event;
        while (net_host_poll(&loop->scanner, &event))
        {
            net_room_list_take(&loop->rooms, &event, net_seconds());
        }
    }
}

// The client's events of `type`, the last in `last`.
static uint32_t client_count(const LanLoop* loop, uint32_t index, NetClientEventType type, NetClientEvent* last)
{
    uint32_t count = 0;
    for (size_t i = 0; i < loop->client_events[index].size(); i++)
    {
        if (loop->client_events[index][i].type == type)
        {
            count++;
            if (last != nullptr)
            {
                *last = loop->client_events[index][i];
            }
        }
    }
    return count;
}

// The peer of the host's last guest_asking event since `from` (NET_NO_PEER: none).
static uint32_t asking_peer(const LanLoop* loop, size_t from)
{
    NetAccessEvent last;
    return host_count(loop->netplay, NetAccessEventType::guest_asking, from, &last) > 0 ? last.peer : NET_NO_PEER;
}

static void test_netplay_lan(const char* folder)
{
    std::string host_trust = std::string(folder) + "/lan_host_devices.cfg";
    std::string guest_trust = std::string(folder) + "/lan_guest_devices.cfg";
    std::remove(host_trust.c_str());
    std::remove(guest_trust.c_str());
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    LanLoop* loop = new LanLoop();
    loop->netplay = new NetplayLoop();
    NetplayLoop* netplay = loop->netplay;
    NetAccess* host = &netplay->host;
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "lan: host created");
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &netplay->address);
    check(net_host_create_client(&loop->scanner), "lan: a scanner");

    // A STREAM link listed on the LAN isn't a netplay room: no answer.
    net_guest_link_make(&netplay->link);
    net_access_guest_open(host, &netplay->link, 2, 2);
    net_access_guest_set_lan_room(host, "LIVING ROOM", "Pokemon Emerald");
    net_host_discover_rooms_at(&loop->scanner, netplay->address);
    lan_pump(loop, 100);
    check(loop->rooms.count == 0, "lan: a STREAM room isn't listed");

    // A LINK room listed: the room, its game, core and free seats.
    NetGuestNetplayRoom room;
    net_guest_core_set(&room.core, "mGBA", "0.10.3", "a1b2c3");
    net_guest_game_set(&room.game, 0x89abcdefu, 0x100000002ull, "Emerald");
    net_access_guest_set_netplay(host, &room);
    net_host_discover_rooms_at(&loop->scanner, netplay->address);
    lan_pump(loop, 100);
    check(loop->rooms.count == 1, "lan: a LINK room is listed");
    const NetFoundRoom* found = &loop->rooms.found[0];
    check(found->room.mode == static_cast<uint8_t>(NetGuestNetplayMode::link) && found->room.seats == 3 &&
              found->room.seats_free == 3 && std::strcmp(found->room.host_name, "LIVING ROOM") == 0 &&
              std::strcmp(found->room.game, "Pokemon Emerald") == 0 &&
              std::strcmp(found->room.core_name, "mGBA") == 0 && std::strcmp(found->room.core_version, "0.10.3") == 0 &&
              std::strcmp(found->room.core_build, "a1b2c3") == 0 && found->room.game_crc == 0x89abcdefu &&
              found->room.game_size == 0x100000002ull &&
              std::memcmp(found->room.key_id, host_key.public_key, NET_DISCOVERY_KEY_ID_SIZE) == 0 &&
              found->address.port == net_host_port(&host->session.host),
          "lan: its host, game, core, seats and key id");
    NetAddress room_address = found->address;
    uint8_t key_id[NET_DISCOVERY_KEY_ID_SIZE];
    std::memcpy(key_id, found->room.key_id, sizeof(key_id));

    // This device's own room isn't listed.
    NetRoomList own;
    net_room_list_set_own_key(&own, host_key.public_key);
    NetEvent own_event;
    own_event.type = NetEventType::room;
    own_event.room = found->room;
    check(!net_room_list_take(&own, &own_event, 0.0) && own.count == 0, "lan: a device doesn't list its own room");

    // Guest 0 asks: the host sees it asking, accepts, and it takes seat 1.
    for (uint32_t i = 0; i < 3; i++)
    {
        NetKeypair key;
        net_keypair_generate(&key);
        NetDeviceInfo info = make_info("Piccolo", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
        loop->clients[i] = new NetClient();
        check(net_client_create(loop->clients[i], &key, &info, guest_trust.c_str()), "lan: a guest client");
    }
    net_client_set_name(loop->clients[0], "BRAVE OTTER");
    NetGuestGame ruby;
    net_guest_game_set(&ruby, 33, 44, "Ruby");
    net_client_set_guest_game(loop->clients[0], &ruby);
    size_t from = netplay->events.size();
    check(net_client_ask_room(loop->clients[0], room_address, key_id), "lan: guest 0 asks");
    lan_pump(loop, 300);
    uint32_t peer = asking_peer(loop, from);
    NetAccessEvent asked;
    check(peer != NET_NO_PEER && host_count(netplay, NetAccessEventType::guest_asking, from, &asked) == 1 &&
              std::strcmp(asked.info.name, "BRAVE OTTER") == 0 && asked.guest_game.crc == 33 &&
              asked.guest_game.size == 44 && std::strcmp(asked.guest_game.name, "Ruby") == 0,
          "lan: the host hears the ask, with its name and its game");
    const NetAccessPeer* asking = net_access_guest_asking(host, peer);
    if (asking != nullptr)
    {
        double left = net_access_guest_ask_left(host, peer, asking->since + 10.0);
        check(left > NET_ACCESS_ASK_SECONDS - 10.1 && left < NET_ACCESS_ASK_SECONDS - 9.9 &&
                  net_access_guest_ask_left(host, peer, asking->since - 5.0) <= NET_ACCESS_ASK_SECONDS &&
                  net_access_guest_ask_left(host, peer, asking->since + NET_ACCESS_ASK_SECONDS + 1.0) <= 0.0,
              "lan: how long the ask still waits");
    }
    check(net_access_guest_ask_left(host, NET_NO_PEER, net_seconds()) <= 0.0 &&
              net_access_guest_ask_left(host, peer == 0 ? 1 : 0, net_seconds()) <= 0.0,
          "lan: no ask, nothing left");
    check(asking != nullptr && std::strcmp(asking->guest_name, "BRAVE OTTER") == 0 && net_access_guest_count(host) == 0,
          "lan: an asking guest holds no seat");
    check(client_count(loop, 0, NetClientEventType::ready, nullptr) == 0 &&
              loop->clients[0]->state == NetClientState::waiting,
          "lan: the guest waits for the answer");
    uint8_t wrong[NET_KEY_SIZE] = {};
    check(!net_access_guest_answer(host, peer, wrong, true), "lan: an answer for another key is refused");
    check(net_access_guest_answer(host, peer, asking->key, true), "lan: ACCEPT");
    lan_pump(loop, 300);
    NetAccessEvent joined;
    check(host_count(netplay, NetAccessEventType::guest_joined, from, &joined) == 1 && joined.peer == peer &&
              joined.netplay_seat == 1,
          "lan: accepted, it takes the next free console");
    NetClientEvent room_event;
    check(client_count(loop, 0, NetClientEventType::ready, nullptr) == 1 &&
              client_count(loop, 0, NetClientEventType::netplay_room, &room_event) == 1 && room_event.netplay_seat == 1 &&
              std::strcmp(room_event.netplay_room.core.library_name, "mGBA") == 0,
          "lan: the guest is in, with its seat and the room's core");
    const NetGuestPlayers* in_room = &loop->clients[0]->netplay_players;
    check(joined.guest_game.crc == 33 && net_access_guest_ask_left(host, peer, net_seconds()) <= 0.0,
          "lan: accepted, its game goes with it and the ask is over");
    check(client_count(loop, 0, NetClientEventType::netplay_players, nullptr) == 1 && in_room->count == 2 &&
              std::strcmp(in_room->players[0].name, "LIVING ROOM") == 0 && in_room->players[1].seat == 1 &&
              std::strcmp(in_room->players[1].name, "BRAVE OTTER") == 0,
          "lan: the guest knows who is in the room");
    net_host_discover_rooms_at(&loop->scanner, netplay->address);
    lan_pump(loop, 100);
    check(loop->rooms.count == 1 && loop->rooms.found[0].room.seats_free == 2, "lan: the room says a seat fewer");

    // A link's guest still joins at once, with no ask.
    from = netplay->events.size();
    raw_join(netplay, 0, NetAppKind::piccolo, true);
    check(host_count(netplay, NetAccessEventType::guest_joined, from, nullptr) == 1 &&
              host_count(netplay, NetAccessEventType::guest_asking, from, nullptr) == 0 && raw_seat(netplay->guests[0]) == 2,
          "lan: a link's guest joins at once");

    // Guest 1 asks and is refused: told so in one sentence's refusal.
    from = netplay->events.size();
    check(net_client_ask_room(loop->clients[1], room_address, key_id), "lan: guest 1 asks");
    lan_pump(loop, 300);
    peer = asking_peer(loop, from);
    asking = net_access_guest_asking(host, peer);
    check(asking != nullptr && asking->guest_game.size == 0 && asking->guest_game.name[0] == '\0',
          "lan: a guest with no game set says none");
    check(asking != nullptr && net_access_guest_answer(host, peer, asking->key, false), "lan: REFUSE");
    lan_pump(loop, 300);
    NetAccessEvent ended;
    NetClientEvent refused;
    check(host_count(netplay, NetAccessEventType::guest_ask_ended, from, &ended) == 1 && ended.peer == peer &&
              ended.guest_bye == NetGuestBye::ask_refused,
          "lan: the refused ask ends on the host");
    check(client_count(loop, 1, NetClientEventType::refused, &refused) == 1 &&
              refused.refusal == NetClientRefusal::guest_refused && loop->clients[1]->state == NetClientState::idle,
          "lan: the guest is told the host refused");

    // Asking again right away: refused at once, the host isn't asked.
    loop->client_events[1].clear();
    from = netplay->events.size();
    check(net_client_ask_room(loop->clients[1], room_address, key_id), "lan: the refused guest asks again");
    lan_pump(loop, 300);
    check(host_count(netplay, NetAccessEventType::guest_asking, from, nullptr) == 0 &&
              client_count(loop, 1, NetClientEventType::refused, &refused) == 1 &&
              refused.refusal == NetClientRefusal::guest_refused,
          "lan: a guest just refused doesn't come up again");
    check(host->guest_refused.size() == 1, "lan: the host keeps it");
    host->guest_refused[0].until = 0.0;   // the wait, without waiting it

    // Guest 1 leaves the network and starts again, as the app does between
    // two joins: the ask still goes through. Nobody answers it: refused when
    // the wait runs out.
    uint8_t throwaway[NET_KEY_SIZE];
    std::memcpy(throwaway, loop->clients[1]->guest_identity.public_key, NET_KEY_SIZE);
    net_client_destroy(loop->clients[1]);
    NetKeypair again_key;
    net_keypair_generate(&again_key);
    NetDeviceInfo again_info = make_info("Piccolo", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAPS_ALL);
    check(net_client_create(loop->clients[1], &again_key, &again_info, guest_trust.c_str()), "lan: guest 1's client again");
    loop->client_events[1].clear();
    from = netplay->events.size();
    check(net_client_ask_room(loop->clients[1], room_address, key_id), "lan: guest 1 asks again");
    lan_pump(loop, 300);
    peer = asking_peer(loop, from);
    check(peer != NET_NO_PEER, "lan: asking again");
    check(std::memcmp(throwaway, loop->clients[1]->guest_identity.public_key, NET_KEY_SIZE) == 0,
          "lan: with the same throwaway key, one per run");
    if (peer != NET_NO_PEER)
    {
        host->peers[peer].since -= NET_ACCESS_ASK_SECONDS + 1.0;   // the wait, without waiting it
    }
    lan_pump(loop, 300);
    check(host_count(netplay, NetAccessEventType::guest_ask_ended, from, &ended) == 1 &&
              ended.guest_bye == NetGuestBye::ask_refused && net_access_guest_asking(host, peer) == nullptr,
          "lan: an ask nobody answered ends");
    check(client_count(loop, 1, NetClientEventType::refused, &refused) == 1 &&
              refused.refusal == NetClientRefusal::guest_refused,
          "lan: the guest is told, as for a refusal");

    // Guest 0 is banned: asking again (the same throwaway key this run), it's
    // refused at once and the host isn't asked.
    net_access_ban_guest(host, joined.peer);
    lan_pump(loop, 300);
    check(loop->clients[0]->state == NetClientState::idle && loop->clients[0]->netplay_players.count == 0,
          "lan: the banned guest is out, and nobody is in its room any more");
    loop->client_events[0].clear();
    from = netplay->events.size();
    check(net_client_ask_room(loop->clients[0], room_address, key_id), "lan: the banned guest asks again");
    lan_pump(loop, 300);
    check(host_count(netplay, NetAccessEventType::guest_asking, from, nullptr) == 0 &&
              client_count(loop, 0, NetClientEventType::refused, &refused) == 1 &&
              refused.refusal == NetClientRefusal::guest_refused,
          "lan: a banned guest is refused at once");

    // An ask to another device than the room's (its key id doesn't match): unknown_host.
    loop->client_events[2].clear();
    uint8_t other_id[NET_DISCOVERY_KEY_ID_SIZE] = {1, 2, 3, 4, 5, 6, 7, 8};
    check(net_client_ask_room(loop->clients[2], room_address, other_id), "lan: an ask with another key id");
    lan_pump(loop, 300);
    check(client_count(loop, 2, NetClientEventType::refused, &refused) == 1 &&
              refused.refusal == NetClientRefusal::unknown_host,
          "lan: a host that isn't the room's is refused");

    // A guest that leaves while it asks: the ask ends on the host.
    loop->client_events[2].clear();
    from = netplay->events.size();
    check(net_client_ask_room(loop->clients[2], room_address, key_id), "lan: guest 2 asks");
    lan_pump(loop, 300);
    peer = asking_peer(loop, from);
    net_client_close(loop->clients[2]);
    lan_pump(loop, 500);
    check(peer != NET_NO_PEER && host_count(netplay, NetAccessEventType::guest_ask_ended, from, &ended) == 1 &&
              ended.guest_bye == NetGuestBye::none && net_access_guest_asking(host, peer) == nullptr,
          "lan: an ask whose guest left ends");

    // By a link the client says its game too (here straight to the host: the
    // beacon's part isn't needed), until it is set to none.
    for (uint32_t i = 0; i < 2; i++)
    {
        net_client_set_guest_game(loop->clients[2], i == 0 ? &ruby : nullptr);
        from = netplay->events.size();
        check(net_client_ask_room(loop->clients[2], room_address, key_id), "lan: guest 2 connects");
        loop->clients[2]->guest_asking = false;
        loop->clients[2]->guest_link = netplay->link;
        lan_pump(loop, 300);
        check(host_count(netplay, NetAccessEventType::guest_joined, from, &joined) == 1 &&
                  joined.guest_game.crc == (i == 0 ? 33u : 0u),
              "lan: a link's guest says its game");
        net_client_close(loop->clients[2]);
        lan_pump(loop, 500);
    }

    // The session ends: no room listed any more.
    net_access_guest_close(host);
    loop->rooms = NetRoomList{};
    net_host_discover_rooms_at(&loop->scanner, netplay->address);
    lan_pump(loop, 100);
    check(loop->rooms.count == 0, "lan: a closed session isn't listed");

    for (uint32_t i = 0; i < 3; i++)
    {
        net_client_destroy(loop->clients[i]);
        delete loop->clients[i];
    }
    for (uint32_t i = 0; i < 12; i++)
    {
        raw_leave(netplay, i);
    }
    net_host_destroy(&loop->scanner);
    net_access_destroy(host);
    delete netplay;
    delete loop;
}

// Whether the welcome `guest` got proves `link` (what a guest checks).
static bool raw_welcomed_by(const RawGuest* guest, const NetGuestLink* link)
{
    uint8_t expected[NET_GUEST_MAC_SIZE];
    net_guest_mac(link, true, guest->handshake_hash, expected);
    for (size_t i = 0; i < guest->control.size(); i++)
    {
        uint8_t mac[NET_GUEST_MAC_SIZE];
        NetGuestLevel level = NetGuestLevel::watch;
        if (net_guest_read_welcome(guest->control[i].data(), guest->control[i].size(), mac, &level))
        {
            return std::memcmp(mac, expected, sizeof(mac)) == 0;
        }
    }
    return false;
}

// Answers the ask at `peer` and lets it act.
static bool public_answer(NetplayLoop* loop, uint32_t peer, bool accept)
{
    const NetAccessPeer* asking = net_access_guest_asking(&loop->host, peer);
    bool answered = asking != nullptr && net_access_guest_answer(&loop->host, peer, asking->key, accept);
    netplay_pump(loop, 150);
    return answered;
}

// A public room beside the private link (net_access_public_open): its guests
// are asked about, the link's join at once, and everything else is one for both.
static void test_public_room(const char* folder)
{
    std::string host_trust = std::string(folder) + "/public_host_devices.cfg";
    std::remove(host_trust.c_str());
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetplayLoop* loop = new NetplayLoop();
    NetAccess* host = &loop->host;
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "public: host created");
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &loop->address);
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    check(net_guest_link_make(&loop->link) && net_guest_public_link_make(owner, &listed), "public: both links");

    // What the list says: only what the beacon takes.
    BeaconRoomInfo info;
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    check(!net_access_public_open(host, owner, &info, 2, 1) && !host->public_open, "public: a room with no core isn't one");
    std::snprintf(info.core_name, sizeof(info.core_name), "%s", "lotus");
    std::snprintf(info.title, sizeof(info.title), "%s", "get it at example.com/x");
    check(!net_access_public_open(host, owner, &info, 2, 1), "public: a title with an address is refused here already");
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    check(net_access_public_open(host, owner, &info, 2, 1), "public: a room with no private link");
    uint8_t want_check[NET_GUEST_HOST_CHECK_SIZE];
    net_guest_host_check(&listed.meeting, host_key.public_key, want_check);
    BeaconRoomInfo shown;
    check(beacon_room_info_decode(host->signal.listing.info, &shown) && shown.player_seats == 2 &&
              shown.spectator_seats == 1 && shown.players_in == 0 &&
              std::memcmp(shown.host_check, want_check, sizeof(want_check)) == 0,
          "public: the seats and the host check are filled in");

    // The private link's token isn't one here yet.
    RawGuest* early = raw_join(loop, 0, NetAppKind::piccoletto, true);
    netplay_pump(loop, 100);
    check(early->closed && early->control.size() <= 1, "public: a link that isn't open is closed without a word");
    raw_leave(loop, 0);
    net_access_guest_open(host, &loop->link, 2, 1);
    check(host->signal.rooms.size() == 2 && host->beacon.ids.size() == 2, "public: two guest rooms side by side");

    // A stream's guest from the list is asked about, and says its app while it waits.
    size_t from = loop->events.size();
    RawGuest* asker = raw_join_link(loop, 1, &listed, nullptr, NetAppKind::piccoletto, true);
    NetAccessEvent asked;
    check(host_count(loop, NetAccessEventType::guest_asking, from, &asked) == 1 && asked.guest_public && asked.guest &&
              host_count(loop, NetAccessEventType::guest_joined, from, nullptr) == 0 &&
              !raw_got_type(asker, static_cast<uint8_t>(NetGuestMessage::welcome)) && !asker->closed,
          "public: a guest from the list waits for the host's answer");
    const NetAccessPeer* asking = net_access_guest_asking(host, asked.peer);
    check(asking != nullptr && asking->has_guest_app && asking->guest_app == NetAppKind::piccoletto,
          "public: its app right behind the hello is taken");
    // Meanwhile the link's guest joins at once.
    from = loop->events.size();
    RawGuest* friend_guest = raw_join(loop, 2, NetAppKind::piccoletto, true);
    NetAccessEvent joined;
    check(host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 && !joined.guest_public &&
              joined.guest_level == NetGuestLevel::play && raw_welcomed_by(friend_guest, &loop->link) &&
              host_count(loop, NetAccessEventType::guest_asking, from, nullptr) == 0,
          "public: the link's guest joins at once, unasked");
    check(std::strcmp(joined.info.name, "Guest") != 0 && std::strchr(joined.info.name, ' ') != nullptr,
          "public: by a made-up name too: the room is public");
    netplay_pump(loop, 20);
    check(beacon_room_info_decode(host->signal.listing.info, &shown) && shown.players_in == 1,
          "public: the list hears of the seat taken");
    from = loop->events.size();
    check(public_answer(loop, asked.peer, true) && host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 &&
              joined.guest_public && joined.peer == asked.peer && raw_welcomed_by(asker, &listed),
          "public: accepted, it joins, and the welcome proves its own link");

    // Kick works on it as on any guest, and its closed says where it came from.
    from = loop->events.size();
    net_access_guest_kick(host, joined.peer);
    netplay_pump(loop, 150);
    NetAccessEvent closed;
    check(raw_got_bye(asker, NetGuestBye::kicked) && host_count(loop, NetAccessEventType::closed, from, &closed) == 1 &&
              closed.guest_public,
          "public: kicked");
    raw_leave(loop, 1);

    // Refused: told so, and not shown again for a while.
    NetKeypair stranger;
    net_keypair_generate(&stranger);
    from = loop->events.size();
    asker = raw_join_link(loop, 1, &listed, &stranger, NetAppKind::piccoletto, true);
    host_count(loop, NetAccessEventType::guest_asking, from, &asked);
    NetAccessEvent ended;
    check(public_answer(loop, asked.peer, false) && raw_got_bye(asker, NetGuestBye::ask_refused) &&
              host_count(loop, NetAccessEventType::guest_ask_ended, from, &ended) == 1 && ended.guest_public,
          "public: refused");
    raw_leave(loop, 1);
    from = loop->events.size();
    asker = raw_join_link(loop, 1, &listed, &stranger, NetAppKind::piccoletto, true);
    check(raw_got_bye(asker, NetGuestBye::ask_refused) &&
              host_count(loop, NetAccessEventType::guest_asking, from, nullptr) == 0,
          "public: refused a moment ago, the host isn't asked again");
    raw_leave(loop, 1);
    // ... by the list. With the private link it's a friend again.
    from = loop->events.size();
    raw_join_link(loop, 1, &loop->link, &stranger, NetAppKind::piccoletto, true);
    check(host_count(loop, NetAccessEventType::guest_joined, from, &joined) == 1 && !joined.guest_public,
          "public: the same device joins with the private link");
    // Banned: neither way.
    net_access_ban_guest(host, joined.peer);
    netplay_pump(loop, 150);
    raw_leave(loop, 1);
    from = loop->events.size();
    asker = raw_join_link(loop, 1, &listed, &stranger, NetAppKind::piccoletto, true);
    check(raw_got_bye(asker, NetGuestBye::kicked) && loop->events.size() == from, "public: a banned guest is out by both ways");
    raw_leave(loop, 1);

    // Two asks at once and no more; anything else said while asking ends it.
    from = loop->events.size();
    raw_join_link(loop, 3, &listed, nullptr, NetAppKind::piccolo, true);
    raw_join_link(loop, 4, &listed, nullptr, NetAppKind::piccolo, true);
    RawGuest* third = raw_join_link(loop, 5, &listed, nullptr, NetAppKind::piccolo, true);
    check(host_count(loop, NetAccessEventType::guest_asking, from, nullptr) == NET_ACCESS_MAX_ASKING &&
              raw_got_bye(third, NetGuestBye::ask_refused),
          "public: only so many asks wait");
    from = loop->events.size();
    const uint8_t start[1] = {70};
    raw_send(loop->guests[3], NetChannel::control, start, sizeof(start));
    netplay_pump(loop, 150);
    check(host_count(loop, NetAccessEventType::guest_ask_ended, from, &ended) == 1 && loop->guests[3]->closed &&
              ended.guest_bye == NetGuestBye::none,
          "public: anything but its app while it asks ends the ask");

    // Off the list: the one still asking hears it ended, the link's guest stays.
    from = loop->events.size();
    net_access_public_close(host);
    check(host->signal.rooms.size() == 1 && host->beacon.ids.size() == 1, "public: closed, its room goes");
    netplay_pump(loop, 150);
    check(raw_got_bye(loop->guests[4], NetGuestBye::ended) &&
              host_count(loop, NetAccessEventType::guest_ask_ended, from, &ended) == 1 &&
              ended.guest_bye == NetGuestBye::ended && net_access_guest_count(host) == 1 && !friend_guest->closed,
          "public: its ask ends with it, the guests who are in stay");
    asker = raw_join_link(loop, 6, &listed, nullptr, NetAppKind::piccolo, true);
    netplay_pump(loop, 100);
    check(asker->closed, "public: its token is nobody's now");
    for (uint32_t i = 2; i < 7; i++)
    {
        raw_leave(loop, i);
    }
    net_access_guest_close(host);
    netplay_pump(loop, 100);

    // A netplay room: the app first (piccolo only), then the ask, then the seat and the room.
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(host, owner, &info, 1, 0),
          "public: a netplay room");
    NetGuestNetplayRoom room;
    net_guest_core_set(&room.core, "mGBA", "0.10.3", "a1b2c3");
    net_access_guest_set_netplay(host, &room);
    netplay_pump(loop, 20);
    check(beacon_room_info_decode(host->signal.listing.info, &shown) && shown.player_seats == 3 &&
              shown.spectator_seats == 0,
          "public: the netplay room's seats are listed");
    from = loop->events.size();
    RawGuest* phone = raw_join_link(loop, 0, &listed, nullptr, NetAppKind::piccoletto, true);
    NetAccessEvent refused;
    check(raw_got_bye(phone, NetGuestBye::netplay_app) &&
              host_count(loop, NetAccessEventType::netplay_refused, from, &refused) == 1 && refused.guest_public &&
              host_count(loop, NetAccessEventType::guest_asking, from, nullptr) == 0,
          "public: a piccoletto never gets to ask in a netplay room");
    raw_leave(loop, 0);
    from = loop->events.size();
    asker = raw_join_link(loop, 0, &listed, nullptr, NetAppKind::piccolo, true);
    check(host_count(loop, NetAccessEventType::guest_asking, from, &asked) == 1 && asked.guest_public &&
              raw_seat(asker) == 0,
          "public: a piccolo asks for a netplay seat");
    check(public_answer(loop, asked.peer, true) && raw_seat(asker) == 1 && raw_welcomed_by(asker, &listed),
          "public: accepted, it gets its seat and the room");
    net_access_guest_close(host);
    netplay_pump(loop, 150);
    check(raw_got_bye(asker, NetGuestBye::ended) && !host->public_open && host->signal.rooms.empty(),
          "public: the session's end is the public room's too");
    raw_leave(loop, 0);
    net_access_destroy(host);
    delete loop;
}

// Which addresses are the local network's.
static void test_local_addresses()
{
    const char* local[] = {"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.20", "169.254.3.4",
                           "::1", "fe80::1", "fc00::1", "fd12:3456::7"};
    const char* remote[] = {"8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.1.1", "169.253.0.1", "11.0.0.1",
                            "100.64.0.1", "2001:db8::5", "fec0::1", "::"};
    NetAddress address;
    for (size_t i = 0; i < sizeof(local) / sizeof(local[0]); i++)
    {
        check(net_address_from_text(local[i], 1, &address) && net_address_is_local(address), local[i]);
    }
    for (size_t i = 0; i < sizeof(remote) / sizeof(remote[0]); i++)
    {
        check(net_address_from_text(remote[i], 1, &address) && !net_address_is_local(address), remote[i]);
    }
}

// The first thing the host said to it is exactly this pairing_needed.
static bool raw_told(const RawGuest* guest, bool open, const NetDeviceInfo* info)
{
    uint8_t want[NET_PAIR_MAX_MESSAGE];
    size_t size = net_message_write_pairing_needed(want, sizeof(want), open, info);
    return !guest->control.empty() && guest->control[0].size() == size &&
           std::memcmp(guest->control[0].data(), want, size) == 0;
}

// Connects guest `index` and says nothing yet; from the internet if `remote`.
static RawGuest* raw_connect(NetplayLoop* loop, uint32_t index, bool remote)
{
    RawGuest* guest = new RawGuest();
    loop->guests[index] = guest;
    loop->host.session.host.loopback_is_remote = remote;
    net_keypair_generate(&guest->key);
    net_session_create_client(&guest->session, &guest->key);
    net_session_connect(&guest->session, loop->address, &guest->peer);
    for (int i = 0; i < 200 && guest->control.empty() && !guest->closed; i++)
    {
        netplay_pump(loop, 5);
    }
    return guest;
}

static void raw_say_hello(RawGuest* guest)
{
    NetDeviceInfo info = make_info("Stranger", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD);
    uint8_t message[NET_PAIR_MAX_MESSAGE];
    raw_send(guest, NetChannel::control, message, net_message_write_hello(message, sizeof(message), &info));
}

static void raw_say_pair_ask(RawGuest* guest)
{
    uint8_t message[1];
    raw_send(guest, NetChannel::control, message, net_message_write_pair_ask(message, sizeof(message)));
}

// Strangers and a public room: they never learn the device's name nor get to
// pair, while the local network goes on as always.
static void test_public_privacy(const char* folder)
{
    const char* NAME = "Living room";
    std::string host_trust = std::string(folder) + "/privacy_host_devices.cfg";
    std::remove(host_trust.c_str());
    NetKeypair host_key;
    net_keypair_generate(&host_key);
    NetDeviceInfo host_info = make_info(NAME, NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    host_info.record_size = 5;
    std::memcpy(host_info.record, "BUILD", 5);
    host_info.signature_size = 6;
    std::memcpy(host_info.signature, "SIGNED", 6);
    NetplayLoop* loop = new NetplayLoop();
    NetAccess* host = &loop->host;
    check(net_access_create(host, 0, &host_info, &host_key, host_trust.c_str()), "privacy: host created");
    net_address_from_text("127.0.0.1", net_host_port(&host->session.host), &loop->address);
    NetHost scanner;
    check(net_host_create_client(&scanner), "privacy: a scanner");

    // No public room: the same bytes as ever, wherever it comes from.
    RawGuest* early = raw_connect(loop, 0, true);
    check(raw_told(early, true, &host_info), "privacy: no public room, a remote device is told who we are");
    raw_say_hello(early);
    net_host_discover_at(&scanner, loop->address);
    netplay_pump(loop, 50);
    check(host->session.host.discovery_requests_answered == 1, "privacy: no public room, discovery is answered");

    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    BeaconRoomInfo info;
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    std::snprintf(info.core_name, sizeof(info.core_name), "%s", "lotus");
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(host, owner, &info, 2, 1),
          "privacy: a public room");
    NetGuestNetplayRoom room;
    net_guest_core_set(&room.core, "mGBA", "0.10.3", "a1b2c3");
    net_access_guest_set_netplay(host, &room);
    net_access_guest_open(host, &listed, 2, 1);   // (a LAN room needs a link: any)
    net_access_guest_close(host);
    check(net_access_public_open(host, owner, &info, 2, 1), "privacy: open again");
    net_access_guest_set_netplay(host, &room);

    // The one from before can't start pairing now.
    size_t from = loop->events.size();
    raw_say_pair_ask(early);
    netplay_pump(loop, 150);
    check(early->closed && host_count(loop, NetAccessEventType::pairing_requested, from, nullptr) == 0,
          "privacy: a remote device from before the room gets no dialog");
    raw_leave(loop, 0);

    // Strangers: no name yet, then the room's.
    NetDeviceInfo blank;
    blank.kind = NetAppKind::piccolo;
    RawGuest* stranger = raw_connect(loop, 0, true);
    check(raw_told(stranger, false, &blank), "privacy: a stranger is told nothing about the device");
    bool open = true;
    NetDeviceInfo read;
    check(net_message_read_pairing_needed(stranger->control[0].data(), stranger->control[0].size(), &open, &read) && !open &&
              read.name[0] == '\0' && read.offers == 0 && read.record_size == 0 && read.signature_size == 0,
          "privacy: and what it's told reads");
    raw_leave(loop, 0);
    std::snprintf(host->signal.listing.name, sizeof(host->signal.listing.name), "%s", "Lively Lynx");   // (the beacon's)
    net_device_info_set_name(&blank, "Lively Lynx");
    from = loop->events.size();
    stranger = raw_connect(loop, 0, true);
    check(raw_told(stranger, false, &blank), "privacy: then only the public room's name");
    raw_say_hello(stranger);
    raw_say_pair_ask(stranger);
    netplay_pump(loop, 150);
    check(stranger->closed && !raw_heard(stranger, NAME) && loop->events.size() == from,
          "privacy: a stranger can't ask to pair, and the host's user never hears of it");
    raw_leave(loop, 0);
    for (uint8_t type = 1; type < NET_MESSAGE_FIRST_APP; type++)
    {
        // Every other message of the pairing (and what isn't one): the same.
        if (type == static_cast<uint8_t>(NetMessage::hello))
        {
            continue;
        }
        stranger = raw_connect(loop, 0, true);
        uint8_t message[33] = {};
        message[0] = type;
        raw_send(stranger, NetChannel::control, message, sizeof(message));
        netplay_pump(loop, 60);
        check(stranger->closed && !raw_heard(stranger, NAME) && loop->events.size() == from, "privacy: nor say anything else");
        raw_leave(loop, 0);
    }

    // Let in through the room, all the way to its seat: still not a word.
    host->session.host.loopback_is_remote = true;
    from = loop->events.size();
    RawGuest* guest = raw_join_link(loop, 0, &listed, nullptr, NetAppKind::piccolo, true);
    NetAccessEvent asked;
    check(host_count(loop, NetAccessEventType::guest_asking, from, &asked) == 1 && asked.guest_public &&
              net_access_guest_answer(host, asked.peer, asked.key, true),
          "privacy: a public guest asks");
    netplay_pump(loop, 100);
    raw_send_core(guest, "mGBA", "0.10.3", "a1b2c3");
    netplay_pump(loop, 100);
    check(raw_seat(guest) == 1 && net_access_guest_netplay_ready(host, asked.peer), "privacy: it plays");
    net_access_guest_kick(host, asked.peer);
    netplay_pump(loop, 150);
    check(raw_got_bye(guest, NetGuestBye::kicked) && !raw_heard(guest, NAME) && !raw_heard(guest, "BUILD") &&
              !raw_heard(guest, "SIGNED"),
          "privacy: a public guest never got the device's name, from the first byte to the last");
    raw_leave(loop, 0);

    // Requests for lists, from outside and from the LAN.
    NetGuestLink friends;
    net_guest_link_make(&friends);
    net_access_guest_open(host, &friends, 2, 1);
    net_access_guest_set_lan_room(host, NAME, "Pokemon Emerald");
    netplay_pump(loop, 20);
    host->session.host.loopback_is_remote = true;
    uint32_t rooms_answered = host->session.host.rooms_requests_answered;
    uint32_t answered = host->session.host.discovery_requests_answered;
    net_host_discover_at(&scanner, loop->address);
    net_host_discover_rooms_at(&scanner, loop->address);
    netplay_pump(loop, 60);
    check(host->session.host.discovery_requests_answered == answered &&
              host->session.host.rooms_requests_answered == rooms_answered,
          "privacy: discovery from outside gets no answer");
    host->session.host.loopback_is_remote = false;
    net_host_discover_at(&scanner, loop->address);
    net_host_discover_rooms_at(&scanner, loop->address);
    netplay_pump(loop, 60);
    check(host->session.host.discovery_requests_answered == answered + 1 &&
              host->session.host.rooms_requests_answered == rooms_answered + 1,
          "privacy: the local network's does");

    // The LAN's ask is the LAN's.
    from = loop->events.size();
    uint8_t ask[NET_GUEST_NETPLAY_MAX_ASK];
    size_t ask_size = net_guest_write_netplay_ask(ask, sizeof(ask), NetAppKind::piccolo, "Mom", nullptr);
    stranger = raw_connect(loop, 0, true);
    raw_send(stranger, NetChannel::control, ask, ask_size);
    netplay_pump(loop, 150);
    check(raw_got_bye(stranger, NetGuestBye::ended) && loop->events.size() == from,
          "privacy: a stranger can't pass for a device on the LAN");
    raw_leave(loop, 0);

    // Strangers waiting take nothing from the local network's devices.
    for (uint32_t i = 0; i < NET_MAX_WAITING_GUESTS; i++)
    {
        raw_connect(loop, i, true);
    }
    from = loop->events.size();
    RawGuest* tablet = raw_connect(loop, 7, false);
    check(raw_told(tablet, true, &host_info), "privacy: a LAN device is told who we are, strangers waiting or not");
    raw_say_hello(tablet);
    raw_say_pair_ask(tablet);
    netplay_pump(loop, 60);
    check(host_count(loop, NetAccessEventType::pairing_requested, from, nullptr) == 1, "privacy: and it can ask to pair");
    for (uint32_t i = 0; i < 8; i++)
    {
        raw_leave(loop, i);
    }
    netplay_pump(loop, 50);

    // A shown code: a remote device that didn't come through its meeting can't be told from a stranger.
    char code[NET_PAIR_CODE_DIGITS + 1];
    net_access_show_code(host, NET_CAPS_ALL, code);
    stranger = raw_connect(loop, 0, true);
    check(raw_told(stranger, false, &blank), "privacy: a shown code changes nothing for strangers");
    raw_leave(loop, 0);
    net_access_end_code(host);

    net_access_guest_close(host);
    check(!host->session.host.discovery_local_only, "privacy: no public room, no limits");
    stranger = raw_connect(loop, 0, true);
    check(raw_told(stranger, true, &host_info), "privacy: closed, everything is as before");
    raw_leave(loop, 0);
    net_host_destroy(&scanner);
    net_access_destroy(host);
    delete loop;
}

// A device on the LAN pairs, code and all, while a public room is open.
static void test_public_pairing(const char* folder)
{
    std::string host_trust = std::string(folder) + "/public_pair_host.cfg";
    std::string client_trust = std::string(folder) + "/public_pair_client.cfg";
    std::remove(host_trust.c_str());
    std::remove(client_trust.c_str());
    NetKeypair host_key;
    NetKeypair client_key;
    net_keypair_generate(&host_key);
    net_keypair_generate(&client_key);
    NetDeviceInfo host_info = make_info("Living room", NetAppKind::piccolo, NET_CAPS_ALL, NET_CAP_SHARE);
    NetDeviceInfo client_info = make_info("Tablet", NetAppKind::piccoletto, 0, NET_CAP_GAMEPAD | NET_CAP_STREAM);
    PairLoop* loop = new PairLoop();
    check(net_access_create(&loop->host, 0, &host_info, &host_key, host_trust.c_str()) &&
              net_client_create(&loop->client, &client_key, &client_info, client_trust.c_str()),
          "public pairing: host and tablet");
    NetAddress address;
    net_address_from_text("127.0.0.1", net_host_port(&loop->host.session.host), &address);
    uint8_t owner[NET_GUEST_OWNER_KEY_SIZE];
    NetGuestLink listed;
    BeaconRoomInfo info;
    std::snprintf(info.title, sizeof(info.title), "%s", "Lotus Racer");
    std::snprintf(info.core_name, sizeof(info.core_name), "%s", "lotus");
    check(net_guest_public_link_make(owner, &listed) && net_access_public_open(&loop->host, owner, &info, 2, 1),
          "public pairing: a public room");
    // From outside: refused, as when pairing is closed.
    loop->host.session.host.loopback_is_remote = true;
    NetClientEvent event = pair_attempt(loop, address, true);
    check(event.type == NetClientEventType::refused && event.refusal == NetClientRefusal::pairing_closed &&
              loop->host_requests == 0 && std::strcmp(event.host.name, "Living room") != 0,
          "public pairing: a stranger finds pairing closed");
    close_and_wait(loop);
    loop->host.session.host.loopback_is_remote = false;
    event = pair_attempt(loop, address, true);
    check(event.type == NetClientEventType::ready && event.newly_paired && loop->host_requests == 1 &&
              std::strcmp(event.host.name, "Living room") == 0,
          "public pairing: the LAN's tablet pairs");
    net_client_destroy(&loop->client);
    net_access_destroy(&loop->host);
    delete loop;
}

// The ask message (net_guest.h): exact, its names cleaned.
static void test_ask_message()
{
    uint8_t message[NET_GUEST_NETPLAY_MAX_ASK + 4] = {};
    NetGuestGame game;
    net_guest_game_set(&game, 0x89abcdefu, 0x100000002ull, "Ruby");
    size_t size = net_guest_write_netplay_ask(message, sizeof(message), NetAppKind::piccolo, "Brave\nOtter", &game);
    NetAppKind kind = NetAppKind::piccoletto;
    char name[NET_GUEST_MAX_NAME + 1] = {};
    NetGuestGame read;
    check(size == 4 + 10 + 13 + 4 && net_guest_read_netplay_ask(message, size, &kind, name, &read) &&
              kind == NetAppKind::piccolo && std::strcmp(name, "BraveOtter") == 0 && read.crc == 0x89abcdefu &&
              read.size == 0x100000002ull && std::strcmp(read.name, "Ruby") == 0,
          "ask: round trip, control characters dropped");
    check(net_guest_netplay_kind(message, size) == static_cast<uint8_t>(NetGuestNetplay::ask), "ask: a netplay message");
    for (size_t cut = 0; cut < size; cut++)
    {
        check(!net_guest_read_netplay_ask(message, cut, &kind, name, &read), "ask: a short one refused (its game is always there)");
    }
    check(!net_guest_read_netplay_ask(message, size + 1, &kind, name, &read), "ask: a long one refused");
    check(net_guest_write_netplay_ask(message, size - 1, NetAppKind::piccolo, "BraveOtter", &game) == 0,
          "ask: a writer that doesn't fit");
    message[3] = 200;
    check(!net_guest_read_netplay_ask(message, size, &kind, name, &read), "ask: a name's length past the end refused");
    message[3] = 10;
    message[14 + 12] = 5;
    check(!net_guest_read_netplay_ask(message, size, &kind, name, &read), "ask: a game's name past the end refused");
    message[14 + 12] = 4;
    message[13] = 0xC3;   // the first half of a character
    check(net_guest_read_netplay_ask(message, size, &kind, name, &read) && std::strcmp(name, "BraveOtte") == 0,
          "ask: a cut character dropped");
    message[2] = 200;
    check(!net_guest_read_netplay_ask(message, size, &kind, name, &read), "ask: an app that doesn't exist refused");
    size = net_guest_write_netplay_ask(message, sizeof(message), NetAppKind::piccolo, "Mom", nullptr);
    check(size == 4 + 3 + 13 && net_guest_read_netplay_ask(message, size, &kind, name, &read) && read.crc == 0 &&
              read.size == 0 && read.name[0] == '\0',
          "ask: no game is an empty one");
    char long_name[80];
    std::memset(long_name, 'x', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    net_guest_game_set(&game, 1, 2, long_name);
    size = net_guest_write_netplay_ask(message, sizeof(message), NetAppKind::piccolo, long_name, &game);
    check(size == NET_GUEST_NETPLAY_MAX_ASK && net_guest_read_netplay_ask(message, size, &kind, name, &read) &&
              std::strlen(name) == NET_GUEST_MAX_NAME && std::strlen(read.name) == NET_GUEST_MAX_TITLE,
          "ask: long names cut, the longest fits NET_GUEST_NETPLAY_MAX_ASK");
    uint8_t bye[2];
    NetGuestBye reason = NetGuestBye::none;
    check(net_guest_read_bye(bye, net_guest_write_bye(bye, sizeof(bye), NetGuestBye::ask_refused), &reason) &&
              reason == NetGuestBye::ask_refused,
          "ask: its refusal's bye reads");
}

int main(int argc, char** argv)
{
    test_caps();
    test_refusal_keys();
    test_kind_tables();
    test_ask_message();
    if (!net_init())
    {
        std::printf("FAIL net_init\n");
        return 1;
    }
    test_pair_codes();
    test_local_addresses();
    test_discovery_list();   // after net_init: Windows reads addresses through Winsock
    test_room_list();
    if (argc > 1)
    {
        host_fs_make_directories(argv[1]);
        test_trust_files(argv[1]);
        test_unreadable_trust(argv[1]);
        test_open_identity(argv[1]);
#if !defined(_WIN32)
        test_permission_trust(argv[1]);
#endif
        test_trust_reach(argv[1]);
        test_pairing(argv[1]);
        test_two_devices(argv[1]);
        test_waiting_limits(argv[1]);
        test_link_unpaired(argv[1]);
        test_link_events(argv[1]);
        test_link_trust_unreadable(argv[1]);
        test_unpair_when_reachable(argv[1]);
        test_codes_wiped(argv[1]);
        test_netplay_host(argv[1]);
        test_netplay_who(argv[1]);
        test_netplay_client(argv[1]);
        test_netplay_lan(argv[1]);
        test_public_room(argv[1]);
        test_public_privacy(argv[1]);
        test_public_pairing(argv[1]);
    }
    else
    {
        std::printf("FAIL no scratch folder given (pairing not checked)\n");
        g_test_failures++;
    }
    net_shutdown();
    return test_result("net access");
}
