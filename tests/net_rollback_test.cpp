// Checks net_rollback.h: each message there and back, every cut and every
// number out of bounds refused, random bytes never read past their end (with
// ASan), and the state put together from its chunks.
//
// Exit code 0 = all checks passed. Each failure is printed.

#include <cstring>
#include <string>
#include <vector>

#include "net_rollback.h"
#include "test_check.h"

// Reads `size` bytes as whatever they say they are. The bytes are copied to a
// vector of their exact size, so ASan sees a read past them.
static bool read_any(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> exact(data, data + size);
    NetRollbackReady ready;
    NetRollbackSetup setup;
    NetRollbackStart start;
    NetRollbackInputs inputs;
    NetRollbackEvent event = NetRollbackEvent::pause;
    NetRollbackEnd reason = NetRollbackEnd::left;
    uint32_t epoch = 0;
    uint32_t number = 0;
    uint64_t hash = 0;
    const uint8_t* bytes = nullptr;
    size_t count = 0;
    switch (net_rollback_kind(exact.data(), size))
    {
        case NetRollbackMessage::none: return false;
        case NetRollbackMessage::ready: return net_rollback_read_ready(exact.data(), size, &ready);
        case NetRollbackMessage::setup: return net_rollback_read_setup(exact.data(), size, &setup);
        case NetRollbackMessage::start: return net_rollback_read_start(exact.data(), size, &start);
        case NetRollbackMessage::chunk:
            return net_rollback_read_chunk(exact.data(), size, &epoch, &number, &bytes, &count) &&
                   bytes + count == exact.data() + size;
        case NetRollbackMessage::got: return net_rollback_read_got(exact.data(), size, &epoch, &number);
        case NetRollbackMessage::loaded: return net_rollback_read_loaded(exact.data(), size, &epoch);
        case NetRollbackMessage::hash: return net_rollback_read_hash(exact.data(), size, &epoch, &number, &hash);
        case NetRollbackMessage::event: return net_rollback_read_event(exact.data(), size, &event);
        case NetRollbackMessage::end: return net_rollback_read_end(exact.data(), size, &reason);
        case NetRollbackMessage::inputs: return net_rollback_read_inputs(exact.data(), size, &inputs);
        case NetRollbackMessage::console: return net_rollback_read_console(exact.data(), size, &start);
    }
    return false;
}

// A message reads whole, and neither cut anywhere nor with a byte more.
static void check_exact(const uint8_t* data, size_t size, const char* what)
{
    check(size > 0 && read_any(data, size), what);
    bool refused = true;
    for (size_t cut = 0; cut < size; cut++)
    {
        refused = refused && !read_any(data, cut);
    }
    std::vector<uint8_t> longer(data, data + size);
    longer.push_back(0);
    check(refused && !read_any(longer.data(), longer.size()), what);
}

static void test_join_messages()
{
    uint8_t out[1024];
    NetRollbackReady ready;
    ready.game.crc = 0x12345678;
    ready.game.size = 0x100000001ull;
    size_t size = net_rollback_write_ready(out, sizeof(out), &ready);
    check_exact(out, size, "ready: exactly its size");
    NetRollbackReady ready_read;
    check(net_rollback_read_ready(out, size, &ready_read) && net_guest_game_same(&ready_read.game, &ready.game) &&
              ready_read.version == NET_ROLLBACK_VERSION,
          "ready: round trip");
    out[1] = NET_ROLLBACK_VERSION + 1;
    check(net_rollback_read_ready(out, 2, &ready_read) && ready_read.version == NET_ROLLBACK_VERSION + 1,
          "ready: another version is read, whatever follows it");

    NetRollbackSetup setup;
    setup.port_count = 2;
    setup.port_devices[0] = 1;
    setup.port_devices[1] = 5;
    setup.options.push_back({"core_region", "auto"});
    setup.options.push_back({"core_speed", ""});
    size = net_rollback_write_setup(out, sizeof(out), &setup);
    check_exact(out, size, "setup: exactly its size");
    NetRollbackSetup setup_read;
    check(net_rollback_read_setup(out, size, &setup_read) && setup_read.port_count == 2 &&
              setup_read.port_devices[1] == 5 && setup_read.options.size() == 2 &&
              setup_read.options[0].key == "core_region" && setup_read.options[0].value == "auto" &&
              setup_read.options[1].value.empty(),
          "setup: round trip");
    out[1] = NET_ROLLBACK_MAX_PORTS + 1;
    check(!net_rollback_read_setup(out, size, &setup_read), "setup: too many ports");
    setup.port_count = NET_ROLLBACK_MAX_PORTS + 1;
    check(net_rollback_write_setup(out, sizeof(out), &setup) == 0, "setup: nor written");
    setup.port_count = 0;
    setup.options.assign(NET_ROLLBACK_MAX_OPTIONS + 1, {"k", "v"});
    std::vector<uint8_t> large(64 * 1024);
    check(net_rollback_write_setup(large.data(), large.size(), &setup) == 0, "setup: too many options");

    NetRollbackStart start;
    start.epoch = 3;
    start.delay_mode = true;
    start.state_size = 1000;
    start.packed_size = 700;
    size = net_rollback_write_start(out, sizeof(out), &start);
    check_exact(out, size, "start: exactly its size");
    NetRollbackStart start_read;
    check(net_rollback_read_start(out, size, &start_read) && start_read.epoch == 3 && start_read.players == 2 &&
              start_read.player == 1 && start_read.delay_mode &&
              start_read.state_size == 1000 && start_read.packed_size == 700,
          "start: round trip");
    NetRollbackStart bad[8];
    for (uint32_t i = 0; i < 8; i++)
    {
        bad[i] = start;
    }
    bad[0].epoch = 0;
    bad[1].players = 1;
    bad[2].players = NET_ROLLBACK_MAX_PLAYERS + 1;
    bad[3].player = 0;
    bad[4].player = 2;
    bad[5].state_size = 0;
    bad[6].state_size = NET_ROLLBACK_MAX_STATE + 1;
    bad[7].packed_size = NET_ROLLBACK_MAX_STATE + 1;
    for (uint32_t i = 0; i < 8; i++)
    {
        size = net_rollback_write_start(out, sizeof(out), &bad[i]);
        check(size > 0 && !net_rollback_read_start(out, size, &start_read), "start: a number out of bounds");
    }

    size = net_rollback_write_loaded(out, sizeof(out), 9);
    check_exact(out, size, "loaded: exactly its size");
    uint32_t epoch = 0;
    check(net_rollback_read_loaded(out, size, &epoch) && epoch == 9, "loaded: round trip");
    size = net_rollback_write_got(out, sizeof(out), 9, 4096);
    check_exact(out, size, "got: exactly its size");
    uint32_t bytes = 0;
    check(net_rollback_read_got(out, size, &epoch, &bytes) && epoch == 9 && bytes == 4096, "got: round trip");
}

static void test_playing_messages()
{
    uint8_t out[NET_GUEST_NETPLAY_MAX_FAST];
    size_t size = net_rollback_write_hash(out, sizeof(out), 2, 600, 0x1122334455667788ull);
    check_exact(out, size, "hash: exactly its size");
    uint32_t epoch = 0;
    uint32_t frame = 0;
    uint64_t hash = 0;
    check(net_rollback_read_hash(out, size, &epoch, &frame, &hash) && epoch == 2 && frame == 600 &&
              hash == 0x1122334455667788ull,
          "hash: round trip");

    NetRollbackStart start_read;
    size = net_rollback_write_console(out, sizeof(out), 1000, 700);
    check_exact(out, size, "console: exactly its size");
    check(net_rollback_read_console(out, size, &start_read) && start_read.epoch == 0 && start_read.state_size == 1000 &&
              start_read.packed_size == 700,
          "console: round trip");
    size = net_rollback_write_console(out, sizeof(out), 1000, 0);
    check(!net_rollback_read_console(out, size, &start_read), "console: nothing in it");
    size = net_rollback_write_console(out, sizeof(out), static_cast<uint32_t>(NET_ROLLBACK_MAX_STATE + 1), 700);
    check(!net_rollback_read_console(out, size, &start_read), "console: more than a state may be");

    NetRollbackEvent event = NetRollbackEvent::pause;
    size = net_rollback_write_event(out, sizeof(out), NetRollbackEvent::resume);
    check_exact(out, size, "event: exactly its size");
    check(net_rollback_read_event(out, size, &event) && event == NetRollbackEvent::resume, "event: round trip");
    out[1] = 0;
    check(!net_rollback_read_event(out, size, &event), "event: none is no event");
    out[1] = 4;
    check(!net_rollback_read_event(out, size, &event), "event: one we don't know");

    NetRollbackEnd reason = NetRollbackEnd::left;
    size = net_rollback_write_end(out, sizeof(out), NetRollbackEnd::no_answer);
    check_exact(out, size, "end: exactly its size");
    check(net_rollback_read_end(out, size, &reason) && reason == NetRollbackEnd::no_answer, "end: round trip");
    out[1] = 9;
    check(!net_rollback_read_end(out, size, &reason), "end: a reason we don't know");

    NetRollbackInputs inputs;
    inputs.epoch = 2;
    inputs.player = 1;
    inputs.frame = 1234;
    inputs.advantage = -3;
    inputs.depth = 8;
    inputs.clock_ms = 70000;
    inputs.echo_ms = 69000;
    inputs.echo_held_ms = 12;
    inputs.acks[0] = 1230;
    inputs.acks[1] = 1236;
    inputs.first = 1200;
    inputs.count = 2;
    inputs.inputs[0].buttons = 0x8001;
    inputs.inputs[1].analog[1][0] = -32768;
    inputs.inputs[1].events = 1;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check_exact(out, size, "inputs: exactly its size");
    NetRollbackInputs read;
    check(net_rollback_read_inputs(out, size, &read) && read.epoch == 2 && read.player == 1 && read.frame == 1234 &&
              read.advantage == -3 && read.depth == 8 && read.clock_ms == 70000 && read.echo_ms == 69000 && read.echo_held_ms == 12 &&
              read.acks[0] == 1230 && read.acks[1] == 1236 && read.acks[2] == 0 && read.first == 1200 &&
              read.count == 2 && read.inputs[0].buttons == 0x8001 && read.inputs[1].analog[1][0] == -32768 &&
              read.inputs[1].events == 1,
          "inputs: round trip");
    inputs.count = 0;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check(net_rollback_read_inputs(out, size, &read) && read.count == 0, "inputs: only acknowledging");
    inputs.count = NET_ROLLBACK_MAX_INPUTS;
    inputs.players = NET_ROLLBACK_MAX_PLAYERS;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check(size > 0 && net_rollback_read_inputs(out, size, &read), "inputs: the largest fits one unreliable packet");
    inputs.first = 0xffffffff;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check(!net_rollback_read_inputs(out, size, &read), "inputs: frames past the last number");
    inputs.first = 0;
    inputs.count = NET_ROLLBACK_MAX_INPUTS + 1;
    check(net_rollback_write_inputs(out, sizeof(out), &inputs) == 0, "inputs: never more than fit");
    inputs.count = 0;
    inputs.player = NET_ROLLBACK_MAX_PLAYERS;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check(!net_rollback_read_inputs(out, size, &read), "inputs: of a player that isn't");
    inputs.player = 0;
    inputs.players = 1;
    size = net_rollback_write_inputs(out, sizeof(out), &inputs);
    check(!net_rollback_read_inputs(out, size, &read), "inputs: one player alone");

    check(net_rollback_kind(out, 0) == NetRollbackMessage::none, "nothing is no message");
    out[0] = 12;
    check(net_rollback_kind(out, 1) == NetRollbackMessage::none, "nor is one we don't know");
}

static void test_state()
{
    std::vector<uint8_t> state(NET_ROLLBACK_CHUNK * 2 + 100);
    for (size_t i = 0; i < state.size(); i++)
    {
        state[i] = static_cast<uint8_t>(i * 13);
    }
    NetRollbackStart start;
    start.epoch = 2;
    start.state_size = static_cast<uint32_t>(state.size());
    start.packed_size = static_cast<uint32_t>(state.size());
    NetRollbackReceive receive;
    check(net_rollback_receive_chunk(&receive, 0, 0, state.data(), 10) == NetRollbackReceived::more && receive.received == 0,
          "state: nothing before a start");
    net_rollback_receive_begin(&receive, &start);
    uint32_t chunk = static_cast<uint32_t>(NET_ROLLBACK_CHUNK);
    check(net_rollback_receive_chunk(&receive, 1, 0, state.data(), chunk) == NetRollbackReceived::more &&
              receive.received == 0,
          "state: a chunk of the round before is ignored");
    check(net_rollback_receive_chunk(&receive, 2, 0, state.data(), chunk) == NetRollbackReceived::more &&
              net_rollback_receive_chunk(&receive, 2, chunk, state.data() + chunk, chunk) == NetRollbackReceived::more &&
              net_rollback_receive_chunk(&receive, 2, chunk * 2, state.data() + chunk * 2, 100) ==
                  NetRollbackReceived::done &&
              receive.packed == state,
          "state: whole from its chunks");
    net_rollback_receive_begin(&receive, &start);
    check(net_rollback_receive_chunk(&receive, 2, 5, state.data(), 10) == NetRollbackReceived::refused,
          "state: a chunk out of place");
    check(net_rollback_receive_chunk(&receive, 2, 0, state.data(), 10) == NetRollbackReceived::more &&
              receive.received == 0,
          "state: and nothing more is taken");
    start.packed_size = 50;
    net_rollback_receive_begin(&receive, &start);
    check(net_rollback_receive_chunk(&receive, 2, 0, state.data(), 51) == NetRollbackReceived::refused,
          "state: a chunk past the end");

    std::vector<uint8_t> out(NET_ROLLBACK_CHUNK + 64);
    size_t size = net_rollback_write_chunk(out.data(), out.size(), 2, 77, state.data(), NET_ROLLBACK_CHUNK);
    uint32_t epoch = 0;
    uint32_t offset = 0;
    const uint8_t* bytes = nullptr;
    size_t count = 0;
    check(net_rollback_read_chunk(out.data(), size, &epoch, &offset, &bytes, &count) && epoch == 2 && offset == 77 &&
              count == NET_ROLLBACK_CHUNK && std::memcmp(bytes, state.data(), count) == 0,
          "chunk: round trip");
    check(!net_rollback_read_chunk(out.data(), size + 1, &epoch, &offset, &bytes, &count) &&
              !net_rollback_read_chunk(out.data(), 9, &epoch, &offset, &bytes, &count),
          "chunk: neither too long nor empty");
    check(net_rollback_write_chunk(out.data(), out.size(), 2, 0, state.data(), NET_ROLLBACK_CHUNK + 1) == 0 &&
              net_rollback_write_chunk(out.data(), 20, 2, 0, state.data(), 100) == 0,
          "chunk: nor written past its limit");
}

// Bytes of nobody's: read or refused, never past their end.
static void test_garbage()
{
    uint32_t random = 12345;
    uint8_t data[256];
    uint32_t read = 0;
    for (uint32_t round = 0; round < 20000; round++)
    {
        for (size_t i = 0; i < sizeof(data); i++)
        {
            random = random * 1664525 + 1013904223;
            data[i] = static_cast<uint8_t>(random >> 24);
        }
        data[0] = static_cast<uint8_t>(round % 12);
        read += read_any(data, (random >> 8) % sizeof(data)) ? 1u : 0u;
    }
    check(read < 20000, "garbage: gone through without a crash");
}

int main()
{
    test_join_messages();
    test_playing_messages();
    test_state();
    test_garbage();
    return test_result("net rollback");
}
