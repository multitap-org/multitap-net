#include "net_rollback.h"

#include <cstring>

#include "net_wire.h"

static NetWriter message_begin(uint8_t* out, size_t capacity, NetRollbackMessage kind)
{
    NetWriter writer;
    writer.out = out;
    writer.capacity = capacity;
    net_wire_put_u8(&writer, static_cast<uint8_t>(kind));
    return writer;
}

static NetReader reader_begin(const uint8_t* data, size_t size, NetRollbackMessage kind)
{
    NetReader reader;
    reader.data = data;
    reader.size = size;
    if (net_wire_get_u8(&reader) != static_cast<uint8_t>(kind))
    {
        reader.ok = false;
    }
    return reader;
}

static_assert(1 + 4 + 1 + 4 + 2 + 1 + 4 + 4 + 2 + 1 + 4 * NET_ROLLBACK_MAX_PLAYERS + 4 + 1 + 11 * NET_ROLLBACK_MAX_INPUTS <=
                  NET_GUEST_NETPLAY_MAX_FAST,
              "a full inputs message goes in one unreliable packet");
static_assert(1 + 4 + 4 + NET_ROLLBACK_CHUNK <= NET_GUEST_NETPLAY_MAX_PACKET, "a chunk goes in one packet");

NetRollbackMessage net_rollback_kind(const uint8_t* data, size_t size)
{
    if (size == 0 || data[0] > static_cast<uint8_t>(NetRollbackMessage::console))
    {
        return NetRollbackMessage::none;
    }
    return static_cast<NetRollbackMessage>(data[0]);
}

// ---------------------------------------------------------------------------
// The join
// ---------------------------------------------------------------------------

size_t net_rollback_write_ready(uint8_t* out, size_t capacity, const NetRollbackReady* ready)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::ready);
    net_wire_put_u8(&writer, ready->version);
    net_wire_put_u32(&writer, ready->game.crc);
    net_wire_put_u64(&writer, ready->game.size);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_ready(const uint8_t* data, size_t size, NetRollbackReady* ready)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::ready);
    *ready = {};
    ready->version = net_wire_get_u8(&reader);
    if (reader.ok && ready->version != NET_ROLLBACK_VERSION)
    {
        return true;   // what follows may be anything: the caller says goodbye
    }
    ready->game.crc = net_wire_get_u32(&reader);
    ready->game.size = net_wire_get_u64(&reader);
    return net_wire_done(&reader);
}

size_t net_rollback_write_setup(uint8_t* out, size_t capacity, const NetRollbackSetup* setup)
{
    if (setup->port_count > NET_ROLLBACK_MAX_PORTS || setup->options.size() > NET_ROLLBACK_MAX_OPTIONS)
    {
        return 0;
    }
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::setup);
    net_wire_put_u8(&writer, static_cast<uint8_t>(setup->port_count));
    for (uint32_t i = 0; i < setup->port_count; i++)
    {
        net_wire_put_u32(&writer, setup->port_devices[i]);
    }
    net_wire_put_u16(&writer, static_cast<uint16_t>(setup->options.size()));
    for (size_t i = 0; i < setup->options.size(); i++)
    {
        net_wire_put_string(&writer, &setup->options[i].key);
        net_wire_put_string(&writer, &setup->options[i].value);
    }
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_setup(const uint8_t* data, size_t size, NetRollbackSetup* setup)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::setup);
    *setup = {};
    setup->port_count = net_wire_get_u8(&reader);
    if (setup->port_count > NET_ROLLBACK_MAX_PORTS)
    {
        setup->port_count = 0;
        return false;
    }
    for (uint32_t i = 0; i < setup->port_count; i++)
    {
        setup->port_devices[i] = net_wire_get_u32(&reader);
    }
    uint32_t count = net_wire_get_u16(&reader);
    if (count > NET_ROLLBACK_MAX_OPTIONS)
    {
        return false;
    }
    for (uint32_t i = 0; i < count && reader.ok; i++)
    {
        NetRollbackOption option;
        net_wire_get_text(&reader, &option.key);
        net_wire_get_text(&reader, &option.value);
        setup->options.push_back(option);
    }
    return net_wire_done(&reader);
}

static bool sizes_ok(const NetRollbackStart* start)
{
    return start->state_size > 0 && start->state_size <= NET_ROLLBACK_MAX_STATE && start->packed_size > 0 &&
           start->packed_size <= NET_ROLLBACK_MAX_STATE;
}

size_t net_rollback_write_start(uint8_t* out, size_t capacity, const NetRollbackStart* start)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::start);
    net_wire_put_u32(&writer, start->epoch);
    net_wire_put_u8(&writer, start->players);
    net_wire_put_u8(&writer, start->player);
    net_wire_put_u8(&writer, start->delay_mode ? 1 : 0);
    net_wire_put_u32(&writer, start->state_size);
    net_wire_put_u32(&writer, start->packed_size);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_start(const uint8_t* data, size_t size, NetRollbackStart* start)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::start);
    *start = {};
    start->epoch = net_wire_get_u32(&reader);
    start->players = net_wire_get_u8(&reader);
    start->player = net_wire_get_u8(&reader);
    uint8_t delay_mode = net_wire_get_u8(&reader);
    start->delay_mode = delay_mode == 1;
    start->state_size = net_wire_get_u32(&reader);
    start->packed_size = net_wire_get_u32(&reader);
    return net_wire_done(&reader) && start->epoch != 0 && start->players >= 2 &&
           start->players <= NET_ROLLBACK_MAX_PLAYERS && start->player >= 1 && start->player < start->players &&
           delay_mode <= 1 && sizes_ok(start);
}

size_t net_rollback_write_console(uint8_t* out, size_t capacity, uint32_t state_size, uint32_t packed_size)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::console);
    net_wire_put_u32(&writer, state_size);
    net_wire_put_u32(&writer, packed_size);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_console(const uint8_t* data, size_t size, NetRollbackStart* start)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::console);
    *start = {};
    start->epoch = 0;
    start->state_size = net_wire_get_u32(&reader);
    start->packed_size = net_wire_get_u32(&reader);
    return net_wire_done(&reader) && sizes_ok(start);
}

size_t net_rollback_write_chunk(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t offset, const uint8_t* bytes,
                                size_t count)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::chunk);
    net_wire_put_u32(&writer, epoch);
    net_wire_put_u32(&writer, offset);
    if (count == 0 || count > NET_ROLLBACK_CHUNK || !net_wire_room(&writer, count))
    {
        return 0;
    }
    std::memcpy(writer.out + writer.size, bytes, count);
    writer.size += count;
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_chunk(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* offset,
                             const uint8_t** bytes, size_t* count)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::chunk);
    *epoch = net_wire_get_u32(&reader);
    *offset = net_wire_get_u32(&reader);
    if (!reader.ok || size - reader.at == 0 || size - reader.at > NET_ROLLBACK_CHUNK)
    {
        return false;
    }
    *bytes = data + reader.at;
    *count = size - reader.at;
    return true;
}

size_t net_rollback_write_got(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t bytes)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::got);
    net_wire_put_u32(&writer, epoch);
    net_wire_put_u32(&writer, bytes);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_got(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* bytes)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::got);
    *epoch = net_wire_get_u32(&reader);
    *bytes = net_wire_get_u32(&reader);
    return net_wire_done(&reader);
}

size_t net_rollback_write_loaded(uint8_t* out, size_t capacity, uint32_t epoch)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::loaded);
    net_wire_put_u32(&writer, epoch);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_loaded(const uint8_t* data, size_t size, uint32_t* epoch)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::loaded);
    *epoch = net_wire_get_u32(&reader);
    return net_wire_done(&reader);
}

// ---------------------------------------------------------------------------
// While playing
// ---------------------------------------------------------------------------

size_t net_rollback_write_hash(uint8_t* out, size_t capacity, uint32_t epoch, uint32_t frame, uint64_t hash)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::hash);
    net_wire_put_u32(&writer, epoch);
    net_wire_put_u32(&writer, frame);
    net_wire_put_u64(&writer, hash);
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_hash(const uint8_t* data, size_t size, uint32_t* epoch, uint32_t* frame, uint64_t* hash)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::hash);
    *epoch = net_wire_get_u32(&reader);
    *frame = net_wire_get_u32(&reader);
    *hash = net_wire_get_u64(&reader);
    return net_wire_done(&reader);
}

size_t net_rollback_write_event(uint8_t* out, size_t capacity, NetRollbackEvent event)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::event);
    net_wire_put_u8(&writer, static_cast<uint8_t>(event));
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_event(const uint8_t* data, size_t size, NetRollbackEvent* event)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::event);
    uint8_t kind = net_wire_get_u8(&reader);
    if (!net_wire_done(&reader) || kind < static_cast<uint8_t>(NetRollbackEvent::pause) ||
        kind > static_cast<uint8_t>(NetRollbackEvent::searching))
    {
        return false;
    }
    *event = static_cast<NetRollbackEvent>(kind);
    return true;
}

size_t net_rollback_write_end(uint8_t* out, size_t capacity, NetRollbackEnd reason)
{
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::end);
    net_wire_put_u8(&writer, static_cast<uint8_t>(reason));
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_end(const uint8_t* data, size_t size, NetRollbackEnd* reason)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::end);
    uint8_t kind = net_wire_get_u8(&reader);
    if (!net_wire_done(&reader) || kind < static_cast<uint8_t>(NetRollbackEnd::left) ||
        kind > static_cast<uint8_t>(NetRollbackEnd::cable_failed))
    {
        return false;
    }
    *reason = static_cast<NetRollbackEnd>(kind);
    return true;
}

size_t net_rollback_write_inputs(uint8_t* out, size_t capacity, const NetRollbackInputs* inputs)
{
    if (inputs->players > NET_ROLLBACK_MAX_PLAYERS || inputs->count > NET_ROLLBACK_MAX_INPUTS)
    {
        return 0;
    }
    NetWriter writer = message_begin(out, capacity, NetRollbackMessage::inputs);
    net_wire_put_u32(&writer, inputs->epoch);
    net_wire_put_u8(&writer, inputs->player);
    net_wire_put_u32(&writer, inputs->frame);
    net_wire_put_u16(&writer, static_cast<uint16_t>(inputs->advantage));
    net_wire_put_u8(&writer, inputs->depth);
    net_wire_put_u32(&writer, inputs->clock_ms);
    net_wire_put_u32(&writer, inputs->echo_ms);
    net_wire_put_u16(&writer, inputs->echo_held_ms);
    net_wire_put_u8(&writer, inputs->players);
    for (uint32_t p = 0; p < inputs->players; p++)
    {
        net_wire_put_u32(&writer, inputs->acks[p]);
    }
    net_wire_put_u32(&writer, inputs->first);
    net_wire_put_u8(&writer, static_cast<uint8_t>(inputs->count));
    for (uint32_t i = 0; i < inputs->count; i++)
    {
        const NetRollbackInput* input = &inputs->inputs[i];
        net_wire_put_u16(&writer, input->buttons);
        for (uint32_t axis = 0; axis < 4; axis++)
        {
            net_wire_put_u16(&writer, static_cast<uint16_t>(input->analog[axis / 2][axis % 2]));
        }
        net_wire_put_u8(&writer, input->events);
    }
    return net_wire_writer_end(&writer);
}

bool net_rollback_read_inputs(const uint8_t* data, size_t size, NetRollbackInputs* inputs)
{
    NetReader reader = reader_begin(data, size, NetRollbackMessage::inputs);
    inputs->epoch = net_wire_get_u32(&reader);
    inputs->player = net_wire_get_u8(&reader);
    inputs->frame = net_wire_get_u32(&reader);
    inputs->advantage = static_cast<int16_t>(net_wire_get_u16(&reader));
    inputs->depth = net_wire_get_u8(&reader);
    inputs->clock_ms = net_wire_get_u32(&reader);
    inputs->echo_ms = net_wire_get_u32(&reader);
    inputs->echo_held_ms = net_wire_get_u16(&reader);
    inputs->players = net_wire_get_u8(&reader);
    if (!reader.ok || inputs->players < 2 || inputs->players > NET_ROLLBACK_MAX_PLAYERS ||
        inputs->player >= inputs->players)
    {
        return false;
    }
    for (uint32_t p = 0; p < NET_ROLLBACK_MAX_PLAYERS; p++)
    {
        inputs->acks[p] = p < inputs->players ? net_wire_get_u32(&reader) : 0;
    }
    inputs->first = net_wire_get_u32(&reader);
    inputs->count = net_wire_get_u8(&reader);
    // The last frame must be a number too: nobody plays for two years.
    if (!reader.ok || inputs->count > NET_ROLLBACK_MAX_INPUTS || inputs->first > UINT32_MAX - NET_ROLLBACK_MAX_INPUTS)
    {
        return false;
    }
    for (uint32_t i = 0; i < inputs->count; i++)
    {
        NetRollbackInput* input = &inputs->inputs[i];
        input->buttons = net_wire_get_u16(&reader);
        for (uint32_t axis = 0; axis < 4; axis++)
        {
            input->analog[axis / 2][axis % 2] = static_cast<int16_t>(net_wire_get_u16(&reader));
        }
        input->events = net_wire_get_u8(&reader);
    }
    return net_wire_done(&reader);
}

// ---------------------------------------------------------------------------
// The state arriving
// ---------------------------------------------------------------------------

void net_rollback_receive_begin(NetRollbackReceive* receive, const NetRollbackStart* start)
{
    receive->active = true;
    receive->epoch = start->epoch;
    receive->received = 0;
    receive->packed.assign(start->packed_size, 0);
}

NetRollbackReceived net_rollback_receive_chunk(NetRollbackReceive* receive, uint32_t epoch, uint32_t offset,
                                               const uint8_t* bytes, size_t count)
{
    if (!receive->active || epoch != receive->epoch)
    {
        return NetRollbackReceived::more;
    }
    if (offset != receive->received || count > receive->packed.size() - receive->received)
    {
        receive->active = false;
        return NetRollbackReceived::refused;
    }
    std::memcpy(receive->packed.data() + receive->received, bytes, count);
    receive->received += count;
    if (receive->received < receive->packed.size())
    {
        return NetRollbackReceived::more;
    }
    receive->active = false;
    return NetRollbackReceived::done;
}
