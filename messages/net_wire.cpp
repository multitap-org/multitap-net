#include "net_wire.h"

#include <cstring>

bool net_wire_room(NetWriter* writer, size_t bytes)
{
    if (!writer->ok || writer->capacity - writer->size < bytes)
    {
        writer->ok = false;
        return false;
    }
    return true;
}

void net_wire_put_u8(NetWriter* writer, uint8_t value)
{
    if (net_wire_room(writer, 1))
    {
        writer->out[writer->size] = value;
        writer->size += 1;
    }
}

void net_wire_put_u16(NetWriter* writer, uint16_t value)
{
    if (net_wire_room(writer, 2))
    {
        writer->out[writer->size] = static_cast<uint8_t>(value);
        writer->out[writer->size + 1] = static_cast<uint8_t>(value >> 8);
        writer->size += 2;
    }
}

void net_wire_put_u32(NetWriter* writer, uint32_t value)
{
    if (net_wire_room(writer, 4))
    {
        for (size_t i = 0; i < 4; i++)
        {
            writer->out[writer->size + i] = static_cast<uint8_t>(value >> (8 * i));
        }
        writer->size += 4;
    }
}

void net_wire_put_u64(NetWriter* writer, uint64_t value)
{
    if (net_wire_room(writer, 8))
    {
        for (size_t i = 0; i < 8; i++)
        {
            writer->out[writer->size + i] = static_cast<uint8_t>(value >> (8 * i));
        }
        writer->size += 8;
    }
}

void net_wire_put_text(NetWriter* writer, const char* text, size_t length)
{
    if (length > NET_WIRE_TEXT_MAX)
    {
        writer->ok = false;   // never cut: a cut path would name something else
        return;
    }
    net_wire_put_u16(writer, static_cast<uint16_t>(length));
    if (net_wire_room(writer, length))
    {
        std::memcpy(writer->out + writer->size, text, length);
        writer->size += length;
    }
}

bool net_wire_has(NetReader* reader, size_t bytes)
{
    if (!reader->ok || reader->size - reader->at < bytes)
    {
        reader->ok = false;
        return false;
    }
    return true;
}

uint8_t net_wire_get_u8(NetReader* reader)
{
    if (!net_wire_has(reader, 1))
    {
        return 0;
    }
    uint8_t value = reader->data[reader->at];
    reader->at += 1;
    return value;
}

uint16_t net_wire_get_u16(NetReader* reader)
{
    if (!net_wire_has(reader, 2))
    {
        return 0;
    }
    uint16_t value = static_cast<uint16_t>(reader->data[reader->at] | (reader->data[reader->at + 1] << 8));
    reader->at += 2;
    return value;
}

uint32_t net_wire_get_u32(NetReader* reader)
{
    if (!net_wire_has(reader, 4))
    {
        return 0;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < 4; i++)
    {
        value |= static_cast<uint32_t>(reader->data[reader->at + i]) << (8 * i);
    }
    reader->at += 4;
    return value;
}

uint64_t net_wire_get_u64(NetReader* reader)
{
    if (!net_wire_has(reader, 8))
    {
        return 0;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < 8; i++)
    {
        value |= static_cast<uint64_t>(reader->data[reader->at + i]) << (8 * i);
    }
    reader->at += 8;
    return value;
}

void net_wire_get_text(NetReader* reader, std::string* text)
{
    size_t length = net_wire_get_u16(reader);
    if (length > NET_WIRE_TEXT_MAX || !net_wire_has(reader, length) ||
        std::memchr(reader->data + reader->at, 0, length) != nullptr)
    {
        reader->ok = false;
        return;
    }
    text->assign(static_cast<const char*>(static_cast<const void*>(reader->data + reader->at)), length);
    reader->at += length;
}


void net_wire_put_i32(NetWriter* writer, int32_t value)
{
    net_wire_put_u32(writer, static_cast<uint32_t>(value));
}

int32_t net_wire_get_i32(NetReader* reader)
{
    return static_cast<int32_t>(net_wire_get_u32(reader));
}

void net_wire_put_string(NetWriter* writer, const std::string* text)
{
    net_wire_put_text(writer, text->c_str(), text->size());
}

bool net_wire_done(const NetReader* reader)
{
    return reader->ok && reader->at == reader->size;
}

NetReader net_wire_reader_begin(const uint8_t* data, size_t size, uint8_t type, uint32_t* id)
{
    NetReader reader;
    reader.data = data;
    reader.size = size;
    if (net_wire_get_u8(&reader) != type)
    {
        reader.ok = false;
    }
    *id = net_wire_get_u32(&reader);
    return reader;
}

NetWriter net_wire_writer_begin(uint8_t* out, size_t capacity, uint8_t type, uint32_t id)
{
    NetWriter writer = {out, capacity, 0, true};
    net_wire_put_u8(&writer, type);
    net_wire_put_u32(&writer, id);
    return writer;
}

size_t net_wire_writer_end(const NetWriter* writer)
{
    return writer->ok ? writer->size : 0;
}

void net_wire_store_u16(uint8_t* out, uint16_t value)
{
    out[0] = static_cast<uint8_t>(value & 0xFF);
    out[1] = static_cast<uint8_t>(value >> 8);
}

void net_wire_store_u32(uint8_t* out, uint32_t value)
{
    out[0] = static_cast<uint8_t>(value & 0xFF);
    out[1] = static_cast<uint8_t>((value >> 8) & 0xFF);
    out[2] = static_cast<uint8_t>((value >> 16) & 0xFF);
    out[3] = static_cast<uint8_t>(value >> 24);
}

void net_wire_store_u64(uint8_t* out, uint64_t value)
{
    for (uint32_t i = 0; i < 8; i++)
    {
        out[i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
    }
}

uint16_t net_wire_load_u16(const uint8_t* data)
{
    return static_cast<uint16_t>(data[0] | (data[1] << 8));
}

uint32_t net_wire_load_u32(const uint8_t* data)
{
    return static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) | (static_cast<uint32_t>(data[3]) << 24);
}

uint64_t net_wire_load_u64(const uint8_t* data)
{
    uint64_t value = 0;
    for (uint32_t i = 0; i < 8; i++)
    {
        value |= static_cast<uint64_t>(data[i]) << (8 * i);
    }
    return value;
}
