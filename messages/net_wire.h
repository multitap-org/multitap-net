#pragma once

// Writing and reading the fields of our network messages (little-endian
// numbers, text = u16 length + UTF-8 bytes), for net_content, net_share and
// net_speed here, net_settings and others in frontends-common. A writer
// stops at its capacity and a reader at the end of the payload: once
// something doesn't fit (or isn't there), `ok` stays false and the rest does
// nothing, so a message is checked once, at the end. Also plain
// little-endian load / store for fixed layouts, and the cut of UTF-8 text
// at a character boundary.

#include <cstddef>
#include <cstdint>
#include <string>

constexpr size_t NET_WIRE_TEXT_MAX = 4096;   // bytes of any text field (NET_CONTENT_PATH_MAX)

// A writer that stops at `capacity`: once something doesn't fit, `ok` stays
// false and nothing more is written.
struct NetWriter
{
    uint8_t* out = nullptr;
    size_t   capacity = 0;
    size_t   size = 0;
    bool     ok = true;
};

struct NetReader
{
    const uint8_t* data = nullptr;
    size_t         size = 0;
    size_t         at = 0;
    bool           ok = true;
};

bool     net_wire_room(NetWriter* writer, size_t bytes);
void     net_wire_put_u8(NetWriter* writer, uint8_t value);
void     net_wire_put_u16(NetWriter* writer, uint16_t value);
void     net_wire_put_u32(NetWriter* writer, uint32_t value);
void     net_wire_put_i32(NetWriter* writer, int32_t value);
void     net_wire_put_u64(NetWriter* writer, uint64_t value);
// A text longer than NET_WIRE_TEXT_MAX fails the writer (never cut: a cut
// path would name something else).
void     net_wire_put_text(NetWriter* writer, const char* text, size_t length);
void     net_wire_put_string(NetWriter* writer, const std::string* text);

bool     net_wire_has(NetReader* reader, size_t bytes);
uint8_t  net_wire_get_u8(NetReader* reader);
uint16_t net_wire_get_u16(NetReader* reader);
uint32_t net_wire_get_u32(NetReader* reader);
int32_t  net_wire_get_i32(NetReader* reader);
uint64_t net_wire_get_u64(NetReader* reader);
// Refuses texts over NET_WIRE_TEXT_MAX or with a NUL byte.
void     net_wire_get_text(NetReader* reader, std::string* text);
// Read to the last byte, nothing left over.
bool     net_wire_done(const NetReader* reader);

// net_content's and net_share's messages start the same way: the type byte
// and a u32 id. A reader over a message of another type has `ok` false. The
// end is the message's size, or 0 if something didn't fit.
NetReader net_wire_reader_begin(const uint8_t* data, size_t size, uint8_t type, uint32_t* id);
NetWriter net_wire_writer_begin(uint8_t* out, size_t capacity, uint8_t type, uint32_t id);
size_t    net_wire_writer_end(const NetWriter* writer);

// Little-endian numbers at a fixed place in a buffer the caller has sized
// (fixed layouts: discovery packets, device info, NetHost's own frames, the
// link's nonces). No
// bounds: unlike the writer and reader above, nothing is checked here.
void     net_wire_store_u16(uint8_t* out, uint16_t value);
void     net_wire_store_u32(uint8_t* out, uint32_t value);
void     net_wire_store_u64(uint8_t* out, uint64_t value);
uint16_t net_wire_load_u16(const uint8_t* data);
uint32_t net_wire_load_u32(const uint8_t* data);
uint64_t net_wire_load_u64(const uint8_t* data);
