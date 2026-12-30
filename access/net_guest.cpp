#include "net_guest.h"

#include <cstdio>
#include <cstring>

#include "host_utf8.h"
#include "monocypher.h"
#include "net_random.h"
#include "net_wire.h"

static const char BASE32[] = "abcdefghijklmnopqrstuvwxyz234567";

static bool is_base32(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
}

static bool all_base32(const char* text, size_t count)
{
    for (size_t i = 0; i < count; i++)
    {
        if (!is_base32(text[i]))
        {
            return false;
        }
    }
    return true;
}

// The first `count` base32 characters of `data` (which holds at least
// count * 5 / 8 + 2 bytes).
static void base32_chars(const uint8_t* data, size_t count, char* out)
{
    for (size_t i = 0; i < count; i++)
    {
        size_t bit = i * 5;
        size_t byte = bit / 8;
        uint32_t shift = static_cast<uint32_t>(bit % 8);
        uint32_t window = static_cast<uint32_t>(data[byte]) << 8 | data[byte + 1];
        out[i] = BASE32[(window >> (11 - shift)) & 31u];
    }
    out[count] = '\0';
}

// BLAKE2b of a label's ASCII bytes followed by `data`.
static void labeled_hash(uint8_t* out, size_t out_size, const char* label, const uint8_t* data, size_t size)
{
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, out_size);
    crypto_blake2b_update(&ctx, reinterpret_cast<const uint8_t*>(label), std::strlen(label));
    crypto_blake2b_update(&ctx, data, size);
    crypto_blake2b_final(&ctx, out);
}

bool net_guest_link_from_token(const char* token, NetGuestLink* link)
{
    *link = {};
    if (std::strlen(token) != NET_GUEST_TOKEN_SIZE || !all_base32(token, NET_GUEST_TOKEN_SIZE))
    {
        return false;
    }
    std::memcpy(link->token, token, NET_GUEST_TOKEN_SIZE);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(link->token);
    labeled_hash(link->card_key, sizeof(link->card_key), "multitap guest card v1", bytes, NET_GUEST_TOKEN_SIZE);
    uint8_t room_hash[32];
    labeled_hash(room_hash, sizeof(room_hash), "multitap guest room v1", link->card_key, sizeof(link->card_key));
    base32_chars(room_hash, NET_GUEST_ROOM_SIZE, link->room);
    labeled_hash(link->meeting.bytes, BEACON_ID_SIZE, "multitap guest v1", reinterpret_cast<const uint8_t*>(link->room),
                 NET_GUEST_ROOM_SIZE);
    labeled_hash(link->signal_key, sizeof(link->signal_key), "multitap guest signal v1", bytes, NET_GUEST_TOKEN_SIZE);
    labeled_hash(link->mac_key, sizeof(link->mac_key), "multitap guest mac v1", bytes, NET_GUEST_TOKEN_SIZE);
    return true;
}

bool net_guest_link_make(NetGuestLink* link)
{
    uint8_t random[18];
    if (!net_random_bytes(random, sizeof(random)))
    {
        return false;
    }
    char token[NET_GUEST_TOKEN_SIZE + 1];
    base32_chars(random, NET_GUEST_TOKEN_SIZE, token);
    crypto_wipe(random, sizeof(random));
    bool ok = net_guest_link_from_token(token, link);
    crypto_wipe(token, sizeof(token));
    return ok;
}

void net_guest_link_wipe(NetGuestLink* link)
{
    crypto_wipe(link, sizeof(*link));
    *link = {};
}

void net_guest_public_link_from_owner(const uint8_t* owner_key, NetGuestLink* link)
{
    uint8_t hash[32];
    labeled_hash(hash, sizeof(hash), "multitap public room v1", owner_key, NET_GUEST_OWNER_KEY_SIZE);
    char token[NET_GUEST_TOKEN_SIZE + 1];
    base32_chars(hash, NET_GUEST_TOKEN_SIZE, token);
    net_guest_link_from_token(token, link);   // (always a valid token)
    crypto_wipe(hash, sizeof(hash));
}

bool net_guest_public_link_make(uint8_t* owner_key, NetGuestLink* link)
{
    if (!net_random_bytes(owner_key, NET_GUEST_OWNER_KEY_SIZE))
    {
        *link = {};
        return false;
    }
    net_guest_public_link_from_owner(owner_key, link);
    return true;
}

void net_guest_host_check(const BeaconId* meeting, const uint8_t* host_public_key, uint8_t* check)
{
    uint8_t bytes[BEACON_ID_SIZE + NET_KEY_SIZE];
    std::memcpy(bytes, meeting->bytes, BEACON_ID_SIZE);
    std::memcpy(bytes + BEACON_ID_SIZE, host_public_key, NET_KEY_SIZE);
    labeled_hash(check, NET_GUEST_HOST_CHECK_SIZE, "multitap public host v1", bytes, sizeof(bytes));
}

size_t net_guest_link_url(const NetGuestLink* link, const char* beacon, char* out, size_t capacity)
{
    int written = std::snprintf(out, capacity, "https://%s/join/%s#%s", beacon, link->room, link->token);
    if (written <= 0 || static_cast<size_t>(written) >= capacity)
    {
        if (capacity > 0)
        {
            out[0] = '\0';
        }
        return 0;
    }
    return static_cast<size_t>(written);
}

size_t net_guest_link_url_netplay(const NetGuestLink* link, const char* beacon, NetGuestNetplayMode mode,
                                  const char* core, char* out, size_t capacity)
{
    size_t length = std::strlen(core);
    bool valid = length >= 1 && length <= NET_GUEST_MAX_CORE_ID;
    for (size_t i = 0; valid && i < length; i++)
    {
        char c = core[i];
        valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    }
    const char* mode_name = "link";
    if (mode != NetGuestNetplayMode::link)
    {
        mode_name = mode == NetGuestNetplayMode::rollback ? "rollback" : "cable";
    }
    int written = valid ? std::snprintf(out, capacity, "https://%s/join/%s#%s&m=%s&c=%s", beacon, link->room,
                                        link->token, mode_name, core)
                        : 0;
    if (written <= 0 || static_cast<size_t>(written) >= capacity)
    {
        if (capacity > 0)
        {
            out[0] = '\0';
        }
        return 0;
    }
    return static_cast<size_t>(written);
}

// A beacon host name as links carry it: letters, digits, '-', '.', ':' and
// IPv6 brackets.
static bool valid_beacon(const char* text, size_t size)
{
    if (size == 0 || size >= NET_GUEST_MAX_BEACON)
    {
        return false;
    }
    for (size_t i = 0; i < size; i++)
    {
        char c = text[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                  c == '.' || c == ':' || c == '[' || c == ']';
        if (!ok)
        {
            return false;
        }
    }
    return true;
}

// The value of "b=" among '&'-separated parameters, if any (into `beacon`).
static bool read_beacon_param(const char* params, char* beacon, size_t capacity)
{
    const char* at = params;
    while (at != nullptr && *at != '\0')
    {
        const char* end = std::strchr(at, '&');
        size_t length = end != nullptr ? static_cast<size_t>(end - at) : std::strlen(at);
        if (length > 2 && at[0] == 'b' && at[1] == '=')
        {
            if (!valid_beacon(at + 2, length - 2) || length - 2 >= capacity)
            {
                return false;
            }
            std::memcpy(beacon, at + 2, length - 2);
            beacon[length - 2] = '\0';
            return true;
        }
        at = end != nullptr ? end + 1 : nullptr;
    }
    return true;
}

// room (13) then `separator` then token (26), the token ending the text or
// followed by '&'. `rest` gets what follows the token.
static bool read_room_token(const char* text, char separator, char* room, char* token, const char** rest)
{
    if (std::strlen(text) < NET_GUEST_ROOM_SIZE + 1 + NET_GUEST_TOKEN_SIZE || !all_base32(text, NET_GUEST_ROOM_SIZE) ||
        text[NET_GUEST_ROOM_SIZE] != separator || !all_base32(text + NET_GUEST_ROOM_SIZE + 1, NET_GUEST_TOKEN_SIZE))
    {
        return false;
    }
    const char* after = text + NET_GUEST_ROOM_SIZE + 1 + NET_GUEST_TOKEN_SIZE;
    if (*after != '\0' && *after != '&')
    {
        return false;
    }
    std::memcpy(room, text, NET_GUEST_ROOM_SIZE);
    room[NET_GUEST_ROOM_SIZE] = '\0';
    std::memcpy(token, text + NET_GUEST_ROOM_SIZE + 1, NET_GUEST_TOKEN_SIZE);
    token[NET_GUEST_TOKEN_SIZE] = '\0';
    *rest = *after == '&' ? after + 1 : after;
    return true;
}

// `typed` in lowercase into `out` (NET_GUEST_MAX_LINK + 1 bytes); false if
// it's longer. A link has no case that matters: base32 has none, and neither
// have a host name or the keys (piccolo shows its links in capitals, its
// pixel font has no others, so people type them that way; Andrés,
// 2026-12-17).
static bool lower_link(const char* typed, char* out)
{
    size_t length = std::strlen(typed);
    if (length > NET_GUEST_MAX_LINK)
    {
        return false;
    }
    for (size_t i = 0; i <= length; i++)
    {
        char c = typed[i];
        out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }
    return true;
}

bool net_guest_link_looks_like(const char* typed)
{
    char text[NET_GUEST_MAX_LINK + 1];
    if (!lower_link(typed, text))
    {
        return false;
    }
    return std::strstr(text, "/join/") != nullptr || std::strstr(text, "join=") != nullptr ||
           std::strncmp(text, "piccoletto://join", 17) == 0 || std::strncmp(text, "piccolo://join", 14) == 0;
}

bool net_guest_link_parse(const char* typed, NetGuestLink* link, char* beacon, size_t beacon_capacity)
{
    *link = {};
    if (beacon_capacity > 0)
    {
        beacon[0] = '\0';
    }
    char text[NET_GUEST_MAX_LINK + 1];
    if (!lower_link(typed, text))
    {
        return false;
    }
    char room[NET_GUEST_ROOM_SIZE + 1] = {};
    char token[NET_GUEST_TOKEN_SIZE + 1] = {};
    const char* rest = "";
    bool found = false;
    static const char HTTPS[] = "https://";
    static const char APP_PICCOLETTO[] = "piccoletto://join/";
    static const char APP_PICCOLO[] = "piccolo://join/";
    const char* hash_join = std::strstr(text, "join=");
    if (std::strncmp(text, HTTPS, sizeof(HTTPS) - 1) == 0 && std::strstr(text, "/join/") != nullptr &&
        (hash_join == nullptr || std::strchr(text, '#') < hash_join))
    {
        // https://<beacon>/join/<room>#<token>; a beacon other than the default
        // is the link's own host.
        const char* host = text + sizeof(HTTPS) - 1;
        const char* path = std::strstr(host, "/join/");
        if (!valid_beacon(host, static_cast<size_t>(path - host)) ||
            static_cast<size_t>(path - host) >= beacon_capacity)
        {
            return false;
        }
        const char* room_text = path + 6;
        char joined[NET_GUEST_ROOM_SIZE + 1 + NET_GUEST_TOKEN_SIZE + 1] = {};
        // "<room>#<token>", or "<room>/#<token>"; a LINK room's has
        // "&m=link&c=<core>" after the token (for the join page: not read here).
        if (std::strlen(room_text) > NET_GUEST_ROOM_SIZE && room_text[NET_GUEST_ROOM_SIZE] == '/')
        {
            std::memcpy(joined, room_text, NET_GUEST_ROOM_SIZE);
            std::snprintf(joined + NET_GUEST_ROOM_SIZE, sizeof(joined) - NET_GUEST_ROOM_SIZE, "%s",
                          room_text + NET_GUEST_ROOM_SIZE + 1);
            room_text = joined;
        }
        found = read_room_token(room_text, '#', room, token, &rest);   // ends there or at '&'
        if (found)
        {
            std::memcpy(beacon, host, static_cast<size_t>(path - host));
            beacon[path - host] = '\0';
        }
    }
    else if (std::strncmp(text, APP_PICCOLETTO, sizeof(APP_PICCOLETTO) - 1) == 0)
    {
        // piccoletto://join/<room>?t=<token>[&b=<beacon>]
        const char* room_text = text + sizeof(APP_PICCOLETTO) - 1;
        char joined[NET_GUEST_MAX_LINK + 1] = {};
        if (std::strlen(room_text) > NET_GUEST_ROOM_SIZE + 3 &&
            std::strncmp(room_text + NET_GUEST_ROOM_SIZE, "?t=", 3) == 0)
        {
            std::memcpy(joined, room_text, NET_GUEST_ROOM_SIZE);
            joined[NET_GUEST_ROOM_SIZE] = '.';
            std::snprintf(joined + NET_GUEST_ROOM_SIZE + 1, sizeof(joined) - NET_GUEST_ROOM_SIZE - 1, "%s",
                          room_text + NET_GUEST_ROOM_SIZE + 3);
            found = read_room_token(joined, '.', room, token, &rest) &&
                    read_beacon_param(rest, beacon, beacon_capacity);
        }
    }
    else if (std::strncmp(text, APP_PICCOLO, sizeof(APP_PICCOLO) - 1) == 0)
    {
        // piccolo://join/<room>#<token>[&b=<beacon>]
        found = read_room_token(text + sizeof(APP_PICCOLO) - 1, '#', room, token, &rest) &&
                read_beacon_param(rest, beacon, beacon_capacity);
    }
    else if (hash_join != nullptr && (hash_join == text || hash_join[-1] == '#' || hash_join[-1] == '&'))
    {
        // [...#]join=<room>.<token>[&b=<beacon>]
        found = read_room_token(hash_join + 5, '.', room, token, &rest) &&
                read_beacon_param(rest, beacon, beacon_capacity);
    }
    if (!found || !net_guest_link_from_token(token, link))
    {
        crypto_wipe(token, sizeof(token));
        *link = {};
        if (beacon_capacity > 0)
        {
            beacon[0] = '\0';
        }
        return false;
    }
    crypto_wipe(token, sizeof(token));
    if (std::memcmp(room, link->room, NET_GUEST_ROOM_SIZE) != 0)
    {
        // Someone changed one half: no link.
        net_guest_link_wipe(link);
        if (beacon_capacity > 0)
        {
            beacon[0] = '\0';
        }
        return false;
    }
    return true;
}

void net_guest_mac(const NetGuestLink* link, bool from_host, const uint8_t* handshake_hash, uint8_t* mac)
{
    const char* label = from_host ? "guest host" : "guest client";
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, NET_GUEST_MAC_SIZE, link->mac_key, sizeof(link->mac_key));
    crypto_blake2b_update(&ctx, reinterpret_cast<const uint8_t*>(label), std::strlen(label));
    crypto_blake2b_update(&ctx, handshake_hash, NET_HASH_SIZE);
    crypto_blake2b_final(&ctx, mac);
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

// `size` bytes of a name into `out`, control characters dropped and cut to
// `limit` bytes at a UTF-8 boundary: also when the other side cut a character
// in half. Writers and readers both use it, since a reader's text is a
// stranger's and is shown. Returns its bytes (no NUL after them).
static size_t clean_name(const char* text, size_t size, size_t limit, char* out)
{
    size_t used = 0;
    for (size_t i = 0; i < size && used < limit; i++)
    {
        uint8_t c = static_cast<uint8_t>(text[i]);
        if (c < 0x20 || c == 0x7f)
        {
            continue;
        }
        out[used++] = text[i];
    }
    // Back off a cut multibyte sequence.
    size_t end = used;
    while (end > 0 && (static_cast<uint8_t>(out[end - 1]) & 0xc0u) == 0x80u)
    {
        end--;
    }
    if (end > 0 && static_cast<uint8_t>(out[end - 1]) >= 0xc0u)
    {
        uint8_t lead = static_cast<uint8_t>(out[end - 1]);
        size_t want = lead >= 0xf0u ? 4 : lead >= 0xe0u ? 3 : 2;
        if (used - (end - 1) < want)
        {
            used = end - 1;
        }
    }
    return used;
}

// A name as it came (`size` at most `limit`) into `out` (`limit` + 1 bytes).
static void read_name(const uint8_t* data, size_t size, size_t limit, char* out)
{
    out[clean_name(reinterpret_cast<const char*>(data), size, limit, out)] = '\0';
}

size_t net_guest_write_hello(uint8_t* out, size_t capacity, const uint8_t* mac, const char* name)
{
    char cut[NET_GUEST_MAX_NAME];
    size_t name_size = clean_name(name, std::strlen(name), sizeof(cut), cut);
    size_t size = 1 + NET_GUEST_MAC_SIZE + 1 + name_size;
    if (capacity < size)
    {
        return 0;
    }
    out[0] = static_cast<uint8_t>(NetGuestMessage::hello);
    std::memcpy(out + 1, mac, NET_GUEST_MAC_SIZE);
    out[1 + NET_GUEST_MAC_SIZE] = static_cast<uint8_t>(name_size);
    std::memcpy(out + 2 + NET_GUEST_MAC_SIZE, cut, name_size);
    return size;
}

bool net_guest_read_hello(const uint8_t* data, size_t size, uint8_t* mac, char* name)
{
    if (size < 2 + NET_GUEST_MAC_SIZE || data[0] != static_cast<uint8_t>(NetGuestMessage::hello))
    {
        return false;
    }
    size_t name_size = data[1 + NET_GUEST_MAC_SIZE];
    if (name_size > NET_GUEST_MAX_NAME || size != 2 + NET_GUEST_MAC_SIZE + name_size)
    {
        return false;
    }
    std::memcpy(mac, data + 1, NET_GUEST_MAC_SIZE);
    read_name(data + 2 + NET_GUEST_MAC_SIZE, name_size, NET_GUEST_MAX_NAME, name);
    return true;
}

size_t net_guest_write_welcome(uint8_t* out, size_t capacity, const uint8_t* mac, NetGuestLevel level)
{
    size_t size = 1 + NET_GUEST_MAC_SIZE + 1;
    if (capacity < size)
    {
        return 0;
    }
    out[0] = static_cast<uint8_t>(NetGuestMessage::welcome);
    std::memcpy(out + 1, mac, NET_GUEST_MAC_SIZE);
    out[1 + NET_GUEST_MAC_SIZE] = static_cast<uint8_t>(level);
    return size;
}

bool net_guest_read_welcome(const uint8_t* data, size_t size, uint8_t* mac, NetGuestLevel* level)
{
    if (size != 2 + NET_GUEST_MAC_SIZE || data[0] != static_cast<uint8_t>(NetGuestMessage::welcome) ||
        data[1 + NET_GUEST_MAC_SIZE] > static_cast<uint8_t>(NetGuestLevel::play))
    {
        return false;
    }
    std::memcpy(mac, data + 1, NET_GUEST_MAC_SIZE);
    *level = static_cast<NetGuestLevel>(data[1 + NET_GUEST_MAC_SIZE]);
    return true;
}

size_t net_guest_write_full(uint8_t* out, size_t capacity, const uint8_t* mac)
{
    if (capacity < 1 + NET_GUEST_MAC_SIZE)
    {
        return 0;
    }
    out[0] = static_cast<uint8_t>(NetGuestMessage::full);
    std::memcpy(out + 1, mac, NET_GUEST_MAC_SIZE);
    return 1 + NET_GUEST_MAC_SIZE;
}

bool net_guest_read_full(const uint8_t* data, size_t size, uint8_t* mac)
{
    if (size != 1 + NET_GUEST_MAC_SIZE || data[0] != static_cast<uint8_t>(NetGuestMessage::full))
    {
        return false;
    }
    std::memcpy(mac, data + 1, NET_GUEST_MAC_SIZE);
    return true;
}

size_t net_guest_write_bye(uint8_t* out, size_t capacity, NetGuestBye reason)
{
    if (capacity < 2)
    {
        return 0;
    }
    out[0] = static_cast<uint8_t>(NetGuestMessage::bye);
    out[1] = static_cast<uint8_t>(reason);
    return 2;
}

bool net_guest_read_bye(const uint8_t* data, size_t size, NetGuestBye* reason)
{
    if (size != 2 || data[0] != static_cast<uint8_t>(NetGuestMessage::bye) ||
        data[1] < static_cast<uint8_t>(NetGuestBye::kicked) ||
        data[1] > static_cast<uint8_t>(NetGuestBye::ask_refused))
    {
        return false;
    }
    *reason = static_cast<NetGuestBye>(data[1]);
    return true;
}

size_t net_guest_write_port(uint8_t* out, size_t capacity, uint8_t port)
{
    if (capacity < 2)
    {
        return 0;
    }
    out[0] = NET_GUEST_PORT_MESSAGE;
    out[1] = port;
    return 2;
}

bool net_guest_read_port(const uint8_t* data, size_t size, uint8_t* port)
{
    if (size != 2 || data[0] != NET_GUEST_PORT_MESSAGE)
    {
        return false;
    }
    *port = data[1];
    return true;
}

// ---------------------------------------------------------------------------
// Netplay rooms
// ---------------------------------------------------------------------------

static bool printable(const char* text, size_t size)
{
    for (size_t i = 0; i < size; i++)
    {
        uint8_t c = static_cast<uint8_t>(text[i]);
        if (c < 0x20 || c > 0x7e)
        {
            return false;
        }
    }
    return true;
}

static bool hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool all_hex(const char* text, size_t size)
{
    for (size_t i = 0; i < size; i++)
    {
        if (!hex_digit(text[i]))
        {
            return false;
        }
    }
    return true;
}

// Copies `size` bytes of text into `out` (capacity `limit` + 1) if they are
// what a core's field may hold.
static bool core_text(const char* text, size_t size, size_t limit, bool hex, char* out)
{
    if (size > limit || !printable(text, size) || (hex && !all_hex(text, size)))
    {
        return false;
    }
    std::memcpy(out, text, size);
    out[size] = '\0';
    return true;
}

bool net_guest_core_set(NetGuestCore* core, const char* library_name, const char* version, const char* build)
{
    *core = {};
    bool ok = core_text(library_name, std::strlen(library_name), NET_GUEST_MAX_CORE_NAME, false, core->library_name) &&
              core_text(version, std::strlen(version), NET_GUEST_MAX_CORE_VERSION, false, core->version) &&
              core_text(build, std::strlen(build), NET_GUEST_MAX_CORE_BUILD, true, core->build);
    if (!ok)
    {
        *core = {};
    }
    return ok;
}

static char lower_hex(char c)
{
    return (c >= 'A' && c <= 'F') ? static_cast<char>(c - 'A' + 'a') : c;
}

// Build ids in either case (a hex string from whoever made it).
static bool same_build(const char* a, const char* b)
{
    size_t size = std::strlen(a);
    if (size != std::strlen(b))
    {
        return false;
    }
    for (size_t i = 0; i < size; i++)
    {
        if (lower_hex(a[i]) != lower_hex(b[i]))
        {
            return false;
        }
    }
    return true;
}

NetGuestCoreCheck net_guest_core_check(const NetGuestCore* host, const NetGuestCore* guest)
{
    if (std::strcmp(host->library_name, guest->library_name) != 0)
    {
        return NetGuestCoreCheck::other_core;
    }
    if (host->build[0] != '\0' && guest->build[0] != '\0')
    {
        // Both known: the build decides (it names the version too).
        return same_build(host->build, guest->build) ? NetGuestCoreCheck::same_build : NetGuestCoreCheck::other_build;
    }
    // A core installed by hand: the name and version are all there is.
    return std::strcmp(host->version, guest->version) == 0 ? NetGuestCoreCheck::unverified
                                                            : NetGuestCoreCheck::other_version;
}

bool net_guest_core_check_ok(NetGuestCoreCheck check)
{
    return check == NetGuestCoreCheck::same_build || check == NetGuestCoreCheck::unverified;
}

static void netplay_head(uint8_t* out, NetGuestNetplay kind)
{
    out[0] = static_cast<uint8_t>(NetGuestMessage::netplay);
    out[1] = static_cast<uint8_t>(kind);
}

uint8_t net_guest_netplay_kind(const uint8_t* data, size_t size)
{
    if (size < 2 || data[0] != static_cast<uint8_t>(NetGuestMessage::netplay))
    {
        return 0;
    }
    return data[1];
}

static bool netplay_is(const uint8_t* data, size_t size, NetGuestNetplay kind)
{
    return net_guest_netplay_kind(data, size) == static_cast<uint8_t>(kind);
}

// [length][text] three times.
static size_t core_size(const NetGuestCore* core)
{
    return 3 + std::strlen(core->library_name) + std::strlen(core->version) + std::strlen(core->build);
}

static size_t put_text(uint8_t* out, const char* text)
{
    size_t size = std::strlen(text);
    out[0] = static_cast<uint8_t>(size);
    std::memcpy(out + 1, text, size);
    return 1 + size;
}

static void put_core(uint8_t* out, const NetGuestCore* core)
{
    size_t at = put_text(out, core->library_name);
    at += put_text(out + at, core->version);
    put_text(out + at, core->build);
}

// One [length][text] at `*at`, moving it on. False if it runs past `size`
// or the text isn't one a core's field may hold.
static bool get_text(const uint8_t* data, size_t size, size_t* at, size_t limit, bool hex, char* out)
{
    if (*at >= size)
    {
        return false;
    }
    size_t length = data[*at];
    if (length > size - *at - 1)
    {
        return false;
    }
    bool ok = core_text(reinterpret_cast<const char*>(data + *at + 1), length, limit, hex, out);
    *at += 1 + length;
    return ok;
}

// The core at `*at`, moving it on.
static bool get_core(const uint8_t* data, size_t size, size_t* at, NetGuestCore* core)
{
    *core = {};
    bool ok = get_text(data, size, at, NET_GUEST_MAX_CORE_NAME, false, core->library_name) &&
              get_text(data, size, at, NET_GUEST_MAX_CORE_VERSION, false, core->version) &&
              get_text(data, size, at, NET_GUEST_MAX_CORE_BUILD, true, core->build);
    if (!ok)
    {
        *core = {};
    }
    return ok;
}

void net_guest_game_set(NetGuestGame* game, uint32_t crc, uint64_t size, const char* name)
{
    *game = {};
    game->crc = crc;
    game->size = size;
    game->name[clean_name(name, std::strlen(name), NET_GUEST_MAX_TITLE, game->name)] = '\0';
}

bool net_guest_game_same(const NetGuestGame* a, const NetGuestGame* b)
{
    return a->crc == b->crc && a->size == b->size;
}

// Writers trust the core and the game: they came through net_guest_core_set
// and net_guest_game_set (or a reader), so their texts are within their limits.
static size_t game_size(const NetGuestGame* game)
{
    return NET_GUEST_NETPLAY_GAME_HEADER + std::strlen(game->name);
}

static void put_game(uint8_t* out, const NetGuestGame* game)
{
    net_wire_store_u32(out, game->crc);
    net_wire_store_u64(out + 4, game->size);
    put_text(out + 12, game->name);
}

// A game that takes exactly the last `size` bytes of its message.
static bool get_game(const uint8_t* data, size_t size, NetGuestGame* game)
{
    *game = {};
    if (size < NET_GUEST_NETPLAY_GAME_HEADER || data[12] > NET_GUEST_MAX_TITLE ||
        size != NET_GUEST_NETPLAY_GAME_HEADER + data[12])
    {
        return false;
    }
    game->crc = net_wire_load_u32(data);
    game->size = net_wire_load_u64(data + 4);
    read_name(data + NET_GUEST_NETPLAY_GAME_HEADER, data[12], NET_GUEST_MAX_TITLE, game->name);
    return true;
}

size_t net_guest_write_netplay_app(uint8_t* out, size_t capacity, NetAppKind kind, const NetGuestGame* game)
{
    size_t size = 3 + (game != nullptr ? game_size(game) : 0);
    if (capacity < size)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::app);
    out[2] = static_cast<uint8_t>(kind);
    if (game != nullptr)
    {
        put_game(out + 3, game);
    }
    return size;
}

bool net_guest_read_netplay_app(const uint8_t* data, size_t size, NetAppKind* kind, NetGuestGame* game)
{
    if (size < 3 || !netplay_is(data, size, NetGuestNetplay::app) || data[2] >= NET_APP_KIND_COUNT)
    {
        return false;
    }
    NetGuestGame read;
    if (size > 3 && !get_game(data + 3, size - 3, &read))
    {
        return false;
    }
    *kind = static_cast<NetAppKind>(data[2]);
    *game = read;
    return true;
}

size_t net_guest_write_netplay_ask(uint8_t* out, size_t capacity, NetAppKind kind, const char* name,
                                   const NetGuestGame* game)
{
    NetGuestGame none;
    const NetGuestGame* said = game != nullptr ? game : &none;
    char cut[NET_GUEST_MAX_NAME];
    size_t name_size = clean_name(name, std::strlen(name), sizeof(cut), cut);
    size_t size = 4 + name_size + game_size(said);
    if (capacity < size)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::ask);
    out[2] = static_cast<uint8_t>(kind);
    out[3] = static_cast<uint8_t>(name_size);
    std::memcpy(out + 4, cut, name_size);
    put_game(out + 4 + name_size, said);
    return size;
}

bool net_guest_read_netplay_ask(const uint8_t* data, size_t size, NetAppKind* kind, char* name, NetGuestGame* game)
{
    if (size < 4 || !netplay_is(data, size, NetGuestNetplay::ask) || data[2] >= NET_APP_KIND_COUNT)
    {
        return false;
    }
    size_t name_size = data[3];
    NetGuestGame read;
    if (name_size > NET_GUEST_MAX_NAME || size - 4 < name_size ||
        !get_game(data + 4 + name_size, size - 4 - name_size, &read))
    {
        return false;
    }
    read_name(data + 4, name_size, NET_GUEST_MAX_NAME, name);
    *kind = static_cast<NetAppKind>(data[2]);
    *game = read;
    return true;
}

// The host first, then the seats taken, going up: so none comes twice.
static bool players_seat_ok(uint32_t index, uint8_t seat, uint8_t before)
{
    return index == 0 ? seat == 0 : seat > before && seat <= NET_GUEST_NETPLAY_MAX_SEATS;
}

size_t net_guest_write_netplay_players(uint8_t* out, size_t capacity, const NetGuestPlayers* players)
{
    if (players->count == 0 || players->count > NET_GUEST_NETPLAY_MAX_SEATS + 1 || capacity < 3)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::players);
    out[2] = static_cast<uint8_t>(players->count);
    size_t at = 3;
    uint8_t before = 0;
    for (uint32_t i = 0; i < players->count; i++)
    {
        const NetGuestPlayer* player = &players->players[i];
        char cut[NET_GUEST_MAX_NAME];
        size_t name_size = clean_name(player->name, std::strlen(player->name), sizeof(cut), cut);
        if (!players_seat_ok(i, player->seat, before) || capacity - at < 3 + name_size)
        {
            return 0;
        }
        out[at] = player->seat;
        out[at + 1] = player->ready ? 1 : 0;
        out[at + 2] = static_cast<uint8_t>(name_size);
        std::memcpy(out + at + 3, cut, name_size);
        at += 3 + name_size;
        before = player->seat;
    }
    return at;
}

bool net_guest_read_netplay_players(const uint8_t* data, size_t size, NetGuestPlayers* players)
{
    if (size < 3 || !netplay_is(data, size, NetGuestNetplay::players) || data[2] == 0 ||
        data[2] > NET_GUEST_NETPLAY_MAX_SEATS + 1)
    {
        return false;
    }
    NetGuestPlayers read;
    read.count = data[2];
    size_t at = 3;
    uint8_t before = 0;
    for (uint32_t i = 0; i < read.count; i++)
    {
        if (size - at < 3)
        {
            return false;
        }
        uint8_t seat = data[at];
        uint8_t ready = data[at + 1];
        size_t name_size = data[at + 2];
        at += 3;
        if (!players_seat_ok(i, seat, before) || ready > 1 || name_size > NET_GUEST_MAX_NAME || size - at < name_size)
        {
            return false;
        }
        read.players[i].seat = seat;
        read.players[i].ready = ready == 1;
        read_name(data + at, name_size, NET_GUEST_MAX_NAME, read.players[i].name);
        at += name_size;
        before = seat;
    }
    if (at != size)
    {
        return false;
    }
    *players = read;
    return true;
}

bool net_guest_netplay_mode(uint8_t number, NetGuestNetplayMode* mode)
{
    if (number < static_cast<uint8_t>(NetGuestNetplayMode::link) || number > static_cast<uint8_t>(NetGuestNetplayMode::link_cable))
    {
        return false;
    }
    *mode = static_cast<NetGuestNetplayMode>(number);
    return true;
}

size_t net_guest_write_netplay_room(uint8_t* out, size_t capacity, const NetGuestNetplayRoom* room, uint8_t seat)
{
    size_t game_at = 5 + core_size(&room->core);
    size_t size = game_at + game_size(&room->game);
    if (capacity < size)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::room);
    out[2] = static_cast<uint8_t>(room->mode);
    out[3] = seat;
    out[4] = room->seats;
    put_core(out + 5, &room->core);
    put_game(out + game_at, &room->game);
    return size;
}

bool net_guest_read_netplay_room(const uint8_t* data, size_t size, NetGuestNetplayRoom* room, uint8_t* seat)
{
    if (size < 5 || !netplay_is(data, size, NetGuestNetplay::room) || data[4] == 0 ||
        data[4] > NET_GUEST_NETPLAY_MAX_SEATS || data[3] == 0 || data[3] > data[4])
    {
        return false;
    }
    NetGuestNetplayRoom read;
    if (!net_guest_netplay_mode(data[2], &read.mode))
    {
        return false;   // a mode newer than us
    }
    read.seats = data[4];
    size_t at = 5;
    if (!get_core(data, size, &at, &read.core) || !get_game(data + at, size - at, &read.game))
    {
        return false;
    }
    *room = read;
    *seat = data[3];
    return true;
}

size_t net_guest_write_netplay_core(uint8_t* out, size_t capacity, const NetGuestCore* core)
{
    size_t size = 2 + core_size(core);
    if (capacity < size)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::core);
    put_core(out + 2, core);
    return size;
}

bool net_guest_read_netplay_core(const uint8_t* data, size_t size, NetGuestCore* core)
{
    size_t at = 2;
    NetGuestCore read;
    if (!netplay_is(data, size, NetGuestNetplay::core) || !get_core(data, size, &at, &read) || at != size)
    {
        *core = {};
        return false;
    }
    *core = read;
    return true;
}

size_t net_guest_write_netplay_stopped(uint8_t* out, size_t capacity)
{
    if (capacity < 2)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::stopped);
    return 2;
}

bool net_guest_read_netplay_stopped(const uint8_t* data, size_t size)
{
    return size == 2 && netplay_is(data, size, NetGuestNetplay::stopped);
}

size_t net_guest_write_netplay_core_ok(uint8_t* out, size_t capacity, bool unverified)
{
    if (capacity < 3)
    {
        return 0;
    }
    netplay_head(out, NetGuestNetplay::core_ok);
    out[2] = unverified ? 1 : 0;
    return 3;
}

bool net_guest_read_netplay_core_ok(const uint8_t* data, size_t size, bool* unverified)
{
    if (size != 3 || !netplay_is(data, size, NetGuestNetplay::core_ok) || data[2] > 1)
    {
        return false;
    }
    *unverified = data[2] == 1;
    return true;
}

size_t net_guest_write_netplay_frame(uint8_t* out, size_t capacity, uint16_t from, uint16_t to, const uint8_t* packet,
                                     size_t packet_size)
{
    if (packet_size > NET_GUEST_NETPLAY_MAX_PACKET || capacity < NET_GUEST_NETPLAY_FRAME_HEADER + packet_size)
    {
        return 0;
    }
    net_wire_store_u16(out, from);
    net_wire_store_u16(out + 2, to);
    if (packet_size > 0)
    {
        std::memcpy(out + NET_GUEST_NETPLAY_FRAME_HEADER, packet, packet_size);
    }
    return NET_GUEST_NETPLAY_FRAME_HEADER + packet_size;
}

bool net_guest_read_netplay_frame(const uint8_t* data, size_t size, uint16_t* from, uint16_t* to,
                                  const uint8_t** packet, size_t* packet_size)
{
    if (size < NET_GUEST_NETPLAY_FRAME_HEADER || size - NET_GUEST_NETPLAY_FRAME_HEADER > NET_GUEST_NETPLAY_MAX_PACKET)
    {
        return false;
    }
    *from = net_wire_load_u16(data);
    *to = net_wire_load_u16(data + 2);
    *packet = data + NET_GUEST_NETPLAY_FRAME_HEADER;
    *packet_size = size - NET_GUEST_NETPLAY_FRAME_HEADER;
    return true;
}

size_t net_guest_write_netplay_fast(uint8_t* out, size_t capacity, uint16_t from, uint16_t to, const uint8_t* packet,
                                    size_t packet_size)
{
    if (packet_size > NET_GUEST_NETPLAY_MAX_FAST || capacity < NET_GUEST_NETPLAY_FAST_HEADER + packet_size)
    {
        return 0;
    }
    out[0] = NET_GUEST_NETPLAY_FAST_TYPE;
    return 1 + net_guest_write_netplay_frame(out + 1, capacity - 1, from, to, packet, packet_size);
}

bool net_guest_read_netplay_fast(const uint8_t* data, size_t size, uint16_t* from, uint16_t* to,
                                 const uint8_t** packet, size_t* packet_size)
{
    return size >= NET_GUEST_NETPLAY_FAST_HEADER && data[0] == NET_GUEST_NETPLAY_FAST_TYPE &&
           size - NET_GUEST_NETPLAY_FAST_HEADER <= NET_GUEST_NETPLAY_MAX_FAST &&
           net_guest_read_netplay_frame(data + 1, size - 1, from, to, packet, packet_size);
}

static bool seat_listed(const uint16_t* seated, uint32_t count, uint16_t seat)
{
    for (uint32_t i = 0; i < count; i++)
    {
        if (seated[i] == seat)
        {
            return true;
        }
    }
    return false;
}

void net_guest_netplay_route(uint16_t from, uint16_t to, const uint16_t* seated, uint32_t count,
                             NetGuestNetplayRoute* route)
{
    *route = {};
    if (to == NET_GUEST_NETPLAY_BROADCAST)
    {
        route->local = from != NET_GUEST_NETPLAY_HOST;
        for (uint32_t i = 0; i < count && route->count < NET_GUEST_NETPLAY_MAX_SEATS; i++)
        {
            bool repeated = seat_listed(route->seats, route->count, seated[i]);
            if (seated[i] != from && seated[i] != NET_GUEST_NETPLAY_HOST && !repeated)
            {
                route->seats[route->count++] = seated[i];
            }
        }
        return;
    }
    if (to == NET_GUEST_NETPLAY_HOST)
    {
        route->local = from != NET_GUEST_NETPLAY_HOST;
        return;
    }
    if (to != from && seat_listed(seated, count, to))
    {
        route->seats[0] = to;
        route->count = 1;
    }
}

// ---------------------------------------------------------------------------
// The card
// ---------------------------------------------------------------------------

// `name` as a title's text: control characters and runs of spaces / '_' as
// one space, nothing hanging at the end. Groups in () and [] are dropped, or
// with `keep_groups` only their brackets (the words inside stay).
static void title_text(const char* name, bool keep_groups, std::vector<char>* text)
{
    text->clear();
    int32_t depth_round = 0;
    int32_t depth_square = 0;
    for (size_t i = 0; name[i] != '\0'; i++)
    {
        char c = name[i];
        bool bracket = false;
        if (c == '(')
        {
            depth_round++;
            bracket = true;
        }
        else if (c == '[')
        {
            depth_square++;
            bracket = true;
        }
        else if (c == ')' && depth_round > 0)
        {
            depth_round--;
            bracket = true;
        }
        else if (c == ']' && depth_square > 0)
        {
            depth_square--;
            bracket = true;
        }
        if (bracket && !keep_groups)
        {
            continue;
        }
        if (!bracket && !keep_groups && (depth_round > 0 || depth_square > 0))
        {
            continue;
        }
        uint8_t byte = static_cast<uint8_t>(c);
        bool space = bracket || c == ' ' || c == '_' || c == '\t' || byte < 0x20 || byte == 0x7f;
        if (space)
        {
            if (!text->empty() && text->back() != ' ')
            {
                text->push_back(' ');
            }
            continue;
        }
        text->push_back(c);
    }
    while (!text->empty() && (text->back() == ' ' || text->back() == '-' || text->back() == ','))
    {
        text->pop_back();
    }
}

void net_guest_title_clean(const char* name, char* out)
{
    std::vector<char> text;
    title_text(name, false, &text);
    if (text.empty())
    {
        // Nothing but groups ("[BIOS] (World)"): their words are the name.
        title_text(name, true, &text);
    }
    // Cut at NET_GUEST_MAX_TITLE bytes, at a UTF-8 boundary.
    size_t used = host_utf8_cut(text.data(), text.size(), NET_GUEST_MAX_TITLE);
    for (size_t i = 0; i < used; i++)
    {
        out[i] = text[i];
    }
    out[used] = '\0';
}

bool net_guest_card_body(const NetGuestLink* link, const char* title, const uint8_t* png, size_t png_size,
                         std::vector<uint8_t>* out)
{
    size_t title_size = std::strlen(title);
    // No PNG is fine: the card then has only its title (the beacon shows
    // white noise for the picture).
    if (title_size == 0 || title_size > NET_GUEST_MAX_TITLE || png_size > NET_GUEST_CARD_MAX_PNG)
    {
        return false;
    }
    out->clear();
    out->reserve(NET_GUEST_KEY_SIZE + 1 + title_size + png_size);
    out->insert(out->end(), link->card_key, link->card_key + NET_GUEST_KEY_SIZE);
    out->push_back(static_cast<uint8_t>(title_size));
    out->insert(out->end(), reinterpret_cast<const uint8_t*>(title), reinterpret_cast<const uint8_t*>(title) + title_size);
    if (png_size > 0)
    {
        out->insert(out->end(), png, png + png_size);
    }
    return true;
}

bool net_guest_seats_body(const NetGuestLink* link, const NetGuestSeats* seats, std::vector<uint8_t>* out)
{
    if (seats->player_seats > NET_GUEST_SEATS_LIMIT || seats->spectator_seats > NET_GUEST_SEATS_LIMIT ||
        seats->players > seats->player_seats || seats->spectators > seats->spectator_seats ||
        seats->player_seats + seats->spectator_seats == 0)
    {
        return false;
    }
    out->assign(link->card_key, link->card_key + NET_GUEST_KEY_SIZE);
    out->push_back(seats->players);
    out->push_back(seats->player_seats);
    out->push_back(seats->spectators);
    out->push_back(seats->spectator_seats);
    return true;
}
