// NetAddress (net_address.h): text, comparing, resolving names, and the
// conversion to and from ENet's addresses for net_host*.cpp.

#include "net_address.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <enet.h>

#include "host_log.h"
#include "net_host_internal.h"

// --- ENet's addresses -------------------------------------------------------

static_assert(sizeof(in6_addr) == sizeof(NetAddress::ip), "NetAddress holds an IPv6 address");

NetAddress net_address_from_enet(const ENetAddress* address)
{
    NetAddress result;
    std::memcpy(result.ip, &address->host, sizeof(result.ip));
    result.port = address->port;
    result.scope = address->sin6_scope_id;
    return result;
}

ENetAddress net_address_to_enet(NetAddress address)
{
    ENetAddress result = {};
    std::memcpy(&result.host, address.ip, sizeof(address.ip));
    result.port = address.port;
    result.sin6_scope_id = address.scope;
    return result;
}

// --- text, compare, resolve -------------------------------------------------

// "[2001:db8::5]" as people write it next to a port: without the brackets, in
// `out`; any other text as it is.
static const char* without_brackets(const char* text, char* out, size_t capacity)
{
    size_t length = std::strlen(text);
    if (length < 2 || text[0] != '[' || text[length - 1] != ']' || length - 2 >= capacity)
    {
        return text;
    }
    std::memcpy(out, text + 1, length - 2);
    out[length - 2] = '\0';
    return out;
}

bool net_address_is_literal(const char* text)
{
    // Asked of the system's own reader, not of the characters: "cafe.dad" is
    // all hexadecimal digits and a dot, and a host name.
    in_addr v4 = {};
    if (inet_pton(AF_INET, text, &v4) == 1)
    {
        return true;
    }
    char unbracketed[256];
    text = without_brackets(text, unbracketed, sizeof(unbracketed));
    // "fe80::1%wlan0": inet_pton takes the address only, without its interface.
    char number[INET6_ADDRSTRLEN];
    size_t length = std::strcspn(text, "%");
    if (length >= sizeof(number))
    {
        return false;
    }
    std::memcpy(number, text, length);
    number[length] = '\0';
    in6_addr v6 = {};
    return inet_pton(AF_INET6, number, &v6) == 1;
}

bool net_address_from_text(const char* text, uint16_t port, NetAddress* address)
{
    char unbracketed[256];
    text = without_brackets(text, unbracketed, sizeof(unbracketed));
    ENetAddress enet_address = {};
    if (enet_address_set_host_new(&enet_address, text) != 0)
    {
        host_log(LogLevel::warning, "Network: unknown address \"%s\"", text);
        return false;
    }
    enet_address.port = port;
    *address = net_address_from_enet(&enet_address);
    return true;
}

bool net_address_is_ipv4(NetAddress address)
{
    static const uint8_t mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    return std::memcmp(address.ip, mapped_prefix, sizeof(mapped_prefix)) == 0;
}

void net_address_to_text(NetAddress address, char* out, size_t capacity)
{
    ENetAddress enet_address = net_address_to_enet(address);
    char ip[64] = {};
    // IPv4-mapped addresses come out as plain IPv4 ("192.168.1.20").
    if (enet_address_get_host_ip_new(&enet_address, ip, sizeof(ip)) != 0)
    {
        std::snprintf(ip, sizeof(ip), "?");
    }
    if (net_address_is_ipv4(address))
    {
        std::snprintf(out, capacity, "%s:%u", ip, static_cast<unsigned>(address.port));
    }
    else
    {
        std::snprintf(out, capacity, "[%s]:%u", ip, static_cast<unsigned>(address.port));
    }
}

bool net_address_equal(NetAddress a, NetAddress b)
{
    return std::memcmp(a.ip, b.ip, sizeof(a.ip)) == 0 && a.port == b.port && a.scope == b.scope;
}

uint32_t net_address_resolve(const char* text, uint16_t default_port, NetAddress* out)
{
    // Split "name:port", "[v6]:port", "[v6]", "v6" (more than one ':' and no
    // brackets: all address) and "name".
    char name[256];
    uint16_t port = default_port;
    size_t length = std::strlen(text);
    if (length == 0 || length >= sizeof(name))
    {
        return 0;
    }
    const char* port_text = nullptr;
    if (text[0] == '[')
    {
        const char* close = std::strchr(text, ']');
        if (close == nullptr)
        {
            return 0;
        }
        size_t name_length = static_cast<size_t>(close - text - 1);
        std::memcpy(name, text + 1, name_length);
        name[name_length] = '\0';
        if (close[1] == ':')
        {
            port_text = close + 2;
        }
        else if (close[1] != '\0')
        {
            return 0;
        }
    }
    else
    {
        const char* colon = std::strchr(text, ':');
        if (colon != nullptr && std::strchr(colon + 1, ':') == nullptr)
        {
            size_t name_length = static_cast<size_t>(colon - text);
            std::memcpy(name, text, name_length);
            name[name_length] = '\0';
            port_text = colon + 1;
        }
        else
        {
            std::memcpy(name, text, length + 1);
        }
    }
    if (port_text != nullptr)
    {
        char* end = nullptr;
        unsigned long value = std::strtoul(port_text, &end, 10);
        if (*port_text == '\0' || *end != '\0' || value == 0 || value > 65535)
        {
            return 0;
        }
        port = static_cast<uint16_t>(value);
    }

    addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* list = nullptr;
    if (getaddrinfo(name, nullptr, &hints, &list) != 0)
    {
        host_log(LogLevel::warning, "Network: unknown server \"%s\"", name);
        return 0;
    }
    bool have_ipv4 = false;
    bool have_ipv6 = false;
    uint32_t count = 0;
    for (addrinfo* item = list; item != nullptr && count < 2; item = item->ai_next)
    {
        NetAddress address;
        if (item->ai_family == AF_INET && !have_ipv4)
        {
            const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
            address.ip[10] = 0xFF;
            address.ip[11] = 0xFF;
            std::memcpy(address.ip + 12, &v4->sin_addr, 4);
            have_ipv4 = true;
        }
        else if (item->ai_family == AF_INET6 && !have_ipv6)
        {
            const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(item->ai_addr);
            std::memcpy(address.ip, &v6->sin6_addr, 16);
            address.scope = static_cast<uint16_t>(v6->sin6_scope_id);
            have_ipv6 = true;
        }
        else
        {
            continue;
        }
        address.port = port;
        out[count++] = address;
    }
    freeaddrinfo(list);
    return count;
}
