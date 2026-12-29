#pragma once

// An address on the network (NetAddress) and its text and DNS functions.
// net_host.h includes it (its users see it from there); the code is in
// net_address.cpp.

#include <cstddef>
#include <cstdint>

// An address and port. IPv6, with IPv4 addresses kept IPv4-mapped
// (::ffff:a.b.c.d), as the dual-stack socket sees them.
struct NetAddress
{
    uint8_t  ip[16] = {};   // network byte order
    uint16_t port = 0;
    uint16_t scope = 0;     // the interface of a link-local address (fe80::...), else 0
};

// "192.168.1.20", "2001:db8::5", "[2001:db8::5]", "fe80::1%wlan0" or a host
// name (resolved, may block; the first address it has) -> address.
bool net_address_from_text(const char* text, uint16_t port, NetAddress* address);
// Is `text` an address as net_address_to_text writes it (without its port), not
// a host name? Then net_address_from_text never asks DNS for it.
bool net_address_is_literal(const char* text);
// "192.168.1.20:55420" for IPv4, "[2001:db8::5]:55420" for IPv6.
void net_address_to_text(NetAddress address, char* out, size_t capacity);
// An IPv4 address (IPv4-mapped).
bool net_address_is_ipv4(NetAddress address);
// This device itself (127.0.0.0/8, ::1).
bool net_address_is_loopback(NetAddress address);
// Only a device on a network of ours can come from it: loopback, the private
// ranges (10/8, 172.16/12, 192.168/16, fc00::/7) and link-local (169.254/16,
// fe80::/10). Not 100.64/10: providers' NATs and VPNs use it, and other
// customers or users are in there.
bool net_address_is_local(NetAddress address);
// Same ip, port and scope.
bool net_address_equal(NetAddress a, NetAddress b);

// The broadcast address of each IPv4 network this device is on now (Ethernet,
// Wi-Fi, a virtual machine's), with `port`: at most `capacity`, how many. None
// where the system can't list them (Android before 7, the browser).
constexpr uint32_t NET_ADDRESS_MAX_BROADCASTS = 8;
uint32_t net_address_broadcasts(uint16_t port, NetAddress* out, uint32_t capacity);
// The broadcast address of the network `ip` is on, by its mask (4 bytes each,
// network byte order). False for one without any (/31 and /32).
bool net_address_ipv4_broadcast(const uint8_t* ip, const uint8_t* mask, NetAddress* out);

// A server name as people write it: "beacon.example.org", "beacon.example.org:55430",
// "203.0.113.5", "[2001:db8::5]:55430". Resolves it (blocks: DNS) to at most one
// IPv4 and one IPv6 address (`out` holds 2), `default_port` when none is given.
// Returns how many addresses it found (0 = unknown name or bad text).
uint32_t net_address_resolve(const char* text, uint16_t default_port, NetAddress* out);
