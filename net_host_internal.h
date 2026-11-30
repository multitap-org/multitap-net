#pragma once

// Internal to multitap-net: no program includes this. What net_host.cpp,
// net_host_rtc.cpp and net_address.cpp share.

#include <enet.h>

#include "net_host.h"

// net_host.cpp: slots
uint32_t net_host_slot_take(NetHost* host, NetTransport transport, uint32_t index);
void net_host_slot_free(NetHost* host, uint32_t slot);
bool net_host_is_rtc(const NetHost* host, uint32_t peer);

// net_host_rtc.cpp: closing
void net_host_rtc_bye_all(NetHost* host);
void net_host_rtc_close_slot(NetHost* host, uint32_t peer);

// net_host_rtc.cpp: poll
bool net_host_poll_rtc(NetHost* host, NetEvent* event);

// net_address.cpp: ENet's addresses
NetAddress net_address_from_enet(const ENetAddress* address);
ENetAddress net_address_to_enet(NetAddress address);
