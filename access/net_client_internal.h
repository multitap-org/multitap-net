#pragma once

// Internal to multitap-net: no program includes this. What the three
// net_client*.cpp share.

#include "net_client.h"

// net_client.cpp: the paired devices: our copy, and changes under the file lock
void net_client_refresh_trust(NetClient* client);

// net_client.cpp: life
void net_client_forget_secrets(NetClient* client);

// net_client.cpp: refusals
void net_client_refuse(NetClient* client, NetClientRefusal refusal, bool we_close, NetClientEvent* event);

// net_client_meeting.cpp: meeting a host
bool net_client_start_signal(NetClient* client);
bool net_client_start_meeting(NetClient* client, const NetAddress* servers, uint32_t count, const BeaconId* id);

// net_client_meeting.cpp: the meeting's steps
bool net_client_signal_step(NetClient* client, NetClientEvent* event);
bool net_client_beacon_step(NetClient* client, NetClientEvent* event);

// net_client_meeting.cpp: a beacon by name
bool net_client_lookup_step(NetClient* client, NetClientEvent* event);

// net_client_meeting.cpp: presence
void net_client_on_presence(NetClient* client, const NetSessionEvent* session_event);

// net_client_guest.cpp: joining
void net_client_guest_done(NetClient* client);
// A public room's guest met `remote_key`, and it isn't the listed host's.
bool net_client_other_public_host(const NetClient* client, const uint8_t* remote_key);
// Hangs up on it: WebRTC next if this was UDP (false), else a refusal in `event` (true).
bool net_client_leave_other_host(NetClient* client, NetClientEvent* event);

// net_client_guest.cpp: the host's guest messages, our hello
void net_client_on_guest_control(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event);
void net_client_send_guest_hello(NetClient* client);
