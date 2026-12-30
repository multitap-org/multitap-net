#pragma once

// Internal to multitap-net: no program includes this. What the four
// net_access*.cpp share.

#include "net_access.h"

// net_access.cpp: peers
void net_access_send_control(NetAccess* access, uint32_t peer, size_t size);
NetCaps net_access_effective_caps(const NetAccess* access, const NetAccessPeer* peer);
void net_access_send_welcome(NetAccess* access, uint32_t index);
bool net_access_key_listed(const std::vector<uint8_t>* keys, const uint8_t* key);

// net_access.cpp: across the internet: the beacon's ids, signaling
void net_access_beacon_refresh_ids(NetAccess* access);

// net_access_devices.cpp: the paired devices: our copy, and changes under the file lock
void net_access_refresh_trust(NetAccess* access);
void net_access_edit_begin(NetAccess* access);
void net_access_edit_end(NetAccess* access);

// net_access_devices.cpp: a paired device's hello
// `link`: it said link_hello (a paired link, net_access.h).
void net_access_on_paired_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size, bool link,
                                NetAccessEvent* event, bool* filled);

// net_access_devices.cpp: its messages: unpair, grant
bool net_access_on_authorized_control(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                      NetAccessEvent* event);
// net_access_devices.cpp: a paired link's messages (only its unpair counts)
bool net_access_on_link_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                NetAccessEvent* event);
// net_access.cpp: counts, and what paired links say
void net_access_session_timers(NetAccess* access, uint32_t peer);

// Closes a peer once what was sent to it left (ENet delivers queued messages
// before disconnecting); nothing that still comes from it is taken.
void net_access_close_peer(NetAccess* access, uint32_t index);

// net_access_pairing.cpp: refusals and default grants
void net_access_send_refusal(NetAccess* access, uint32_t index);
// full, then closes: no place for another session or link (NET_MAX_SESSIONS / NET_MAX_LINKS).
void net_access_send_full(NetAccess* access, uint32_t index);

// net_access_pairing.cpp: the shown code
void net_access_end_exhausted_code(NetAccess* access, NetAccessEvent* event);

// net_access_pairing.cpp: requests
void net_access_on_pair_ask(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled);
void net_access_on_pair_request(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                                NetAccessEvent* event, bool* filled);
void net_access_on_pair_confirm(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                                NetAccessEvent* event, bool* filled);

// net_access_guest.cpp: a guest's hello and messages
void net_access_on_guest_hello(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                               NetAccessEvent* event, bool* filled);
// netplay app from a peer waiting in a netplay room (guest_app_wait).
void net_access_on_guest_app(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                             NetAccessEvent* event, bool* filled);
// That peer isn't piccolo (or never said): bye netplay_app, closed, `netplay_refused` in `event`.
void net_access_netplay_refuse_app(NetAccess* access, uint32_t index, NetAccessEvent* event);
bool net_access_on_guest_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                 NetAccessEvent* event);

// net_access_guest.cpp: public rooms
// Guests may come: the private link, the public room or both are open.
bool net_access_guest_way_open(const NetAccess* access);
// The public room as it stands now (seats), handed to the signaling.
void net_access_public_refresh(NetAccess* access);

// net_access_guest.cpp: netplay rooms
// Tells every seated guest who is in the room, if that changed since they last
// heard (`always`: anyway).
void net_access_players_refresh(NetAccess* access, bool always);

// net_access_guest.cpp: LAN asks
// Whether a message from an asking peer is allowed (then it's taken here).
bool net_access_on_asking_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event);
// netplay ask from an unpaired peer.
void net_access_on_guest_ask(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                             NetAccessEvent* event, bool* filled);
// An asking peer's end: told `bye` (none: nothing said) and closed, `guest_ask_ended` in `event`.
void net_access_ask_end(NetAccess* access, uint32_t index, NetGuestBye bye, NetAccessEvent* event);
// The answers given since the last poll: one acted on, true when it filled `event`.
bool net_access_take_answers(NetAccess* access, NetAccessEvent* event);
// The room listed on the LAN, as it stands now (seats), handed to the NetHost.
void net_access_lan_refresh(NetAccess* access);
