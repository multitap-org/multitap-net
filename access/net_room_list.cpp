// The netplay rooms found on the LAN: replies kept by address, expired, our
// own dropped (net_room_list.h).

#include "net_room_list.h"

#include <cstring>

void net_room_list_set_own_key(NetRoomList* list, const uint8_t* public_key)
{
    std::memcpy(list->own_key_id, public_key, NET_DISCOVERY_KEY_ID_SIZE);
    list->own_known = true;
}

bool net_room_list_take(NetRoomList* list, const NetEvent* event, double now)
{
    if (event->type != NetEventType::room)
    {
        return false;
    }
    if (list->own_known && std::memcmp(event->room.key_id, list->own_key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0)
    {
        return false;   // this device's own room: a device doesn't list itself
    }
    NetAddress address = event->address;
    address.port = event->room.port;
    int32_t index = net_room_list_find_address(list, &address);
    NetFoundRoom* slot = nullptr;
    if (index >= 0)
    {
        slot = &list->found[index];
    }
    else
    {
        if (list->count == NET_ROOM_LIST_MAX)
        {
            return false;
        }
        slot = &list->found[list->count];
        list->count++;
        *slot = NetFoundRoom{};
        slot->address = address;
    }
    slot->room = event->room;
    slot->seen_at = now;
    list->revision++;
    return true;
}

void net_room_list_expire(NetRoomList* list, double now)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < list->count; i++)
    {
        if (now - list->found[i].seen_at <= NET_ROOM_LIST_GONE_SECONDS)
        {
            if (kept != i)
            {
                list->found[kept] = list->found[i];
            }
            kept++;
        }
    }
    if (kept != list->count)
    {
        list->count = kept;
        list->revision++;
    }
}

bool net_room_list_update(NetRoomList* list, NetHost* host, double now)
{
    bool asked = false;
    if (now >= list->next_ask)
    {
        list->next_ask = now + NET_ROOM_LIST_ASK_SECONDS;
        net_host_discover_rooms(host);
        asked = true;
    }
    NetEvent event;
    while (net_host_poll(host, &event))
    {
        net_room_list_take(list, &event, now);
    }
    net_room_list_expire(list, now);
    return asked;
}

void net_room_list_ask_now(NetRoomList* list)
{
    list->next_ask = 0.0;
}

int32_t net_room_list_find_address(const NetRoomList* list, const NetAddress* address)
{
    for (uint32_t i = 0; i < list->count; i++)
    {
        if (net_address_equal(list->found[i].address, *address))
        {
            return static_cast<int32_t>(i);
        }
    }
    return -1;
}
