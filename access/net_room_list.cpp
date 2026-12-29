// The netplay rooms found on the LAN: replies kept by address, expired, our
// own dropped (net_room_list.h).

#include "net_room_list.h"

#include <cstring>
#include "host_log.h"

void net_room_list_set_own_key(NetRoomList* list, const uint8_t* public_key)
{
    std::memcpy(list->own_key_id, public_key, NET_DISCOVERY_KEY_ID_SIZE);
    list->own_known = true;
}

// The room of the host with this key id and port, wherever it answers from, or -1.
static int32_t find_host(const NetRoomList* list, const NetDiscoveryRoom* room)
{
    for (uint32_t i = 0; i < list->count; i++)
    {
        const NetDiscoveryRoom* found = &list->found[i].room;
        if (found->port == room->port && std::memcmp(found->key_id, room->key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0)
        {
            return static_cast<int32_t>(i);
        }
    }
    return -1;
}

bool net_room_list_take(NetRoomList* list, const NetEvent* event, double now)
{
    if (event->type != NetEventType::room)
    {
        return false;
    }
    if (list->own_known && std::memcmp(event->room.key_id, list->own_key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0)
    {
        if (!list->own_said)
        {
            // Said once: two copies of piccolo with one data folder share a key.
            list->own_said = true;
            host_log(LogLevel::info, "Network: a room with this device's own key answered; it isn't listed");
        }
        return false;   // this device's own room: a device doesn't list itself
    }
    NetAddress address = event->address;
    address.port = event->room.port;
    int32_t index = net_room_list_find_address(list, &address);
    if (index < 0)
    {
        index = find_host(list, &event->room);
    }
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
        char where[64];
        net_address_to_text(address, where, sizeof(where));
        host_log(LogLevel::info, "Network: found \"%s\"'s room at %s on the local network (%s %s, mode %u, %u of %u seats free)",
                 event->room.host_name, where, event->room.core_name, event->room.core_version,
                 static_cast<unsigned>(event->room.mode), static_cast<unsigned>(event->room.seats_free),
                 static_cast<unsigned>(event->room.seats));
    }
    if (now - slot->address_seen_at > NET_ROOM_LIST_GONE_SECONDS)
    {
        slot->address = address;   // new, or it answers only from here now
    }
    if (net_address_equal(slot->address, address))
    {
        slot->address_seen_at = now;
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
        list->next_ask = now + (list->count > 0 ? NET_ROOM_LIST_ASK_SECONDS : NET_ROOM_LIST_FIRST_SECONDS);
        net_host_discover_rooms(host);
        for (uint32_t i = 0; i < list->count; i++)
        {
            net_host_discover_rooms_also(host, list->found[i].address);
        }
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
