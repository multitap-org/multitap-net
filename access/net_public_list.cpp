#include "net_public_list.h"

#include <cstring>

#include "net_guest.h"
#include "net_signal.h"

std::string net_public_list_url(const char* beacon)
{
    // The same server as its signaling: "wss://name/signal" -> "https://name/netplay/rooms".
    std::string url = net_signal_url(beacon);
    size_t host = url.find("://") + 3;
    bool plain = url.compare(0, 5, "ws://") == 0 || url.compare(0, 7, "http://") == 0;
    std::string name = url.substr(host, url.find('/', host) - host);
    return (plain ? "http://" : "https://") + name + "/netplay/rooms";
}

void net_public_list_set_own_key(NetPublicList* list, const uint8_t* public_key)
{
    std::memcpy(list->own_key, public_key, NET_KEY_SIZE);
    list->has_own_key = true;
}

// Whether a record that reads well is also one to show.
static bool room_good(const NetPublicList* list, const BeaconRoomRecord* room)
{
    if (!beacon_room_text_allowed(room->name) || !beacon_room_info_allowed(&room->info))
    {
        return false;
    }
    NetGuestLink link;
    if (!net_guest_link_from_token(room->token, &link) || std::strcmp(link.room, room->room) != 0 ||
        !beacon_id_equal(&link.meeting, &room->meeting))
    {
        return false;
    }
    if (list->has_own_key)
    {
        uint8_t own[NET_GUEST_HOST_CHECK_SIZE];
        net_guest_host_check(&room->meeting, list->own_key, own);
        return std::memcmp(own, room->info.host_check, sizeof(own)) != 0;
    }
    return true;
}

static bool room_before(const BeaconRoomRecord* a, const BeaconRoomRecord* b)
{
    int names = std::strcmp(a->name, b->name);
    return names != 0 ? names < 0 : std::memcmp(a->meeting.bytes, b->meeting.bytes, BEACON_ID_SIZE) < 0;
}

// Puts `room` in its place in the list, which has room for it.
static void room_insert(NetPublicList* list, const BeaconRoomRecord* room)
{
    uint32_t at = list->count;
    while (at > 0 && room_before(room, &list->rooms[at - 1]))
    {
        list->rooms[at] = list->rooms[at - 1];
        at--;
    }
    list->rooms[at] = *room;
    list->count++;
}

bool net_public_list_refresh(NetPublicList* list, const uint8_t* data, size_t size)
{
    BeaconRoomList came;
    list->failed = data == nullptr || !beacon_room_list_open(data, size, &came);
    if (list->failed)
    {
        return false;
    }
    list->count = 0;
    for (uint32_t i = 0; i < came.count && list->count < NET_PUBLIC_LIST_MAX; i++)
    {
        BeaconRoomRecord room;
        if (beacon_room_list_get(&came, i, &room) && room_good(list, &room) &&
            net_public_list_find(list, &room.meeting) == nullptr)
        {
            room_insert(list, &room);
        }
    }
    list->loaded = true;
    list->revision++;
    return true;
}

const BeaconRoomRecord* net_public_list_find(const NetPublicList* list, const BeaconId* meeting)
{
    for (uint32_t i = 0; i < list->count; i++)
    {
        if (beacon_id_equal(&list->rooms[i].meeting, meeting))
        {
            return &list->rooms[i];
        }
    }
    return nullptr;
}
