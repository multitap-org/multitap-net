// The devices found on the LAN: replies kept by address, expired, our own
// dropped, paired ones marked by key id.

#include "net_discovery_list.h"

#include <cstring>

void net_discovery_list_set_own_key(NetDiscoveryList* list, const uint8_t* public_key)
{
    std::memcpy(list->own_key_id, public_key, NET_DISCOVERY_KEY_ID_SIZE);
    list->own_known = true;
}

bool net_discovery_list_take(NetDiscoveryList* list, const NetEvent* event, double now)
{
    if (event->type != NetEventType::discovered)
    {
        return false;
    }
    // This device's own listener answers too (our socket is another one):
    // a device doesn't list itself.
    if (list->own_known && event->discovered.key_id_known &&
        std::memcmp(event->discovered.key_id, list->own_key_id, NET_DISCOVERY_KEY_ID_SIZE) == 0)
    {
        return false;
    }
    NetAddress address = event->address;
    address.port = event->discovered.port;
    int32_t index = net_discovery_list_find_address(list, &address);
    NetFoundDevice* slot = nullptr;
    if (index >= 0)
    {
        slot = &list->found[index];
    }
    else
    {
        if (list->count == NET_DISCOVERY_LIST_MAX)
        {
            return false;
        }
        slot = &list->found[list->count];
        list->count++;
        *slot = NetFoundDevice{};
        slot->address = address;
    }
    // A version 3 device also sends a version 2 reply: the one that comes
    // second must not wipe the key_id the first one gave (same name: same
    // device; another name: another device at this address).
    bool same_device = slot->name == event->discovered.name;
    if (event->discovered.key_id_known || !same_device)
    {
        std::memcpy(slot->key_id, event->discovered.key_id, sizeof(slot->key_id));
        slot->key_id_known = event->discovered.key_id_known;
    }
    slot->name = event->discovered.name;
    slot->kind = event->discovered.kind < NET_APP_KIND_COUNT ? static_cast<NetAppKind>(event->discovered.kind)
                                                              : NetAppKind::piccolo;
    slot->offers = event->discovered.offers & NET_CAPS_ALL;
    slot->offers_known = event->discovered.version >= 2;
    slot->signed_build = event->discovered.signed_build;
    slot->seen_at = now;
    list->revision++;
    return true;
}

void net_discovery_list_expire(NetDiscoveryList* list, double now)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < list->count; i++)
    {
        if (now - list->found[i].seen_at <= NET_DISCOVERY_LIST_GONE_SECONDS)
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

bool net_discovery_list_update(NetDiscoveryList* list, NetHost* discovery, double now)
{
    bool asked = false;
    if (now >= list->next_ask)
    {
        list->next_ask = now + NET_DISCOVERY_LIST_ASK_SECONDS;
        net_host_discover_devices(discovery);
        asked = true;
    }
    NetEvent event;
    while (net_host_poll(discovery, &event))
    {
        net_discovery_list_take(list, &event, now);
    }
    net_discovery_list_expire(list, now);
    return asked;
}

void net_discovery_list_mark_paired(NetDiscoveryList* list, const NetTrust* trust)
{
    for (uint32_t i = 0; i < list->count; i++)
    {
        NetFoundDevice* found = &list->found[i];
        bool paired = found->key_id_known && net_trust_has_key_id(trust, found->key_id);
        if (paired != found->paired)
        {
            found->paired = paired;
            list->revision++;
        }
    }
}

int32_t net_discovery_list_find_address(const NetDiscoveryList* list, const NetAddress* address)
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

int32_t net_discovery_list_find_key(const NetDiscoveryList* list, const uint8_t* public_key)
{
    for (uint32_t i = 0; i < list->count; i++)
    {
        if (list->found[i].key_id_known &&
            std::memcmp(list->found[i].key_id, public_key, NET_DISCOVERY_KEY_ID_SIZE) == 0)
        {
            return static_cast<int32_t>(i);
        }
    }
    return -1;
}
