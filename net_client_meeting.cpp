// NetClient across the internet: meeting a host through the beacon (UDP hole
// punching, then WebRTC through the signaling), and which paired devices are
// online. The rest of NetClient: net_client.cpp, net_client_guest.cpp.

#include "net_client.h"

#include <cstring>

#include "host_log.h"
#include "net_client_internal.h"

// --- meeting a host ---------------------------------------------------------

void net_client_set_signal(NetClient* client, const char* url, const char* stun)
{
    client->signal_url = url != nullptr ? url : "";
    client->signal_stun = stun != nullptr ? stun : "";
}

// WebRTC through the beacon's signaling, for the host being met.
bool net_client_start_signal(NetClient* client)
{
    if (client->signal_url.empty() || client->via_signal ||
        !net_session_enable_rtc(&client->session, client->signal_stun.empty() ? nullptr : client->signal_stun.c_str()))
    {
        return false;
    }
    char slot[NET_PAIR_SLOT_DIGITS + 1] = {};
    std::memcpy(slot, client->code, NET_PAIR_SLOT_DIGITS);
    bool started = false;
    if (client->guest)
    {
        started = net_signal_client_start_guest(&client->signal, client->signal_url.c_str(), &client->guest_link.meeting,
                                                client->guest_link.signal_key, net_seconds());
    }
    else if (client->meet_pairing)
    {
        started = net_signal_client_start_pair(&client->signal, client->signal_url.c_str(), slot, net_seconds());
    }
    else
    {
        started = net_signal_client_start(&client->signal, client->signal_url.c_str(), &client->session.identity,
                                          client->meet_key, net_seconds());
    }
    if (!started)
    {
        return false;
    }
    host_log(LogLevel::info, "Network: trying WebRTC through the beacon's signaling");
    client->via_signal = true;
    client->peer = NET_NO_PEER;
    client->state = NetClientState::meeting;
    return true;
}

// UDP first (MEET `id` at the beacon), else WebRTC through its signaling.
bool net_client_start_meeting(NetClient* client, const NetAddress* servers, uint32_t count, const BeaconId* id)
{
    client->via_signal = false;
    client->udp_host_offline = false;
    client->peer = NET_NO_PEER;
    client->via_beacon = true;   // the beacon either way: UDP or its signaling
    if (count > 0 && net_beacon_client_start(&client->beacon, servers, count, id, net_seconds()))
    {
        client->state = NetClientState::meeting;
        return true;
    }
    return net_client_start_signal(client);
}

bool net_client_connect_beacon(NetClient* client, const NetAddress* servers, uint32_t count, uint32_t device)
{
    net_client_refresh_trust(client);
    if (client->state != NetClientState::idle || device >= client->trust.devices.size())
    {
        return false;
    }
    net_client_forget_secrets(client);
    client->pair = false;
    std::memcpy(client->meet_key, client->trust.devices[device].key, NET_KEY_SIZE);
    client->meet_pairing = false;
    client->expect_key = false;   // the welcome checks it against our list
    BeaconId id;
    if (!net_beacon_meeting_id(&client->session.identity, client->meet_key, &id))
    {
        return false;
    }
    return net_client_start_meeting(client, servers, count, &id);
}

bool net_client_pair_beacon(NetClient* client, const NetAddress* servers, uint32_t count, const char* code)
{
    if (client->state != NetClientState::idle || code == nullptr || !net_pair_code_valid(code))
    {
        return false;
    }
    net_client_forget_secrets(client);
    std::memcpy(client->code, code, NET_PAIR_CODE_DIGITS + 1);
    client->has_code = true;
    client->pair = true;
    std::memset(client->meet_key, 0, NET_KEY_SIZE);   // we don't know who shows it
    client->meet_pairing = true;
    client->expect_key = false;
    char slot[NET_PAIR_SLOT_DIGITS + 1] = {};
    std::memcpy(slot, code, NET_PAIR_SLOT_DIGITS);
    BeaconId id;
    net_beacon_pair_id(slot, &id);
    if (!net_client_start_meeting(client, servers, count, &id))
    {
        net_client_forget_secrets(client);
        return false;
    }
    client->beacon.patient = true;   // the host may not be in its room yet
    return true;
}

// --- the meeting's steps ----------------------------------------------------

// A guest's refusal for a failure to meet: no host in the link's room means
// the session ended (or the link was replaced).
static NetClientRefusal meet_refusal(const NetClient* client, bool offline)
{
    if (client->guest)
    {
        return offline ? NetClientRefusal::guest_link : NetClientRefusal::beacon_unreachable;
    }
    return offline ? NetClientRefusal::host_offline : NetClientRefusal::beacon_unreachable;
}

// The signaling side of a meeting: the client's WebRTC peer once it offered,
// or a refusal. True if `event` was filled.
bool net_client_signal_step(NetClient* client, NetClientEvent* event)
{
    if (!client->via_signal)
    {
        return false;
    }
    net_signal_update(&client->signal, &client->session, net_seconds());
    if (client->state != NetClientState::meeting)
    {
        return false;
    }
    if (client->signal.failure != NetSignalFailure::none)
    {
        // A beacon that already said "not there" over UDP but whose signaling
        // can't be reached (one without it): the host is still offline, the
        // beacon did answer.
        bool offline = client->signal.failure == NetSignalFailure::host_offline || client->udp_host_offline;
        if (client->guest && client->signal.failure == NetSignalFailure::refused)
        {
            net_client_refuse(client, NetClientRefusal::guest_full, false, event);   // the beacon's room was full
            return true;
        }
        net_client_refuse(client, meet_refusal(client, offline), false, event);
        return true;
    }
    uint32_t peer = net_signal_client_peer(&client->signal);
    if (peer != NET_NO_PEER)
    {
        client->peer = peer;
        client->state = NetClientState::connecting;
    }
    return false;
}

// Across the internet: drives the beacon while meeting (and keeps punching
// while ENet connects). True if `event` was filled (a refusal).
bool net_client_beacon_step(NetClient* client, NetClientEvent* event)
{
    if (!client->via_beacon)
    {
        return false;
    }
    net_beacon_client_update(&client->beacon, &client->session.host, net_seconds());
    if (client->state != NetClientState::meeting)
    {
        return false;
    }
    if (client->beacon.state == NetBeaconMeetState::failed)
    {
        client->udp_host_offline = client->beacon.failure == NetBeaconFailure::host_offline;
        if (net_client_start_signal(client))
        {
            net_beacon_client_stop(&client->beacon);   // UDP gave up: WebRTC now
            return false;
        }
        net_client_refuse(client, meet_refusal(client, client->beacon.failure == NetBeaconFailure::host_offline), false,
                          event);
        return true;
    }
    if (client->beacon.state == NetBeaconMeetState::connect)
    {
        char text[64];
        net_address_to_text(client->beacon.target, text, sizeof(text));
        host_log(LogLevel::info, "Network: the beacon introduced us; connecting to %s", text);
        if (!net_session_connect(&client->session, client->beacon.target, &client->peer))
        {
            net_client_refuse(client, NetClientRefusal::no_route, false, event);
            return true;
        }
        client->state = NetClientState::connecting;
    }
    return false;
}

// --- presence ---------------------------------------------------------------

void net_client_ask_presence(NetClient* client, const NetAddress* servers, uint32_t count)
{
    size_t devices = client->trust.devices.size();
    client->online_pending.assign(devices, 0);
    if (client->online.size() != devices)
    {
        client->online.assign(devices, 0);
    }
    if (devices == 0 || count == 0)
    {
        return;
    }
    // A new range of nonces per round, so a late answer from the last one is
    // told apart (it falls outside).
    client->presence_base = (client->presence_base == 0 ? 0x10000u : client->presence_base) + 0x100u;
    for (size_t first = 0; first < devices; first += BEACON_MAX_IDS)
    {
        BeaconId ids[BEACON_MAX_IDS];
        uint32_t id_count = 0;
        for (size_t i = first; i < devices && id_count < BEACON_MAX_IDS; i++)
        {
            if (!net_beacon_meeting_id(&client->session.identity, client->trust.devices[i].key, &ids[id_count]))
            {
                std::memset(ids[id_count].bytes, 0xff, BEACON_ID_SIZE);   // can't be met: asks for nothing real
            }
            id_count++;
        }
        net_beacon_ask_presence(&client->session.host, servers, count, ids, id_count,
                                client->presence_base + first / BEACON_MAX_IDS);
    }
}

// A beacon's PRESENT answer to net_client_ask_presence: which of our devices
// are online.
void net_client_on_presence(NetClient* client, const NetSessionEvent* session_event)
{
    uint64_t round = session_event->beacon.nonce - client->presence_base;
    if (client->presence_base != 0 && round < (client->online_pending.size() + 7) / 8)
    {
        for (uint32_t bit = 0; bit < BEACON_MAX_IDS; bit++)
        {
            size_t device = static_cast<size_t>(round) * BEACON_MAX_IDS + bit;
            if (device < client->online_pending.size() && (session_event->beacon.present & (1u << bit)) != 0)
            {
                client->online_pending[device] = 1;
            }
        }
        client->online = client->online_pending;
        client->presence_answered = true;
    }
}
