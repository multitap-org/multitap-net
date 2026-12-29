// NetAccess, the host side: its life, the peer table, a secured connection, the
// gate on every message, timers and polling, sending, the beacon's ids and the
// signaling rooms. Paired devices are in net_access_devices.cpp, pairing and the
// shown code in net_access_pairing.cpp, guests in net_access_guest.cpp.

#include "net_access.h"

#include <cstring>

#include "host_log.h"
#include "monocypher.h"
#include "net_access_internal.h"

// --- peers ------------------------------------------------------------------

static void peer_reset(NetAccessPeer* peer)
{
    crypto_wipe(peer->isk, sizeof(peer->isk));
    crypto_wipe(peer->code, sizeof(peer->code));
    *peer = {};
}

void net_access_send_control(NetAccess* access, uint32_t peer, size_t size)
{
    if (size > 0)
    {
        net_session_send(&access->session, peer, NetChannel::control, access->out.data(), size);
    }
}

// What a peer may use now: the stored grant, what we offer, what it uses. A
// paired link's too: its welcome says it (the link shows it on the other side).
NetCaps net_access_effective_caps(const NetAccess* access, const NetAccessPeer* peer)
{
    if ((peer->state != NetAccessPeerState::authorized && peer->state != NetAccessPeerState::link) || peer->device < 0 ||
        static_cast<size_t>(peer->device) >= access->paired.trust.devices.size())
    {
        return 0;
    }
    return access->paired.trust.devices[static_cast<size_t>(peer->device)].grants & access->info.offers & peer->info.uses;
}

NetCaps net_access_peer_caps(const NetAccess* access, uint32_t peer)
{
    if (peer >= NET_MAX_PEERS || access->peers[peer].state != NetAccessPeerState::authorized)
    {
        return 0;   // a paired link uses nothing here
    }
    return net_access_effective_caps(access, &access->peers[peer]);
}

void net_access_send_welcome(NetAccess* access, uint32_t index)
{
    net_access_send_control(access, index,
                            net_message_write_welcome(access->out.data(), access->out.size(),
                                                      net_access_effective_caps(access, &access->peers[index]),
                                                      &access->info));
}

// Is `key` in a list of keys (NET_KEY_SIZE bytes each, one after another)?
bool net_access_key_listed(const std::vector<uint8_t>* keys, const uint8_t* key)
{
    for (size_t i = 0; i + NET_KEY_SIZE <= keys->size(); i += NET_KEY_SIZE)
    {
        if (std::memcmp(&(*keys)[i], key, NET_KEY_SIZE) == 0)
        {
            return true;
        }
    }
    return false;
}

// --- across the internet: the beacon's ids, signaling -----------------------

// The beacon registers one meeting id per paired device; computed again when
// the list changes (only then: a change of grants leaves the ids alone).
void net_access_beacon_refresh_ids(NetAccess* access)
{
    std::vector<BeaconId> ids;
    ids.reserve(access->paired.trust.devices.size() + 3);
    for (size_t i = 0; i < access->paired.trust.devices.size(); i++)
    {
        BeaconId id;
        if (net_beacon_host_meeting_id(&access->session.identity, access->paired.trust.devices[i].key, &id))
        {
            ids.push_back(id);
        }
    }
    if (access->showing)
    {
        // The pairing room of the code we show: the device that types it comes there.
        BeaconId id;
        net_beacon_pair_id(access->invite_slot, &id);
        ids.push_back(id);
    }
    if (access->guest_open)
    {
        ids.push_back(access->guest_link.meeting);   // the guest link's guests meet us there
    }
    if (access->public_open)
    {
        ids.push_back(access->public_link.meeting);
    }
    bool same = ids.size() == access->beacon.ids.size();
    for (size_t i = 0; same && i < ids.size(); i++)
    {
        same = beacon_id_equal(&ids[i], &access->beacon.ids[i]);
    }
    if (!same)
    {
        net_beacon_host_set_ids(&access->beacon, ids.data(), static_cast<uint32_t>(ids.size()));
        // The same pairings as signaling rooms (WebRTC: browsers).
        std::vector<uint8_t> keys(access->paired.trust.devices.size() * NET_KEY_SIZE);
        for (size_t i = 0; i < access->paired.trust.devices.size(); i++)
        {
            std::memcpy(&keys[i * NET_KEY_SIZE], access->paired.trust.devices[i].key, NET_KEY_SIZE);
        }
        net_signal_host_set_rooms(&access->signal, &access->session.identity,
                                  reinterpret_cast<const uint8_t(*)[NET_KEY_SIZE]>(keys.data()),
                                  static_cast<uint32_t>(access->paired.trust.devices.size()),
                                  access->showing ? access->invite_slot : nullptr);
    }
}

void net_access_set_beacon(NetAccess* access, const NetAddress* servers, uint32_t count)
{
    net_beacon_host_set_servers(&access->beacon, servers, count);
    net_access_beacon_refresh_ids(access);
}

NetBeaconStatus net_access_beacon_status(const NetAccess* access)
{
    return net_beacon_host_status(&access->beacon, net_seconds());
}

bool net_access_set_signal(NetAccess* access, const char* url, const char* stun)
{
    if (url == nullptr || url[0] == '\0')
    {
        net_signal_host_start(&access->signal, "");
        return true;
    }
    if (!net_session_enable_rtc(&access->session, stun))
    {
        return false;   // no WebRTC in this build
    }
    net_signal_host_start(&access->signal, url);
    net_signal_host_answer_pings(&access->signal, stun);
    access->beacon.ids.clear();   // computed again: the rooms come with them
    net_access_beacon_refresh_ids(access);
    return true;
}

NetSignalStatus net_access_signal_status(const NetAccess* access)
{
    return net_signal_status(&access->signal, net_seconds());
}

NetBeaconStatus net_access_internet_status(const NetAccess* access)
{
    NetBeaconStatus udp = net_access_beacon_status(access);
    NetSignalStatus signal = net_access_signal_status(access);
    if (udp == NetBeaconStatus::registered || udp == NetBeaconStatus::symmetric_nat)
    {
        return udp;
    }
    if (signal == NetSignalStatus::ready)
    {
        return NetBeaconStatus::registered;
    }
    if (udp == NetBeaconStatus::off || udp == NetBeaconStatus::unreachable)
    {
        // Signaling still trying is worth "waiting" over a UDP side that's
        // off (the browser) or got no answer.
        if (signal == NetSignalStatus::connecting)
        {
            return NetBeaconStatus::waiting;
        }
        if (signal == NetSignalStatus::unreachable)
        {
            return NetBeaconStatus::unreachable;
        }
    }
    return udp;
}

// --- life -------------------------------------------------------------------

bool net_access_create(NetAccess* access, uint16_t port, const NetDeviceInfo* info, const NetKeypair* identity,
                       const char* trust_path)
{
    access->info = *info;
    net_device_info_set_name(&access->info, info->name);   // as read_info will show it to the other side
    access->name = access->info.name;
    std::memcpy(access->host_key, identity->public_key, NET_KEY_SIZE);
    access->out.resize(NET_PAIR_MAX_MESSAGE);
    access->netplay_in.resize(NET_GUEST_NETPLAY_FRAME_HEADER + NET_GUEST_NETPLAY_MAX_PACKET);
    net_trust_copy_open(&access->paired, trust_path);
    if (!net_session_create_listener(&access->session, port, access->info.name, identity))
    {
        return false;
    }
    net_host_set_discovery_info(&access->session.host, static_cast<uint8_t>(info->kind), info->offers,
                                info->record_size > 0);
    net_host_set_discovery_key(&access->session.host, identity->public_key);   // lets lists tell paired from unpaired by key
    net_access_beacon_refresh_ids(access);
    return true;
}

void net_access_set_verify_build(NetAccess* access, NetVerifyBuildFn verify, void* user)
{
    access->verify_build = verify;
    access->verify_user = user;
}

void net_access_destroy(NetAccess* access)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        peer_reset(&access->peers[i]);
    }
    net_access_end_code(access);
    net_guest_link_wipe(&access->guest_link);
    net_guest_link_wipe(&access->public_link);
    net_signal_stop(&access->signal);
    net_session_destroy(&access->session);
}

// --- a secured connection ---------------------------------------------------

// A peer that is not paired, not joined as a guest, and not on its way out
// (net_access.h, NET_MAX_WAITING_PEERS).
static bool peer_waiting(const NetAccessPeer* peer)
{
    return !peer->closing && (peer->state == NetAccessPeerState::unpaired || peer->state == NetAccessPeerState::requested ||
                              peer->state == NetAccessPeerState::pairing);
}

// A public room is open and this unpaired peer may have come from its list: it
// learns nothing about this device and can't pair (net_access.h, "Public
// rooms"). Asked again at each step: the room may open, or the code end, while
// the peer waits.
static bool peer_stranger(const NetAccess* access, const NetAccessPeer* peer)
{
    return access->public_open && peer->remote && !(access->showing && peer->code_meeting);
}

// Where a peer that was just secured came from.
static void note_origin(NetAccess* access, uint32_t index, NetAddress address)
{
    NetAccessPeer* peer = &access->peers[index];
    bool rtc = net_host_peer_transport(&access->session.host, index) == NetTransport::rtc;
    peer->remote = rtc || !net_host_is_local(&access->session.host, address);
    if (!peer->remote || !access->showing)
    {
        return;
    }
    if (rtc)
    {
        peer->code_meeting = net_signal_host_pairing_peer(&access->signal, access->invite_slot, index);
        return;
    }
    BeaconId meeting;
    net_beacon_pair_id(access->invite_slot, &meeting);
    peer->code_meeting = net_beacon_host_introduced(&access->beacon, &meeting, address, net_seconds());
}

// pairing_needed: who we are, for a device that may pair. A stranger gets the
// public room's name (none until the beacon gave it one) and our kind.
static void send_pairing_needed(NetAccess* access, uint32_t index, bool open)
{
    NetDeviceInfo info;
    if (peer_stranger(access, &access->peers[index]))
    {
        info.kind = access->info.kind;
        net_device_info_set_name(&info, access->signal.listing.name);
    }
    else
    {
        info = access->info;
    }
    net_access_send_control(access, index,
                            net_message_write_pairing_needed(access->out.data(), access->out.size(), open, &info));
}

// The waiting peers, `peer` too. While a public room is open strangers are
// counted apart, so they can't keep the local network's devices from pairing.
static uint32_t waiting_count(const NetAccess* access, const NetAccessPeer* peer)
{
    bool stranger = peer_stranger(access, peer);
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* other = &access->peers[i];
        count += peer_waiting(other) && peer_stranger(access, other) == stranger ? 1u : 0u;
    }
    return count;
}

// Whoever reaches the port can finish a Noise handshake with a fresh key, so
// unpaired devices could fill all 8 places and keep paired devices out (a
// request waits 5 minutes). After a connection was
// secured: if no place is left (the transport's count, secured or not, plus the
// ones we already closed that haven't let go yet) and someone is waiting, the
// oldest waiting peer is closed (it may be the one that just came). A device
// whose key is paired can then always connect while fewer than
// NET_MAX_SESSIONS paired devices and guests are in (and a paired link while
// fewer than NET_MAX_LINKS links): 8 + 16 + 2 waiting leave the transport's 32
// places room for handshakes.
static void enforce_waiting_slot(NetAccess* access)
{
    uint32_t free_places = net_host_free_slots(&access->session.host);
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        free_places += access->peers[i].closing ? 1u : 0u;
    }
    if (free_places > 0)
    {
        return;
    }
    uint32_t oldest = NET_NO_PEER;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (peer_waiting(&access->peers[i]) &&
            (oldest == NET_NO_PEER || access->session.peers[i].connected_at < access->session.peers[oldest].connected_at))
        {
            oldest = i;
        }
    }
    if (oldest == NET_NO_PEER)
    {
        return;
    }
    host_log(LogLevel::info, "Network: no place left: an unpaired device (peer %u) is closed to keep one for paired ones",
             static_cast<unsigned>(oldest));
    access->peers[oldest].closing = true;
    net_session_close(&access->session, oldest);
}

static void on_secured(NetAccess* access, const NetSessionEvent* session_event)
{
    uint32_t index = session_event->peer;
    if (index >= NET_MAX_PEERS)
    {
        return;
    }
    net_access_refresh_trust(access);
    NetAccessPeer* peer = &access->peers[index];
    peer_reset(peer);
    std::memcpy(peer->key, session_event->remote_key, NET_KEY_SIZE);
    std::memcpy(peer->handshake_hash, session_event->handshake_hash, NET_HASH_SIZE);
    peer->since = net_seconds();

    int32_t device = net_trust_find(&access->paired.trust, peer->key);
    if (device >= 0)
    {
        // Welcomed once it says who it is (hello): what it may use depends
        // on what it uses.
        peer->state = NetAccessPeerState::hello_wait;
        peer->device = device;
        return;
    }
    peer->state = NetAccessPeerState::unpaired;
    note_origin(access, index, session_event->address);
    uint32_t waiting = waiting_count(access, peer);
    uint32_t places = net_access_guest_way_open(access) ? NET_MAX_WAITING_GUESTS : NET_MAX_WAITING_PEERS;
    if (waiting > places)
    {
        // One unpaired device too many (or a guest that has not proved itself
        // yet): told pairing is closed (what a pairing client understands),
        // then closed. The ones before it keep their places.
        host_log(LogLevel::info, "Network: %u devices are already waiting: a new unpaired one is refused",
                 static_cast<unsigned>(places));
        peer->closing = true;
        send_pairing_needed(access, index, false);
        net_session_close(&access->session, index);   // sent first: ENet delivers queued messages before disconnecting
        return;
    }
    bool open = access->accept_pairing && waiting <= NET_MAX_WAITING_PEERS && !peer_stranger(access, peer) &&
                !net_access_key_listed(&access->refused_keys, peer->key);
    send_pairing_needed(access, index, open);
    if (!open && net_access_guest_way_open(access))
    {
        // It may be a guest (guest_hello follows at once); a pairing client
        // closes on its own.
        peer->guest_only = true;
    }
    else if (!open)
    {
        // Sent first: ENet delivers queued messages before disconnecting.
        net_session_close(&access->session, index);
    }
}

// --- messages ---------------------------------------------------------------

// on_message for a paired device that is authorized: every path returns.
static bool on_authorized_message(NetAccess* access, uint32_t index, const NetSessionEvent* session_event,
                                  NetAccessEvent* event)
{
    NetAccessPeer* peer = &access->peers[index];
    // Every channel is gated here, by what a client legitimately sends on
    // it: a paired device must not reach, through a channel nobody checked,
    // what its capabilities don't cover.
    //   input:   pad and speed-test packets (types below NET_MESSAGE_FIRST_APP,
    //            told apart from application messages by that first byte),
    //            GAMEPAD. An application message here (share requests ...)
    //            belongs on control: dropped.
    //   stream:  host -> client only; a client never sends on it: dropped.
    //   files:   share chunks only: a SHARE type (net_message_required_cap
    //            says SHARE for it), so only a device with SHARE.
    //   control: below.
    if (session_event->channel == NetChannel::input)
    {
        if ((net_access_effective_caps(access, peer) & NET_CAP_GAMEPAD) == 0 ||
            net_message_type(session_event->data, session_event->size) >= NET_MESSAGE_FIRST_APP)
        {
            access->dropped_by_access++;
            return false;
        }
    }
    else if (session_event->channel == NetChannel::stream || session_event->channel == NetChannel::link)
    {
        // link: netplay rooms are guests' (net_access_guest_set_netplay).
        access->dropped_by_access++;
        return false;
    }
    else if (session_event->channel == NetChannel::files)
    {
        uint8_t type = net_message_type(session_event->data, session_event->size);
        if (type < NET_MESSAGE_FIRST_SHARE || !net_caps_allow(net_access_effective_caps(access, peer), type))
        {
            access->dropped_by_access++;
            return false;
        }
    }
    if (session_event->channel == NetChannel::control)
    {
        uint8_t type = net_message_type(session_event->data, session_event->size);
        if (net_access_on_authorized_control(access, index, session_event, event))
        {
            return true;
        }
        if (type < NET_MESSAGE_FIRST_APP || !net_caps_allow(net_access_effective_caps(access, peer), type) ||
            peer->state != NetAccessPeerState::authorized)
        {
            return false;
        }
    }
    event->type = NetAccessEventType::message;
    event->caps = net_access_effective_caps(access, peer);
    event->peer = index;
    event->device = peer->device;
    std::memcpy(event->key, peer->key, NET_KEY_SIZE);
    event->address = session_event->address;
    event->channel = session_event->channel;
    event->data = session_event->data;
    event->size = session_event->size;
    return true;
}

static bool on_message(NetAccess* access, const NetSessionEvent* session_event, NetAccessEvent* event)
{
    uint32_t index = session_event->peer;
    if (index >= NET_MAX_PEERS)
    {
        return false;
    }
    NetAccessPeer* peer = &access->peers[index];
    if (peer->state == NetAccessPeerState::none)
    {
        // Closed already, and this was on its way (a guest's app, sent right
        // behind the hello we refused): an answer would be a second refusal.
        return false;
    }
    bool filled = false;
    if (peer->state == NetAccessPeerState::authorized)
    {
        return on_authorized_message(access, index, session_event, event);
    }
    if (peer->state == NetAccessPeerState::guest)
    {
        return net_access_on_guest_message(access, index, session_event, event);
    }
    if (peer->state == NetAccessPeerState::link)
    {
        return net_access_on_link_message(access, index, session_event, event);
    }
    if (peer->state == NetAccessPeerState::asking)
    {
        if (net_access_on_asking_message(access, index, session_event))
        {
            return false;
        }
        // Nothing else is due from it before the answer: a protocol error ends the ask.
        host_log(LogLevel::warning, "Network: \"%s\" sent something while it asked: closed", peer->guest_name);
        net_access_ask_end(access, index, NetGuestBye::none, event);
        return true;
    }
    if (session_event->channel != NetChannel::control)
    {
        return false;   // input from someone not authorized: ignored
    }
    uint8_t type = net_message_type(session_event->data, session_event->size);
    if (peer->state == NetAccessPeerState::unpaired && peer->guest_app_wait)
    {
        // A netplay room: only its app may follow its hello.
        net_access_on_guest_app(access, index, session_event->data, session_event->size, event, &filled);
    }
    else if (peer->state == NetAccessPeerState::hello_wait)
    {
        if (type == static_cast<uint8_t>(NetMessage::hello))
        {
            net_access_on_paired_hello(access, index, session_event->data, session_event->size, false, event, &filled);
        }
        else if (type == static_cast<uint8_t>(NetMessage::link_hello))
        {
            net_access_on_paired_hello(access, index, session_event->data, session_event->size, true, event, &filled);
        }
        else
        {
            host_log(LogLevel::warning, "Network: a paired device sent %u before hello: closed", static_cast<unsigned>(type));
            net_access_send_refusal(access, index);   // nothing before hello
        }
    }
    else if (peer->state == NetAccessPeerState::unpaired &&
             net_guest_netplay_kind(session_event->data, session_event->size) == static_cast<uint8_t>(NetGuestNetplay::ask))
    {
        // A LAN ask, instead of a hello (whether pairing is open or not).
        net_access_on_guest_ask(access, index, session_event->data, session_event->size, event, &filled);
    }
    else if (peer->state == NetAccessPeerState::unpaired && type == static_cast<uint8_t>(NetGuestMessage::hello))
    {
        net_access_on_guest_hello(access, index, session_event->data, session_event->size, event, &filled);
    }
    else if (peer->state == NetAccessPeerState::unpaired && type == static_cast<uint8_t>(NetMessage::hello))
    {
        // A device we don't know says who it is: kept for a pair_ask.
        peer->has_info = net_message_read_hello(session_event->data, session_event->size, &peer->info);
        peer->signed_build = peer->has_info &&
                             net_pair_build_signed(access->verify_build, access->verify_user, &peer->info);
        if (!peer->has_info)
        {
            net_access_send_refusal(access, index);
        }
    }
    else if (peer->guest_only)
    {
        // Pairing is closed: only a guest_hello could have come.
        net_session_close(&access->session, index);
        peer->state = NetAccessPeerState::none;
    }
    else if (peer_stranger(access, peer))
    {
        // It came before the public room opened, or for a code that ended
        // since: its pairing goes no further, and no dialog comes up for it.
        net_access_send_refusal(access, index);
    }
    else if ((peer->state == NetAccessPeerState::unpaired || peer->state == NetAccessPeerState::requested ||
              peer->state == NetAccessPeerState::pairing) &&
             net_message_read_pair_ask(session_event->data, session_event->size))
    {
        net_access_on_pair_ask(access, index, event, &filled);
    }
    else if (peer->state == NetAccessPeerState::requested && type == static_cast<uint8_t>(NetMessage::pair_request))
    {
        net_access_on_pair_request(access, index, session_event->data, session_event->size, event, &filled);
    }
    else if (peer->state == NetAccessPeerState::pairing && type == static_cast<uint8_t>(NetMessage::pair_confirm))
    {
        net_access_on_pair_confirm(access, index, session_event->data, session_event->size, event, &filled);
    }
    else
    {
        // Anything else before authorization is a protocol error (its
        // `closed` tells the frontend if it was a request).
        host_log(LogLevel::warning, "Network: message %u out of place (state %d): closed", static_cast<unsigned>(type),
                 static_cast<int>(peer->state));
        net_access_send_refusal(access, index);
    }
    if (filled)
    {
        event->peer = index;
        event->address = session_event->address;
    }
    return filled;
}

// --- timers and poll --------------------------------------------------------

// Peers stuck in a step, and the shown code's time.
static bool check_timers(NetAccess* access, NetAccessEvent* event)
{
    double now = net_seconds();
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        bool waiting = peer->state == NetAccessPeerState::unpaired || peer->state == NetAccessPeerState::pairing ||
                       peer->state == NetAccessPeerState::hello_wait;
        bool requested = peer->state == NetAccessPeerState::requested;
        bool hello = peer->state == NetAccessPeerState::unpaired && peer->guest_only;
        if (peer->state == NetAccessPeerState::unpaired && peer->guest_app_wait &&
            now - peer->since > NET_ACCESS_GUEST_HELLO_SECONDS)
        {
            // A netplay room, and its app never said what it is (an older
            // piccoletto, say): not piccolo.
            net_access_netplay_refuse_app(access, i, event);
            event->peer = i;
            return true;
        }
        if (peer->state == NetAccessPeerState::asking && now - peer->since > NET_ACCESS_ASK_SECONDS)
        {
            // An ask nobody answered (the bar on the host's card ran out): refused.
            host_log(LogLevel::info, "Network: \"%s\"'s ask waited too long: refused", peer->guest_name);
            net_access_ask_end(access, i, NetGuestBye::ask_refused, event);
            return true;
        }
        bool expired = requested && now - peer->since > NET_ACCESS_REQUEST_SECONDS;
        if ((waiting && now - peer->since > NET_ACCESS_PAIRING_STEP_SECONDS) || expired ||
            (hello && now - peer->since > NET_ACCESS_GUEST_HELLO_SECONDS))
        {
            net_session_close(&access->session, i);
            peer->since = now;   // closing takes a moment; don't repeat every frame
            if (expired && !peer->shown_code)
            {
                // A request the frontend shows (one that took the shown code
                // has none): it learns why it goes, not only that it went.
                // One event per poll; other stuck peers wait for the next.
                event->type = NetAccessEventType::request_expired;
                event->peer = i;
                return true;
            }
        }
    }
    if (access->showing && access->shown_attempts >= NET_PAIR_SHOWN_CODE_MAX_FAILURES)
    {
        // Every guess is used. The code ends once none is still waiting for
        // its answer (the last may be the right one: its pairing completes).
        bool pending = false;
        for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
        {
            pending = pending || (access->peers[i].shown_code && access->peers[i].state == NetAccessPeerState::pairing);
        }
        if (!pending)
        {
            net_access_end_exhausted_code(access, event);
            return true;
        }
    }
    if (access->showing && now - access->shown_since > NET_ACCESS_REQUEST_SECONDS)
    {
        net_access_end_code(access);
        event->type = NetAccessEventType::code_expired;
        return true;
    }
    return false;
}

bool net_access_poll(NetAccess* access, NetAccessEvent* event)
{
    *event = {};
    net_access_public_refresh(access);   // before the signaling, which publishes it
    net_beacon_host_update(&access->beacon, &access->session.host, net_seconds());
    net_signal_update(&access->signal, &access->session, net_seconds());
    net_access_refresh_trust(access);
    net_access_lan_refresh(access);   // the seats a ROOMS answer says (this poll answers them)
    // Here and not where a seat is freed: a guest goes in many ways (kick, a
    // refused core, a bad message, silence), and the host's name changes too.
    net_access_players_refresh(access, false);
    if (check_timers(access, event) || net_access_take_answers(access, event))
    {
        return true;
    }
    NetSessionEvent session_event;
    while (net_session_poll(&access->session, &session_event))
    {
        bool filled = false;
        switch (session_event.type)
        {
        case NetSessionEventType::none:
        case NetSessionEventType::discovered:
            break;
        case NetSessionEventType::signal:   // WebRTC: our blob, to the device through the beacon
            net_signal_outgoing(&access->signal, session_event.peer, session_event.data, session_event.size);
            break;
        case NetSessionEventType::beacon:
            net_beacon_host_receive(&access->beacon, &access->session.host, &session_event.beacon,
                                    session_event.address, net_seconds());
            break;
        case NetSessionEventType::secured:
            on_secured(access, &session_event);
            enforce_waiting_slot(access);
            break;
        case NetSessionEventType::message:
            filled = on_message(access, &session_event, event);
            break;
        case NetSessionEventType::closed:
        {
            if (session_event.peer >= NET_MAX_PEERS)
            {
                break;
            }
            net_signal_peer_gone(&access->signal, session_event.peer);
            if (!session_event.was_secured && net_access_guest_way_open(access))
            {
                // A connection that never got through while a link was open:
                // most likely a guest whose network and ours can't reach each
                // other directly (no relay: the guest is told so).
                access->guest_failures++;
            }
            NetAccessPeer* peer = &access->peers[session_event.peer];
            NetAccessPeerState state = peer->state;
            int32_t device = peer->device;
            uint8_t closed_key[NET_KEY_SIZE];
            std::memcpy(closed_key, peer->key, NET_KEY_SIZE);   // peer_reset wipes it
            bool forgotten = peer->forgotten;
            bool shown = peer->shown_code;
            bool link = peer->link;
            bool guest_public = peer->guest_public;
            uint8_t netplay_seat = peer->netplay_seat;
            char asker[NET_GUEST_MAX_NAME + 1] = {};
            std::memcpy(asker, peer->guest_name, sizeof(asker));
            peer_reset(peer);
            if (link)
            {
                // A paired link went: nothing to the frontend (it never saw
                // it), and nothing changes for the device's real sessions
                // (they hold through a silence on their own timers,
                // NET_SESSION_*; Andrés, 2026-12-17).
                break;
            }
            if ((state == NetAccessPeerState::requested && !shown) || state == NetAccessPeerState::pairing)
            {
                // A request went (cancelled on the other side, or closed): the
                // frontend closes its dialog.
                event->type = NetAccessEventType::closed;
                event->peer = session_event.peer;
                event->device = -1;
                event->address = session_event.address;
                filled = true;
            }
            else if (state == NetAccessPeerState::asking)
            {
                // It left before the answer: its row and card go.
                event->type = NetAccessEventType::guest_ask_ended;
                event->peer = session_event.peer;
                event->guest = true;
                event->guest_public = guest_public;
                net_device_info_set_name(&event->info, asker);
                filled = true;
            }
            else if (state == NetAccessPeerState::guest)
            {
                event->type = NetAccessEventType::closed;
                event->peer = session_event.peer;
                event->device = -1;
                event->guest = true;
                event->guest_public = guest_public;
                event->netplay_seat = netplay_seat;   // the seat it held (it may be someone else's already)
                event->address = session_event.address;
                filled = true;
            }
            else if (state == NetAccessPeerState::authorized || forgotten)
            {
                event->type = NetAccessEventType::closed;
                event->peer = session_event.peer;
                event->device = device;
                std::memcpy(event->key, closed_key, NET_KEY_SIZE);
                event->address = session_event.address;
                filled = true;
            }
            break;
        }
        }
        if (filled)
        {
            return true;
        }
    }
    return false;
}

// --- sending and peers ------------------------------------------------------

bool net_access_send(NetAccess* access, uint32_t peer, NetChannel channel, const uint8_t* data, size_t size)
{
    if (peer >= NET_MAX_PEERS)
    {
        return false;
    }
    if (access->peers[peer].state == NetAccessPeerState::guest)
    {
        // A guest only hears what runs (game_state, type 16) and the stream
        // (64..127, and the stream channel); never the devices, settings or
        // files of this machine.
        // In a netplay room, link frames too, once its check passed, and the
        // unreliable ones on input (NET_GUEST_NETPLAY_FAST_TYPE; the host
        // sends no pads there).
        uint8_t type = net_message_type(data, size);
        bool allowed = channel == NetChannel::stream ||
                       (channel == NetChannel::control &&
                        (type == NET_MESSAGE_FIRST_APP ||
                         (type >= NET_MESSAGE_FIRST_STREAM && type < NET_MESSAGE_FIRST_SETTINGS))) ||
                       (((channel == NetChannel::link && size >= NET_GUEST_NETPLAY_FRAME_HEADER) ||
                         (channel == NetChannel::input && type == NET_GUEST_NETPLAY_FAST_TYPE &&
                          size >= NET_GUEST_NETPLAY_FAST_HEADER)) &&
                        net_access_guest_netplay_ready(access, peer));
        return allowed && net_session_send(&access->session, peer, channel, data, size);
    }
    if (access->peers[peer].state != NetAccessPeerState::authorized || channel == NetChannel::link)
    {
        return false;
    }
    if (channel == NetChannel::control && net_message_type(data, size) < NET_MESSAGE_FIRST_APP)
    {
        return false;
    }
    return net_session_send(&access->session, peer, channel, data, size);
}

void net_access_close(NetAccess* access, uint32_t peer)
{
    net_session_close(&access->session, peer);
}

// --- counts, and what paired links say --------------------------------------

uint32_t net_access_session_count(const NetAccess* access)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        const NetAccessPeer* peer = &access->peers[i];
        if (peer->state == NetAccessPeerState::authorized ||
            (peer->state == NetAccessPeerState::guest && !peer->guest_leaving))
        {
            count++;
        }
    }
    return count;
}

uint32_t net_access_link_count(const NetAccess* access)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        count += access->peers[i].state == NetAccessPeerState::link ? 1u : 0u;
    }
    return count;
}

bool net_access_device_linked(const NetAccess* access, const uint8_t* key)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        if (access->peers[i].state == NetAccessPeerState::link &&
            std::memcmp(access->peers[i].key, key, NET_KEY_SIZE) == 0)
        {
            return true;
        }
    }
    return false;
}

// A real session (a paired device's or a guest's) holds through a silence
// (net_timing.h): pinged every NET_SESSION_PING_MS, let go only after
// NET_SESSION_HOLD_MS without a word. Over WebRTC, NetHost's own pings at
// that pace.
void net_access_session_timers(NetAccess* access, uint32_t peer)
{
    net_session_set_timeout(&access->session, peer, NET_SESSION_PING_MS, NET_SESSION_HOLD_MS);
}

static bool peer_in(const NetAccess* access, uint32_t peer)
{
    return peer < NET_MAX_PEERS && (access->peers[peer].state == NetAccessPeerState::authorized ||
                                    access->peers[peer].state == NetAccessPeerState::guest);
}

bool net_access_peer_stats(const NetAccess* access, uint32_t peer, NetLinkStats* stats)
{
    if (!peer_in(access, peer))
    {
        return false;
    }
    return net_host_peer_stats(&access->session.host, peer, stats);
}

uint32_t net_access_peer_silent_ms(const NetAccess* access, uint32_t peer)
{
    if (!peer_in(access, peer))
    {
        return 0;
    }
    return net_host_peer_silent_ms(&access->session.host, peer);
}

bool net_access_peer_address(const NetAccess* access, uint32_t peer, NetAddress* address)
{
    if (!peer_in(access, peer))
    {
        return false;
    }
    return net_host_peer_address(&access->session.host, peer, address);
}

size_t net_access_peer_pending(const NetAccess* access, uint32_t peer)
{
    return net_host_peer_pending(&access->session.host, peer);
}
