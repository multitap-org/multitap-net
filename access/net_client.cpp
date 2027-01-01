// NetClient, the client side: our copy of the paired devices, its life, a direct
// connection, pairing by code, the host's record, the host's control messages,
// polling and the connection. Meeting a host through the beacon is in
// net_client_meeting.cpp; joining as a guest in net_client_guest.cpp.

#include "net_client.h"

#include <cstring>

#include "host_log.h"
#include "monocypher.h"
#include "net_client_internal.h"

// --- the paired devices: our copy, and changes under the file lock ----------

// The device we're connected to keeps its place in our list after a reload.
static void remap_device(NetClient* client)
{
    if (client->device < 0)
    {
        return;
    }
    client->device = net_trust_find(&client->paired.trust, client->host_key);
}

void net_client_refresh_trust(NetClient* client)
{
    if (net_trust_copy_refresh(&client->paired))
    {
        client->lists_revision++;
        remap_device(client);
    }
}

// A change: lock, a fresh copy, then edit_end saves it and unlocks.
static void edit_begin(NetClient* client)
{
    net_trust_copy_edit_begin(&client->paired);
    client->lists_revision++;
    remap_device(client);
}

static void edit_end(NetClient* client)
{
    net_trust_copy_edit_end(&client->paired);
    client->lists_revision++;
}

// --- life -------------------------------------------------------------------

bool net_client_create(NetClient* client, const NetKeypair* identity, const NetDeviceInfo* info,
                       const char* trust_path)
{
    client->info = *info;
    // Kept as the messages will carry it (cut), so CPace's ADa matches the host's view.
    net_device_info_set_name(&client->info, info->name);
    client->name = client->info.name;
    std::memcpy(client->our_key, identity->public_key, NET_KEY_SIZE);
    client->out.resize(NET_PAIR_MAX_MESSAGE);
    net_trust_copy_open(&client->paired, trust_path);
    client->lists_revision++;
    return net_session_create_client(&client->session, identity);
}

void net_client_set_verify_build(NetClient* client, NetVerifyBuildFn verify, void* user)
{
    client->verify_build = verify;
    client->verify_user = user;
}

// A name set while connected (net_client_set_name) is taken before the next
// connection: the hello already carried the old one, and CPace's associated
// data must stay the name the host saw.
static void take_next_name(NetClient* client)
{
    if (!client->has_next_name || client->state != NetClientState::idle)
    {
        return;
    }
    std::memcpy(client->info.name, client->next_name.name, sizeof(client->info.name));
    client->name = client->info.name;
    client->has_next_name = false;
}

void net_client_set_name(NetClient* client, const char* name)
{
    net_device_info_set_name(&client->next_name, name);
    client->has_next_name = true;
    take_next_name(client);
}

void net_client_forget_secrets(NetClient* client)
{
    take_next_name(client);   // (called as each connection starts)
    crypto_wipe(client->isk, sizeof(client->isk));
    crypto_wipe(client->code, sizeof(client->code));
    net_cpace_wipe(&client->cpace);
    client->has_code = false;
    client->failures = 0;
    client->welcome_pending = false;
}

void net_client_destroy(NetClient* client)
{
    net_beacon_lookup_abandon(&client->lookup);
    net_beacon_lookup_abandon(&client->presence_lookup);
    client->named_wanted = false;
    crypto_wipe(client->named_code, sizeof(client->named_code));
    net_guest_link_wipe(&client->named_guest);
    net_client_guest_done(client);
    // (guest_identity stays: it's one per run, so the next join has it, and a
    // host that banned us knows us.)
    net_client_forget_secrets(client);
    net_signal_stop(&client->signal);
    net_beacon_client_stop(&client->beacon);
    net_session_destroy(&client->session);
    // Back at the start: a client stopped halfway (a guest that left while it
    // met or waited, never refused) can join again after net_client_create.
    client->peer = NET_NO_PEER;
    client->via_beacon = false;
    client->via_signal = false;
    client->state = NetClientState::idle;
    // (A FORGET that was telling its host: the next connection isn't its.)
    client->unpair_phase = NetClientUnpair::none;
    crypto_wipe(client->unpair_key, sizeof(client->unpair_key));
}

// --- refusals ---------------------------------------------------------------

// `we_close`: true when the refusal is our own decision. When the host
// refused, it closes the connection itself: both sides disconnecting at once
// leaves ENet peers stuck until they time out.
void net_client_refuse(NetClient* client, NetClientRefusal refusal, bool we_close, NetClientEvent* event)
{
    if (we_close && client->peer != NET_NO_PEER)
    {
        net_session_close(&client->session, client->peer);
    }
    net_client_forget_secrets(client);
    net_beacon_client_stop(&client->beacon);
    net_signal_stop(&client->signal);
    client->via_beacon = false;
    client->via_signal = false;
    client->state = NetClientState::idle;
    event->guest = client->guest;
    net_client_guest_done(client);
    event->type = NetClientEventType::refused;
    event->refusal = refusal;
}

const char* net_client_refusal_key(NetClientRefusal refusal)
{
    // No default: a new refusal must get its key here (the compiler says so).
    switch (refusal)
    {
    case NetClientRefusal::none:
        return "";
    case NetClientRefusal::not_paired:
        return "net_refused_not_paired";
    case NetClientRefusal::pairing_closed:
        return "net_refused_pairing_closed";
    case NetClientRefusal::wrong_code:
        return "net_refused_wrong_code";
    case NetClientRefusal::refused:
        return "net_refused_refused";
    case NetClientRefusal::unknown_host:
        return "net_refused_unknown_host";
    case NetClientRefusal::connection:
        return "net_refused_connection";
    case NetClientRefusal::beacon_unreachable:
        return "net_refused_beacon_unreachable";
    case NetClientRefusal::host_offline:
        return "net_refused_host_offline";
    case NetClientRefusal::no_route:
        return "net_refused_no_route";
    case NetClientRefusal::guest_full:
        return "net_refused_guest_full";
    case NetClientRefusal::guest_link:
        return "net_refused_guest_link";
    case NetClientRefusal::guest_kicked:
        return "net_refused_guest_kicked";
    case NetClientRefusal::guest_netplay_app:
        return "net_refused_guest_netplay_app";
    case NetClientRefusal::guest_netplay_core:
        return "net_refused_guest_netplay_core";
    case NetClientRefusal::guest_netplay_build:
        return "net_refused_guest_netplay_build";
    case NetClientRefusal::guest_refused:
        return "net_refused_guest_refused";
    case NetClientRefusal::guest_other_host:
        return "net_refused_guest_other_host";
    }
    return "net_refused_connection";
}

const char* net_client_refusal_english(NetClientRefusal refusal)
{
    // Andrés's words where he gave them (not_paired, wrong_code),
    // piccolo's for the rest (strings.txt share_refused_*), piccoletto's for
    // the guest links (only it has them).
    switch (refusal)
    {
    case NetClientRefusal::none:
        return "";
    case NetClientRefusal::not_paired:
        return "DEVICE UNPAIRED, PAIR AGAIN";
    case NetClientRefusal::pairing_closed:
        return "IT ISN'T PAIRING NOW: OPEN PAIRING ON IT FIRST.";
    case NetClientRefusal::wrong_code:
        return "TOO MANY WRONG PAIRING ATTEMPTS";
    case NetClientRefusal::refused:
        return "COULDN'T CONNECT.";
    case NetClientRefusal::unknown_host:
        return "IT ISN'T THE PICCOLO WE PAIRED WITH.";
    case NetClientRefusal::connection:
        return "COULDN'T CONNECT.";
    case NetClientRefusal::beacon_unreachable:
        return "NO ANSWER FROM THE BEACON SERVER.";
    case NetClientRefusal::host_offline:
        return "IT ISN'T ONLINE (INTERNET ON THERE?).";
    case NetClientRefusal::no_route:
        return "THE NETWORKS DIDN'T LET US THROUGH.";
    case NetClientRefusal::guest_full:
        return "SESSION FULL: ALL SEATS ARE TAKEN";
    case NetClientRefusal::guest_link:
        return "THIS SESSION ENDED, OR THE HOST MADE A NEW LINK";
    case NetClientRefusal::guest_kicked:
        return "THE HOST REMOVED YOU FROM THIS SESSION";
    case NetClientRefusal::guest_netplay_app:
        return "THIS NETPLAY ROOM IS FOR PICCOLO ONLY.";
    case NetClientRefusal::guest_netplay_core:
        return "THE HOST PLAYS WITH ANOTHER CORE OR VERSION.";
    case NetClientRefusal::guest_netplay_build:
        return "THE HOST PLAYS WITH ANOTHER BUILD OF THIS CORE.";
    case NetClientRefusal::guest_refused:
        return "THE HOST DIDN'T LET THIS DEVICE IN.";
    case NetClientRefusal::guest_other_host:
        return "ANOTHER DEVICE ANSWERED INSTEAD OF THE HOST.";
    }
    return "COULDN'T CONNECT.";
}

// --- a direct connection ----------------------------------------------------

bool net_client_connect(NetClient* client, NetAddress address, bool pair)
{
    if (client->state != NetClientState::idle)
    {
        return false;
    }
    net_client_forget_secrets(client);
    client->pair = pair;
    if (!net_session_connect(&client->session, address, &client->peer))
    {
        return false;
    }
    if (client->timeout_ms != 0 || client->timeout_ping_ms != 0)
    {
        net_session_set_timeout(&client->session, client->peer, client->timeout_ping_ms, client->timeout_ms);
    }
    client->closing = false;
    client->direct_address = address;   // kept in the host's record once it's ready
    client->reach_beacon.clear();
    client->state = NetClientState::connecting;
    client->via_beacon = false;
    client->expect_key = false;
    return true;
}

void net_client_set_timeout(NetClient* client, uint32_t ping_ms, uint32_t timeout_ms)
{
    client->timeout_ping_ms = ping_ms;
    client->timeout_ms = timeout_ms;
}

uint32_t net_client_silent_ms(const NetClient* client)
{
    if (client->state != NetClientState::ready || client->peer == NET_NO_PEER)
    {
        return 0;
    }
    return net_host_peer_silent_ms(&client->session.host, client->peer);
}

void net_client_set_link(NetClient* client, bool link)
{
    client->link = link;
}

// --- pairing by code --------------------------------------------------------

static void send_control(NetClient* client, size_t size)
{
    if (size > 0)
    {
        net_session_send(&client->session, client->peer, NetChannel::control, client->out.data(), size);
    }
}

// Asks the host for a code (it shows one); our user types it.
static void ask_code(NetClient* client)
{
    send_control(client, net_message_write_pair_ask(client->out.data(), client->out.size()));
    client->state = NetClientState::code_wait;
}

static void start_pairing(NetClient* client)
{
    uint8_t ci[NET_PAIR_CI_SIZE];
    net_pair_ci(client->our_key, client->host_key, ci);
    uint8_t prs[NET_PAIR_CODE_DIGITS];
    net_pair_code_bytes(client->code, prs);
    // CPace finishes when the response arrives (client->cpace keeps the scalar).
    bool started = net_cpace_start(&client->cpace, prs, sizeof(prs), ci, sizeof(ci), client->handshake_hash,
                                   NET_PAIR_SID_SIZE);
    crypto_wipe(prs, sizeof(prs));
    if (!started)
    {
        return;
    }
    send_control(client, net_message_write_pair_request(client->out.data(), client->out.size(), client->cpace.share));
    client->state = NetClientState::pairing;
}

bool net_client_enter_code(NetClient* client, const char* code)
{
    if (client->state != NetClientState::code_wait || !net_pair_code_valid(code))
    {
        return false;
    }
    std::memcpy(client->code, code, NET_PAIR_CODE_DIGITS + 1);
    client->has_code = true;
    start_pairing(client);
    return true;
}

static void on_pair_response(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event)
{
    uint8_t their_share[NET_CPACE_SHARE_SIZE];
    uint8_t their_confirm[NET_PAIR_CONFIRM_SIZE];
    if (!net_message_read_pair_response(data, size, their_share, their_confirm))
    {
        net_client_refuse(client, NetClientRefusal::wrong_code, true, event);
        return;
    }
    uint8_t ad_a[NET_DEVICE_NAME_MAX];
    uint8_t ad_b[NET_DEVICE_NAME_MAX];
    size_t ad_a_size = net_pair_name_bytes(client->info.name, ad_a);
    size_t ad_b_size = net_pair_name_bytes(client->host.name, ad_b);
    bool finished = net_cpace_finish(&client->cpace, true, their_share, ad_a, ad_a_size, ad_b, ad_b_size,
                                     client->handshake_hash, NET_PAIR_SID_SIZE, client->isk);
    net_cpace_wipe(&client->cpace);
    crypto_wipe(client->code, sizeof(client->code));
    client->has_code = false;
    uint8_t expected[NET_PAIR_CONFIRM_SIZE];
    if (finished)
    {
        net_pair_confirm(client->isk, true, expected);
    }
    if (!finished || crypto_verify32(their_confirm, expected) != 0)
    {
        // The host's key doesn't match ours: our user typed the code wrong (or
        // someone sits in the middle). We ask again (the host makes a new code
        // unless it shows one) and our user types again.
        crypto_wipe(client->isk, sizeof(client->isk));
        client->failures++;
        if (client->failures >= NET_PAIRING_MAX_FAILURES)
        {
            net_client_refuse(client, NetClientRefusal::wrong_code, true, event);
            return;
        }
        ask_code(client);
        event->type = NetClientEventType::code_needed;
        event->retry = true;
        event->host = client->host;
        event->host_signed = client->host_signed;
        return;
    }
    uint8_t confirm[NET_PAIR_CONFIRM_SIZE];
    net_pair_confirm(client->isk, false, confirm);
    crypto_wipe(client->isk, sizeof(client->isk));
    send_control(client, net_message_write_pair_confirm(client->out.data(), client->out.size(), confirm));
    client->state = NetClientState::confirming;
}

// --- the host's record ------------------------------------------------------

// What the host said about itself, and what it lets us use, kept in its record.
static void store_host(NetClient* client)
{
    if (client->device < 0)
    {
        return;
    }
    // How we reached it this time: directly, its address; through a beacon by
    // name, that beacon. The other one is kept as it was.
    bool direct = !client->via_beacon && client->direct_address.port != 0;
    bool named = client->via_beacon && !client->reach_beacon.empty();
    const NetTrustedDevice* known = &client->paired.trust.devices[static_cast<size_t>(client->device)];
    if (known->name == client->host.name && known->kind == client->host.kind &&
        known->signed_build == client->host_signed && known->granted == client->caps &&
        (!direct || net_address_equal(known->address, client->direct_address)) &&
        (!named || known->beacon == client->reach_beacon))
    {
        return;
    }
    edit_begin(client);
    if (client->device >= 0)
    {
        NetTrustedDevice* record = &client->paired.trust.devices[static_cast<size_t>(client->device)];
        net_trust_rename(&client->paired.trust, static_cast<uint32_t>(client->device), client->host.name);
        record->kind = client->host.kind;
        record->signed_build = client->host_signed;
        record->granted = client->caps;
        if (direct)
        {
            record->address = client->direct_address;
        }
        if (named)
        {
            record->beacon = client->reach_beacon;
        }
    }
    edit_end(client);
}

// What the host may use here, as our list says.
static void send_grant(NetClient* client)
{
    if (client->device < 0)
    {
        return;   // (a paired link says it too: the host's record stays fresh between modes)
    }
    NetCaps grants = client->paired.trust.devices[static_cast<size_t>(client->device)].grants;
    send_control(client, net_message_write_grant(client->out.data(), client->out.size(), grants));
}

void net_client_set_grants(NetClient* client, uint32_t device, NetCaps grants)
{
    if (device >= client->paired.trust.devices.size())
    {
        return;
    }
    uint8_t key[NET_KEY_SIZE];
    std::memcpy(key, client->paired.trust.devices[device].key, NET_KEY_SIZE);
    edit_begin(client);
    int32_t found = net_trust_find(&client->paired.trust, key);
    if (found >= 0)
    {
        client->paired.trust.devices[static_cast<size_t>(found)].grants = grants & NET_CAPS_ALL;
    }
    edit_end(client);
    if (found >= 0 && client->state == NetClientState::ready && client->device == found)
    {
        send_grant(client);
    }
}

// --- the host's control messages --------------------------------------------

// on_control in `ready`: unpair, a new welcome, or an application message.
static void on_control_ready(NetClient* client, const uint8_t* data, size_t size, uint8_t type, NetClientEvent* event)
{
    NetDeviceInfo host;
    NetCaps caps = 0;
    if (net_message_read_unpair(data, size))
    {
        // The host forgot us: forget it. It closes the connection.
        edit_begin(client);
        if (client->device >= 0)
        {
            net_trust_remove(&client->paired.trust, static_cast<uint32_t>(client->device));
        }
        edit_end(client);
        client->device = -1;
        event->type = NetClientEventType::unpaired;
        return;
    }
    if (net_message_read_welcome(data, size, &caps, &host))
    {
        // Sent again when the host changes what we may use.
        client->caps = caps;
        store_host(client);
        event->type = NetClientEventType::caps;
        event->caps = caps;
        return;
    }
    if (type >= NET_MESSAGE_FIRST_APP)
    {
        event->type = NetClientEventType::message;
        event->channel = NetChannel::control;
        event->data = data;
        event->size = size;
    }
}

// on_control in `waiting`: the host's welcome or pairing_needed. False for
// anything else (on_control then closes: out of place).
static bool on_control_waiting(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event)
{
    bool open = false;
    NetCaps caps = 0;
    if (net_message_read_welcome(data, size, &caps, &client->host))
    {
        client->host_signed = net_pair_build_signed(client->verify_build, client->verify_user, &client->host);
        net_client_refresh_trust(client);
        int32_t device = net_trust_find(&client->paired.trust, client->host_key);
        if (device < 0)
        {
            net_client_refuse(client, NetClientRefusal::unknown_host, true, event);
            return true;
        }
        net_client_forget_secrets(client);
        client->device = device;
        client->caps = caps;
        client->state = NetClientState::ready;
        store_host(client);
        send_grant(client);
        event->type = NetClientEventType::ready;
        event->device = client->device;
        event->caps = caps;
        event->host = client->host;
        event->host_signed = client->host_signed;
        return true;
    }
    if (net_message_read_pairing_needed(data, size, &open, &client->host))
    {
        client->host_signed = net_pair_build_signed(client->verify_build, client->verify_user, &client->host);
        if (!open)
        {
            // The host closes the connection itself after this message.
            net_client_refuse(client, client->pair ? NetClientRefusal::pairing_closed : NetClientRefusal::not_paired,
                              false, event);
        }
        else if (!client->pair)
        {
            net_client_refuse(client, NetClientRefusal::not_paired, true, event);
        }
        else if (client->has_code)
        {
            // Typed before we met (GENERATE PAIRING CODE there): ask and
            // answer at once.
            ask_code(client);
            start_pairing(client);
        }
        else
        {
            ask_code(client);
            event->type = NetClientEventType::code_needed;
            event->host = client->host;
            event->host_signed = client->host_signed;
        }
        return true;
    }
    return false;
}

// on_control in code_wait, pairing and confirming. False in any other state
// (on_control then closes: out of place).
static bool on_control_pairing(NetClient* client, const uint8_t* data, size_t size, uint8_t type, NetClientEvent* event)
{
    if (client->state == NetClientState::code_wait)
    {
        // Waiting for our user's code: only a refusal can come (the host's
        // user said no); the host closes after it.
        bool ok = true;
        if (net_message_read_pair_result(data, size, &ok) && !ok)
        {
            net_client_refuse(client, NetClientRefusal::refused, false, event);
        }
        return true;
    }
    else if (client->state == NetClientState::pairing && type == static_cast<uint8_t>(NetMessage::pair_response))
    {
        on_pair_response(client, data, size, event);
        return true;
    }
    else if (client->state == NetClientState::pairing || client->state == NetClientState::confirming)
    {
        // Paired: the host's welcome right after its result says what its
        // user lets us use.
        NetCaps caps = 0;
        NetDeviceInfo host;
        if (client->welcome_pending && net_message_read_welcome(data, size, &caps, &host))
        {
            client->welcome_pending = false;
            client->caps = caps;
            client->state = NetClientState::ready;
            store_host(client);
            event->type = NetClientEventType::ready;
            event->newly_paired = true;
            event->caps = caps;
            event->device = client->device;
            event->host = client->host;
            event->host_signed = client->host_signed;
            return true;
        }
        bool ok = false;
        if (net_message_read_pair_result(data, size, &ok) && ok && client->state == NetClientState::confirming)
        {
            edit_begin(client);
            uint32_t device = net_trust_add(&client->paired.trust, client->host_key, client->host.name);
            NetTrustedDevice* record = &client->paired.trust.devices[device];
            record->kind = client->host.kind;
            record->signed_build = client->host_signed;
            record->grants = 0;   // our user ticks them on the last screen (net_client_set_grants)
            client->device = static_cast<int32_t>(device);
            edit_end(client);
            net_client_forget_secrets(client);
            client->welcome_pending = true;   // `ready` once the welcome says what we may use (just after)
            return true;
        }
        net_client_refuse(client, NetClientRefusal::refused, false, event);   // the host closes after a refused result
        return true;
    }
    return false;
}

static void on_control(NetClient* client, const uint8_t* data, size_t size, NetClientEvent* event)
{
    if (client->guest)
    {
        net_client_on_guest_control(client, data, size, event);
        return;
    }
    uint8_t type = net_message_type(data, size);
    if (client->state == NetClientState::ready)
    {
        on_control_ready(client, data, size, type, event);
        return;
    }
    if (net_message_read_full(data, size))
    {
        // No place there now: the guests' SESSION FULL. The host closes.
        net_client_refuse(client, NetClientRefusal::guest_full, false, event);
        return;
    }
    if (client->state == NetClientState::waiting)
    {
        if (on_control_waiting(client, data, size, event))
        {
            return;
        }
    }
    else if (on_control_pairing(client, data, size, type, event))
    {
        return;
    }
    host_log(LogLevel::warning, "Network: message %u out of place (state %d): closed", static_cast<unsigned>(type),
             static_cast<int>(client->state));
    net_client_refuse(client, NetClientRefusal::connection, true, event);   // a message out of place
}

// --- poll -------------------------------------------------------------------

// The connection closed: WebRTC through the signaling if UDP never came up
// through the beacon, else back to idle and what to tell the frontend.
static void on_closed(NetClient* client, bool timed_out, NetClientEvent* event)
{
    NetClientState state = client->state;
    bool via_beacon = client->via_beacon;
    // UDP punched but ENet never connected: WebRTC through the
    // signaling before giving up (the same flow, another transport).
    if (via_beacon && !client->via_signal && state == NetClientState::connecting && !client->closing)
    {
        net_beacon_client_stop(&client->beacon);
        if (net_client_start_signal(client))
        {
            return;
        }
    }
    net_client_forget_secrets(client);
    net_beacon_client_stop(&client->beacon);
    net_signal_stop(&client->signal);
    client->via_beacon = false;
    client->via_signal = false;
    client->state = NetClientState::idle;
    event->timed_out = timed_out;
    bool guest = client->guest;
    bool asking = client->guest_asking;
    event->guest = guest;
    event->guest_bye = client->guest_bye;
    net_client_guest_done(client);
    if (state == NetClientState::ready)
    {
        event->type = NetClientEventType::closed;
    }
    else if (state != NetClientState::idle)
    {
        event->type = NetClientEventType::refused;
        // Through the beacon, a connection that never came up means
        // the NATs didn't let it through.
        event->refusal = via_beacon && state == NetClientState::connecting ? NetClientRefusal::no_route
                                                                            : NetClientRefusal::connection;
        if (guest && state == NetClientState::waiting && !asking)
        {
            // The host got through to us and closed without a word:
            // the token isn't this session's (ended, or a new link).
            event->refusal = NetClientRefusal::guest_link;
        }
    }
}

// One event of the connection (net_client_poll filters FORGET's own).
static bool poll_event(NetClient* client, NetClientEvent* event)
{
    *event = {};
    net_client_refresh_trust(client);
    if (net_client_lookup_step(client, event))
    {
        return true;
    }
    if (net_client_beacon_step(client, event) || net_client_signal_step(client, event))
    {
        return true;
    }
    NetSessionEvent session_event;
    while (net_session_poll(&client->session, &session_event))
    {
        if (session_event.type == NetSessionEventType::signal)
        {
            // Our WebRTC blob (offer, candidates): to the host through the beacon.
            net_signal_outgoing(&client->signal, session_event.peer, session_event.data, session_event.size);
            continue;
        }
        if (session_event.type == NetSessionEventType::beacon &&
            session_event.beacon.type == BeaconType::PRESENT)
        {
            net_client_on_presence(client, &session_event);
            continue;
        }
        if (session_event.type == NetSessionEventType::beacon)
        {
            if (client->via_beacon)
            {
                net_beacon_client_receive(&client->beacon, &session_event.beacon, session_event.address, net_seconds());
                if (net_client_beacon_step(client, event))
                {
                    return true;
                }
            }
            continue;
        }
        if (session_event.peer != client->peer && session_event.type != NetSessionEventType::discovered)
        {
            continue;
        }
        switch (session_event.type)
        {
        case NetSessionEventType::none:
        case NetSessionEventType::discovered:
        case NetSessionEventType::beacon:
        case NetSessionEventType::signal:
            break;
        case NetSessionEventType::secured:
            if (crypto_verify32(session_event.remote_key, client->session.identity.public_key) == 0)
            {
                // This device's own host (a beacon that introduced us to our
                // own registration, an address of ours): never a connection.
                host_log(LogLevel::warning, "Network: that host is this device itself: not connecting");
                net_client_refuse(client,
                                  client->via_beacon ? NetClientRefusal::no_route : NetClientRefusal::connection,
                                  true, event);
                return true;
            }
            if (client->guest_asking &&
                std::memcmp(session_event.remote_key, client->ask_key_id, NET_DISCOVERY_KEY_ID_SIZE) != 0)
            {
                // Not the host whose room answered (another device got its address).
                net_client_refuse(client, NetClientRefusal::unknown_host, true, event);
                return true;
            }
            if (client->expect_key && crypto_verify32(session_event.remote_key, client->meet_key) != 0)
            {
                // Not the device we met through the beacon (someone else in
                // the host's pairing room, or on its id).
                net_client_refuse(client, NetClientRefusal::unknown_host, true, event);
                return true;
            }
            if (net_client_other_public_host(client, session_event.remote_key))
            {
                if (net_client_leave_other_host(client, event))
                {
                    return true;
                }
                break;   // going on through WebRTC
            }
            std::memcpy(client->host_key, session_event.remote_key, NET_KEY_SIZE);
            std::memcpy(client->handshake_hash, session_event.handshake_hash, NET_HASH_SIZE);
            client->state = NetClientState::waiting;
            if (client->timeout_ms != 0 || client->timeout_ping_ms != 0)
            {
                // Through the beacon too (UDP or WebRTC): the connection is
                // only known to be this one now.
                net_session_set_timeout(&client->session, client->peer, client->timeout_ping_ms, client->timeout_ms);
            }
            if (!client->guest)
            {
                // Who we are, before anything else (a paired link says it's one).
                send_control(client, client->link ? net_message_write_link_hello(client->out.data(), client->out.size(),
                                                                                  &client->info)
                                                  : net_message_write_hello(client->out.data(), client->out.size(),
                                                                            &client->info));
            }
            else
            {
                net_client_send_guest_hello(client);
            }
            break;
        case NetSessionEventType::message:
            if (client->state == NetClientState::idle)
            {
                break;   // refused and told so: what the host had sent before the close means nothing now
            }
            if (session_event.channel != NetChannel::control)
            {
                if (client->state == NetClientState::ready)
                {
                    event->type = NetClientEventType::message;
                    event->channel = session_event.channel;
                    event->data = session_event.data;
                    event->size = session_event.size;
                }
            }
            else
            {
                on_control(client, session_event.data, session_event.size, event);
            }
            break;
        case NetSessionEventType::closed:
            on_closed(client, session_event.timed_out, event);
            break;
        }
        if (event->type != NetClientEventType::none)
        {
            if (event->type == NetClientEventType::ready && client->via_signal)
            {
                net_signal_stop(&client->signal);   // connected: the beacon's socket isn't needed any more
            }
            if (event->type == NetClientEventType::ready && !client->link && client->timeout_ms == 0 &&
                client->timeout_ping_ms == 0)
            {
                // A session (not a link, no timers of its own): it holds
                // through a silence until NET_SESSION_HOLD_MS (net_timing.h).
                // Only once it's in: a try to nobody still fails in ENet's
                // usual time.
                net_session_set_timeout(&client->session, client->peer, NET_SESSION_PING_MS, NET_SESSION_HOLD_MS);
            }
            return true;
        }
    }
    return false;
}

// --- FORGET when the host can be told --------------------------------------

// Our copy without the device with `key` (saved), if it is still there.
static void forget_key(NetClient* client, const uint8_t* key)
{
    edit_begin(client);
    int32_t found = net_trust_find(&client->paired.trust, key);
    if (found >= 0)
    {
        net_trust_remove(&client->paired.trust, static_cast<uint32_t>(found));
    }
    edit_end(client);
    remap_device(client);
}

// A FORGET ended (told the host, or only here).
static void forget_ended(NetClient* client, NetClientForget result)
{
    client->forget_result = result;
    client->forget_count++;
}

// An event of net_client_unpair_when_reachable's connection: it ends FORGET
// and never reaches the frontend (true: swallowed).
static bool unpair_step(NetClient* client, const NetClientEvent* event)
{
    if (client->unpair_phase == NetClientUnpair::connecting && event->type == NetClientEventType::ready)
    {
        bool same = event->device >= 0 &&
                    crypto_verify32(client->paired.trust.devices[static_cast<size_t>(event->device)].key, client->unpair_key) == 0;
        if (same)
        {
            net_client_unpair(client, static_cast<uint32_t>(event->device));   // told; it closes
            host_log(LogLevel::info, "Network: unpaired on both sides");
        }
        else
        {
            // The address answers as another paired device now (it changed
            // hands): that one is told nothing; the one forgotten goes here only.
            net_client_close(client);
            forget_key(client, client->unpair_key);
            host_log(LogLevel::info, "Network: another device answered there; forgotten here only");
            forget_ended(client, NetClientForget::here_only);
        }
        client->unpair_phase = NetClientUnpair::closing;
        return true;
    }
    if (event->type == NetClientEventType::refused || event->type == NetClientEventType::closed)
    {
        if (client->unpair_phase == NetClientUnpair::connecting)
        {
            // It couldn't be told (gone, or it forgot us already): only here.
            forget_key(client, client->unpair_key);
            host_log(LogLevel::info, "Network: couldn't tell the host; forgotten here only");
            forget_ended(client, NetClientForget::here_only);
        }
        client->unpair_phase = NetClientUnpair::none;
        crypto_wipe(client->unpair_key, sizeof(client->unpair_key));
        return true;
    }
    return true;   // anything else of that connection (caps, messages) is no one's
}

bool net_client_poll(NetClient* client, NetClientEvent* event)
{
    while (poll_event(client, event))
    {
        if (client->unpair_phase == NetClientUnpair::none || !unpair_step(client, event))
        {
            if (event->type == NetClientEventType::ready || event->type == NetClientEventType::code_needed)
            {
                std::memcpy(event->host_key, client->host_key, NET_KEY_SIZE);
            }
            return true;
        }
    }
    return false;
}

bool net_client_unpair_when_reachable(NetClient* client, uint32_t device, const NetAddress* address)
{
    if (device >= client->paired.trust.devices.size())
    {
        return false;
    }
    bool connected = client->state == NetClientState::ready && client->device == static_cast<int32_t>(device);
    if (connected || client->state != NetClientState::idle || address == nullptr || address->port == 0)
    {
        return net_client_unpair(client, device);   // told now if connected, else only here
    }
    std::memcpy(client->unpair_key, client->paired.trust.devices[device].key, NET_KEY_SIZE);
    client->forget_result = NetClientForget::none;   // running: its end is set when it ends
    if (!net_client_connect(client, *address, false))
    {
        crypto_wipe(client->unpair_key, sizeof(client->unpair_key));
        return net_client_unpair(client, device);
    }
    client->unpair_phase = NetClientUnpair::connecting;
    return true;
}

bool net_client_unpairing(const NetClient* client)
{
    return client->unpair_phase != NetClientUnpair::none;
}

// --- the connection ---------------------------------------------------------

bool net_client_send(NetClient* client, NetChannel channel, const uint8_t* data, size_t size)
{
    if (client->state != NetClientState::ready)
    {
        return false;
    }
    if (channel == NetChannel::control && net_message_type(data, size) < NET_MESSAGE_FIRST_APP)
    {
        return false;
    }
    bool netplay_frame = channel == NetChannel::link ||
                         (channel == NetChannel::input && net_message_type(data, size) == NET_GUEST_NETPLAY_FAST_TYPE);
    if (netplay_frame && (!client->guest || !client->netplay_core_ok))
    {
        return false;   // the host would drop it
    }
    return net_session_send(&client->session, client->peer, channel, data, size);
}

void net_client_close(NetClient* client)
{
    if (client->state == NetClientState::meeting)
    {
        net_beacon_lookup_abandon(&client->lookup);
        client->named_wanted = false;
        net_beacon_client_stop(&client->beacon);
        net_signal_stop(&client->signal);
        client->via_signal = false;
        client->via_beacon = false;
        client->state = NetClientState::idle;
        net_client_forget_secrets(client);
        crypto_wipe(client->named_code, sizeof(client->named_code));
        net_guest_link_wipe(&client->named_guest);
        net_client_guest_done(client);
        return;
    }
    if (client->state != NetClientState::idle)
    {
        client->closing = true;
        net_session_close(&client->session, client->peer);
    }
}

bool net_client_unpair(NetClient* client, uint32_t device)
{
    if (device >= client->paired.trust.devices.size())
    {
        return false;
    }
    uint8_t key[NET_KEY_SIZE];
    std::memcpy(key, client->paired.trust.devices[device].key, NET_KEY_SIZE);
    bool told = client->state == NetClientState::ready && client->device == static_cast<int32_t>(device);
    if (told)
    {
        // Told first: the close waits for what's queued (disconnect_later).
        uint8_t unpair[1];
        net_session_send(&client->session, client->peer, NetChannel::control, unpair,
                         net_message_write_unpair(unpair, sizeof(unpair)));
        net_session_close(&client->session, client->peer);
        client->device = -1;
    }
    edit_begin(client);
    int32_t found = net_trust_find(&client->paired.trust, key);
    if (found >= 0)
    {
        net_trust_remove(&client->paired.trust, static_cast<uint32_t>(found));
    }
    edit_end(client);
    remap_device(client);
    forget_ended(client, told ? NetClientForget::told : NetClientForget::here_only);
    return true;
}

bool net_client_stats(const NetClient* client, NetLinkStats* stats)
{
    if (client->state != NetClientState::ready)
    {
        return false;
    }
    return net_host_peer_stats(&client->session.host, client->peer, stats);
}

size_t net_client_pending(const NetClient* client)
{
    if (client->state != NetClientState::ready)
    {
        return 0;
    }
    return net_host_peer_pending(&client->session.host, client->peer);
}
