// Pairing on the host side of NetAccess: the shown code and pairing requests (ask,
// request, confirm), refusals and the grants a new device gets. The rest of
// NetAccess: net_access.cpp (core), net_access_devices.cpp, net_access_guest.cpp.

#include "net_access.h"

#include <cstring>

#include "host_log.h"
#include "monocypher.h"
#include "net_access_internal.h"

// --- refusals and default grants --------------------------------------------

void net_access_send_refusal(NetAccess* access, uint32_t index)
{
    net_access_send_control(access, index, net_message_write_pair_result(access->out.data(), access->out.size(), false));
    net_session_close(&access->session, index);
}

void net_access_send_full(NetAccess* access, uint32_t index)
{
    net_access_send_control(access, index, net_message_write_full(access->out.data(), access->out.size()));
    net_session_close(&access->session, index);
}

// What a device would get here by default: what it uses and we offer; for an
// unsigned build not FILE TRANSFER or SETTINGS (Andrés, 2026-11-25).
static NetCaps default_grants(const NetAccess* access, const NetAccessPeer* peer, NetCaps base)
{
    NetCaps grants = base & access->info.offers & peer->info.uses;
    if (!peer->signed_build)
    {
        grants &= ~NET_CAPS_UNSIGNED_OFF;
    }
    return grants;
}

// --- the shown code ---------------------------------------------------------

// A pairing in progress that took the shown code (a peer waiting in
// `requested` or `pairing` with shown_code) ends with that code (review
// 2026-11-29, access A3): cancelled, expired, replaced or used by another
// device, the code is gone and so must be what would finish with it, or a
// device that saw it could still pair with the old ticks for the rest of its
// request time. Told it was refused; the state goes to none at once so that
// nothing it sends while the connection closes can finish the pairing.
static void end_shown_pairings(NetAccess* access)
{
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (!peer->shown_code ||
            (peer->state != NetAccessPeerState::requested && peer->state != NetAccessPeerState::pairing))
        {
            continue;
        }
        host_log(LogLevel::info, "Network: the shown code ended: pairing with \"%s\" refused", peer->info.name);
        crypto_wipe(peer->isk, sizeof(peer->isk));
        crypto_wipe(peer->code, sizeof(peer->code));
        peer->shown_code = false;
        net_access_send_refusal(access, i);
        peer->state = NetAccessPeerState::none;
    }
}

bool net_access_show_code(NetAccess* access, NetCaps grants, char* code)
{
    if (!net_pair_code_generate(access->shown_code))
    {
        return false;
    }
    end_shown_pairings(access);   // those of the code this one replaces
    access->shown_attempts = 0;   // the new code has all its guesses
    std::memcpy(code, access->shown_code, NET_PAIR_CODE_DIGITS + 1);
    std::memcpy(access->invite_slot, access->shown_code, NET_PAIR_SLOT_DIGITS);
    access->invite_slot[NET_PAIR_SLOT_DIGITS] = '\0';
    access->shown_grants = grants & access->info.offers;
    access->shown_since = net_seconds();
    access->showing = true;
    access->beacon.ids.clear();   // the pairing room (maybe a new slot) joins
    net_access_beacon_refresh_ids(access);
    return true;
}

void net_access_set_shown_grants(NetAccess* access, NetCaps grants)
{
    access->shown_grants = grants & access->info.offers;
    // The pairings already waiting with the shown code take the ticks as they
    // are now (review 2026-11-29, access A2): the user unticks SETTINGS after
    // a device connected, and the device must not be stored with the old ones.
    for (uint32_t i = 0; i < NET_MAX_PEERS; i++)
    {
        NetAccessPeer* peer = &access->peers[i];
        if (peer->shown_code &&
            (peer->state == NetAccessPeerState::requested || peer->state == NetAccessPeerState::pairing))
        {
            peer->grants = default_grants(access, peer, access->shown_grants);
        }
    }
}

void net_access_end_code(NetAccess* access)
{
    bool was = access->showing;
    access->showing = false;
    crypto_wipe(access->shown_code, sizeof(access->shown_code));
    std::memset(access->invite_slot, 0, sizeof(access->invite_slot));
    access->shown_grants = 0;
    access->shown_attempts = 0;
    end_shown_pairings(access);
    if (was)
    {
        net_access_beacon_refresh_ids(access);   // and leaves
    }
}

// The shown code was guessed at NET_PAIR_SHOWN_CODE_MAX_FAILURES times (review
// 2026-11-29, access A4): it ends, with the pairings that took it, and the
// frontend is told. Counted over every connection: without it a hostile
// device gets 5 guesses per connection and just connects again.
void net_access_end_exhausted_code(NetAccess* access, NetAccessEvent* event)
{
    host_log(LogLevel::warning, "Network: the shown code got %u wrong attempts: ended",
             static_cast<unsigned>(access->shown_attempts));
    net_access_end_code(access);
    event->type = NetAccessEventType::code_ended;
}

// --- requests ---------------------------------------------------------------

// pair_ask: the device wants to pair. With a shown code it takes that one;
// otherwise we make a code and the frontend shows it (pairing_requested). A
// pair_ask after our pair_response is the other side saying the code was
// wrong: a request gets a new code.
void net_access_on_pair_ask(NetAccess* access, uint32_t index, NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    bool retry = peer->state == NetAccessPeerState::pairing || peer->state == NetAccessPeerState::requested;
    if (retry)
    {
        crypto_wipe(peer->isk, sizeof(peer->isk));
        peer->failures++;
    }
    if (!peer->has_info || peer->failures >= NET_PAIRING_MAX_FAILURES)
    {
        if (peer->failures >= NET_PAIRING_MAX_FAILURES)
        {
            host_log(LogLevel::warning, "Network: \"%s\" got the code wrong %u times, refused", peer->info.name,
                     static_cast<unsigned>(peer->failures));
        }
        net_access_send_refusal(access, index);
        event->type = NetAccessEventType::pairing_failed;
        *filled = true;
        return;
    }
    peer->state = NetAccessPeerState::requested;
    peer->since = net_seconds();
    if (access->showing && (!retry || peer->shown_code))
    {
        std::memcpy(peer->code, access->shown_code, sizeof(peer->code));
        peer->shown_code = true;
        peer->grants = default_grants(access, peer, access->shown_grants);
        return;   // no dialog: the user already sees the code
    }
    if (!net_pair_code_generate(peer->code))
    {
        net_access_send_refusal(access, index);
        event->type = NetAccessEventType::pairing_failed;
        *filled = true;
        return;
    }
    peer->shown_code = false;
    if (!retry)
    {
        peer->grants = default_grants(access, peer, NET_CAPS_ALL);
    }
    event->type = NetAccessEventType::pairing_requested;
    std::memcpy(event->code, peer->code, sizeof(event->code));
    event->info = peer->info;
    event->signed_build = peer->signed_build;
    event->caps = peer->grants;
    event->retry = retry;
    *filled = true;
}

// pair_request: the other side's CPace share, from the code its user typed.
// We know the code, so we answer at once.
void net_access_on_pair_request(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                                NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    uint8_t their_share[NET_CPACE_SHARE_SIZE];
    if (!net_message_read_pair_request(data, size, their_share))
    {
        net_access_send_refusal(access, index);
        return;
    }
    if (peer->shown_code && access->showing)
    {
        // Our answer lets the client test one guess offline, whether or not
        // it ever says another word: counted now, not when it asks again. The
        // guess that finds the code ends it anyway (one code, one device).
        if (access->shown_attempts >= NET_PAIR_SHOWN_CODE_MAX_FAILURES)
        {
            net_access_end_exhausted_code(access, event);
            *filled = true;
            return;
        }
        access->shown_attempts++;
    }
    uint8_t ci[NET_PAIR_CI_SIZE];
    net_pair_ci(peer->key, access->host_key, ci);
    NetCpace cpace;
    uint8_t prs[NET_PAIR_CODE_DIGITS];
    net_pair_code_bytes(peer->code, prs);
    bool started = net_cpace_start(&cpace, prs, sizeof(prs), ci, sizeof(ci), peer->handshake_hash, NET_PAIR_SID_SIZE);
    crypto_wipe(prs, sizeof(prs));
    uint8_t our_share[NET_CPACE_SHARE_SIZE];
    std::memcpy(our_share, cpace.share, sizeof(our_share));
    // ADa = the client's name as its hello said it, ADb = ours as we send it.
    uint8_t ad_a[NET_DEVICE_NAME_MAX];
    uint8_t ad_b[NET_DEVICE_NAME_MAX];
    size_t ad_a_size = net_pair_name_bytes(peer->info.name, ad_a);
    size_t ad_b_size = net_pair_name_bytes(access->info.name, ad_b);
    bool finished = started && net_cpace_finish(&cpace, false, their_share, ad_a, ad_a_size, ad_b, ad_b_size,
                                                peer->handshake_hash, NET_PAIR_SID_SIZE, peer->isk);
    net_cpace_wipe(&cpace);
    if (!finished)
    {
        // A low-order share: not an honest client.
        net_access_send_refusal(access, index);
        return;
    }
    uint8_t confirm[NET_PAIR_CONFIRM_SIZE];
    net_pair_confirm(peer->isk, true, confirm);
    net_access_send_control(access, index,
                            net_message_write_pair_response(access->out.data(), access->out.size(), our_share, confirm));
    peer->state = NetAccessPeerState::pairing;
    peer->since = net_seconds();
}

bool net_access_set_pairing_grants(NetAccess* access, uint32_t index, NetCaps grants)
{
    if (index >= NET_MAX_PEERS || (access->peers[index].state != NetAccessPeerState::requested &&
                                   access->peers[index].state != NetAccessPeerState::pairing))
    {
        return false;
    }
    NetAccessPeer* peer = &access->peers[index];
    peer->grants = grants & access->info.offers & peer->info.uses;
    return true;
}

void net_access_refuse_pairing(NetAccess* access, uint32_t index)
{
    if (index >= NET_MAX_PEERS)
    {
        return;
    }
    NetAccessPeer* peer = &access->peers[index];
    if (peer->state != NetAccessPeerState::requested && peer->state != NetAccessPeerState::pairing)
    {
        return;
    }
    if (!net_access_key_listed(&access->refused_keys, peer->key))
    {
        access->refused_keys.insert(access->refused_keys.end(), peer->key, peer->key + NET_KEY_SIZE);
    }
    net_access_send_refusal(access, index);
}

void net_access_on_pair_confirm(NetAccess* access, uint32_t index, const uint8_t* data, size_t size,
                                NetAccessEvent* event, bool* filled)
{
    NetAccessPeer* peer = &access->peers[index];
    uint8_t received[NET_PAIR_CONFIRM_SIZE];
    uint8_t expected[NET_PAIR_CONFIRM_SIZE];
    net_pair_confirm(peer->isk, false, expected);
    bool ok = net_message_read_pair_confirm(data, size, received) && crypto_verify32(received, expected) == 0;
    crypto_wipe(peer->isk, sizeof(peer->isk));
    crypto_wipe(peer->code, sizeof(peer->code));
    if (!ok)
    {
        // The client accepted our confirm but its own doesn't match: not an
        // honest client.
        peer->state = NetAccessPeerState::unpaired;
        net_access_send_refusal(access, index);
        event->type = NetAccessEventType::pairing_failed;
        *filled = true;
        return;
    }
    if (net_access_session_count(access) >= NET_MAX_SESSIONS)
    {
        // The places filled while it paired: it isn't paired (nothing is
        // saved on either side) and is told the session is full, as a paired
        // device's hello would be. It can pair once one is free.
        host_log(LogLevel::info, "Network: %u sessions are in already: \"%s\" isn't paired", static_cast<unsigned>(NET_MAX_SESSIONS),
                 peer->info.name);
        peer->state = NetAccessPeerState::unpaired;
        net_access_send_full(access, index);
        event->type = NetAccessEventType::pairing_failed;
        *filled = true;
        return;
    }
    net_access_edit_begin(access);
    uint32_t device = net_trust_add(&access->trust, peer->key, peer->info.name);
    NetTrustedDevice* record = &access->trust.devices[device];
    record->grants = peer->grants;
    record->kind = peer->info.kind;
    record->signed_build = peer->signed_build;
    peer->state = NetAccessPeerState::authorized;
    peer->device = static_cast<int32_t>(device);
    net_access_edit_end(access);
    net_access_session_timers(access, index);   // it holds through a silence (NET_SESSION_*), as a hello's does
    net_access_send_control(access, index, net_message_write_pair_result(access->out.data(), access->out.size(), true));
    // What it may use here (our user's ticks ∩ what it uses).
    net_access_send_welcome(access, index);
    if (peer->shown_code)
    {
        net_access_end_code(access);   // one code, one device: the window shows who paired
    }
    char fingerprint[32];
    net_key_fingerprint(peer->key, fingerprint, sizeof(fingerprint));
    host_log(LogLevel::info, "Network: paired with \"%s\" (%s)", peer->info.name, fingerprint);
    event->type = NetAccessEventType::paired;
    event->device = peer->device;
    std::memcpy(event->key, peer->key, NET_KEY_SIZE);
    event->caps = net_access_effective_caps(access, peer);
    event->info = peer->info;
    event->signed_build = peer->signed_build;
    *filled = true;
}
