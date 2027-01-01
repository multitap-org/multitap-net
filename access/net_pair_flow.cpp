#include "net_pair_flow.h"

#include <cstdio>
#include <cstring>

#include "host_log.h"
#include "monocypher.h"

// --- PAIR A DEVICE ------------------------------------------------------------

// Back to the list, the notice as it is (a start clears it).
static void try_reset(NetPairTry* t)
{
    NetPairNotice notice = t->notice;
    NetClientRefusal refusal = t->refusal;
    double notice_at = t->notice_at;
    *t = {};
    t->notice = notice;
    t->refusal = refusal;
    t->notice_at = notice_at;
}

// Back to the list with `notice` (and why, for refused).
static void try_end(NetPairTry* t, NetPairNotice notice, NetClientRefusal refusal, double now)
{
    try_reset(t);
    t->notice = notice;
    t->refusal = refusal;
    t->notice_at = now;
}

// A new try: nothing of the last one stays, its notice neither.
static void try_begin(NetPairTry* t, bool internet, double now)
{
    *t = {};
    t->step = NetPairStep::typing;
    t->internet = internet;
    t->since = now;
}

bool net_pair_try_start_device(NetPairTry* t, const NetPairLinkCalls* calls, const NetFoundDevice* found,
                               double now)
{
    if (t->step != NetPairStep::list)
    {
        return false;
    }
    try_begin(t, false, now);
    std::snprintf(t->host.name, sizeof(t->host.name), "%s", found->name.c_str());
    t->host.kind = found->kind;
    t->host.offers = found->offers;
    if (!calls->connect(calls->user, found->address))
    {
        host_log(LogLevel::info, "Pair: couldn't connect to \"%s\"", t->host.name);
        try_end(t, NetPairNotice::refused, NetClientRefusal::connection, now);
        return false;
    }
    t->connection_started = true;
    return true;
}

bool net_pair_try_start_code(NetPairTry* t, double now)
{
    if (t->step != NetPairStep::list)
    {
        return false;
    }
    try_begin(t, true, now);
    return true;
}

bool net_pair_try_submit(NetPairTry* t, const NetPairLinkCalls* calls, const char* code)
{
    if (t->step != NetPairStep::typing || !net_pair_code_valid(code))
    {
        return false;
    }
    bool sent = false;
    if (t->code_asked)
    {
        sent = calls->enter_code(calls->user, code);
    }
    else if (t->internet && !t->connection_started)
    {
        // Across the internet the code goes first: it names the beacon room.
        sent = calls->pair_beacon(calls->user, code);
        t->connection_started = sent;
    }
    if (!sent)
    {
        return false;
    }
    t->step = NetPairStep::checking;
    t->code_asked = false;
    t->wrong = false;
    return true;
}

// What the host said about itself (code_needed, ready).
static void try_take_host(NetPairTry* t, const NetClientEvent* event)
{
    t->host = event->host;
    t->host_signed = event->host_signed;
    std::memcpy(t->host_key, event->host_key, NET_KEY_SIZE);
}

NetPairTryNews net_pair_try_take(NetPairTry* t, const NetClientEvent* event, double now)
{
    if (t->step == NetPairStep::done)
    {
        if (event->type == NetClientEventType::caps)
        {
            t->caps = event->caps;
        }
        return NetPairTryNews::none;
    }
    if (t->step != NetPairStep::typing && t->step != NetPairStep::checking)
    {
        return NetPairTryNews::none;
    }
    switch (event->type)
    {
    case NetClientEventType::code_needed:
    {
        try_take_host(t, event);
        t->code_asked = true;
        if (t->step == NetPairStep::checking || event->retry)
        {
            // The code was wrong: the device shows a new one, typed again.
            t->step = NetPairStep::typing;
            t->wrong = true;
            return NetPairTryNews::code_wrong;
        }
        return NetPairTryNews::code_asked;
    }
    case NetClientEventType::ready:
        // Without newly_paired the device knew us already (paired before).
        try_take_host(t, event);
        t->step = NetPairStep::done;
        t->code_asked = false;
        t->wrong = false;
        t->newly_paired = event->newly_paired;
        t->caps = event->caps;
        host_log(LogLevel::info, "Pair: paired with \"%s\"%s", t->host.name,
                 event->newly_paired ? "" : " (it knew us already)");
        return NetPairTryNews::paired;
    case NetClientEventType::refused:
        host_log(LogLevel::info, "Pair: refused: %s", net_client_refusal_english(event->refusal));
        if (event->refusal == NetClientRefusal::none)
        {
            try_end(t, NetPairNotice::failed, NetClientRefusal::none, now);
        }
        else
        {
            try_end(t, NetPairNotice::refused, event->refusal, now);
        }
        return NetPairTryNews::ended;
    case NetClientEventType::closed:
        host_log(LogLevel::info, "Pair: the connection closed");
        try_end(t, NetPairNotice::failed, NetClientRefusal::none, now);
        return NetPairTryNews::ended;
    case NetClientEventType::none:
    case NetClientEventType::caps:
    case NetClientEventType::message:
    case NetClientEventType::unpaired:
    case NetClientEventType::netplay_room:
    case NetClientEventType::netplay_core_ok:
    case NetClientEventType::netplay_players:
        break;
    }
    return NetPairTryNews::none;
}

bool net_pair_try_expire(NetPairTry* t, const NetPairLinkCalls* calls, double now)
{
    bool waiting = t->step == NetPairStep::typing || t->step == NetPairStep::checking;
    if (!waiting || now - t->since < static_cast<double>(NET_PAIR_WAIT_SECONDS))
    {
        return false;
    }
    host_log(LogLevel::info, "Pair: waiting for the code timed out");
    if (t->connection_started)
    {
        calls->close(calls->user);
    }
    try_end(t, NetPairNotice::timed_out, NetClientRefusal::none, now);
    return true;
}

void net_pair_try_leave(NetPairTry* t, const NetPairLinkCalls* calls, bool keep_connection)
{
    bool waiting = t->step == NetPairStep::typing || t->step == NetPairStep::checking;
    bool done = t->step == NetPairStep::done;
    if (t->connection_started && (waiting || (done && !keep_connection)))
    {
        calls->close(calls->user);   // a code given up; or paired, and nothing else uses the connection
    }
    try_reset(t);
}

// --- GENERATE PAIRING CODE and requests ---------------------------------------

// The shown code is gone; its ticks stay for the next one.
static void offer_clear_shown(NetPairOffer* o)
{
    o->shown = false;
    crypto_wipe(o->shown_code, sizeof(o->shown_code));
    o->shown_since = 0.0;
}

static void offer_clear_request(NetPairOffer* o)
{
    o->request = false;
    o->request_fresh = false;
    o->request_retry = false;
    o->request_peer = 0;
    o->request_info = {};
    o->request_signed = false;
    crypto_wipe(o->request_code, sizeof(o->request_code));
    o->request_grants = 0;
    o->request_since = 0.0;
}

// The waiting request at `index` goes; the ones after it keep their order.
static void waiting_remove(NetPairOffer* o, uint32_t index)
{
    for (uint32_t i = index; i + 1 < o->waiting_count; i++)
    {
        o->waiting[i] = o->waiting[i + 1];
    }
    o->waiting_count--;
    crypto_wipe(o->waiting[o->waiting_count].event.code, sizeof(o->waiting[o->waiting_count].event.code));
    o->waiting[o->waiting_count] = {};
}

// `peer`'s waiting request, or `waiting_count`: none.
static uint32_t waiting_find(const NetPairOffer* o, uint32_t peer)
{
    uint32_t index = 0;
    while (index < o->waiting_count && o->waiting[index].event.peer != peer)
    {
        index++;
    }
    return index;
}

static void waiting_forget(NetPairOffer* o, uint32_t peer)
{
    uint32_t index = waiting_find(o, peer);
    if (index < o->waiting_count)
    {
        waiting_remove(o, index);
    }
}

// A request while another is up: kept until its turn (the device asks only
// once, so dropping it would leave its user at TYPE THE CODE with no code
// anywhere). Again from the same one (a new code): the new one, since when it
// first came.
static void waiting_keep(NetPairOffer* o, const NetAccessEvent* event, double now)
{
    uint32_t index = waiting_find(o, event->peer);
    if (index == NET_MAX_WAITING_PEERS)
    {
        return;   // the NetAccess lets no more in than that
    }
    if (index == o->waiting_count)
    {
        o->waiting_count++;
        o->waiting[index].since = now;
    }
    o->waiting[index].event = *event;
}

// A device asks on this network: the request, one at a time. Asking again from
// the same peer (a new code after a wrong one) keeps the ticks.
static void offer_take_request(NetPairOffer* o, const NetAccessEvent* event, double now)
{
    if (o->request && o->request_peer != event->peer)
    {
        waiting_keep(o, event, now);
        return;
    }
    waiting_forget(o, event->peer);   // (it waited behind a PAIRED WITH and asked again)
    bool same = o->request;
    o->request = true;
    o->request_fresh = true;
    o->request_retry = event->retry;
    o->request_peer = event->peer;
    o->request_info = event->info;
    o->request_signed = event->signed_build;
    std::snprintf(o->request_code, sizeof(o->request_code), "%s", event->code);
    if (!same)
    {
        o->request_grants = event->caps;   // the default ticks, until the user changes them
        o->request_since = now;
    }
}

// Once the request up has ended, the next one waiting, if any. Not over PAIRED
// WITH: its user still ticks what the device just paired may use here.
static void offer_next_request(NetPairOffer* o)
{
    if (o->request || o->done || o->waiting_count == 0)
    {
        return;
    }
    NetPairWaiting next = o->waiting[0];
    waiting_remove(o, 0);
    offer_take_request(o, &next.event, next.since);
    crypto_wipe(next.event.code, sizeof(next.event.code));
}

static uint32_t offer_notice(NetPairOffer* o, NetPairNotice notice, double now)
{
    o->notice = notice;
    o->notice_at = now;
    return NET_PAIR_NEWS_NOTICE;
}

bool net_pair_offer_show(NetPairOffer* o, NetAccess* access, double now)
{
    if (access == nullptr || o->shown || !net_access_show_code(access, o->shown_grants, o->shown_code))
    {
        return false;
    }
    o->shown = true;
    o->shown_since = now;
    return true;
}

void net_pair_offer_end_shown(NetPairOffer* o, NetAccess* access)
{
    if (access != nullptr && o->shown)
    {
        net_access_end_code(access);
    }
    offer_clear_shown(o);
}

void net_pair_offer_set_shown_grants(NetPairOffer* o, NetAccess* access, NetCaps grants)
{
    o->shown_grants = grants;
    if (access != nullptr && o->shown)
    {
        net_access_set_shown_grants(access, grants);
    }
}

bool net_pair_offer_set_request_grants(NetPairOffer* o, NetAccess* access, uint32_t peer, NetCaps grants)
{
    // The request drawn is still the one up.
    if (!o->request || o->request_peer != peer)
    {
        return false;
    }
    o->request_grants = grants;
    if (access != nullptr)
    {
        net_access_set_pairing_grants(access, peer, grants);
    }
    return true;
}

void net_pair_offer_refuse(NetPairOffer* o, NetAccess* access)
{
    if (access != nullptr && o->request)
    {
        net_access_refuse_pairing(access, o->request_peer);
    }
    offer_clear_request(o);
    offer_next_request(o);
}

void net_pair_offer_end_done(NetPairOffer* o)
{
    o->done = false;
    offer_next_request(o);
}

void net_pair_offer_network_stopped(NetPairOffer* o)
{
    offer_clear_request(o);
    offer_clear_shown(o);
    while (o->waiting_count > 0)
    {
        waiting_remove(o, 0);
    }
}

// A device paired: PAIRED WITH, if it was the request's or the shown code's.
static uint32_t offer_take_paired(NetPairOffer* o, const NetAccessEvent* event, double now)
{
    bool from_request = o->request && o->request_peer == event->peer;
    // Not the request's: the shown code's (it ends once a device paired with it).
    bool from_shown = !from_request && o->shown;
    if (!from_request && !from_shown)
    {
        return 0;
    }
    if (from_request)
    {
        offer_clear_request(o);
    }
    else
    {
        offer_clear_shown(o);
    }
    o->done = true;
    o->done_peer = event->peer;
    o->done_info = event->info;
    o->done_signed = event->signed_build;
    std::memcpy(o->done_key, event->key, NET_KEY_SIZE);
    o->done_here = event->caps;
    o->done_there = 0;
    o->done_there_known = false;
    o->done_since = now;
    return NET_PAIR_NEWS_PAIRED;
}

// The shown code is gone on the NetAccess (its time ran out, or it was
// guessed at too many times).
static uint32_t offer_shown_gone(NetPairOffer* o, NetPairNotice notice, double now)
{
    if (!o->shown)
    {
        return 0;
    }
    offer_clear_shown(o);
    uint32_t news = offer_notice(o, notice, now);
    if (!o->request && !o->done)
    {
        news |= NET_PAIR_NEWS_CODE_GONE;
    }
    return news;
}

static uint32_t offer_take_event(NetPairOffer* o, const NetAccessEvent* event, double now)
{
    switch (event->type)
    {
    case NetAccessEventType::pairing_requested:
        offer_take_request(o, event, now);
        return 0;
    case NetAccessEventType::paired:
        return offer_take_paired(o, event, now);
    case NetAccessEventType::granted:
        // What the device just paired lets us use there.
        if (o->done && event->peer == o->done_peer)
        {
            o->done_there = event->caps;
            o->done_there_known = true;
        }
        return 0;
    case NetAccessEventType::closed:
        // A request that went without pairing (it cancelled, left, or was
        // refused); an authorized device's close isn't one.
        if (event->device < 0 && o->request && o->request_peer == event->peer)
        {
            offer_clear_request(o);
        }
        return 0;
    case NetAccessEventType::pairing_failed:
        // A device typed too many wrong codes (for the request's code, or the
        // shown one): it's closed.
        if (o->request && o->request_peer == event->peer)
        {
            offer_clear_request(o);
        }
        return offer_notice(o, NetPairNotice::too_many_wrong, now);
    case NetAccessEventType::request_expired:
        if (!o->request || o->request_peer != event->peer)
        {
            return 0;
        }
        host_log(LogLevel::info, "Pair: the request from \"%s\" timed out", o->request_info.name);
        offer_clear_request(o);
        return offer_notice(o, NetPairNotice::timed_out, now);
    case NetAccessEventType::code_expired:
        return offer_shown_gone(o, NetPairNotice::timed_out, now);
    case NetAccessEventType::code_ended:
        return offer_shown_gone(o, NetPairNotice::too_many_wrong, now);
    case NetAccessEventType::none:
    case NetAccessEventType::authorized:
    case NetAccessEventType::message:
    case NetAccessEventType::unpaired:
    case NetAccessEventType::guest_joined:
    case NetAccessEventType::guest_full:
    case NetAccessEventType::netplay_core_ok:
    case NetAccessEventType::netplay_stopped:
    case NetAccessEventType::netplay_refused:
    case NetAccessEventType::guest_asking:
    case NetAccessEventType::guest_ask_ended:
        break;
    }
    return 0;
}

uint32_t net_pair_offer_take(NetPairOffer* o, const NetAccessEvent* event, double now)
{
    if (event->type == NetAccessEventType::closed || event->type == NetAccessEventType::pairing_failed ||
        event->type == NetAccessEventType::request_expired || event->type == NetAccessEventType::paired)
    {
        waiting_forget(o, event->peer);   // it left, or its time ran out, before its turn
    }
    uint32_t news = offer_take_event(o, event, now);
    offer_next_request(o);
    return news;
}

// --- Notices --------------------------------------------------------------------

const char* net_pair_notice_key(NetPairNotice notice, NetClientRefusal refusal)
{
    // No default: a new notice must get its key here (the compiler says so).
    switch (notice)
    {
    case NetPairNotice::none:
        return "";
    case NetPairNotice::timed_out:
        return "net_pair_timed_out";
    case NetPairNotice::failed:
        return "net_pair_failed";
    case NetPairNotice::refused:
        if (refusal == NetClientRefusal::unknown_host)
        {
            return "net_pair_remove_first";
        }
        return refusal == NetClientRefusal::none ? "net_pair_failed" : net_client_refusal_key(refusal);
    case NetPairNotice::too_many_wrong:
        return net_client_refusal_key(NetClientRefusal::wrong_code);
    }
    return "net_pair_failed";
}

static const char* notice_english(NetPairNotice notice, NetClientRefusal refusal)
{
    switch (notice)
    {
    case NetPairNotice::none:
        return "";
    case NetPairNotice::timed_out:
        return "PAIRING TIMED OUT";
    case NetPairNotice::failed:
        return "PAIRING FAILED";
    case NetPairNotice::refused:
        if (refusal == NetClientRefusal::unknown_host)
        {
            return "REMOVE THIS DEVICE ON IT FIRST";
        }
        return refusal == NetClientRefusal::none ? "PAIRING FAILED" : net_client_refusal_english(refusal);
    case NetPairNotice::too_many_wrong:
        return net_client_refusal_english(NetClientRefusal::wrong_code);
    }
    return "PAIRING FAILED";
}

const char* net_pair_try_notice_key(const NetPairTry* t)
{
    return net_pair_notice_key(t->notice, t->refusal);
}

const char* net_pair_try_notice_english(const NetPairTry* t)
{
    return notice_english(t->notice, t->refusal);
}

const char* net_pair_offer_notice_key(const NetPairOffer* o)
{
    return net_pair_notice_key(o->notice, NetClientRefusal::none);
}

const char* net_pair_offer_notice_english(const NetPairOffer* o)
{
    return notice_english(o->notice, NetClientRefusal::none);
}

const char* net_pair_wrong_code_key()
{
    return "net_pair_wrong_code";
}

const char* net_pair_wrong_code_english()
{
    return "INCORRECT CODE, TYPE THE NEW ONE";
}
