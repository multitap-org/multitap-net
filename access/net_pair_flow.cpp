#include "net_pair_flow.h"

#include <cstdio>
#include <cstring>

#include "host_log.h"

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

// --- Notices --------------------------------------------------------------------

static const char* notice_key(NetPairNotice notice, NetClientRefusal refusal)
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
    return notice_key(t->notice, t->refusal);
}

const char* net_pair_try_notice_english(const NetPairTry* t)
{
    return notice_english(t->notice, t->refusal);
}

const char* net_pair_wrong_code_key()
{
    return "net_pair_wrong_code";
}

const char* net_pair_wrong_code_english()
{
    return "INCORRECT CODE, TYPE THE NEW ONE";
}
