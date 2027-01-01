#pragma once

// Pairing's steps as both apps show them, with no GUI (piccolo and piccoletto
// each wrote them, and worked out what happened in their own way). Two sides,
// each a plain struct the app's window or screen reads:
//
// NetPairTry, PAIR A DEVICE (this side types the code the other one shows):
//   list      nothing running (the pick is the app's), or the last try's notice
//   typing    waiting for the code: LAN, once the device showed it
//             (code_needed); ENTER A CODE (across the internet), at once
//   checking  the typed code is out, waiting for the answer
//   done      paired (or it knew us already): who, by key, and what it lets us use
// It reaches its connection through NetPairLinkCalls (FILE TRANSFER's
// NetShareLink in piccolo, NetClientService's client in piccoletto) and learns
// what happened only from that connection's NetClientEvents (never from a
// polled state: a refusal within one frame is never lost).
//
// NetPairOffer, GENERATE PAIRING CODE and a device's request (this side shows
// the code): the shown code, the one request at a time (another one waits for
// its turn), PAIRED WITH. It runs
// on the app's NetAccess and its events; the NetAccess times both waits out
// (code_expired, request_expired), so it has no timer of its own.
//
// Both say why a step went back to its start with a notice, whose stable key
// (net_pair_try_notice_key, net_pair_offer_notice_key) each app's strings
// table gives words to, as net_client_refusal_key. The machine owns no
// drawing, strings, threads, locks or connections. Clocks are seconds
// (net_seconds() or any steady clock the app has), passed in as `now`.

#include <cstdint>

#include "net_access.h"
#include "net_client.h"
#include "net_discovery_list.h"

// --- PAIR A DEVICE ------------------------------------------------------------

enum class NetPairStep : uint8_t
{
    list,       // nothing running (a pick, or the last try's notice)
    typing,     // waiting for the code to be typed (LAN: once the device showed it: code_asked)
    checking,   // the typed code is out, waiting for the answer
    done,       // paired: `host`, `host_key`, `newly_paired`, `caps`
};

// Why the last step went back to its start (the app's card or error line).
enum class NetPairNotice : uint8_t
{
    none,
    timed_out,        // a waiting step passed NET_PAIR_WAIT_SECONDS
    failed,           // ended with no reason given
    refused,          // ended on the other side's answer (NetPairTry::refusal)
    too_many_wrong,   // showing side: a device ran out of tries, or the shown code was ended
};

// What net_pair_try_take found that the window must answer.
enum class NetPairTryNews : uint8_t
{
    none,
    code_asked,   // LAN: the device shows its code now (the boxes take the keyboard)
    code_wrong,   // checking went back to typing: the boxes are emptied, a new code is shown there
    paired,       // done
    ended,        // back to the list with a notice (the window's picks go too)
};

// What the typing side asks of its connection. Each returns false if it
// couldn't start; locking is the callee's (piccoletto takes
// net_client_service_lock inside). The beacon to pair through is the app's
// setting, so pair_beacon's callee sets it.
struct NetPairLinkCalls
{
    void* user = nullptr;
    bool (*connect)(void* user, NetAddress address) = nullptr;        // LAN, asking to pair
    bool (*pair_beacon)(void* user, const char* code) = nullptr;      // ENTER A CODE: through the beacon, with the code
    bool (*enter_code)(void* user, const char* code) = nullptr;       // after code_needed
    void (*close)(void* user) = nullptr;                              // CANCEL, time-out, a paired connection let go
};

struct NetPairTry
{
    NetPairStep      step = NetPairStep::list;
    bool             internet = false;             // ENTER A CODE (no device picked)
    bool             code_asked = false;           // the other side waits for a code (code_needed): submit enters it
    bool             wrong = false;                // the last code was wrong: a new one is shown (net_pair_wrong_code_key)
    bool             connection_started = false;   // connect / pair_beacon returned true for this try
    double           since = 0.0;                  // typing / checking since the start call's `now` (the press)
    NetDeviceInfo    host;                         // LAN: from the row, then what it says; internet: once known
    bool             host_signed = false;          // its build checked out (once it said so: code_needed, ready)
    uint8_t          host_key[NET_KEY_SIZE] = {};  // once it said (code_needed, ready): who, by key (lists move)
    bool             newly_paired = false;         // done: false = it knew us already
    NetCaps          caps = 0;                     // done: what it lets us use (follows `caps` events)
    NetPairNotice    notice = NetPairNotice::none;
    NetClientRefusal refusal = NetClientRefusal::none;   // notice refused: why. Both kept until the next start
    double           notice_at = 0.0;
};

// PAIR on a device found on this network (`found`: its row): typing, the
// host's name and kind from the row, `connect`. The device pops its code up
// (code_needed: code_asked). A connect that can't start ends the try at once
// (refused, `connection`) and returns false. False also if a try runs (leave it first).
bool net_pair_try_start_device(NetPairTry* t, const NetPairLinkCalls* calls, const NetFoundDevice* found,
                               double now);
// PAIR on ENTER A CODE: typing, across the internet, no connection yet (the
// code comes first). False if a try runs.
bool net_pair_try_start_code(NetPairTry* t, double now);
// PAIR (or Enter) with the code typed: to the device that asked for it
// (`enter_code`), or, across the internet with no connection yet, through the
// beacon (`pair_beacon`); then checking. False (nothing changes, the user may
// press again) when not typing, the code isn't 9 digits, a LAN device hasn't
// asked yet, or the call couldn't start: a call that fails is not a refusal.
bool net_pair_try_submit(NetPairTry* t, const NetPairLinkCalls* calls, const char* code);
// One event of this try's connection, in order: code_needed (who; a retry or
// one while checking: back to typing, `wrong`), ready (done), refused (the
// list, notice refused with its refusal) and closed (the list, failed).
// Ignored unless typing / checking, but `caps` while done (what it lets us
// use changed). Events of an earlier connection are the feeder's to drop
// (NetShareLink drops its own closes; piccoletto has stale_event).
NetPairTryNews net_pair_try_take(NetPairTry* t, const NetClientEvent* event, double now);
// Every frame: typing / checking for NET_PAIR_WAIT_SECONDS since the press
// (the start's `now`, so it always ends before the other side's own wait):
// `close`, the list, notice timed_out. True when it did.
bool net_pair_try_expire(NetPairTry* t, const NetPairLinkCalls* calls, double now);
// CANCEL, CLOSE, DONE: back to the list (the notice stays). A connection
// still waiting for a code is closed; a paired one too, unless
// `keep_connection` (piccolo: FILE TRANSFER uses it).
void net_pair_try_leave(NetPairTry* t, const NetPairLinkCalls* calls, bool keep_connection);

// --- GENERATE PAIRING CODE and requests ---------------------------------------

// Bits net_pair_offer_take returns: what the window must act on.
constexpr uint32_t NET_PAIR_NEWS_PAIRED = 1u << 0;      // a device paired with the request or the shown code: PAIRED WITH
constexpr uint32_t NET_PAIR_NEWS_CODE_GONE = 1u << 1;   // the shown code ended (expired, or too many guesses) with
                                                        // no request or PAIRED WITH up: a window on that mode may close
constexpr uint32_t NET_PAIR_NEWS_NOTICE = 1u << 2;      // a new notice (notice, notice_at)

// A request that came while another one was up.
struct NetPairWaiting
{
    NetAccessEvent event;         // its last pairing_requested (a wrong code brings a new one)
    double         since = 0.0;   // when it first came
};

struct NetPairOffer
{
    bool          shown = false;
    char          shown_code[NET_PAIR_CODE_DIGITS + 1] = {};
    NetCaps       shown_grants = 0;           // the ticks for whoever types it (kept across codes; the app's default)
    double        shown_since = 0.0;
    bool          request = false;            // a device on this network asks (one at a time)
    bool          request_fresh = false;      // came, or came back with a new code: set here, cleared by the app
    bool          request_retry = false;      // the last code typed there was wrong
    uint32_t      request_peer = 0;
    NetDeviceInfo request_info;
    bool          request_signed = false;
    char          request_code[NET_PAIR_CODE_DIGITS + 1] = {};
    NetCaps       request_grants = 0;         // the ticks (the library's default until the app changes them)
    double        request_since = 0.0;        // when it came (not when it came back, nor its turn)
    NetPairWaiting waiting[NET_MAX_WAITING_PEERS];   // the next ones, in order: up once the request and PAIRED WITH end
    uint32_t      waiting_count = 0;
    bool          done = false;               // PAIRED WITH
    uint32_t      done_peer = 0;
    NetDeviceInfo done_info;                  // as it said in hello (the app may name it as its list does)
    bool          done_signed = false;
    uint8_t       done_key[NET_KEY_SIZE] = {};
    NetCaps       done_here = 0;              // what it may use here
    NetCaps       done_there = 0;             // what it lets us use there, once done_there_known
    bool          done_there_known = false;   // false: NOT KNOWN YET (until its `granted`)
    double        done_since = 0.0;           // what an app with a short-lived listener waits on (piccoletto)
    NetPairNotice notice = NetPairNotice::none;
    double        notice_at = 0.0;
};

// `access`: the app's NetAccess, under its network lock; nullptr when
// networking is off (then only the state changes).

// GENERATE PAIRING CODE: a code with `shown_grants`. False if one is shown
// already, networking is off or the NetAccess couldn't make one.
bool net_pair_offer_show(NetPairOffer* o, NetAccess* access, double now);
// The shown code goes (its mode left, the window closed); its ticks stay.
void net_pair_offer_end_shown(NetPairOffer* o, NetAccess* access);
// The shown code's ticks changed (told to the NetAccess if one is shown).
void net_pair_offer_set_shown_grants(NetPairOffer* o, NetAccess* access, NetCaps grants);
// The ticks of the request from `peer` changed. False if that request isn't
// the one up any more.
bool net_pair_offer_set_request_grants(NetPairOffer* o, NetAccess* access, uint32_t peer, NetCaps grants);
// The request is refused (CANCEL, CLOSE). One waiting comes up at once.
void net_pair_offer_refuse(NetPairOffer* o, NetAccess* access);
// PAIRED WITH is dismissed. A request waiting comes up at once.
void net_pair_offer_end_done(NetPairOffer* o);
// Networking stopped (off, or the listener restarted): the request and the
// shown code were that NetAccess's (those waiting too). The ticks and PAIRED WITH stay.
void net_pair_offer_network_stopped(NetPairOffer* o);
// One NetAccess event: pairing_requested, paired, granted, closed (a request
// gone), pairing_failed, code_expired, code_ended, request_expired; the rest
// are ignored. Returns NET_PAIR_NEWS_* bits.
uint32_t net_pair_offer_take(NetPairOffer* o, const NetAccessEvent* event, double now);

// --- Notices: stable keys ------------------------------------------------------

// The key of the try's notice ("" for none), which each app's strings table
// gives words to: timed_out "net_pair_timed_out", failed "net_pair_failed",
// refused: "net_pair_remove_first" for unknown_host (it paired with us before
// and forgot us: remove it there first), else net_client_refusal_key. A key
// never changes once shipped.
const char* net_pair_try_notice_key(const NetPairTry* t);
// The showing side's: "net_pair_timed_out", "net_refused_wrong_code" (too
// many wrong), "net_pair_failed".
const char* net_pair_offer_notice_key(const NetPairOffer* o);
// The same for a notice already taken out of either side (a gone code's
// words without a NetPairOffer at hand): `refusal` matters only for refused.
const char* net_pair_notice_key(NetPairNotice notice, NetClientRefusal refusal);
// The English words of those keys (logs, an app without a table).
const char* net_pair_try_notice_english(const NetPairTry* t);
const char* net_pair_offer_notice_english(const NetPairOffer* o);
// The line under the boxes while NetPairTry::wrong: "net_pair_wrong_code"
// (INCORRECT CODE, TYPE THE NEW ONE).
const char* net_pair_wrong_code_key();
const char* net_pair_wrong_code_english();
