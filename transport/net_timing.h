#pragma once

// The timers of paired links and of sessions, in one place (Andrés, 2026-12-17:
// "ping cada 150 ms ... reconectando ... 60 s"). The modules that use them
// say how (net_paired_links.h, net_access.h, net_client.h, net_host.h).
//
// The rest are with what they time:
//   - the LAN list, how often it asks and forgets: net_discovery_list.h;
//   - meeting through the beacon and punching: net_beacon.h; its signaling:
//     net_signal.h; WebRTC coming up, its pings and goodbye: net_rtc.h, net_host.h;
//   - the handshake, connections per address: net_session.h;
//   - a pairing step, a request, a shown code: net_access.h, net_pairing.h;
//   - NetClient's presence, its beacon looked up again: net_client.h;
//   - the share link's waits between polls and its presence round (slower than
//     the paired links' one below): net_share_link.h; a copy with nothing
//     moving, a request with no answer: net_share_engine.h, net_share_client.h;
//   - the paired links' thread: net_paired_links.h.
//
// Paired links (net_paired_links.h: a light keepalive per paired host),
// both ends (net_host_peer_set_timeout):
//   - a ping after NET_LINK_PING_MS of silence; unanswered for
//     NET_LINK_TIMEOUT_MS the link is down and the host RECONNECTING on the
//     phone's HOME; not back within NET_LINK_RECONNECTING_SECONDS more,
//     OFFLINE.
//   - a link that went silent, or a try nobody answered, is tried again
//     NET_LINK_RETRY_SECONDS later; one the host refused or closed on
//     purpose waits NET_LINK_BACKOFF_SECONDS, doubled at each refusal in a
//     row up to NET_LINK_BACKOFF_MAX_SECONDS.
//   - through the beacon (WebRTC, a browser): the same ping and timeout
//     (NetHost's own pings over the data channel); a try nobody answered is
//     tried again NET_LINK_REMOTE_RETRY_SECONDS later for the first
//     NET_LINK_REMOTE_QUICK_TRIES, then at a wait that doubles up to
//     NET_LINK_REMOTE_RETRY_MAX_SECONDS (the beacon is asked at each try:
//     Andrés OK'd spacing them out). A slot let go keeps its client (its
//     WebRTC instance) NET_LINK_DROP_SECONDS, NET_LINK_DROP_LATE_SECONDS more
//     at most when its close hasn't finished.
//   - presence through the beacon asked every NET_LINK_PRESENCE_SECONDS.
//
// Sessions (GAMEPAD, REMOTE PLAY, a guest's PLAY, file transfers: every
// connection that isn't a link, once it's in), both ends:
//   - a ping every NET_SESSION_PING_MS when nothing else is acknowledged;
//   - nothing heard for NET_SESSION_SILENT_MS: the session is "silent" (the
//     phone shows CONNECTING held over its screen with a countdown; piccolo
//     gives the device's pads neutral input), and it keeps trying;
//   - nothing heard for NET_SESSION_HOLD_MS: closed (timed out). Until
//     then, traffic that comes back simply continues the session.

#include <cstdint>

constexpr uint32_t NET_LINK_PING_MS = 150;
constexpr uint32_t NET_LINK_TIMEOUT_MS = 1000;
constexpr double   NET_LINK_RECONNECTING_SECONDS = 30.0;
constexpr double   NET_LINK_RETRY_SECONDS = 0.25;
constexpr double   NET_LINK_BACKOFF_SECONDS = 1.0;
constexpr double   NET_LINK_BACKOFF_MAX_SECONDS = 30.0;
constexpr uint32_t NET_LINK_REMOTE_PING_MS = 150;
constexpr uint32_t NET_LINK_REMOTE_TIMEOUT_MS = 1000;
constexpr double   NET_LINK_REMOTE_RETRY_SECONDS = 0.25;
constexpr uint32_t NET_LINK_REMOTE_QUICK_TRIES = 4;
constexpr double   NET_LINK_REMOTE_RETRY_MAX_SECONDS = 3.0;
constexpr double   NET_LINK_DROP_SECONDS = 5.0;
constexpr double   NET_LINK_DROP_LATE_SECONDS = 1.0;
constexpr double   NET_LINK_PRESENCE_SECONDS = 2.0;

// Below the sessions and links (net_host.cpp): every peer's silence is
// counted from the last datagram of any kind that came from it (ENet: seen
// before ENet takes it, acks and pings too; WebRTC: any frame), and a peer
// with a timeout is closed by us once that silence reaches it, the same
// clock the screens' countdowns use. ENet's own timeout is set
// NET_HOST_ENET_TIMEOUT_MARGIN_MS later (a backstop that never fires
// first). A peer we close (net_host_disconnect) gets NET_HOST_CLOSE_GRACE_MS
// for its goodbye: on a dead path it's let go then, never after the
// session's hold.
constexpr uint32_t NET_HOST_ENET_TIMEOUT_MARGIN_MS = 2000;
constexpr uint32_t NET_HOST_CLOSE_GRACE_MS = 1000;
// net_host_destroy waits this long at most (it blocks) for the peers being
// closed to confirm the last message.
constexpr uint32_t NET_HOST_DESTROY_GRACE_MS = 100;

constexpr uint32_t NET_SESSION_PING_MS = 500;
constexpr uint32_t NET_SESSION_SILENT_MS = 1000;
constexpr uint32_t NET_SESSION_HOLD_MS = 60000;
