#pragma once

// Who we are and whom we trust, on disk.
//
// Identity: this device's static key (Noise), made once and kept in its own
// file, readable only by the user (host_fs_write_private_file):
//   secret = <64 hex digits>
// Losing it means every paired device has to pair again; copying it to
// another machine makes that machine this device.
//
// Paired devices: the other side of every pairing, one section each, both
// directions in one record (Andrés, 2026-11-25: one record per device):
//   [device:<public key, 64 hex digits>]
//   name = Ana's phone        what the device calls itself (sent at every connection)
//   kind = piccoletto         piccolo, piccoletto or piccolino (shown; never trusted)
//   grants = gamepad,settings what it may use here (NetCaps; empty = nothing)
//   granted = share           what it lets us use there, as it last said (shown only)
//   signed = true             its build was signed by Multitap when it last connected
//   paired = 2026-11-19
//   address = 192.168.1.10    where we last reached it directly on the LAN (with port;
//   port = 25601              written only when known)
//   beacon = beacon.example   the beacon we last reached it through (only when known;
//                             missing = the app's own beacon setting)
// address, port and beacon (piccoletto kept them in its own hosts.cfg, piccolo
// had none) are only read by builds from 2026-11-30 on; older builds load such
// a file fine (unknown keys are skipped) but drop the three when they save it.
// Older lists migrate on load: "access = <level>" (the ladder before
// 2026-11-25) becomes the set of capabilities that level covered, and
// "own = true" (before access existed) becomes every capability.
// A key is the identity: the name is only shown, never trusted for anything.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "net_address.h"
#include "net_noise.h"

constexpr size_t NET_DEVICE_NAME_MAX = 63;   // bytes of UTF-8
constexpr size_t NET_KEY_ID_SIZE = 8;        // the first bytes of a public key: what discovery shows of it

// What a device may use on another (Andrés, 2026-11-25: independent bits, Q10).
// Each bit is one capability; none implies another. A device offers some
// (what it can serve) and uses some (what it can make use of); what a peer
// gets is the stored grant ∩ what this device offers ∩ what the peer uses.
using NetCaps = uint32_t;
constexpr NetCaps NET_CAP_GAMEPAD = 1u << 0;    // play with its pads (the game's hotkeys too, but only with STREAM as well: piccolo)
constexpr NetCaps NET_CAP_STREAM = 1u << 1;     // receive the game's video and audio (remote play)
constexpr NetCaps NET_CAP_SETTINGS = 1u << 2;   // configure the frontend, browse and load games (was FULL)
constexpr NetCaps NET_CAP_SHARE = 1u << 3;      // read and write files in the shared folders (file transfer)
constexpr NetCaps NET_CAPS_ALL = NET_CAP_GAMEPAD | NET_CAP_STREAM | NET_CAP_SETTINGS | NET_CAP_SHARE;
constexpr uint32_t NET_CAP_COUNT = 4;

// "gamepad,stream,settings,share" (in bit order; "" for none). Unknown bits
// are left out.
std::string net_caps_name(NetCaps caps);
// A comma list of the names above, spaces allowed; "" is nothing. False on
// an unknown name (then *caps is untouched).
bool net_caps_parse(const char* text, NetCaps* caps);
// The set an old ladder level covered (before 2026-11-25): gamepad; stream =
// gamepad + stream; share = gamepad + stream + share; full and owner = all.
bool net_caps_from_level(const char* level, NetCaps* caps);

// What kind of program a device is: shown on screens and used to word them;
// never trusted for anything.
enum class NetAppKind : uint8_t
{
    piccolo = 0,
    piccoletto = 1,
    piccolino = 2,
};
constexpr uint32_t NET_APP_KIND_COUNT = 3;
const char* net_app_kind_name(NetAppKind kind);   // "piccolo", "piccoletto", "piccolino"
bool net_app_kind_parse(const char* name, NetAppKind* kind);

// What a kind of device offers and uses: a device's own word is only known while it's connected, so lists
// and the hello show what its kind serves and can use. piccolo offers
// everything and uses FILE TRANSFER and SETTINGS; piccoletto offers nothing
// and uses GAMEPAD, REMOTE PLAY and SETTINGS; piccolino offers FILE TRANSFER
// and SETTINGS and uses nothing.
NetCaps net_app_kind_offers(NetAppKind kind);
NetCaps net_app_kind_uses(NetAppKind kind);

// English words as the screens show them, for logs and for an app without
// translations (piccolo shows its own translated labels): "PICCOLO";
// "GAMEPAD", "REMOTE PLAY", "SETTINGS", "FILE TRANSFER" (one bit; "-" for
// anything else); a set as "GAMEPAD, REMOTE PLAY" in bit order, "-" for none.
const char* net_app_kind_label(NetAppKind kind);
const char* net_cap_label(NetCaps cap);
std::string net_caps_label(NetCaps caps);

struct NetTrustedDevice
{
    uint8_t       key[NET_KEY_SIZE] = {};
    std::string   name;
    NetAppKind kind = NetAppKind::piccolo;
    NetCaps       grants = 0;          // what it may use here
    NetCaps       granted = 0;         // what it said we may use there (last known)
    bool          signed_build = false;   // last known
    std::string   paired;   // "YYYY-MM-DD"
    // How to reach it again (NetClient fills them when a connection to it is
    // ready): its last direct LAN address (port 0 = never reached directly)
    // and the beacon it was last reached through ("" = never: use the app's).
    NetAddress    address;
    std::string   beacon;
};

struct NetTrust
{
    std::vector<NetTrustedDevice> devices;
};

// One side's copy of the paired devices, and the file it comes from.
struct NetTrustCopy
{
    NetTrust    trust;
    std::string path;
    uint32_t    generation = 0;    // net_trust_generation of this copy
    bool        readable = true;   // the last load of the file worked (else it is never saved over)
};

// One file, two writers: the host side (net_access.h) and the client side
// (net_client.h) of the same device each keep a copy of the paired devices
// (NetTrustCopy), on their own threads. A change is made under the file lock on
// a fresh copy (lock, load, change, save, unlock: net_trust_copy_edit_begin and
// _end), and every save moves the generation on; a side whose copy is older
// loads it again (net_trust_copy_refresh). (A process-wide lock: the file is
// the process's, and the two sides are separate objects that don't know each
// other.)
void     net_trust_file_lock();
void     net_trust_file_unlock();
uint32_t net_trust_generation();

// A name from the wire made safe to show: cut to NET_DEVICE_NAME_MAX at a
// UTF-8 boundary, control characters and line breaks replaced by '_'.
std::string net_name_clean(const char* name);

// Reads the identity at `path`, or makes one and saves it there. False only
// if there's no randomness or it can't be saved (then networking stays off:
// a key that changes every launch would undo every pairing), or the file is
// there and unreadable (net_identity_open_file says which).
bool net_identity_load_or_create(const char* path, NetKeypair* identity);

// How net_identity_open_file went.
enum class NetIdentityLoad : uint8_t
{
    loaded,       // the key in the file
    created,      // there was none: a new key, saved there
    unreadable,   // the file is there (or can't be told: no permission on its
                  // folder) but its key can't be read: nothing is written over
                  // it; the user fixes its permissions or deletes it
    failed,       // no file, and a new key couldn't be made or saved
};

// net_identity_load_or_create, telling an unreadable key (to show the user:
// a new key would undo every pairing) from a failure to make one.
NetIdentityLoad net_identity_open_file(const char* path, NetKeypair* identity);

// Index of the device with this key, or -1.
int32_t net_trust_find(const NetTrust* trust, const uint8_t* key);
// True when a trusted device's key starts with `key_id` (NET_KEY_ID_SIZE
// bytes: what discovery version 3 carries). Not proof of identity (8 bytes,
// unauthenticated on the LAN), only what to show as "paired"; the connection's
// key check decides for real.
bool net_trust_has_key_id(const NetTrust* trust, const uint8_t* key_id);
// Adds a device (or renames an existing one, keeping its grants), dated
// today. Returns its index.
uint32_t net_trust_add(NetTrust* trust, const uint8_t* key, const char* name);
// The name a device sent when it connected; true if it changed (save then).
bool net_trust_rename(NetTrust* trust, uint32_t index, const char* name);
void net_trust_remove(NetTrust* trust, uint32_t index);

// A missing file is an empty list. A file that is there but can't be read
// (or can't be told: its folder can't be entered, host_fs_access) returns false and leaves `trust` as it was (never an empty list: saving that
// would erase every pairing). Malformed sections are logged and skipped.
bool net_trust_load(NetTrust* trust, const char* path);
bool net_trust_save(const NetTrust* trust, const char* path);

// The first load of a side's copy, from `path`. An unreadable file leaves the
// copy as it was, here and in every load below, and forbids saving over the
// file until a load works.
void net_trust_copy_open(NetTrustCopy* copy, const char* path);
// Loads the copy again if the other side saved since. True when it did: the
// indexes the side keeps into `trust.devices` are then old, and it finds its
// devices again by key.
bool net_trust_copy_refresh(NetTrustCopy* copy);
// A change: takes the file lock and loads a fresh copy (its indexes are new,
// as after a refresh). Then the caller changes `trust` and calls _edit_end,
// which saves it and gives the lock back; with nothing to save, only
// net_trust_file_unlock.
void net_trust_copy_edit_begin(NetTrustCopy* copy);
void net_trust_copy_edit_end(NetTrustCopy* copy);

// Before 2026-11-25 a device kept two lists: whom it lets in (devices) and
// whom it goes to (hosts). If the old hosts list at `old_hosts_path` exists,
// its devices join `trust` (those already there keep their record; the rest
// get no grants, and what they grant us is learned at the next connection),
// `trust` is saved to `path` and the old file is renamed to <name>.old.
// False only if saving fails (the old file then stays, to try again).
bool net_trust_merge_old_hosts(NetTrust* trust, const char* path, const char* old_hosts_path);
// The same for a list on disk, as an app does at start: under the file lock,
// `path` is loaded and the old hosts list merged into it only if it read (a
// list that is there but unreadable is not an empty one: merging would save
// over every pairing; the merge waits for a start where it reads). True if
// there was nothing to merge or the merge was saved.
bool net_trust_merge_old_hosts_file(const char* path, const char* old_hosts_path);

// The files a device keeps in its settings folder (both apps the same names).
constexpr const char* NET_IDENTITY_FILE = "net_identity.cfg";   // this device's key
constexpr const char* NET_DEVICES_FILE = "net_devices.cfg";     // the paired devices
constexpr const char* NET_OLD_HOSTS_FILE = "net_hosts.cfg";     // before 2026-11-25 (merged, then .old)

// Opens this device's networking files in `settings_dir`: its identity (made
// the first time: net_identity_load_or_create) and the paired list, with the
// old hosts list merged once (net_trust_merge_old_hosts_file). `devices_path`
// gets the paired list's path, for NetAccess / NetClient. False (logged) only
// if there is no identity: then networking stays off.
bool net_open_identity(const char* settings_dir, NetKeypair* identity, std::string* devices_path);
// net_open_identity, telling how the identity went (net_identity_open_file):
// an unreadable key (to show the user why networking is off) from a failure
// to make one, in one call that reads the key file once. `devices_path` is
// set, and the old hosts list merged, only when the result is loaded or
// created.
NetIdentityLoad net_identity_open(const char* settings_dir, NetKeypair* identity, std::string* devices_path);
