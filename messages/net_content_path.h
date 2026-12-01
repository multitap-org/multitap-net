#pragma once

// The rules for virtual paths, shared by net_content.h (games from a client)
// and net_share.h / net_share_folders.h (files between piccolos): the rules
// every path a device sends goes through before it is near the disk, how a
// path splits into parts and what a shared folder is called.
//
// The host resolves them (net_content_folders.h, net_share_folders.h) and
// refuses anything that isn't inside a shared folder once symlinks and ".."
// are followed: a part that net_content_part_is_safe refuses is refused
// before the disk is touched, and the result is checked with
// host_fs_is_inside.

#include <cstddef>
#include <string>
#include <vector>

constexpr size_t NET_CONTENT_PATH_MAX = 4096;   // bytes of a virtual path (NET_WIRE_TEXT_MAX: any text field)

// One part of a virtual path, before it goes near the disk: not "", "." or
// "..", no '/', '\\', ':' or control characters (a '/' can't come out of
// net_content_split_path, but a name a device lists can have one). On
// Windows also no trailing '.' or ' ' and no device name (CON, PRN, AUX, NUL,
// COM1-9, LPT1-9, any case, with or without an extension): Windows would open
// another file or a device. Elsewhere those are ordinary names ("Mario Bros.").
// Each side checks for its own disk: what it serves and what it takes.
bool net_content_part_is_safe(const std::string* part);

// "ROMS/snes/x.sfc" -> {"ROMS", "snes", "x.sfc"} ("" -> {""}; "a//b" keeps the
// empty part, which net_content_part_is_safe refuses).
void net_content_split_path(const char* path, std::vector<std::string>* parts);

// A shared folder's own name, what a device sees: "/home/ana/roms/" ->
// "roms"; a root ("/", "C:/") has none, so it's shown whole with '_' for
// '/' and ':'.
std::string net_content_folder_name(const std::string* path);
