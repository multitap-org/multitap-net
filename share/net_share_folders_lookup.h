#pragma once

// The shared folders looked at without waiting (net_share_set_folders on a
// thread of its own): a folder on a network drive whose server is gone holds
// each question for seconds, and piccolo's first frame waited for all of them
// (Andrés, 2026-12-29). As net_beacon_lookup.h: a detached thread nobody waits
// for, one owner, on one thread (or under its own lock).

#include "net_share_folders.h"

struct NetShareFoldersMail;   // net_share_folders_lookup.cpp

struct NetShareFoldersLookup
{
    NetShareFoldersMail* mail = nullptr;   // the lookup asked for and not taken yet
};

// Looks at `paths` (copied); one still pending is let go. In a browser it's
// done at once (its files are in memory).
void net_share_folders_lookup_start(NetShareFoldersLookup* lookup, const NetShareFolderPaths* paths);

// True once, when they are there: in `*folders`.
bool net_share_folders_lookup_take(NetShareFoldersLookup* lookup, NetShareFolders* folders);

// Lets go of the pending one, if any. Its owner calls this before it goes away.
void net_share_folders_lookup_abandon(NetShareFoldersLookup* lookup);
