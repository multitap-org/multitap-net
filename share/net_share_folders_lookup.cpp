#include "net_share_folders_lookup.h"

#include <mutex>
#include <thread>

// What the thread and the owner share (heap), and who deletes it: as
// NetBeaconLookupMail (net_beacon_lookup.cpp). The thread deletes it when it
// finds `abandoned` once it's done, the owner in every other case; `paths` and
// `folders` are the thread's until `done`.
struct NetShareFoldersMail
{
    std::mutex          lock;
    bool                abandoned = false;
    bool                done = false;
    NetShareFolderPaths paths;
    NetShareFolders     folders;
};

#if !defined(__EMSCRIPTEN__)
static void lookup_thread(NetShareFoldersMail* mail)
{
    net_share_set_folders(&mail->folders, &mail->paths);
    mail->lock.lock();
    bool abandoned = mail->abandoned;
    mail->done = true;
    mail->lock.unlock();   // the owner's from here, unless it let go
    if (abandoned)
    {
        delete mail;
    }
}
#endif

void net_share_folders_lookup_start(NetShareFoldersLookup* lookup, const NetShareFolderPaths* paths)
{
    net_share_folders_lookup_abandon(lookup);
    NetShareFoldersMail* mail = new NetShareFoldersMail();
    mail->paths = *paths;
    lookup->mail = mail;
#if defined(__EMSCRIPTEN__)
    net_share_set_folders(&mail->folders, &mail->paths);
    mail->done = true;
#else
    std::thread(lookup_thread, mail).detach();
#endif
}

bool net_share_folders_lookup_take(NetShareFoldersLookup* lookup, NetShareFolders* folders)
{
    NetShareFoldersMail* mail = lookup->mail;
    if (mail == nullptr)
    {
        return false;
    }
    mail->lock.lock();
    bool done = mail->done;
    mail->lock.unlock();
    if (!done)
    {
        return false;
    }
    *folders = mail->folders;
    lookup->mail = nullptr;
    delete mail;   // the thread is finished with it
    return true;
}

void net_share_folders_lookup_abandon(NetShareFoldersLookup* lookup)
{
    NetShareFoldersMail* mail = lookup->mail;
    if (mail == nullptr)
    {
        return;
    }
    lookup->mail = nullptr;
    mail->lock.lock();
    bool done = mail->done;
    mail->abandoned = true;
    mail->lock.unlock();   // not done: the thread deletes it when it finishes
    if (done)
    {
        delete mail;
    }
}
