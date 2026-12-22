#include "net_beacon_lookup.h"

#include <mutex>
#include <thread>

// What the lookup's thread and its owner share (heap). The thread touches only
// this, never the owner, which may be gone by the time it finishes.
//
// Exactly one side deletes it:
// - The thread, when it finds `abandoned` after resolving.
// - The owner in every other case: it takes the answer, or abandons one that
//   is already `done` (the thread won't touch it again).
// `lock` makes the decision atomic: the thread sets `done` or reads
// `abandoned` in one locked step, the owner the reverse. `found.name` is
// written before the thread starts and never changes.
struct NetBeaconLookupMail
{
    std::mutex         lock;
    bool               abandoned = false;
    bool               done = false;
    NetBeaconAddresses found;
};

static void lookup_thread(NetBeaconLookupMail* mail)
{
    NetAddress servers[NET_BEACON_MAX_SERVERS];
    uint32_t count = net_address_resolve(mail->found.name.c_str(), NET_BEACON_DEFAULT_PORT, servers);
    mail->lock.lock();
    if (mail->abandoned)
    {
        mail->lock.unlock();
        delete mail;   // the last owner
        return;
    }
    for (uint32_t i = 0; i < count; i++)
    {
        mail->found.servers[i] = servers[i];
    }
    mail->found.count = count;
    mail->done = true;
    mail->lock.unlock();   // the owner's from here
}

void net_beacon_lookup_start(NetBeaconLookup* lookup, const char* name)
{
    net_beacon_lookup_abandon(lookup);
    NetBeaconLookupMail* mail = new NetBeaconLookupMail();
    mail->found.name = name;
    lookup->mail = mail;
#if defined(__EMSCRIPTEN__)
    mail->done = true;
#else
    if (mail->found.name.empty())
    {
        mail->done = true;
        return;
    }
    std::thread(lookup_thread, mail).detach();
#endif
}

bool net_beacon_lookup_pending(const NetBeaconLookup* lookup)
{
    return lookup->mail != nullptr;
}

bool net_beacon_lookup_take(NetBeaconLookup* lookup, NetBeaconAddresses* found)
{
    NetBeaconLookupMail* mail = lookup->mail;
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
    *found = mail->found;
    lookup->mail = nullptr;
    delete mail;   // the thread is finished with it
    return true;
}

void net_beacon_lookup_abandon(NetBeaconLookup* lookup)
{
    NetBeaconLookupMail* mail = lookup->mail;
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
