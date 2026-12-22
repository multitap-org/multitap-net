#pragma once

// A made-up device for the tests of access/.

#include "net_pairing.h"

inline NetDeviceInfo make_info(const char* name, NetAppKind kind, NetCaps offers, NetCaps uses)
{
    NetDeviceInfo info;
    net_device_info_set_name(&info, name);
    info.kind = kind;
    info.offers = offers;
    info.uses = uses;
    return info;
}
