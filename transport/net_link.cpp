// One peer's encrypted link: finishing, failing and wiping it, the Noise
// handshake on the control channel, then opening and sealing the payloads
// of every channel.

#include "net_link.h"

#include <cstring>

#include "net_wire.h"

// --- finishing, failing and wiping a link -----------------------------------

// The handshake just finished: keep what the session needs, then split.
static void link_ready(NetLink* link)
{
    std::memcpy(link->remote_key, link->noise.rs, NET_KEY_SIZE);
    std::memcpy(link->handshake_hash, link->noise.h, NET_HASH_SIZE);
    net_noise_split(&link->noise, &link->send, &link->receive);
    net_noise_wipe(&link->noise);
    link->state = NetLinkState::ready;
}

void net_link_wipe(NetLink* link)
{
    net_noise_wipe(&link->noise);
    net_cipher_wipe(&link->send);
    net_cipher_wipe(&link->receive);
    link->state = NetLinkState::failed;
}

static NetLinkReceive link_fail(NetLink* link)
{
    net_link_wipe(link);
    return NetLinkReceive::failed;
}

// --- the handshake ----------------------------------------------------------

void net_link_init(NetLink* link, NetNoiseRole role, const NetKeypair* identity)
{
    *link = {};
    // The prologue as bytes (Noise takes bytes; the constant is text).
    uint8_t prologue[32];
    size_t prologue_size = std::strlen(NET_LINK_PROLOGUE);
    for (size_t i = 0; i < prologue_size && i < sizeof(prologue); i++)
    {
        prologue[i] = static_cast<uint8_t>(NET_LINK_PROLOGUE[i]);
    }
    net_noise_init(&link->noise, role, identity, prologue, prologue_size);
}

bool net_link_start(NetLink* link, uint8_t* out, size_t capacity, size_t* out_size)
{
    if (link->state != NetLinkState::handshaking || link->noise.role != NetNoiseRole::initiator ||
        !net_noise_write(&link->noise, nullptr, 0, out, capacity, out_size))
    {
        link_fail(link);
        return false;
    }
    return true;
}

NetLinkReceive net_link_receive_control(NetLink* link, const uint8_t* data, size_t size, uint8_t* reply,
                                        size_t reply_capacity, size_t* reply_size, uint8_t* payload,
                                        size_t payload_capacity, size_t* payload_size)
{
    *reply_size = 0;
    *payload_size = 0;
    if (link->state == NetLinkState::failed)
    {
        return NetLinkReceive::failed;
    }
    if (link->state == NetLinkState::ready)
    {
        if (size < NET_MAC_SIZE || size - NET_MAC_SIZE > payload_capacity ||
            !net_cipher_decrypt(&link->receive, nullptr, 0, data, size, payload))
        {
            // On a reliable, ordered channel a bad message is never noise:
            // someone tampered with it. The link can't be trusted any more.
            return link_fail(link);
        }
        *payload_size = size - NET_MAC_SIZE;
        return NetLinkReceive::message;
    }

    // Handshaking. Handshake payloads aren't used yet (pairing will use them).
    uint8_t handshake_payload[256];
    size_t handshake_payload_size = 0;
    if (!net_noise_read(&link->noise, data, size, handshake_payload, sizeof(handshake_payload), &handshake_payload_size))
    {
        return link_fail(link);
    }
    if (net_noise_my_turn(&link->noise))
    {
        if (!net_noise_write(&link->noise, nullptr, 0, reply, reply_capacity, reply_size))
        {
            return link_fail(link);
        }
    }
    if (net_noise_done(&link->noise))
    {
        link_ready(link);
    }
    return NetLinkReceive::handshake;
}

// --- payloads: opening and sealing ------------------------------------------

// The nonce space of a channel with explicit nonces (net_link.h), and where
// its next / last nonces are kept.
static uint64_t nonce_space(NetChannel channel)
{
    switch (channel)
    {
    case NetChannel::stream:
        return NET_LINK_INPUT_NONCE_BIT | NET_LINK_STREAM_NONCE_BIT;
    case NetChannel::files:
        return NET_LINK_INPUT_NONCE_BIT | NET_LINK_FILES_NONCE_BIT;
    case NetChannel::link:
        return NET_LINK_LINK_NONCE_BITS;
    case NetChannel::input:
    case NetChannel::control:
        break;
    }
    return NET_LINK_INPUT_NONCE_BIT;
}

static uint64_t* nonce_next(NetLink* link, NetChannel channel)
{
    switch (channel)
    {
    case NetChannel::stream:
        return &link->stream_next;
    case NetChannel::files:
        return &link->files_next;
    case NetChannel::link:
        return &link->link_channel_next;
    case NetChannel::input:
    case NetChannel::control:
        break;
    }
    return &link->input_next;
}

static uint64_t* nonce_last(NetLink* link, NetChannel channel)
{
    switch (channel)
    {
    case NetChannel::stream:
        return &link->stream_last;
    case NetChannel::files:
        return &link->files_last;
    case NetChannel::link:
        return &link->link_channel_last;
    case NetChannel::input:
    case NetChannel::control:
        break;
    }
    return &link->input_last;
}

bool net_link_open_unreliable(NetLink* link, NetChannel channel, const uint8_t* data, size_t size, uint8_t* payload,
                              size_t capacity, size_t* payload_size)
{
    *payload_size = 0;
    if (link->state != NetLinkState::ready || channel == NetChannel::control ||
        static_cast<uint32_t>(channel) >= NET_CHANNEL_COUNT || size < NET_LINK_OVERHEAD ||
        size - NET_LINK_OVERHEAD > capacity)
    {
        link->input_dropped++;
        return false;
    }
    uint64_t nonce = net_wire_load_u64(data);
    uint64_t* last = nonce_last(link, channel);
    // A nonce of this channel's space, newer than the last one accepted
    // (files, link: reliable and in order, so strictly increasing holds too).
    if ((nonce & NET_LINK_NONCE_SPACE_MASK) != nonce_space(channel) || nonce <= *last)
    {
        link->input_dropped++;
        return false;
    }
    size_t cipher_size = size - NET_LINK_INPUT_HEADER_SIZE;
    if (!net_cipher_decrypt_at(&link->receive, nonce, nullptr, 0, data + NET_LINK_INPUT_HEADER_SIZE, cipher_size,
                               payload))
    {
        // Unlike control, a bad unreliable packet doesn't kill the link:
        // anyone can send a datagram that looks like ENet's. It's dropped.
        link->input_dropped++;
        return false;
    }
    *last = nonce;
    *payload_size = cipher_size - NET_MAC_SIZE;
    return true;
}

bool net_link_seal(NetLink* link, NetChannel channel, const uint8_t* data, size_t size, uint8_t* out,
                   size_t capacity, size_t* out_size)
{
    *out_size = 0;
    if (link->state != NetLinkState::ready || size > NET_LINK_MAX_PAYLOAD || size + NET_LINK_OVERHEAD > capacity)
    {
        return false;
    }
    if (channel == NetChannel::control)
    {
        net_cipher_encrypt(&link->send, nullptr, 0, data, size, out);
        *out_size = size + NET_MAC_SIZE;
        return true;
    }
    if (static_cast<uint32_t>(channel) >= NET_CHANNEL_COUNT)
    {
        return false;
    }
    uint64_t* next = nonce_next(link, channel);
    uint64_t nonce = *next;
    (*next)++;
    net_wire_store_u64(out, nonce);
    net_cipher_encrypt_at(&link->send, nonce, nullptr, 0, data, size, out + NET_LINK_INPUT_HEADER_SIZE);
    *out_size = NET_LINK_INPUT_HEADER_SIZE + size + NET_MAC_SIZE;
    return true;
}
