# netcode 1.03

**netcode** is a simple protocol for creating secure client/server connections over UDP.

This document describes the standard for this protocol so people can create their own implementations.

## Architecture

There are three main components in the netcode architecture:

1. The backend
2. Dedicated servers
3. Clients

The web backend is a typical web server, for example nginx, which authenticates clients and provides a REST API. Clients are endpoints running the netcode protocol that want to connect to dedicated server instances. Dedicated servers are instances of the server-side portion of the game or application running in data centers or the cloud.

The sequence of operations for a client connect are:

1. A client authenticates with the web backend
2. The authenticated client requests to play a game via REST call to the web backend
3. The web backend generates a _connect token_ and returns it to that client over HTTPS
4. The client uses the connect token to establish a connection with a dedicated server over UDP
5. The dedicated server runs logic to ensure that only clients with a valid connect token can connect to it
6. Once a connection is established the client and server exchange encrypted and signed UDP packets

## General Conventions

**netcode** is a binary protocol. 

All data is written in little-endian byte order unless otherwise specified.

This applies not only to token and packet data, but also to sequence numbers converted to byte array nonce values, and associated data passed in to AEAD encryption primitives.

## Connect Token

A _connect token_ ensures that only authenticated clients can connect to dedicated servers.

The connect token has two parts: public and private.

The private portion is encrypted and signed with a private key shared between the web backend and dedicated server instances.

Prior to encryption the private connect token data has the following binary format.

    [client id] (uint64) // globally unique identifier for an authenticated client
    [timeout seconds] (uint32) // timeout in seconds. negative values disable timeout (dev only)
    [num server addresses] (uint32) // in [1,32]
    <for each server address>
    {
        [address type] (uint8) // value of 1 = IPv4 address, 2 = IPv6 address.
        <if IPV4 address>
        {
            // for a given IPv4 address: a.b.c.d:port
            [a] (uint8)
            [b] (uint8)
            [c] (uint8)
            [d] (uint8)
            [port] (uint16)
        }
        <else IPv6 address>
        {
            // for a given IPv6 address: [a:b:c:d:e:f:g:h]:port
            [a] (uint16)
            [b] (uint16)
            [c] (uint16)
            [d] (uint16)
            [e] (uint16)
            [f] (uint16)
            [g] (uint16)
            [h] (uint16)
            [port] (uint16)
        }
    }
    [client to server key] (32 bytes)
    [server to client key] (32 bytes)
    [user data] (256 bytes) // user defined data specific to this protocol id
    <zero pad to 1024 bytes>

This data is variable size but for simplicity is written to a fixed size buffer of 1024 bytes. Unused bytes are zero padded.

Encryption of the private connect token data is performed with the libsodium AEAD primitive *crypto_aead_xchacha20poly1305_ietf_encrypt* using the following binary data as the _associated data_: 

    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (uint64)          // 64 bit value unique to this particular game/application
    [expire timestamp] (uint64)     // 64 bit unix timestamp when this connect token expires

The nonce used for encryption is a 24 bytes number that is randomly generated for every token.

Encryption is performed on the first 1024 - 16 bytes in the buffer, leaving the last 16 bytes to store the HMAC:

    [encrypted private connect token] (1008 bytes)
    [hmac of encrypted private connect token] (16 bytes)

Post encryption, this is referred to as the _encrypted private connect token data_.

Together the public and private data form a _connect token_:

    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (uint64)          // 64 bit value unique to this particular game/application
    [create timestamp] (uint64)     // 64 bit unix timestamp when this connect token was created
    [expire timestamp] (uint64)     // 64 bit unix timestamp when this connect token expires
    [connect token nonce] (24 bytes)
    [encrypted private connect token data] (1024 bytes)
    [timeout seconds] (uint32)      // timeout in seconds. negative values disable timeout (dev only)
    [num_server_addresses] (uint32) // in [1,32]
    <for each server address>
    {
        [address_type] (uint8) // value of 1 = IPv4 address, 2 = IPv6 address.
        <if IPV4 address>
        {
            // for a given IPv4 address: a.b.c.d:port
            [a] (uint8)
            [b] (uint8)
            [c] (uint8)
            [d] (uint8)
            [port] (uint16)
        }
        <else IPv6 address>
        {
            // for a given IPv6 address: [a:b:c:d:e:f:g:h]:port
            [a] (uint16)
            [b] (uint16)
            [c] (uint16)
            [d] (uint16)
            [e] (uint16)
            [f] (uint16)
            [g] (uint16)
            [h] (uint16)
            [port] (uint16)
        }
    }
    [client to server key] (32 bytes)
    [server to client key] (32 bytes)
    <zero pad to 2048 bytes>

This data is variable size but for simplicity is written to a fixed size buffer of 2048 bytes. Unused bytes are zero padded.

## Challenge Token

Challenge tokens stop clients with spoofed IP packet source addresses from connecting to servers.

Prior to encryption, challenge tokens have the following structure:

    [client id] (uint64)
    [user data] (256 bytes)
    <zero pad to 300 bytes>

Encryption of the challenge token data is performed with the libsodium AEAD primitive *crypto_aead_chacha20poly1305_ietf_encrypt* with the 16-byte hmac of the private connect token the challenge token was generated for as the associated data, a random key generated when the dedicated server starts, and a sequence number that starts at zero and increases with each challenge token generated. The 96 bit nonce is constructed from the sequence number as 12 bytes, with four zero bytes followed by the sequence number written as a 64 bit little-endian value:

    [zero] (uint32)              // bytes 0..3, always zero
    [sequence number] (uint64)   // bytes 4..11, little-endian

Encryption is performed on the first 300 - 16 bytes, and the last 16 bytes store the HMAC of the encrypted buffer:

    [encrypted challenge token] (284 bytes)
    [hmac of encrypted challenge token data] (16 bytes)
    
This is referred to as the _encrypted challenge token data_.

## Connection Key Derivation

The 32-byte _client to server key_ and _server to client key_ carried inside a connect token are per-token root keys and never encrypt packets directly. Instead, each connection attempt derives fresh 32-byte per-connection packet encryption keys from an 8-byte _client salt_ and an 8-byte _server nonce_:

* When a client begins a connection attempt to a server address in a connect token (both on initial connect and when advancing to the next server address in the connect token), it generates a fresh random 8-byte _client salt_ and includes it at the end of every _connection request packet_ it sends for that attempt.

* When a server creates a half-open encryption mapping for a connection request, it generates a fresh random 8-byte _server nonce_ for that mapping and includes it in cleartext in the header of _connection challenge_ and _connection denied_ packets sent for that mapping. When a server rejects a connection request because no client slots are available without creating a mapping, it generates a fresh random 8-byte _server nonce_ for that _connection denied_ packet.

Given the 8-byte _client salt_ and 8-byte _server nonce_, construct the 16-byte HChaCha20 input by concatenation:

    [client salt] (8 bytes)
    [server nonce] (8 bytes)

Derive the two 32-byte per-connection packet keys with the libsodium primitive *crypto_core_hchacha20* using the default Sigma constant (`NULL` constant pointer):

* _connection client to server key_ = `crypto_core_hchacha20( input, token_client_to_server_key, NULL )`
* _connection server to client key_ = `crypto_core_hchacha20( input, token_server_to_client_key, NULL )`

Because each connection attempt draws a fresh _client salt_ and each server draws an independent _server nonce_, retried handshakes and multi-server connect token failovers never share AEAD packet keys.

## Packets

**netcode** has the following packets:

* _connection request packet_ (0)
* _connection denied packet_ (1)
* _connection challenge packet_ (2)
* _connection response packet_ (3)
* _connection keep alive packet_ (4)
* _connection payload packet_ (5)
* _connection disconnect packet_ (6)

The first packet type _connection request packet_ (0) is not encrypted at the packet layer and has the following 1086-byte format:

    0 (uint8) // prefix byte of zero
    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (8 bytes)
    [connect token expire timestamp] (8 bytes)
    [connect token nonce] (24 bytes)
    [encrypted private connect token data] (1024 bytes)
    [client salt] (8 bytes)
    
All other packet types are encrypted. 

Prior to encryption, packet types >= 1 have the following format:

    [prefix byte] (uint8) // non-zero prefix byte
    [sequence number] (variable length 1-8 bytes)
    [server nonce] (8 bytes, packet types 1 and 2 only)
    [per-packet type data] (variable length according to packet type)

The low 4 bits of the prefix byte contain the packet type. 

The high 4 bits contain the number of bytes for the sequence number in the range [1,8]. 

The sequence number is encoded by omitting high zero bytes. For example, a sequence number of 1000 is 0x000003E8 and requires only two bytes to send its value. Therefore, the high 4 bits of the prefix byte are set to 2 and the sequence data written to the packet is:

    0xE8,0x03
    
The sequence number bytes are _reversed_ when written to the packet like so:

    <for each sequence byte written>
    {
        write_byte( sequence_number & 0xFF )
        sequence_number >>= 8
    }
    
After the sequence number comes the per-packet type data:

_connection denied packet_:

    <no data>

_connection challenge packet_:

    [challenge token sequence] (uint64)
    [encrypted challenge token data] (300 bytes)
    
_connection response packet_:

    [challenge token sequence] (uint64)
    [encrypted challenge token data] (300 bytes)

_connection keep-alive packet_:

    [client index] (uint32)
    [max clients] (uint32)
    
_connection payload packet_:

    [payload data] (1 to 1200 bytes)
    
_connection disconnect packet_:
    
    <no data>

The per-packet type data is encrypted using the libsodium AEAD primitive *crypto_aead_chacha20poly1305_ietf_encrypt*. For packet types 3, 4, 5, and 6, the _associated data_ is 22 bytes:

    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (uint64)          // 64 bit value unique to this particular game/application
    [prefix byte] (uint8)           // prefix byte in packet. stops an attacker from modifying packet type.

For packet types 1 (_connection denied packet_) and 2 (_connection challenge packet_), the 8-byte _server nonce_ from the packet header is appended, making 30 bytes of _associated data_:

    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (uint64)          // 64 bit value unique to this particular game/application
    [prefix byte] (uint8)           // prefix byte in packet. stops an attacker from modifying packet type.
    [server nonce] (8 bytes)        // server nonce in packet header.

The 96 bit nonce for packet encryption is constructed from the packet sequence number as 12 bytes, with four zero bytes followed by the sequence number written as a 64 bit little-endian value:

    [zero] (uint32)              // bytes 0..3, always zero
    [sequence number] (uint64)   // bytes 4..11, little-endian

Packets sent from client to server are encrypted with the derived per-connection client to server key.

Packets sent from server to client are encrypted using the derived per-connection server to client key for that client.

Post encryption, packet types >= 1 have the following format:

    [prefix byte] (uint8) // non-zero prefix byte: ( (num_sequence_bytes<<4) | packet_type )
    [sequence number] (variable length 1-8 bytes)
    [server nonce] (8 bytes, packet types 1 and 2 only)
    [encrypted per-packet type data] (variable length according to packet type)
    [hmac of encrypted per-packet type data] (16 bytes)

## Reading Encrypted Packets

The following steps are taken when reading an encrypted packet, in this exact order:

* If the packet size is less than 18 bytes then it is too small to possibly be valid, ignore the packet.

* If the low 4 bits of the prefix byte are greater than or equal to 7, the packet type is invalid, ignore the packet.

* The server ignores packets with type _connection challenge packet_. 

* The client ignores packets with type _connection request packet_ and _connection response packet_.

* If the high 4 bits of the prefix byte (sequence bytes) are outside the range [1,8], ignore the packet.

* Let _header nonce bytes_ be 8 for _connection denied packet_ (1) and _connection challenge packet_ (2), and 0 for all other encrypted packet types. If the packet size is less than 1 + sequence bytes + header nonce bytes + 16, it cannot possibly be valid, ignore the packet.

* If the sequence number is 2^64-1, ignore the packet. This value is reserved by replay protection, and is refused for every encrypted packet type.

* If the packet type fails the replay protection already received test, ignore the packet. _See the section on replay protection below for details_.

* If the per-packet type data fails to decrypt, ignore the packet.

* Advance the most recent replay protection sequence #. _See the section on replay protection below for details_.

* If the decrypted per-packet type data size does not match the expected size for the packet type, ignore the packet.

    * 0 bytes for _connection denied packet_
    * 308 bytes for _connection challenge packet_
    * 308 bytes for _connection response packet_
    * 8 bytes for _connection keep-alive packet_
    * [1,1200] bytes for _connection payload packet_
    * 0 bytes for _connection disconnect packet_

* If all the above checks pass, the packet is processed.

## Replay Protection

Replay protection stops an attacker from recording a valid packet and replaying it back at a later time in an attempt to break the protocol.

To enable replay protection, netcode does the following:

* Encrypted packets are sent with 64 bit sequence numbers that start at zero and increase with each packet sent.

* The sequence number is included in the packet header and can be read by the receiver of a packet prior to decryption.

* The sequence number is used as the nonce for packet encryption, so any modification to the sequence number fails the encryption signature check.

The replay protection algorithm is as follows:

1. Any packet older than the most recent sequence number received, minus the _replay buffer size_, is discarded on the receiver side.

2. If a packet arrives that is within _replay buffer size_ of the most recent sequence number, it is accepted only if its sequence number has not already been received, otherwise it is ignored.

3. After the packet has been successfully decrypted, a) if the packet sequence # is in the replay buffer window that entry is set as received, and b) the most recent sequence number is updated if the packet sequence # is > than the previous most recent sequence number received.

Replay protection is applied to the following packet types on both client and server:

* _connection keep alive packet_
* _connection payload packet_
* _connection disconnect packet_

The replay buffer size is implementation specific, but as a guide, a few seconds worth of packets at a typical send rate (20-60HZ) should be supported. Conservatively, a replay buffer size of 256 entries per-client should be sufficient for most applications.

## Nonce Reuse and Server Restarts

Encrypted packet sequence numbers are used directly as nonces for packet encryption (see _Replay Protection_ above), while per-connection packet keys are derived via HChaCha20 from the connect token's root keys together with a fresh 8-byte _client salt_ and 8-byte _server nonce_ (see _Connection Key Derivation_ above). Together these keep every AEAD `(key, nonce)` pair disjoint:

* Each client connection attempt (including failover to the next server address in a multi-server connect token) draws a fresh 8-byte _client salt_, and each server generates an independent 8-byte _server nonce_, so separate handshake attempts and separate servers never share packet keys.

* Within a single handshake and session on a running server instance, per-client packet sequence numbers start at zero for each client slot, while the server's _global sequence number_, used for packets sent before a client is assigned to a slot (_connection challenge packet_ and _connection denied packet_), is set to 2^63 when the server starts.

The normative requirement is that starting the server sets the global sequence number to 2^63. The value it holds while the server is not running is unspecified, and an implementation may leave it at 2^63 or zero it; what matters is that a start restores the floor. Because per-client sequence numbers start at zero and the global sequence number is at least 2^63 for the whole run, global packets and per-client packets under the same derived server-to-client packet key never share a sequence number during a run.

**In addition, a server MUST reject any connect token that could have been issued before it started**, so a connect token used before an in-memory server restart cannot be replayed after it. The server is configured with the maximum connect token lifetime its deployment issues, and records the time it started. It ignores any connection request whose connect token expire timestamp minus that maximum lifetime is at or before the server start time. A connect token issued before the start always fails this test, because its expire timestamp is at most its issue time plus that lifetime. A connect token issued in the same second the server started also fails it: timestamps are whole seconds, so a connect token issued in the start second cannot be told from one issued earlier in that second, just before a restart. A connect token issued with a full lifetime in any later second always passes it, so the server accepts connections from the second after it starts. This requires no persistent state, and no data beyond the expire timestamp already present in the connection request packet. A connect token deliberately issued with a shorter lifetime than the configured maximum is rejected until the difference has elapsed.

A server MAY also persist the connect token history: it writes the history entries to durable storage, and restores them on start, so that a connect token consumed before the start is refused after it. Persistence is meaningful only together with the consumed state, because a restored entry is only useful if it refuses the address that used the token as well as every other address. It costs durable storage, and is the option to choose when the deployment issues connect tokens with widely varying lifetimes.

A rejected connect token produces the existing behavior, where the connection request is ignored and the client requests a new connect token from the web backend.

## Client State Machine

The client has the following states:

* _connect token expired_ (-6)
* _invalid connect token_ (-5)
* _connection timed out_ (-4)
* _connection response timed out_ (-3)
* _connection request timed out_ (-2)
* _connection denied_ (-1)
* _disconnected_ (0)
* _sending connection request_ (1)
* _sending connection response_ (2)
* _connected_ (3)

The initial state is disconnected (0). Negative states represent error states. The goal state is _connected_ (3).

### Request Connect Token

When a client wants to connect to a server, it requests a _connect token_ from the web backend. 

The following aspects are outside the scope of this standard:

1. The mechanism the client uses to request a connection token from the web backend.

2. The mechanism the web backend uses to determine the set of server addresses to include in a connect token.

Once the client has obtained a connect token, its goal is to establish connection to one of the server addresses in the connect token.

To begin this process, it transitions to _sending connection request_ with the first server address in the connect token.

Before doing this, the client checks that the connect token is valid. If the number of server addresses in the connect token are outside of the range [1,32], or if any address type value in the connect token is not 1 (IPv4) or 2 (IPv6), or if the create timestamp is more recent than the expire timestamp, the client transitions to _invalid connect token_.

### Sending Connection Request

Each time the client enters _sending connection request_ (both on initial connect and when moving on to the next server address in the connect token), it generates a fresh random 8-byte _client salt_ and clears any previously recorded _server nonce_ and derived packet keys.

While in _sending connection request_ the client sends _connection request packets_ carrying that _client salt_ to the server at some rate, like 10HZ, and accepts only _connection challenge_ and _connection denied_ packets from the current server address, authenticating each candidate packet under the server-to-client packet key derived from its _client salt_ and the packet's 8-byte _server nonce_.

When the client receives a valid _connection challenge packet_ from the server, it records the packet's _server nonce_, derives and installs both per-connection packet keys, stores the challenge token data, and transitions to _sending challenge response_. This represents a successful transition to the next stage in the connection process.

All other transitions from _sending connection request_ are failure cases. In these cases the client attempts to connect to the next server address in the connect token (eg. transitioning to _sending connection request_ state with the next server address in the connect token). Alternatively, if there are no additional server addresses to connect to, the client transitions to the appropriate error state as described in the next paragraph.

If a valid _connection denied_ packet is received while in _sending connection request_ the client transitions to _connection denied_. If neither a _connection challenge packet_ or a _connection denied packet_ are received within the timeout period specified in the connect token, the client transitions to _connection request timed out_.

A server rejects a connect token that could have been issued before it started, as described in _Nonce Reuse and Server Restarts_, by ignoring the connection request, which is the same path as any other rejected request. No new client state and no new transition is required, and the client cannot distinguish this case from a server that is unreachable: it retries at its normal rate, moves on to the next server address in the connect token, and finally transitions to _connection request timed out_, or to _connect token expired_ if the whole process outlasts the token. The correct client response is to request a new connect token from the web backend, which is already the response to those states.

### Sending Challenge Response

While in _sending challenge response_ the client sends _challenge response packets_ encrypted under its derived client-to-server packet key to the server at some rate, like 10HZ, and ignores any further _connection challenge packets_.

When the client receives a _connection keep-alive packet_ from the server, it stores the client index and max clients in the packet, and transitions to _connected_.

Any _connection payload packets_ received prior to _connected_ are discarded.

All other transitions from _sending challenge response_ are failure cases. In these cases the client attempts to connect to the next server address in the connect token (eg. transitioning to _sending connection request_ with the next server address in the connect token). Alternatively, if there are no additional servers addresses to connect to, the client transitions to the appropriate error state as described in the next paragraph.

If a valid _connection denied_ packet whose _server nonce_ matches the recorded _server nonce_ is received while in _sending challenge response_ the client transitions to _connection denied_. If neither a _connection keep-alive packet_ or a _connection denied packet_ are received within the timeout period specified in the connect token, the client transitions to _challenge response timed out_.

If the client disconnects after receiving a challenge (while in _sending challenge response_ or _connected_), it sends a number of redundant _connection disconnect packets_ under its derived client-to-server packet key before transitioning to _disconnected_. If the client disconnects while in _sending connection request_, before any _server nonce_ has been authenticated, no _connection disconnect packets_ are sent.

### Connect Token Expired

If the entire client connection process (potentially across multiple server addresses) takes long enough that the connect token expires before successfully connecting to a server, the client transitions to _connect token expired_.

This length of time should be determined by subtracting the create timestamp of the connect token from its expiry timestamp.

### Connected

While _connected_ the client buffers _connection payload packets_ received from the server so their payload data can be delivered to the client application as netcode packets.

While _connected_ the client application may send _connection payload packets_ to the server. In the absence of _connection payload packets_ sent by the client application, the client generates and sends _connection keep-alive packets_ to the server at some rate, like 10HZ.

If no _connection payload packet_ or _connection keep-alive packet_ are received from the server within the timeout period specified in the connect token, the client transitions to _connection timed out_. 

While _connected_ if the client receives a _connection disconnect_ packet from the server, it transitions to _disconnected_.

If the client wishes to disconnect from the server, it sends a number of redundant _connection disconnect packets_ before transitioning to _disconnected_.

## Server-Side Connection Process

### Server-Side Overview

The dedicated server must be on a publicly accessible IP address and port.

The server manages a set of n client slots, where each slot from [0,n-1] represents room for one connected client. 

The maximum number of client slots per-server is implementation specific. Typical uses cases are expected in the range of [2,64] but the reference implementation supports up to 256 clients per-server. 

You may support more clients per-server if your implementation is able to handle them efficiently.

The reference implementation's client ignores a _connection keep-alive packet_ whose max clients is outside [1,256], or whose client index is outside [0, max clients - 1], so it connects only to servers with at most 256 client slots.

### Processing Connection Requests

The server follows these strict rules when processing connection requests:

1. Clients must have a valid connect token to connect.
2. Respond to a client only when absolutely necessary. 
3. Ignore any malformed request as soon as possible, with the minimum amount of work.
4. Make sure any response packet is smaller than the request packet to avoid DDoS amplification.

When a server receives a connection request packet from a client it contains the following data:

    0 (uint8) // prefix byte of zero
    [version info] (13 bytes)       // "NETCODE 1.03" ASCII with null terminator.
    [protocol id] (8 bytes)
    [connect token expire timestamp] (8 bytes)
    [connect token nonce] (24 bytes)
    [encrypted private connect token data] (1024 bytes)
    [client salt] (8 bytes)

This packet is not encrypted at the packet layer, however:

* Only the dedicated server instance and the web backend can read the encrypted private connect token data, because it is encrypted with a private key shared between them.

* The important aspects of the packet such as the version info, protocol id and connect token expire timestamp, are protected by the AEAD construct, and thus cannot be modified without failing the signature check.

* The 8-byte _client salt_ is bound into the per-connection packet keys derived via HChaCha20, so modifying it causes subsequent handshake packets to fail authentication.

The server takes the following steps, in this exact order, when processing a _connection request packet_:

* If the packet is not the expected size of 1086 bytes, ignore the packet.

* If the version info in the packet doesn't match "NETCODE 1.03" (13 bytes, with null terminator), ignore the packet.

* If the protocol id in the packet doesn't match the expected protocol id of the dedicated server, ignore the packet.

* If the connect token expire timestamp is <= the current timestamp, ignore the packet.

* If the connect token expire timestamp minus the maximum connect token lifetime issued by the deployment is at or before the server start time, ignore the packet, as required by _Nonce Reuse and Server Restarts_. This check belongs here, immediately after the expiry check and before the decrypt, because it uses only the unencrypted expire timestamp and so costs nothing on a request that is going to be rejected anyway.

* If the encrypted private connect token data doesn't decrypt with the private key, using the associated data constructed from: version info, protocol id and expire timestamp, ignore the packet.

* If the decrypted private connect token fails to be read for any reason, for example, having a number of server addresses outside of the expected range of [1,32], or having an address type value that is not 1 (IPv4) or 2 (IPv6), ignore the packet.

* If the dedicated server public address is not in the list of server addresses in the private connect token, ignore the packet.

* If a client from the packet IP source address and port is already connected, ignore the packet.

* If a client with the client id contained in the private connect token data is already connected, ignore the packet.

* If the history of connect tokens already used does not admit this connection request, as defined in _Connect Token History_ below, ignore the packet.

* Otherwise, the history holds a pending entry for the private connect token hmac, the packet source IP address and port, and the _client salt_.

* If no client slots are available, then the server is full. Generate a fresh random 8-byte _server nonce_, derive the server-to-client packet key via HChaCha20 from the _client salt_ and _server nonce_, and respond with a _connection denied packet_ carrying that _server nonce_.

* If an unexpired half-open encryption mapping already exists for the packet source IP address and port with the same private connect token hmac and _client salt_, refresh its expiry and keep its existing _server nonce_ and derived packet keys; otherwise generate a fresh random 8-byte _server nonce_, derive the per-connection client-to-server and server-to-client packet keys via HChaCha20 from the _client salt_ and _server nonce_, and add an encryption mapping for the packet source IP address and port holding those derived keys and _server nonce_. This encryption mapping expires in _timeout_ seconds of no packets being sent to or received from that address and port, or if a client fails to establish a connection with the server within _timeout_ seconds.

* If for some reason this encryption mapping cannot be added, ignore the packet.

* Otherwise, respond with a _connection challenge packet_ carrying the encryption mapping's _server nonce_ and increment the _connection challenge sequence number_.

### Connect Token History

The server keeps a history of the connect tokens it has already seen. Each entry holds the private connect token hmac, the packet source IP address and port that presented it, the 8-byte _client salt_, the connect token expire timestamp, the time the entry was created, and a state, which is either _pending_ or _consumed_.

* An entry is created in the _pending_ state when the server accepts a connection request presenting a connect token that is not already in the history.

* An entry becomes _consumed_ when the server accepts the connection response for its connect token and assigns the client to a client slot. The server associates the entry with the connection it is establishing, for example through the encryption mapping it added for that packet source IP address and port, so nothing extra is carried on the wire.

* If the server receives a valid _connection disconnect packet_ from an address with a half-open encryption mapping before a client slot is assigned, it marks that mapping's connect token history entry _consumed_ and removes the encryption mapping.

* A _pending_ entry admits a connection request presenting its connect token from the same packet source IP address and port, with the same 8-byte _client salt_, within _timeout_ seconds of the time the entry was created (when _timeout_ is positive), and no other. Once _timeout_ seconds have elapsed since the entry was created, or if a different _client salt_ is presented, a _pending_ entry admits nothing and is left unchanged. This is what lets a client retransmit its connection request while the handshake is in progress, without reopening the connect token for a second handshake attempt.

* A _consumed_ entry admits nothing. A connection request presenting its connect token is ignored whatever the packet source IP address and port, and whether or not the client is still in its slot. A connect token is therefore usable for exactly one connection, and the keys derived from it encrypt at most one session.

* An entry lives until its connect token expires. Once the entry's connect token expire timestamp has passed, the server may reuse the entry for another connect token, because a request presenting the expired token is already ignored by the expiry check.

* When every entry in the history holds an unexpired connect token, the server ignores a connection request presenting a connect token that is not already in the history. A full history refuses new connect tokens, and never evicts an unexpired entry to make room, so a flood of connect tokens cannot reopen one that has been used.

* An entry's time is set when the entry is created, and is never refreshed afterwards. Neither a retransmitted connection request nor the transition to _consumed_ changes it.

The size of the history is implementation specific. It bounds the number of distinct connect tokens a server accepts within one connect token lifetime, so it should be comfortably larger than the number of client slots.

### Processing Connection Response Packets

When the client receives a _connection challenge packet_ from the server it responds with a _connection response packet_.

The _connection response packet_ contains the following data:

    [prefix byte] (uint8) // non-zero prefix byte: ( (num_sequence_bytes<<4) | packet_type )
    [sequence number] (variable length 1-8 bytes)
    [challenge token sequence] (uint64)
    [encrypted challenge token data] (300 bytes)

The server takes these steps, in this exact order, when processing a _connection response packet_:

* If the _encrypted challenge token data_ fails to decrypt with the private connect token hmac of the encryption mapping the packet was received on as the associated data, ignore the packet. A connection response must belong to the connect token it was sent for.

* If a client from the packet source address and port is already connected, ignore the packet.

* If a client with the client id contained in the encrypted challenge token data is already connected, ignore the packet.

* If no client slots are available, then the server is full. Respond with a _connection denied packet_ carrying the encryption mapping's _server nonce_.

* Assign the packet IP address + port and client id to a free client slot and mark that client as connected.

* Mark the connect token history entry created for the connection request that produced this challenge as consumed.

* Copy across the user data from the challenge token into the client slot so it is accessible to the server application.

* Set the _confirmed_ flag for that client slot to false.

* Respond with a _connection keep-alive_ packet.

### Connected Clients

Once a client is asigned to a slot on the server, it is logically connected. 

The index of this slot is used to identify clients on the server and is called the _client index_.

Packets received by the server from that client's address and port are mapped to that _client index_ and processed in the context of that client.

These packets include:

* _connection keep-alive packet_
* _connection payload packet_
* _connection disconnect packet_

The server buffers _connection payload packets_ received from connected clients client so their payload data can be delivered to the server application as netcode packets.

The server application may also send _connection payload packets_ to connected clients.

In the absence of _connection payload packets_ sent to a client, the server generates and sends _connection keep-alive packets_ to that client at some rate, like 10HZ.

While the _confirmed_ flag for a client slot is false, each _connection payload packet_ sent to that client has a _connection keep-alive packet_ sent before it. This communicates the _client index_ and the _max clients_ to that client, which it needs to transition to a fully connected state.

When the server receives a _connection payload packet_ or a _connection keep-alive packet_ from an unconfirmed client, it sets the _confirmed_ flag for that client slot to true, and stops prefixing _connection payload packets_ with _connection keep-alive packets_.

If the server wishes to disconnect a client, it sends a number of redundant _connection disconnect packets_ to that client before resetting that client slot.

If no _connection payload packet_ or _connection keep-alive packet_ are received from a client within the timeout period specified in the connect token, or the server receives a _connection disconnect_ packet from a client, the client slot is reset and becomes available for other clients to connect to.
