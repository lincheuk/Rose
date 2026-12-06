# Bud protocol, version 1

This document specifies Bud as implemented by this crate. Sections 1 to 11 are the
transport layer: the keys, the handshake, the mapping onto QUIC, the datagram mask and
the rules by which a server stays silent. Sections 13 to 17 are the proxy layer that
runs on the streams and datagrams of a connection: the hello and settings exchanged in
the handshake, TCP relay streams, the UDP relay in QUIC DATAGRAM frames, the treatment
of QUIC flows inside the tunnel, and congestion control. It is meant to be sufficient
for an independent implementation.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. All multi-byte
integers are big-endian unless stated otherwise. `a || b` is concatenation, `x[i..j]`
is the byte range from offset `i` (inclusive) to `j` (exclusive). String literals are
ASCII without a terminator.

Section 12 lists what the design calls for and this version does not implement, and
every place where the implementation differs from the design document.

## 1. Overview

Bud is QUIC version 1 (RFC 9000, RFC 9001, RFC 9002, RFC 9221) with these changes:

1. The version field of long headers is `0x42756401`.
2. The TLS 1.3 handshake is replaced by a two-message handshake (section 4) carried in
   CRYPTO frames. All packet protection keys come from it (section 5).
3. Initial packet keys are derived from the server's public key and the client's first
   destination connection id, not from a public salt (section 5.2).
4. Every UDP datagram is masked (section 7), and every packet is padded so that the
   mask always applies (section 6).
5. Retry, address validation tokens, version negotiation and stateless reset are not
   used. A server sends nothing in response to anything it cannot authenticate
   (section 8).

Everything not mentioned here is unchanged QUIC: packet and frame formats, packet
number encoding, header protection, loss recovery, congestion control, flow control,
streams, DATAGRAM frames, connection migration, path MTU discovery, key update.

## 2. Primitives

| Name | Definition |
|---|---|
| `H(x)` | BLAKE2s with 32-byte output, unkeyed (RFC 7693) |
| `HMAC(k, x)` | HMAC (RFC 2104) over `H`, block size 64 bytes |
| `kdf1(k, x)` | `HMAC(HMAC(k, x), 0x01)` |
| `kdf2(k, x)` | `t = HMAC(k, x)`; `o1 = HMAC(t, 0x01)`; `o2 = HMAC(t, o1 \|\| 0x02)`; result `(o1, o2)` |
| `kdf3(k, x)` | as `kdf2`, plus `o3 = HMAC(t, o2 \|\| 0x03)`; result `(o1, o2, o3)` |
| `DH(sk, pk)` | X25519 (RFC 7748). An all-zero result MUST be treated as failure |
| `SEAL(k, ad, p)` | ChaCha20-Poly1305 (RFC 8439), 32-byte key `k`, nonce of twelve zero bytes, associated data `ad`; output is ciphertext followed by the 16-byte tag |
| `OPEN(k, ad, c)` | inverse of `SEAL`; fails if the tag does not verify |

`kdf1`, `kdf2` and `kdf3` are the HKDF of the Noise framework with one, two and three
outputs. Every key given to `SEAL` is used for exactly one message, which is why the
nonce is constant.

## 3. Keys

* **Server key.** An X25519 key pair `(S_priv, S_pub)`. `S_pub` is part of every client's
  configuration.
* **User key.** `UK`, 32 bytes, one per user, known to that user and the server. It
  SHOULD be random. This crate also offers a derivation from a high-entropy secret
  string (a UUID, a generated password): `UK = H("bud user key" || 0x00 || secret)`.
  This is a plain hash, so `secret` MUST NOT be a low-entropy password.
* **User id.** `uid = H(UK || "bud uid")[0..8]`. The server finds `UK` by `uid`.
* **Deployment key.** `DK = H(S_pub || "bud deploy")`. Everybody who has `S_pub` can
  compute it. From it:
  * mask key `MK = kdf1(DK, "bud mask")[0..16]`;
  * Initial secret for a connection id `c`: `kdf1(DK, "bud initial" || c)`;
  * Retry integrity key `kdf1(DK, "bud retry")` (reserved, see section 5.6).

Keys are exchanged as text in base64 with the URL-safe alphabet and no padding
(RFC 4648 section 5): 43 characters for 32 bytes.

## 4. Handshake

The handshake is a custom variant of Noise NK with an encrypted identity hint and a
pre-shared key. It is not one of the named Noise patterns.

```
<- s
-> e, es, [hint], psk, payload1          message 1
<- e, ee, payload2                       message 2
```

### 4.1 State

Both sides keep a chaining key `ck` and a handshake hash `h`, 32 bytes each.
`MixHash(x)` means `h = H(h || x)`.

```
ck = H("Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s")
h  = H(ck || "bud prologue" || 0x42756401 || S_pub || ts)
MixHash(S_pub)
```

`ts` is the client's clock in seconds since the Unix epoch, truncated to 32 bits, as
sent in message 1. `0x42756401` is the four-byte version number.

### 4.2 Message 1 (client to server)

`E_c` is a fresh X25519 key pair, `e_c` its public key.

```
MixHash(e_c)
ck        = kdf1(ck, e_c)
(ck, k1)  = kdf2(ck, DH(E_c, S_pub))
hint      = SEAL(k1, h, uid || flags)             26 bytes
MixHash(hint)
(ck, t, k2) = kdf3(ck, UK)
MixHash(t)
sealed1   = SEAL(k2, h, payload1)
MixHash(sealed1)
early_secret = kdf1(ck, h || "bud 0rtt")
```

Wire format:

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `ts` |
| 4 | 32 | `e_c` |
| 36 | 26 | `hint` (10 bytes of ciphertext, 16 of tag) |
| 62 | 2 | length of `sealed1` in bytes |
| 64 | n | `sealed1` |

`flags` is 16 bits. In this version it is the identifier of the packet AEAD the client
chose for everything after the Initial packets: `0` AES-128-GCM, `1` ChaCha20-Poly1305.
A server MUST drop a message 1 with any other value.

`payload1`:

| Length | Field |
|---|---|
| 2 | length `p` of the transport parameters |
| p | the client's QUIC transport parameters (RFC 9000 section 18 encoding) |
| rest | client hello: application bytes, at most 512 |

The length of `sealed1` MUST be between 16 and 1040 (a payload of at most 1024 bytes).

The server computes the same values with `DH(S_priv, e_c)`, opens `hint`, looks `UK` up
by `uid`, and opens `sealed1`. The client's transport parameters MUST contain
`initial_source_connection_id` with a zero-length value and MUST NOT contain
parameters reserved for servers.

### 4.3 Message 2 (server to client)

`E_s` is a fresh X25519 key pair, `e_s` its public key.

```
MixHash(e_s)
ck        = kdf1(ck, e_s)
(ck, k3)  = kdf2(ck, DH(E_s, e_c))
sealed2   = SEAL(k3, h, payload2)
MixHash(sealed2)
```

Wire format: `e_s` (32 bytes), the length of `sealed2` (2 bytes), `sealed2`.

`payload2`:

| Length | Field |
|---|---|
| 1 | server flags; bit 0 (`0x01`) set: 0-RTT data was accepted. Other bits are zero and ignored |
| 2 | length `p` of the transport parameters |
| p | the server's QUIC transport parameters |
| rest | server settings: application bytes, at most 512 |

### 4.4 Secrets

After message 2, with the final `ck` and `h`:

```
handshake_client = kdf1(ck, h || "bud hs c")
handshake_server = kdf1(ck, h || "bud hs s")
app_client       = kdf1(ck, h || "bud app c")
app_server       = kdf1(ck, h || "bud app s")
exporter         = kdf1(ck, h || "bud exp")
```

`early_secret` depends on `S_priv`, `UK` and `e_c` only; it has no forward secrecy and
does not depend on any connection id. All other secrets also depend on both ephemeral
keys.

### 4.5 Timestamp

A server MUST drop a message 1 whose `ts` differs from its own clock by more than 120
seconds, computed as a 32-bit wrapping difference. Because `ts` is part of the
prologue, changing it invalidates `hint` and `sealed1`: a recorded message cannot be
re-stamped.

### 4.6 Placement in QUIC

* Message 1 is the whole CRYPTO stream of the client's Initial packet number space,
  starting at offset 0. It MUST fit in the client's first Initial packet.
* Message 2 is the whole CRYPTO stream of the server's Initial space.
* Each side additionally sends exactly one byte, `0x01` (the *finish byte*), as the
  CRYPTO stream of its Handshake space.
* No CRYPTO data is sent in the application space. Receiving any is a
  PROTOCOL_VIOLATION.

Key availability, in order:

| Side | Event | Keys that become available |
|---|---|---|
| client | message 1 written | 0-RTT send keys |
| server | message 1 verified | 0-RTT receive keys (unless 0-RTT is refused); writes message 2; Handshake keys; writes its finish byte; 1-RTT keys |
| client | message 2 processed | Handshake keys |
| client | server's finish byte received | writes its own finish byte; 1-RTT keys; handshake complete |
| server | client's finish byte received | handshake complete; sends HANDSHAKE_DONE |

The client MUST NOT send its finish byte before it has received the server's. As with
the TLS Finished messages this ordering lets the server take the client's finish byte
as proof that its own Handshake flight arrived, and stop retransmitting it.

A finish byte is only accepted after at least one Handshake packet from the peer has
been authenticated. CRYPTO bytes that arrive after the handshake message but before
that are Initial-level data, which is not authenticated (section 10), and are ignored.

The server considers the client *confirmed* (not a replay) as soon as it has
authenticated one Handshake packet from it: the Handshake keys cannot be derived
without the private key of `e_c` and `UK`.

## 5. Packet protection

### 5.1 Keys from a secret

For a 32-byte secret `s` and an AEAD:

```
key = kdf1(s, "bud key")[0..16]   for AES-128-GCM
key = kdf1(s, "bud key")          for ChaCha20-Poly1305 (32 bytes)
iv  = kdf1(s, "bud iv")[0..12]
hp  = kdf1(s, "bud hp")[0..16]    for AES-128-GCM
hp  = kdf1(s, "bud hp")           for ChaCha20-Poly1305 (32 bytes)
```

Packets are protected exactly as in RFC 9001: the AEAD nonce is `iv` XOR the packet
number (as a 12-byte big-endian value, i.e. XORed into the last 8 bytes), the
associated data is the packet header, and header protection is AES-128-ECB
(RFC 9001 section 5.4.3) or ChaCha20 (section 5.4.4) of the 16 bytes that start 4
bytes after the start of the packet number field.

| Packets | Sender's secret | AEAD |
|---|---|---|
| Initial, client | `kdf1(I, "bud init c")` | AES-128-GCM |
| Initial, server | `kdf1(I, "bud init s")` | AES-128-GCM |
| 0-RTT | `early_secret` | chosen by the client |
| Handshake | `handshake_client` / `handshake_server` | chosen by the client |
| 1-RTT | `app_client` / `app_server` | chosen by the client |

### 5.2 Initial secret

`I = kdf1(DK, "bud initial" || dcid)` where `dcid` is the destination connection id of
the client's first Initial packet. That id MUST be 16 bytes from a cryptographically
secure random source, new for every connection attempt: Initial keys are a function of
`DK` and this id only.

Initial packets are therefore readable and forgeable by everyone who has `S_pub`, and
by nobody else.

### 5.3 Key update

Key update works as in RFC 9001 section 6. The secret of the next key phase is
`kdf1(s, "bud ku")` for the current secret `s` of each direction; the packet key and IV
are derived from it as in section 5.1. The header protection key does not change.

AEAD usage limits are those of RFC 9001 section 6.6 (confidentiality 2^23 packets for
AES-128-GCM and 2^62 for ChaCha20-Poly1305; integrity 2^52 and 2^36).

### 5.4 Exporter

Keying material of `n <= 8160` bytes for a `label` and `context` (each at most 65535
bytes) is the first `n` bytes of `T(1) || T(2) || ...` with

```
T(i) = HMAC(exporter, len16(label) || label || len16(context) || context || i)
```

where `len16` is a 16-bit length and `i` a single byte.

### 5.5 Connection ids

* The client's first destination connection id: 16 random bytes (section 5.2).
* The client uses a zero-length connection id of its own. The source connection id of
  every long-header packet a client sends is empty, and short-header packets from the
  server carry no connection id. A client therefore needs one UDP socket per connection.
* Server connection ids are exactly 8 bytes. How the server builds them is its own
  business; they are opaque to clients. This implementation uses
  `nonce(4, random) || AES-128(K, nonce || 0^12)[0..4]` with a key `K` that is random
  per server process and unrelated to `DK`, so that packets with made-up ids can be
  discarded before any connection lookup.

### 5.6 Things that are not used

* **Retry.** Servers never send Retry packets, and clients ignore them. The integrity
  tag is nevertheless defined, for a future version: the first 16 bytes of
  `HMAC(kdf1(DK, "bud retry"), len8(odcid) || odcid || packet)`.
* **Tokens.** NEW_TOKEN frames are not sent. The token field of Initial packets is
  always empty.
* **Version negotiation.** There is one version. Version Negotiation packets are
  neither sent nor acted upon.
* **Stateless reset.** Servers never send one, and clients never send one either
  (section 8.2). A client therefore cannot be told that a server lost its state, and
  QUIC's idle timeout does not tell it: the timer is restarted by what the client
  itself sends, keep-alives included. A client SHOULD give a connection up when it
  keeps sending and receives nothing at all. This implementation does so after 15
  seconds (`dead_peer_timeout`), measured from the first frame it sent that has to be
  acknowledged and that no frame was received after, and opens a new connection for
  the next request. Received frames are counted, not datagrams: a frame comes out of
  a packet that decrypted, while datagrams that pass section 8.2 can be made up by
  whoever can send with the server's address. A server that is shut down in an
  orderly way closes its connections with CONNECTION_CLOSE, which a client acts on
  at once. What a client sees of a server that went away:

  | The server | A client with traffic | An idle client |
  |---|---|---|
  | was shut down in an orderly way | at once | at once |
  | was killed, lost its state or changed address | 15 s after it last heard of it | its next keep-alive (15 to 25 s) plus 15 s |

  A client with a port set leaves a port that stopped answering after about 2 seconds
  (section 8.3) and gives the server up, as above, when no port answered for 15
  seconds.
* **ECN.** Senders MUST NOT set ECN codepoints in the IP header.

### 5.7 Transport parameters and 0-RTT

A client that sends 0-RTT data has not seen the server's transport parameters yet. It
assumes these values:

| Parameter | Value |
|---|---|
| `initial_max_data` | 1048576 |
| `initial_max_stream_data_bidi_local` | 2097152 |
| `initial_max_stream_data_bidi_remote` | 2097152 |
| `initial_max_streams_bidi` | 64 |
| `max_datagram_frame_size` | 1200 |
| `initial_max_streams_uni`, `initial_max_stream_data_uni` | 0 |
| everything else | the default of RFC 9000 |

The values a server sends in message 2 MUST NOT be lower than these. A client MUST
treat lower values as a connection error when 0-RTT was accepted.

A stream that the client opened before the handshake completed keeps the assumed
per-stream credit of 2097152 bytes; the `initial_max_stream_data_*` values of message 2
apply to streams opened afterwards. Only a MAX_STREAM_DATA frame raises the credit of
the earlier streams. A server MUST send one for such a stream before the client has
used up the assumed credit, whatever window the server advertised in message 2. (An
implementation that sends MAX_STREAM_DATA whenever one eighth of its stream window was
consumed satisfies this with a window of at most 16777216 bytes; this implementation
refuses a larger `stream_receive_window`.)

A server that refuses 0-RTT (flag bit 0 clear) cannot open 0-RTT packets and discards
them; the client then discards the state of everything it sent before the handshake
completed, and what it sent has to be sent again. The proxy client of this
implementation does that itself: it keeps what was written to streams of the first
flight (at most the 1048576 bytes of `initial_max_data`) and the first datagrams
until the server's verdict is known, and after a refusal opens the streams again and
brings them to the same state, without the application noticing.

0-RTT data is not forward secret, and its replay protection is that of section 9.

### 5.8 Path MTU

The initial UDP payload size is 1232 bytes. Path MTU discovery (RFC 8899) MAY raise it.

## 6. Packet padding

The mask of section 7 needs every datagram to be at least 32 bytes long, or 48 if it
starts with a long header. A sender MUST therefore pad every packet with PADDING frames
so that, with `pn_offset` the offset of the packet number field in the packet,

```
packet length >= pn_offset + 4 + 27      long headers, and short headers without
                                         a destination connection id
packet length >= pn_offset + 4 + 19      short headers with an 8-byte destination
                                         connection id
```

This yields 32 bytes for every short-header packet and at least 48 for every
long-header packet. A sender SHOULD add a per-packet random number of 0 to 15 bytes to
the minimum, so that packets with little content (bare acknowledgements) do not all
have the same length. Receivers MUST NOT depend on the extra padding.

QUIC's own rule that datagrams carrying Initial packets are at least 1200 bytes long
is unchanged.

## 7. Datagram mask

The mask is applied to every UDP datagram after QUIC packet protection and removed
before QUIC processing. It never changes the length of a datagram. Datagrams are
handled one by one, also when the operating system batches them.

Let `d` be a datagram of `n` bytes and `sample = d[n-16..n]` (the AEAD tag of the last
packet in the datagram).

**Sending.**

* If the first byte of `d` has its top bit clear (short header): `n` MUST be at least
  32. Replace `d[0..16]` by `d[0..16] XOR AES-128(MK, sample)`.
* Otherwise (long header): `n` MUST be at least 48. Replace `d[0..n-16]` by its XOR
  with the first `n-16` bytes of the keystream
  `AES-128(MK, sample) || AES-128(MK, sample+1) || AES-128(MK, sample+2) || ...`
  where `sample` is read as a 128-bit big-endian integer and the additions wrap
  modulo 2^128 (AES-128 in CTR mode with `sample` as the initial counter block).

A datagram that is too short MUST NOT be sent.

**Receiving.** Drop datagrams shorter than 32 bytes. Compute `b = AES-128(MK, sample)`.
If the top bit of `d[0] XOR b[0]` is clear, the datagram is short-header: XOR `d[0..16]`
with `b`. Otherwise it is long-header: drop it if `n < 48`, else XOR `d[0..n-16]` with
the keystream above (whose first block is `b`).

The last 16 bytes of a datagram are never changed. They are the output of an AEAD
under a key the observer does not have, so `sample` does not repeat and is not
predictable, and the mask is a fresh pseudo-random string for every datagram.

For someone who does not know `S_pub`, every datagram is indistinguishable from random
bytes of the same length. For someone who does, the mask is transparent.

## 8. What a server accepts

A server unmasks every received datagram and then applies the rules below to every
QUIC packet in it, not to the first one only: a QUIC endpoint hands all packets of a
datagram to the connection of the first, and a connection reacts to some packets no
client sends. A datagram in which any packet does not pass is dropped as a whole: no
reply of any kind is sent, and nothing is logged to the peer. Only datagrams that pass
are processed as QUIC. Bytes behind the last packet that are not a packet fail the
rules like any other packet.

1. **Short header.** The second bit of the first byte MUST be set (the fixed bit of
   QUIC version 1), and the 8 bytes after the first byte MUST be a connection id the
   server recognises as its own.
2. **Long header.** The header MUST parse, with the second bit of its first byte set
   (the fixed bit of QUIC version 1); the version MUST be `0x42756401`; the source
   connection id MUST be empty. Then, by packet type:
   * *Initial with a 16-byte destination connection id*, as the first packet of a
     datagram: a first flight, section 8.1. Behind another packet it is dropped: an
     endpoint creates connections from the first packet only.
   * *Initial or Handshake with another destination connection id*: the token (for
     Initial) MUST be empty and the destination id MUST be one the server issued.
   * *0-RTT*: the destination connection id MUST be the 16-byte id of a verified first
     flight whose handshake is still in progress, and the datagram MUST come from the
     address and port that flight was verified from.
   * *Retry*: dropped.

Further requirements on the server:

* A short-header packet that matches no connection MUST be dropped, never answered
  with a stateless reset.
* A connection attempt MUST only be accepted or silently ignored. It MUST NOT be
  refused or answered with Retry, since both produce packets.
* Until the client's address is validated the server sends at most three times the
  bytes it received from it (RFC 9000 section 8.1), counting only datagrams that
  passed the rules above.

### 8.1 First flight

In order; any failure drops the datagram:

1. The datagram is at least 1200 bytes long and the token field is empty.
2. The Initial packet decrypts under the keys of section 5.2 for its destination
   connection id, with zero reserved bits. Its frames are only PADDING, PING and
   CRYPTO; the CRYPTO frames are contiguous from offset 0 and contain exactly one
   well-formed message 1 (section 4.2), nothing less and nothing more.
3. `ts` is within the window (section 4.5).
4. Replay check (section 9), by `e_c`:
   * unknown: continue with step 5;
   * known with the same destination connection id, handshake still in progress, from
     the address and port the flight was verified from: this is QUIC retransmitting
     the flight; pass it on without further checks;
   * otherwise: drop.
5. `DH(S_priv, e_c)`, open `hint`, find the user, open `sealed1`.
6. `flags` names a known AEAD; the transport parameters parse and satisfy section 4.2;
   the server settings for this connection are at most 512 bytes.
7. Record the flight (section 9). If it cannot be recorded, drop.

Steps 1 to 4 need no public-key operation. Step 2 fails for everybody who does not
know `S_pub`.

The remaining part of the datagram (normally a 0-RTT packet) is checked before step 1,
so that a flight is only recorded when the whole datagram reaches QUIC: every packet
in it MUST be a 0-RTT packet with the destination connection id of this flight,
version `0x42756401` and no source connection id. Such a packet passes although the
flight is not on record yet, and nothing else does: a client has no other keys when it
sends its first flight, and a packet of another connection has no place in the
datagram.

So until its handshake is over, a server takes a first flight and its 0-RTT packets
from one address only, the one the flight was verified from. They are all a sender can
make without message 2 (every other key depends on `e_s`, section 4.4), and message 2
goes to that address: the connection that begins with a flight is at the address of
the flight, and its handshake completes for somebody who receives there or not at all.
For a client whose address changes before the handshake is over the attempt fails, as
it does in QUIC, which allows no change of address before the handshake is confirmed
(RFC 9000 section 9).

### 8.2 What a client accepts

A client drops every datagram whose source address is not the server's IP address, or
whose source port is not the server's port or, for a client with a port set (section
8.3), one of the ports of that set. It also drops every datagram that contains, in first place
or behind other packets, a long-header packet that does not parse or lacks the fixed
bit, whose version is not `0x42756401`, whose type is neither Initial nor Handshake (a
server sends no 0-RTT packets and, in this version, no Retry), or whose destination
connection id is not empty. A short-header packet MUST have the fixed bit set, and it
ends the check: it is the rest of the datagram. The check covers all packets because
a Version Negotiation packet (version 0) behind a harmless one would otherwise end a
handshake that has not authenticated anything yet.

A client is as silent as a server towards anything that is not its connection:

* Once the handshake completed (the finish byte of section 4.6 was read), a client
  MUST drop every Initial packet. The server sends none from then on, so what arrives
  is a replay or made up.
* Once its connection ended, for whatever reason, a client MUST drop every datagram
  for as long as it keeps the socket open, and it SHOULD close the socket.

Both rules exist because a QUIC endpoint answers a packet it cannot attribute to a
connection with a stateless reset, and that answer would tell somebody who replays a
recorded datagram of the server to the client's address that a Bud client is (or was)
there. A client never sends a stateless reset.

### 8.3 Port sets

A server MAY accept datagrams on several UDP ports of one address, and a client MAY be
given those ports as a set. Nothing in a datagram changes: no field names the port a
datagram was sent to, the set is configuration on both sides, and a client without a
set works with a server that has one (it uses one of the ports).

Server:

* Sections 8 and 8.1 apply to every port. A connection is not bound to a port.
* A server MUST send each datagram for a client address from the port on which it last
  received a datagram from that address that passed section 8, and MUST accept the
  datagrams of a connection on any of its ports at any time.

Client:

* A client with a port set sends each datagram to one port of the set, its **current
  port**. The first one is drawn uniformly at random from the set, every later one
  uniformly from the other ports. The choice is not derived from any key and is not
  signalled. The current port changes only immediately before a datagram is sent to the
  new one, so a client that has nothing to send does not change port.
* A client MAY change port on a schedule once the handshake completed (default: after a
  time drawn uniformly between 24 and 36 seconds, drawn anew for every change).
* A client SHOULD leave its current port
  (a) when at least 3 datagrams were sent to it, at least 2 seconds passed since the
  third, and no datagram from that port was accepted in between (the **datagram
  rule**); and
  (b) when frames that must be acknowledged were sent and no packet was newly
  acknowledged for 2 seconds (the **acknowledgement rule**).
  (This implementation looks every 100 ms at how many such frames were sent and how
  many packets were acknowledged, and counts the 2 seconds from the first look that
  finds more frames sent and nothing more acknowledged. Frames sent between an
  acknowledgement and the look that finds it start no count of their own, since the
  two numbers do not say whether that acknowledgement covered them; if it did not,
  the count starts with their first retransmission, one probe timeout later.)
  Datagrams accepted from other ports of the set are processed, but do not count for
  (a). Rule (a) notices a port that is blocked in both directions, or towards the
  client. Rule (b) notices one that is blocked towards the server only: what the
  server still sends keeps arriving from that port, so (a) does not apply, but nothing
  the client sends is acknowledged.
* A client SHOULD pass over a port it left under (a) or (b) for 600 seconds, once the
  port chosen after it answered, while other ports remain. (Without the condition a
  server that is down would put every port on the list.) When every other port is
  passed over, the next one is drawn from all of them.
* The rules apply during the handshake as well: a client whose first port is dead
  retransmits its first flight to another port. The scheduled change does not.

Neither QUIC endpoint is told about a change. For the server a change of port is not a
change of the client's address, unless something on the path derives the client's
source port from the destination port (a symmetric address mapping, or a redirect rule
on the server's host that leads several ports to one): then every change is a
connection migration (section 10) with its path validation, and a change during the
handshake makes the attempt fail. A server that listens on the ports itself avoids
the second case.

The two rules only work while the client sends. A client that only receives (a
download, whose acknowledgements ask for no acknowledgement themselves, or a UDP flow
that only arrives) sends the probe of section 15.2 about once per second while data
arrives, and once more after it stopped.

**The first datagram on a new port.** After seconds on a port that carries one
direction only, the sender of the data has a full congestion window, and its QUIC
retransmission timer has backed off to seconds: left alone, the client's first
datagram to the new port, or the server's first one from it, would be that timer's.
So both sides send at once, past the congestion window:

* A client that leaves a port under rule (b) SHOULD send a probe (section 15.2) to the
  new port right away.
* A server that receives a datagram of a connection on another port than the one it
  last heard that client on SHOULD at once send what it has to send (acknowledgements
  included), and a probe after it. The acknowledgement of that probe is what tells a
  server with nothing left to send that its last packets were lost.

Each of the two is bounded to a few datagrams (this implementation: 2 beyond what is
in flight, at most once in 250 ms per connection), since a change of the server's reply
port can be forced from outside (section 10).

## 9. Replay protection

The server keeps a table of verified first flights, keyed by `e_c`, each with the
destination connection id of the flight and a state:

* *pending*: verified, connection not yet created;
* *active*: the handshake is in progress;
* *finished*: the handshake completed or failed.

An entry is created in step 7 of section 8.1, and only then, so that parties without a
valid user key cannot fill the table. A destination connection id that is already in
the table cannot be recorded again. Each entry creates at most one connection. Entries
are kept for 300 seconds, which is more than twice the timestamp window: by the time an
entry is forgotten, its message 1 is rejected by its timestamp.

When the table is full, new first flights are dropped until entries expire.

A server that loses the table (a restart) can be made to accept a replayed first flight
for as long as its timestamp is within the window, and to process the 0-RTT data that
came with it. That is up to 240 seconds after the flight was first sent: a client whose
clock is 120 seconds ahead sends a flight that stays acceptable for 240 seconds. The
replayed connection can never complete its handshake. Applications that must not act on
a replay wait for the confirmation of section 4.6 before doing anything that is not
idempotent.

The proxy layer of this implementation does not wait with everything: to save the
round trip, a server dials the destination of a TCP relay request (section 14) as soon
as the request arrives, and sends what the destination says first back at once. The
bytes the client sent on the stream wait for the confirmation, and so does all relayed
UDP (section 15). Whoever replays a first flight within the exposure above therefore makes
the server look a name up and connect to a destination once more; the destination sees
a connection that sends nothing and is closed when the confirmation fails to arrive
(`handshake_timeout`, 10 seconds by default). The replaying party learns nothing: what
the destination says goes out encrypted under keys it does not have, and no more of it
than the amplification limit of section 8 allows.

## 10. Security considerations

* **The server public key is a group secret.** `DK` is symmetric and every client
  configuration contains it. Whoever has `S_pub` can recognise the protocol, remove the
  mask, read connection ids and packet types, and decrypt Initial packets, which
  contain message 1 and message 2. They cannot read `hint` (which needs `S_priv`),
  the handshake payloads, 0-RTT data or anything later.
* **Initial packets are not authenticated against holders of `S_pub`.** Such a party
  who also observes a handshake can inject Initial packets into it (a CONNECTION_CLOSE,
  or CRYPTO data that makes QUIC abort the connection) and so prevent it from
  completing. It cannot make a handshake succeed with wrong keys.
* **Identity hiding** rests on `S_priv` alone: with `S_priv`, recorded `hint`s reveal
  which user made which connection. `UK` and the traffic stay protected by the
  ephemeral keys.
* **Forward secrecy** starts with message 2. 0-RTT data is protected by `early_secret`,
  which someone holding both `S_priv` and `UK` can recompute from a recording.
* **Server authentication.** Only the holder of `S_priv` and `UK` can produce a
  message 2 that the client accepts. **Client authentication** is possession of `UK`;
  users cannot read or impersonate each other.
* **Silence has two exceptions inherited from QUIC**: a valid packet of an established
  connection arriving from a new address makes the server send a path challenge to
  that address (connection migration), in a datagram of 1200 bytes; and an
  authenticated client is of course answered. The first means that whoever can replay
  a recorded packet of a live connection from another address, before the server has
  seen that packet, gets one datagram sent to that address. A duplicate of a packet
  the server already processed gets nothing. Behind a symmetric address mapping or a
  redirect rule, every change of port of a client with a port set (section 8.3) is
  such a migration.
* **Port sets: the reply port can be moved.** A short-header datagram passes section 8
  on every port when its connection id carries a valid check value, and every user of
  the deployment holds such ids and the mask key. A user who can send datagrams with
  another client's source address can therefore make the server answer that client
  from another port of the set, until the client's next datagram; reading the path is
  not needed. No key is needed either by somebody who reads the path: a recorded
  datagram of the client, sent again unchanged to another port of the set with the
  client's source address, passes section 8 as well (the mask does not cover the
  port, and the connection only finds the duplicate after the reply port was noted).
  The same holds in the other direction for the datagram rule of section 8.3: a
  recorded datagram of the server, sent again with the source port the client
  currently uses, counts as an answer from that port, so somebody who blocks a port
  and can also send with the server's address can keep a client on it for as long as
  the acknowledgement rule does not apply (a client that sends nothing that must be
  acknowledged). A recording is not even needed: a client checks no key before a
  datagram reaches QUIC, so of made-up datagrams with that source address and port
  about one in four counts (those that unmask to a short header with the fixed bit).
  The acknowledgement rule itself rests on authenticated packets and cannot be fooled
  this way. Binding the note of the reply port, and the datagram rule, to packets
  that decrypted and were new is not part of this version. A client behind an address
  mapping that only admits ports it sent to then hears nothing until it sends again:
  its next acknowledgement, the probe of section 15.2 after a second or so, or its
  keep-alive. Each such move also makes the server send two datagrams past its
  congestion window, at most every 250 ms.
* **Port sets: the table of reply ports can be filled.** The same recorded datagram
  passes section 8 with any source address written on it, and each such address on a
  port other than the first takes an entry in the server's table of reply ports. A
  full table makes room, and the entries it gives up must not be those of clients:
  a quiet client that lost its entry is answered from the first port until it sends
  again. The address of a connected client can be written on a datagram like any
  other, so nothing such a datagram shows may cost another client its entry. A
  server SHOULD therefore never give up the entry of an address at which it knows a
  connection for the entry of another address, and SHOULD bound only the entries
  of addresses without a connection. (This implementation does both: a full table
  gives up entries of addresses without a connection, and an address with a
  connection, or one whose datagram is a first flight that passed section 8.1 from
  that address, gets its entry also when nothing could go; the table then holds
  more entries than its size, by no more than two for each connection (a client
  whose address changed is known at both for a while) and those of the first
  flights of the last two seconds: the entry of a first flight is kept like that
  of a connected client for the second of the flight and the next, since the
  connection is made a moment after the flight got its entry. For any
  address a full table is searched when a sixteenth of it can go, and otherwise
  once per second at most; a datagram from an address without a connection that
  finds no room is answered from the first port. It knows a client at the address
  of its first flight and, once the client's address changed, at the new address
  as well; once the new address has lasted 30 seconds, at that one alone. The
  library changes to an address before it has verified it; an address it tried
  and left is not taken for the client's. Several connections can be known at one
  address (a client that began again before the server gave its last connection
  up; a first flight of somebody who holds a user's key and wrote that address on
  it), and none of them costs another what the table does for it, whichever of
  them ends first; the table knows 4 connections at one address and is told of
  one more once one of those ended. When all 4 places are taken, a connection
  whose handshake completed takes the place of one whose handshake did not, at
  the address of its first flight or at one that lasted: a first flight with a
  client's address written on it begins a connection, but the handshake of that
  connection does not complete at an address that is not the sender's (until it
  is over, the server hears a flight at the address it was verified from and
  nowhere else, section 8). So
  first flights alone hold a place against a new connection of a client only
  until that connection's handshake completed. Somebody with a user's key can do
  more: complete handshakes from an address of his own and then write the
  client's address on datagrams of those connections, which the library takes
  for a change of address and tries; a connection whose handshake completed is
  not displaced, and the library gives the address up only three probe timeouts
  later, a time the sender stretches with the `max_ack_delay` he declares (past
  the 30 seconds after which the address counts as his connection's own). Four
  such connections keep a new connection of the client from being known at that
  address for as long as their owner goes on. What that costs is bounded all the
  same: it takes a connection that begins at the very address and port of the
  places taken, or moves there; that connection is not answered at once when its
  client changes port
  and has what QUIC does about a path that stopped answering, while the entry
  of its address is kept and a connection the table knew before is not touched.
  When the connected clients fill the table by
  themselves, entries of addresses without a connection still go by sixteenths,
  although the address that asked gets none. The first datagram from a new
  address of a client arrives before the library has seen it: when the table is full of connected clients it gets no
  entry, and the library's first answer to the new address leaves from the first
  port; the second datagram gets the entry. A flood of made-up addresses below
  the table's size costs a write to the table for each new address, which the
  senders of all connections wait for.)
* **Port sets: what an observer can do.** A change of port is visible: the same client
  address continues an established exchange with a new port of the same server without
  a handshake-sized datagram, and all ports a client uses are linked by its unchanged
  source address. Whoever blocks the port in use sees the client continue on another
  about 2 seconds later, and can enumerate the set by repeating that. The migration
  exception above applies on every port of the set, so a packet withheld and replayed
  from another address confirms a port as a member. A port set is a remedy against
  the blocking or throttling of single ports and of long-lived flows; it hides
  nothing.
* **Port sets: a block of one direction.** A block of one port towards the server is
  noticed by the acknowledgement rule only while the client asks for acknowledgements;
  a client that only receives relies on the probe.
* **Length and timing.** The first three datagrams of a connection are at least 1200
  bytes long, as in QUIC, and the client's first datagram is between 1200 and 1232
  bytes. The mask hides contents, not sizes or timing.

## 11. Constants

| Name | Value |
|---|---|
| version | `0x42756401` |
| timestamp window | 120 s either way |
| replay table entry lifetime | 300 s |
| client hello, server settings | at most 512 bytes each |
| handshake payload (`payload1`, `payload2`) | at most 1024 bytes |
| first destination connection id | 16 bytes |
| server connection id | 8 bytes |
| client connection id | 0 bytes |
| minimum datagram | 32 bytes (short header), 48 bytes (long header) |
| minimum first datagram | 1200 bytes |
| initial UDP payload size | 1232 bytes |
| finish byte | `0x01` |
| port set: datagram rule | 3 datagrams, then 2 s without an answer (default) |
| port set: acknowledgement rule | 2 s without a newly acknowledged packet (default) |
| port set: scheduled change | every 24 to 36 s (default) |
| port set: a dead port is passed over for | 600 s |
| port set: ports a server listens on | at most 1024 (this implementation) |

Labels, all ASCII: `Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s`, `bud prologue`, `bud 0rtt`,
`bud hs c`, `bud hs s`, `bud app c`, `bud app s`, `bud exp`, `bud key`, `bud iv`,
`bud hp`, `bud ku`, `bud deploy`, `bud mask`, `bud initial`, `bud init c`, `bud init s`,
`bud retry`, `bud uid`, `bud user key`.

## 12. Not implemented yet, and deviations from the design

Not implemented in this crate:

* **Retry under load, and Retry for clients with a wrong clock.** A server always goes
  straight to the X25519 step for a first flight that passed steps 1 to 4, and a client
  whose clock is off by more than 120 seconds cannot connect.
* **Replay table persistence and sharing.** The table lives in memory, per listener.
  It is not written to disk on shutdown, not shared between processes or servers, and
  there is no start-up quarantine: after a restart, first flights recorded in the last
  240 seconds can be replayed (section 9). Deployments that run several listeners with
  the same server key have the same exposure between listeners.
* **Per-user quota in the replay table.** One user can fill the table (default
  capacity 262144 entries) and so keep others from connecting until entries expire.
  There is no fallback to "accept without 0-RTT".
* **Deployment profile and traffic shaping** (first-datagram length buckets, padding
  buckets for the first packets, keep-alive jitter derived from `DK`). The only
  shaping is the per-packet padding jitter of section 6. The first datagram is padded
  by QUIC to 1200 bytes, or is longer (up to 1232) when early data fills it.
* **The h3 appearance, multi-socket sharding** (no shard number in connection ids).
* **Remembered path MTU.** Every connection starts at 1232 bytes and probes upwards;
  a client does not remember what an earlier connection on the same network found.

Not implemented in the proxy layer:

* **The control stream.** No stream is reserved for control messages: there is no
  Stats, Ping or rate update message. Everything the two sides tell each other
  travels in the handshake (section 13). Every client-initiated bidirectional stream,
  including stream 0, is a relay request (section 14).
* **The passthrough lane** for QUIC short-header packets (design section 6.4):
  measured, not worth it. QUIC flows are relayed in DATAGRAM frames like any other
  UDP. The lane was to be built only if a forwarder that does nothing but the lane's
  cipher (HCTR2 over the packet, no QUIC) needs at most 0.80 times the server CPU of
  the datagram lane, the highest of its runs against the lowest of the datagram
  lane's: a real lane is dearer than that forwarder. One-way flows of 1200-byte
  packets on loopback, server CPU per relayed packet, medians of three runs:

  | | datagram lane | with `ack_threshold` 10 | forwarder | forwarder / tuned (worst / best) |
  |---|---|---|---|---|
  | download, 8 000 packets/s | 29.6 µs | 23.5 µs | 18.5 µs | 0.79 (0.89) |
  | download, 20 000 packets/s | 25.2 µs | 21.8 µs | 16.9 µs | 0.78 (0.83) |
  | upload, 8 000 packets/s | 27.3 µs | 23.8 µs | 20.4 µs | 0.86 (0.94) |
  | upload, forwarder with the worker that port sets need | | | 24.0 µs | 1.01 (1.06) |

  A lane for downloads with the uploads left on datagrams comes to 0.81 to 0.86 of
  the tuned datagram lane before its own bookkeeping is counted. Most of what the
  lane would have saved is had with the acknowledgement threshold, one option
  (`ack_threshold` on the inbound, `--ack-threshold` on the client): 13 to 20 % of
  the server CPU per relayed packet here, and 12 to 32 % of the proxy CPU of a TCP
  download at 100 Mbit/s with the same goodput (`bench/RESULTS.md`).
* **Two-queue scheduling of datagrams by class.** All relayed UDP shares the QUIC
  library's single datagram queue. Both ends bound it in time rather than by class
  (section 15.6): a flow that offers more than the tunnel sends loses its own excess
  and delays the other flows by at most the bound, but nothing gives a small flow
  precedence over a large one.
* **A guard against a Brutal rate that the path cannot carry.** Neither this
  implementation nor the one Brutal comes from lowers the rate. This one bounds what
  such a sender has in flight when it loses much; section 17 says what happens.
* **Server-measured loss for the `auto` policy.** The client decides from the loss it
  measures on its own sending direction (section 16.2).
* **An ICMP answer for blocked QUIC flows.** A blocked packet is dropped silently; the
  application's own timeout makes it fall back to TCP. There is no check that a
  destination has a TCP fallback before its QUIC is blocked.
* **TCP reset propagation.** An aborted stream closes the TCP connection on the other
  side with the socket's normal close, not with a forced RST.
* **A way for a server to say that it is alive but will not answer.** A client whose
  key, server key or clock is wrong sees exactly what a client of a server that is
  down sees. The client of this implementation reports every failed attempt with the
  address it tried, and with what to check when the attempt timed out
  (`BudClient::failures`; the command line prints it).
* **Addresses of a server beyond the one that answers.** A client given a name with
  several addresses, or several addresses, tries them in turn: a new attempt goes to
  the address after the one that failed last, and an address that answered is kept.
  There is no racing of addresses and no preference by family.
* **Keep-alive jitter per interval.** A client picks its keep-alive interval at random
  between 15 and 25 seconds once per connection.
* **IPv6 has not been run.** The address formats are implemented and unit-tested; the
  test environment has no IPv6 loopback, so no IPv6 packet was ever relayed.

Deviations from the design document:

* **Where the public-key work happens.** The design verifies message 1 on a worker
  task and re-queues the datagram. This implementation runs section 8.1 inline in the
  socket's receive path, including the X25519 operation (and the server settings
  callback, if one is configured). A flood of well-formed first flights from someone
  who has `S_pub` therefore costs the receive path one X25519 each.
* **Who writes the replay table.** The design has the handshake layer write entries and
  the socket layer only read them. Here the socket filter does both, because it is the
  one that verifies message 1; the handshake layer takes over the verified state
  instead of recomputing it.
* **User id.** The design writes `BLAKE2s(UK, "... uid")` without fixing the
  construction. This specification fixes it as the unkeyed hash of the concatenation
  `UK || "bud uid"`.
* **First datagram length.** The design asks for 1200 to 1232 bytes chosen by the
  profile and filled by a padding field in the first request. Without the profile the
  length is whatever QUIC produces (see above); the proxy layer can add its own
  padding to the first request.
* **Confirmation signal.** The design does not define when a server may consider a
  0-RTT connection "not a replay". This specification defines it as the first
  authenticated Handshake packet (section 4.6).
* **First-flight data waits for the confirmation.** The design relies on the replay
  table alone and lets a server act on 0-RTT data at once. Because the table does
  not survive a restart (section 9), section 14 has the server hold the client's
  bytes until the confirmation. The destination is dialled, and heard, at once; but
  where the client speaks first (TLS, HTTP), its first bytes reach the destination
  one round trip later than the design's 0-RTT promises. A request on a new
  connection costs the application one round trip more than on a warm one, not none.
* **Flow control credit of first-flight streams.** The design gives no value for the
  per-stream credit a client assumes before it has the server's transport parameters.
  This specification fixes it at 2097152 bytes and adds the rule of section 5.7 on
  raising it, because the QUIC library applies the parameters of message 2 only to
  streams opened afterwards.
* **Fragment form.** The design describes a fragment as a piece of a UDP payload. Here
  a fragment is a piece of a complete compact or full message (section 15.4), so that
  a packet that needs fragments can also carry the binding of its flow.
* **Flow identifiers in control messages.** FlowAck and FlowReset name the flow
  identifier in the place where other forms carry it; there is no separate control
  stream for them.
* **Brutal.** The design asks for a pacing rate of `target / ack_rate`, and that is
  what is paced (section 17). What remains different from the implementation Brutal
  comes from: the acknowledged fraction is computed in bytes, not in packets. No
  packet that only acknowledges is sent while the pacer holds data back, and the
  window has 25 ms of slack to make up for a peer that does the same. The window
  never goes below ten packets. The lowest rate is 65 536 bytes per second. Brutal
  connections send without segmentation offload.
* **Port hopping.** The design changes port on a timer and leaves the listening side
  to a firewall rule. Here (section 8.3) the server listens on the port set itself,
  with one socket per port, because a redirect rule turns every change into a
  migration and breaks a change during the handshake; the rule remains possible for
  sets too large to listen on. The client keeps one local socket, so that a change is
  invisible to QUIC. The sequence of ports is random and not derived from a key, since
  nothing needs to predict it. The two rules for a dead port and the probe are
  additions: a timer alone leaves a client on a blocked port for half a minute. So is
  what both sides send at once after a change that a rule asked for (section 8.3):
  without it the transfer resumed with QUIC's next retransmission timer, which was
  measured 4 to 9 seconds after the block. With it, on a loopback path of 20 ms and
  the default 2 seconds of silence, nothing was carried for 2.1 to 2.4 seconds when
  the port of an upload was blocked, and for 3.2 to 3.7 seconds when that of a
  download was (1.2 to 1.4 seconds if only the direction towards the server was
  blocked), with one change of port each time (`tests/hopping.rs`).
  IPv4-mapped addresses are unmapped before they are compared, so a client that
  reaches an IPv4 server through a dual-stack socket recognises its answers.

Implementation notes that matter when changing the QUIC library (quinn-proto 0.11.19):

* The padding of section 6 is obtained by reporting a larger header protection sample
  size to the library; the library has no minimum packet size setting.
* Stateless resets are suppressed by a connection id generator whose `validate`
  always fails; the library calls it in exactly one place, where failure means
  "drop silently".
* The library offers an Initial packet as a new connection attempt before it has
  authenticated the packet. A replayed Initial packet that carries an issued 8-byte
  connection id of a connection that no longer exists therefore reaches the accept
  loop, which ignores it (counted in `BudStats::incoming_ignored`). The library's
  "refuse" and "close" answers to an Initial packet are built outside its normal
  packet builder and do not get the padding of section 6; the filter of section 8
  exists to make them unreachable, and a closed listener passes no Initial packets on.
* A client endpoint of the library (one without a server configuration) answers an
  Initial packet that is not the answer to its own with a stateless reset
  (`Endpoint::handle_first_packet`), and so does it answer any datagram once its
  connection is gone from its tables. With an empty client connection id every
  datagram from the server's address "matches" the one connection while that
  connection exists, and none does afterwards. The client's filter (section 8.2)
  drops Initial packets once the finish byte was read and everything once the
  connection's driver has ended or the handshake was given up; the tests
  `a_client_whose_connection_ended_is_silent` and
  `a_proxy_client_with_a_dead_tunnel_is_silent` in `tests/silence.rs` hold it to that.
* The library restarts its idle timer whenever it sends an ack-eliciting packet, so a
  client that keeps sending never sees an idle timeout. The client's watchdog
  (section 5.6) counts frames sent and received instead.
* The space the library reports for outgoing datagrams
  (`datagram_send_buffer_space`) is never the configured size, because the library
  counts its own bookkeeping against it. The bound of section 15.6 takes the size of
  the empty queue from a new connection.
* Brutal's pacer (section 17) relies on (1) `Controller::window` being consulted
  before each ack-eliciting datagram is built, (2) `Controller::on_sent` being called
  once for every one-datagram transmit, and (3) `on_sent` being followed, in the same
  call of the connection driver, by `UdpPoller::poll_writable` of the same connection
  (quinn 0.11.12 `connection.rs`, `drive_transmit`). If (3) changes, the controller
  notices its uncollected wake-ups and falls back to the window formula
  `pacing rate * smoothed_rtt + 1 packet`; `BrutalHandle::is_paced` tells, and the
  test `every_brutal_connection_stays_paced` in `tests/proxy_congestion.rs` holds the
  library to it. The poller polls its timer outside tokio's cooperative budget.
  `Endpoint::rebind` is not used; it would replace the poller and lose an armed
  wake-up.
* Port sets (section 8.3) rely on the following. (1) The library keys a connection by
  the remote address and ignores the local one, so that a server's sockets can share
  one endpoint and the client's wrapper can replace the destination port (and the
  source port of what arrives) without the library noticing. (2)
  `UdpPoller::poll_writable` is called before each `try_send`; the wrapper remembers
  in a thread-local which socket refused a datagram and waits for that one. (3)
  `Controller::on_ack` is called once per newly acknowledged packet; the
  acknowledgement rule counts those calls through a wrapper around the congestion
  controller. (4) The library builds no packet that asks for an acknowledgement, and
  while data waits no acknowledgement either, when `Controller::window` is not above
  the bytes in flight: the same wrapper answers the bytes in flight plus room for two
  datagrams, to let the first packets out after a change of port. (5) The library
  asks for the window before each datagram it builds and calls `Controller::on_sent`
  once per call of `poll_transmit`, with the bytes of all datagrams of that call
  (up to ten with segmentation offload); `Controller::on_end_acks` carries the bytes
  in flight, and the wrapper follows them from there with what `on_sent` and
  `on_congestion_event` report, so that the window of (4) closes inside a call. The
  server keeps, per client address, the socket it last heard from
  (65 536 entries by default; when the table is full a sixteenth of it makes room,
  the entries heard longest ago among the addresses without a connection; the
  entry of a connected client is not given up, and a connected client or a verified
  first flight gets an entry also when the table is full; an entry lapses after the
  idle timeout; `BudStats::reply_ports_evicted`, `BudStats::reply_ports_refused`);
  a client whose entry is gone is answered from the first port until it sends
  again. The library follows a client to a new
  address without telling the application, but it makes the congestion controller
  of the new path then (`PathData::from_previous` clones the old one for the same
  IPv4 address with another port, `PathData::new` asks the factory otherwise): the wrapper
  of (4) takes that as the sign, and the server tells the table of reply ports where
  the client is. (`Connection::congestion_state` hands out a clone too. The library
  asks the clone of a new path for its window at once, and nobody asks the other
  one: the first question for the window is the sign.) The library also goes back
  to the address before, and tells nobody at all, when the new one was not verified
  within three probe timeouts (`Timer::PathValidation`); it drops the path it
  leaves then, and with it that path's congestion controller, which is the sign
  of the return. The server looks at the address once per second for 30 seconds
  after each change as well, and takes an address that is the same at all of those
  looks for the client's own; where three probe timeouts are longer than that (a
  round trip of seconds), it does so too early, and follows the library back when
  that returns. A listener reads its ports in turn, at
  most 16 batches from one before the next, and reports to the library the smallest
  segmentation limit of its sockets. The tests in `tests/hopping.rs` MUST be re-run
  for every library upgrade.
* The server relies on the library never answering a first Initial packet once the
  rules of section 8 passed, on `ignore` being silent, and on duplicate packet numbers
  being discarded before any other processing. The tests in `tests/silence.rs`
  (replaying every client datagram of a session twice, during and after the session)
  MUST be re-run for every library upgrade.
* While a handshake runs, the library discards every packet that does not come from
  the address its connection began at (`Connection::handle_packet`), so a client
  whose address changes before the handshake is over fails with or without the rule
  of section 8 on the address of a first flight and its 0-RTT packets. The rule is
  there because the library alone does not keep a connection at the address on record
  for its flight: it begins a connection with whatever first Initial packet it is
  given, also with a flight sent again from another address when it dropped the first
  one without a trace, which it does while as many attempts wait to be accepted as it
  holds (`max_incoming`).
* A packet that carries nothing but a CONNECTION_CLOSE is not subject to congestion
  control (RFC 9002 section 7). The library asks the congestion window for it all the
  same while anything else waits to be sent (`Connection::poll_transmit`), and for a
  connection that is closed it stops every timer but the one that ends it and reads
  no acknowledgements: closed with a full window, a connection never tells its peer,
  which keeps its end until its idle timeout. Every controller here therefore reports
  a window without bound once its connection was closed through this implementation
  (`ClosePass` in `congestion.rs`): the connection a client closes or gives up
  (`BudClient::close`, `BudConnection::close`), an attempt whose handshake timed out,
  and every connection of a listener that is closed (`BudListener::close`, the
  orderly shutdown of section 5.6). Not covered is one connection that is closed with the
  library's own `close`, or by dropping its last handle: a server does that to a
  connection whose handshake was not confirmed in time, and to nothing else. The
  window is opened after the library has the connection as closed, so that nothing
  but that packet leaves past it, and closing it a second time is what wakes the
  library to send; `a_close_leaves_past_a_full_window` and
  `closing_a_listener_reaches_clients_past_full_windows` in
  `tests/proxy_congestion.rs` MUST be re-run for every library upgrade.

## 13. Proxy layer: hello and settings

The proxy layer uses the two application fields of the handshake: the client hello in
message 1 and the server settings in message 2 (section 4). Both are a sequence of
TLV records:

```
record = varint(type) || varint(length) || value[length]
```

Varints are QUIC varints (RFC 9000, section 16). A receiver MUST skip records whose
type it does not know. A record that runs past the end of its container makes the
whole field invalid; a server treats an invalid client hello as an empty one, and so
does a client with invalid settings. An empty field is valid and means "all defaults".

The client hello contains one record of type `0x01` (Hello), the server settings one
record of type `0x02` (Settings). The value of each is again a sequence of TLV records,
the fields. Unknown fields MUST be skipped; a missing field has its default.

Hello fields:

| Type | Value | Meaning | Default |
|---|---|---|---|
| `0x01` | varint | the rate at which the client can receive, in bytes per second; 0 = unknown | 0 |
| `0x02` | varint | feature bits; bit 0 = the client will use the UDP relay; unknown bits are ignored | 1 |
| `0x03` | varint | flow table size: the largest flow identifier the client accepts in datagrams from the server (section 15.3) | 1024 |

Settings fields:

| Type | Value | Meaning | Default |
|---|---|---|---|
| `0x01` | one byte | 1 = the server relays UDP, 0 = it does not | 1 |
| `0x02` | varint | the rate at which the server can receive, in bytes per second; 0 = no statement | 0 |
| `0x03` | varint | flow table size: the largest flow identifier the server accepts in datagrams from the client | 1024 |
| `0x04` | one byte | advice on QUIC to port 443 (section 16.2): 0 = auto, 1 = block, 2 = tunnel; other values mean no advice (auto) | 0 |

Flow table sizes above 65536 are read as 65536. A size of 0 means that the peer
accepts no flow identifiers; every datagram to it uses the full form.

Example: a Hello with a receive rate of 12500000 bytes per second, the UDP feature and
a flow table of 300 entries is the 15 bytes

```
01 0d  01 04 80 be bc 20  02 01 01  03 02 41 2c
```

A client that sends 0-RTT data has not seen the settings. It MUST assume the defaults
until they arrive and MUST NOT use flow identifiers above 1024 before that.

## 14. TCP relay streams

Every bidirectional stream the client opens carries one TCP connection. The server
opens no streams, and neither side uses unidirectional streams.

The client starts the stream with a request:

```
request = 0x01 || address || varint(padding length) || padding
address = 0x01 || IPv4 address (4) || port (2)
        | 0x03 || length (1) || domain name (length) || port (2)
        | 0x04 || IPv6 address (16) || port (2)
```

`0x01` is the command "connect". A domain name is 1 to 255 bytes, not terminated. The
padding is at most 4096 bytes; its content is ignored and SHOULD be zero. The server
answers with a response:

```
response = status (1) || varint(padding length) || padding
```

| Status | Meaning |
|---|---|
| `0x00` | connected; relayed data follows |
| `0x01` | failed, no further detail |
| `0x02` | the destination refused the connection |
| `0x03` | the destination could not be resolved or reached |
| `0x04` | connecting timed out |
| `0x05` | the server's policy does not allow this destination or this user |
| `0x06` | the request was malformed or its command unknown |

A client MUST treat any other status as a failure. After a response other than `0x00`
the server finishes its sending direction and the stream is over.

After the request, the bytes the client sends on the stream are the bytes of the TCP
connection, without framing; after a response with status `0x00`, so are the bytes
the server sends. The client MAY send data right behind the request, without waiting
for the response; the server holds it until the destination is connected.

End of data maps as follows, in both directions:

| TCP | QUIC stream |
|---|---|
| FIN received from the TCP peer | the sending direction of the stream is finished (FIN) |
| stream finished by the QUIC peer | the write side of the TCP connection is shut down (FIN) |
| read or write error on the TCP connection | STOP_SENDING with error code `0x01`, and RESET_STREAM with the same code unless the sending direction of the stream is already finished; the TCP connection is closed |
| RESET_STREAM or STOP_SENDING received | the TCP connection is closed; the other direction of the stream is reset or stopped with error code `0x01` |

A relay ends when both directions have ended.

A direction that was finished stays finished. A TCP peer that sent everything it had
and closed makes later writes to it fail, and that failure MUST NOT turn into a
RESET_STREAM of the data it sent: a reset discards what the QUIC peer has not read
yet, which on a slow path is most of an answer.

**0-RTT.** A request that arrives in the first flight may be a replay (section 9).
A server MAY start connecting to the destination at once, but it MUST NOT send any
byte of client data to the destination before the connection is confirmed (section
4.6). It MAY send the response earlier, and with it what the destination sends: a
protocol in which the server speaks first costs one round trip on a new connection,
not two. This implementation does all of that. A server that never sees the
confirmation closes the connection.

What a client sends in its first flight therefore reaches the destination one round
trip later than it reaches the server (section 12).

A server SHOULD give up on a stream whose request is not complete 10 seconds after
the stream was opened, answering `0x06`.

## 15. UDP relay

UDP is relayed in QUIC DATAGRAM frames (RFC 9221). A client that did not set feature
bit 0 in its hello, or a server whose settings say that it does not relay UDP, MUST
NOT send datagrams other than the probe of section 15.2, and the peer ignores any that
arrive.

### 15.1 Sessions and flows

A **session** is one UDP socket of an application on the client side and one UDP
socket of the server towards the Internet. The client numbers its sessions with
identifiers it chooses, at most 2^60 - 1; they are scoped to the connection. Everything
a session sends leaves the server from the same local port, whatever the destination,
and everything that arrives on that port goes back to the session, whatever the
source (endpoint-independent mapping and filtering). (This implementation uses one
socket per address family, so a session that sends to both IPv4 and IPv6 destinations
has two ports.) A server closes a session, and its socket, when nothing was sent or
received on it for the session idle time (default 60 seconds), when the connection
ends, or to make room (section 15.6); a later packet of that session creates a new
one.

A **flow** is a pair of a session and a remote address. From client to server the
address is the destination, which may be a domain name; from server to client it is
the source address of the packet, always an IP address. The two directions of a
conversation are separate flows with separate identifiers.

### 15.2 Datagram forms

Every DATAGRAM frame payload starts with a varint whose two low bits select the form:

```
compact  = varint(flow id << 2 | 0) || payload
full     = varint(session id << 2 | 1) || varint(bind) || address || payload
fragment = varint(flow id << 2 | 2) || packet id (2) || index (1) || count (1) || piece
control  = varint(flow id << 2 | 3) || operation (1)
```

`address` is the address of section 14. `payload` is the UDP payload, to the end of
the datagram; it may be empty. `bind` is a flow identifier that the sender binds to
this session and address, or 0 for none. The operations are `0x01` FlowAck, `0x02`
FlowReset and `0x03` Probe; a control datagram with any other operation, and a
datagram that cannot be parsed, is dropped.

A **Probe** names flow identifier 0 (the datagram is the two bytes `03 03`) and has no
effect at the receiver beyond the acknowledgement of the packet that carries it. Both
sides of a deployment with a port set (section 8.3) send it, whether or not UDP is
relayed:

* A client with a port set sends one when relay data (STREAM or DATAGRAM frames;
  this implementation counts every such frame, control datagrams and the server's
  probes among them, so that a server's probe is answered with one a second later)
  arrived since its last probe and it sent nothing that asks for an acknowledgement
  for a time drawn uniformly between 1 and 1.5 seconds, unless something it sent is
  still waiting for its acknowledgement. That gives the acknowledgement rule something
  to judge while the client only receives, and it opens the address mapping of a
  client whose reply port was moved (section 10). An idle tunnel sends none.
* A client sends one as the first datagram to a port it moved to under the
  acknowledgement rule, and a server sends one to a client it hears on another port
  than before (section 8.3).

A receiver that predates the operation drops it, with the same effect.

### 15.3 Flow identifiers

Each endpoint binds flow identifiers for the datagrams it sends; the two directions
have separate number spaces. An identifier is between 1 and the flow table size the
peer announced (section 13).

Sender:

1. The first datagrams of a flow use the full form with `bind` set to an identifier
   that is not in use. If none is free, `bind` is 0 and the flow stays in full form.
2. When a FlowAck for the identifier arrives, the sender switches the flow to the
   compact form. Until then every datagram of the flow is in full form with the same
   `bind`.
3. When a FlowReset for the identifier arrives, the sender goes back to step 1 with
   the same identifier: full form until the next FlowAck.
4. An identifier MUST NOT be given to another flow before its flow was unused for at
   least 5 seconds, also when the flow ended earlier (its session was closed) and also
   when no other identifier is free: a FlowAck for the old flow that is still on its
   way would otherwise switch the new flow to the compact form before the receiver
   has its binding, and the receiver would deliver the new flow's packets to the old
   address. (This implementation drops flows after 60 seconds without use, earlier
   under pressure, lets the identifier of a flow that ended rest until 5 seconds
   after the flow's last packet, and then reuses the lowest free one. A flow that
   finds no identifier free stays in full form.)

Receiver:

1. A full datagram with `bind` between 1 and the receiver's own flow table size
   stores `bind -> (session, address)`, replacing what the identifier meant before,
   and is answered with a FlowAck for `bind`. When the binding was already there, the
   FlowAck is repeated at most once every 20 milliseconds (the earlier one may have
   been lost). A `bind` above the table size is ignored; the datagram itself is
   still delivered.
2. A compact datagram with a known identifier belongs to the stored session and
   address.
3. A compact datagram with an unknown identifier is dropped and answered with a
   FlowReset for that identifier. FlowResets are rate limited: at most 16 at once
   and 20 per second per connection, and not twice for the same identifier within
   100 milliseconds.

Control datagrams are not retransmitted or acknowledged; the rules above tolerate
their loss.

### 15.4 Fragments

A message (a compact or full datagram as above) that is longer than the largest
DATAGRAM payload the connection can carry at the moment is cut into fragments.
`count` is the number of fragments, 2 to 255; `index` runs from 0 to `count - 1`;
`packet id` is a counter of the sender, the same in all fragments of one message.
`flow id` is the identifier of the message's flow, or 0 if it has none. Every piece
is non-empty; pieces need not have the same size.

A receiver collects fragments by (flow id, packet id) and, when all `count` pieces
are there, processes their concatenation in index order as if it had arrived as one
datagram. That message MUST be a compact or a full one; a fragment inside a fragment
is dropped. A message is only delivered whole: incomplete ones are dropped after 5
seconds, or earlier when the receiver holds more than 64 of them or more than 4 MiB.
A UDP payload is at most 65535 bytes.

The packet id is 16 bits and wraps; at a few thousand fragmented packets per second
it comes round within the 5 seconds. Pieces of two messages MUST NOT be joined. A
fragment that repeats what is held for its (flow id, packet id) is ignored. One that
contradicts it (another `count`, or other bytes for an index that is already filled),
or that arrives for an incomplete message whose 5 seconds are over, belongs to a
later message: the receiver discards the pieces it held and starts over with this
fragment.

### 15.5 Server behaviour

For the first uplink packet of a flow the server asks its policy where the
destination is and whether the user may send there; packets to destinations that are
refused or do not resolve are dropped without any signal. The answer holds for the
flow: this implementation remembers it for as long as the session lives and does not
ask again, so a change of policy, or of a name's addresses, reaches a flow when its
session ends. When a name has several addresses the flow goes to the first one the
server has a socket for; UDP gives no sign of an address that does not answer, so
there is no falling back to the next. A reply from a remote address is relayed to the
client as a flow of the session whose socket received it.

Nothing is relayed before the connection is confirmed (section 4.6), and a server
stops relaying, and closes every socket, when the connection ends.

### 15.6 Limits

A sender that cannot send a packet (no room in the datagram queue, a payload above
65535 bytes, more than 255 fragments) drops it. Nothing in the UDP relay is reliable.

The datagram queue SHOULD be bounded in time, not only in bytes: a queue that holds a
megabyte is a queue of seconds on a slow path, and one flow that offers more than the
connection sends would add those seconds to every other flow. Both ends of this
implementation queue a payload only while what already waits, plus the payload, can
leave within 75 milliseconds at the rate the connection sends at (its congestion
window per round trip), but always when nothing waits, and never less than 32 full
datagrams. A payload that finds no room is dropped whole and counted
(`UdpStats::dropped_congested`). The drop is at the tail: a packet that was queued is
sent.

A server relays at most 256 sessions per connection (`max_udp_sessions`). A packet for
one session more ends the session that was idle the longest; it is not refused.

## 16. QUIC inside the tunnel

### 16.1 Recognising a QUIC flow

The first uplink packet of a flow decides whether the flow is QUIC. It is, if all of
these hold:

1. it is at least 1200 bytes long;
2. the two high bits of its first byte are `11` (long header, fixed bit);
3. bytes 1 to 4 are the version `0x00000001` or `0x6b3343cf`;
4. the packet type (bits 5 and 4 of the first byte) is Initial: `00` for version
   `0x00000001`, `01` for version `0x6b3343cf`;
5. the destination and source connection id lengths are at most 20 and the ids lie
   inside the packet;
6. the token length and the Length field are complete varints, the token lies inside
   the packet, and Length is at least 18 and at most the number of bytes that follow
   it.

Nothing is decrypted. A flow keeps its classification for as long as it exists.

### 16.2 Policy for QUIC to port 443

A client has a policy for QUIC flows whose destination port is 443:

* **tunnel**: relay them.
* **block**: drop every packet of such a flow, starting with the first, so that the
  application falls back to TCP. Nothing is sent to the server, and the application
  gets no error.
* **auto**: block while the line is lossy, tunnel otherwise. The decision is made
  when a flow starts and holds for that flow.

Flows to other ports, and flows that are not QUIC, are never blocked. When the client
is configured without a policy it follows the advice in the server's settings, which
is known once the handshake completed; before that it assumes `auto`.

The `auto` decision of this implementation: once per second the client looks at the
packets its side of the outer connection sent and lost since the last look. Samples
are accumulated until they cover at least 50 packets. Blocking starts when the loss
fraction of such a sample is 2 % or more, and ends when it is 0.5 % or less and
blocking has lasted at least 300 seconds.

### 16.3 Packet sizes of QUIC flows

Both endpoints keep, per QUIC flow and direction, a baseline `B`. Uplink: the length
of the first packet of the flow (the Initial that made it a QUIC flow), which is at
least 1200. Downlink: the uplink baseline, raised to the length of every longer
long-header packet seen in the downlink. The downlink baseline never goes down: the
first long-header packet of a server may be a short one (a Retry, an acknowledgement
in a Handshake packet) and says nothing about what the path carries.

* A long-header packet is always relayed, in fragments if necessary.
* A short-header packet of at most `B` bytes is always relayed, in fragments if
  necessary.
* A short-header packet longer than `B` is relayed if it fits a single datagram and
  dropped otherwise: such packets are the inner connection probing its path MTU, and
  fragmenting them would make it believe in a size the tunnel can only carry at the
  price of two outer packets each.

The outer connection starts with a UDP payload size of 1232 bytes and runs path MTU
discovery from the start (section 5.8), so that after a few round trips full-size
inner packets fit one outer packet.

## 17. Congestion control

Each side chooses the controller for what it sends; nothing about it is negotiated
beyond the two rates of section 13. This implementation offers the QUIC library's
Cubic, a BBR of its own (the default on both sides) and Brutal.

**BBR.** The QUIC library's pacer cannot be given a rate; it follows the congestion
window. The library's own BBR keeps a window of two bandwidth-delay products, as the
original does beside its pacing rate, and so sends about twice what the path carries.
The BBR of this implementation makes the window the rate control:

```
window    = bandwidth * (gain * min_rtt + allowance) + 3 packets + held
allowance = max(5 ms, min_rtt / 8) * share        0.1 <= share <= 1
held      = min(largest acknowledgement - 2 packets, bandwidth * 25 ms) * share
```

`bandwidth` is the largest delivery rate sample of the last 10 round trips, `min_rtt`
the smallest round-trip sample of the last 10 seconds. When `min_rtt` was not
refreshed for that long it is measured again: the window is 4 packets until an
acknowledgement leaves no more than 4 packets in flight, and then, for 200 ms,
4 packets plus `largest acknowledgement` (when that is more than 2 packets; at most
`bandwidth * 25 ms`, and at most half of `bandwidth * min_rtt` where that is more
than 16 packets). A peer that acknowledges many packets at once would answer 4
packets only when its timer runs out, and the timer would be measured with the
path; with room for one whole acknowledgement beside the packets that are left, one
group of packets that is answered at once keeps going around. The round trips of
this measurement do not count for `bandwidth`, for `largest acknowledgement` or as
round trips without growth: they say how large the window was, not what the path
carries. The same holds afterwards for samples from packets sent before everything
from the measurement has arrived. The measurement is left out when the minimum is
found too old after nothing was in flight: the sample met no queue of this
connection and replaces the minimum as it is, unless its acknowledgement covers
fewer packets than the peer acknowledges at once and comes 12.5 ms or more after
the one before it, and may therefore have waited for the peer's timer; then the old
minimum stays until one comes that did not wait.
`gain` is 2 until the
bandwidth stops growing by 25 % over three round trips; the window then is one
`bandwidth * (min_rtt + allowance) + 3 packets`, without `held`, until no more than
that is in flight, and after that `gain` cycles through
`1.25, 0.75, 1, 1, 1, 1, 1, 1`, one step per `min_rtt`. Loss does not lower the
window, with one exception: a round trip that loses more than a fifth of its bytes
halves `share` and replaces the bandwidth estimate by what was delivered in that
round trip, when that is lower. Round trips that lose 2 % or less bring `share` back,
a 32nd per round trip. The allowance is a standing queue of at most that time at the
bottleneck; it is what keeps the rate from sinking below the estimate when
acknowledgements are delayed. `held` is for a peer that acknowledges many packets at
once, because it was asked to (the acknowledgement threshold of section 17), because
its own pacer holds its acknowledgements back, or because the path groups them:
`largest acknowledgement` is the most bytes that one ACK frame newly acknowledged in
the last 10 round trips. What such a peer received and did not acknowledge yet counts
as in flight, and a window without room for it waits for the peer's timer once per
round trip; the delivery rate falls, and the estimate with it. The first window is 32
packets.

**Brutal** sends at a fixed target rate `R` and compensates loss instead of backing
off:

```
ack_rate    = max(0.8, acked bytes / (acked bytes + lost bytes))   over the last 5 seconds
pacing rate = max(R, 65536) / ack_rate
lost        = lost bytes / (acked bytes + lost bytes)                over the same 5 seconds
window      = max(10 packets, min(pacing rate * (2 * smoothed_rtt + 25 ms),
                                  600 packets / lost) + 1 packet)
```

`ack_rate` is 1 and `lost` is 0 (no bound from it) while fewer than 50 packets were
acknowledged or lost in those 5 seconds. Before the first round-trip sample the window is 10 packets. ECN marks are
ignored.

The pacing rate is what limits sending. The pacer is a token bucket of
`max(4 ms at the pacing rate, 10 packets)` that starts full. Every datagram is charged
when it is sent, and the bucket never goes below zero. No datagram that needs
acknowledgement is built while less than one packet is left in the bucket (loss
probes and path MTU probes excepted); the sender is woken when a packet's worth has
accrued, not earlier than 1 ms after the last datagram. Datagrams are sent one per
system call. The rate is held at any round-trip time, also on a LAN and on loopback.

The window only bounds what is in flight when acknowledgements stop. While the pacer
holds data back the sender's own acknowledgements wait with it, at most one packet
time (22 ms at the lowest rate); the 25 ms in the window are there for a peer that
does the same.

A declared rate above what the path carries is not corrected: the sender loses the
excess at the bottleneck, reads it as loss, and raises its pacing rate up to
`R / 0.8`. What it has in flight is bounded, though, by the second term of the
window. Every lost packet is a hole in the receiver's stream until its data arrived
again, the holes are about what is in flight times the lost fraction, and a QUIC
receiver keeps a limited number of them (below). The bound keeps them near 600. Up
to the 20 % of loss that the ack rate compensates it is 3000 packets or more
(3.6 MB) and is felt only by a sender with more than that in flight, 115 Mbit/s
over a round trip of 250 ms. Beyond, it takes over from the pacer: a sender that
loses half of its packets may have 1200 packets in flight. Measured with 100 Mbit/s
declared over a path of 50 Mbit/s and a round trip of 150 ms (250 ms with the
bottleneck's queue): the sender offers 71 to 74 Mbit/s instead of 97 to 102, a third
of it is dropped instead of half, the goodput is the path's (46 to 50 Mbit/s), and
12 of 12 downloads complete, where 7 of 13 ended with a closed connection without
the bound.

What bounds such a sender is the receiver's flow control, so the receive windows
towards a declared rate are smaller than otherwise: 8 MiB per stream and 20 MiB per
connection, the values of Hysteria, instead of 16 and 128 MiB. A client uses them
when it declares a receive rate, a server when its controller is Brutal (it is not
told which controller a client sends with). Every lost packet leaves a hole in a
stream until its retransmission arrives, and data behind a hole counts against the
window without being read. A sender that loses a tenth of its packets and does not
slow down therefore uses a window up; with 8 MiB it then waits for the receiver and
the queue at the bottleneck gets room. Measured with a rate declared at the link's
100 Mbit/s and a round trip of 150 ms: 1 % of the packets dropped at the bottleneck
instead of 10 %, datagrams in the same tunnel 15 to 35 ms faster and 1 % of them lost
instead of 5 to 8 %, the same goodput. At 30 ms the windows are not reached and
change nothing.

With the larger windows there is a second effect, which is why the smaller ones are
not left to choice: the QUIC library keeps at most 1024 separate pieces of a stream
that wait for a hole to be filled, and closes the connection with an internal error
("too many gaps in stream buffer") when one more arrives. At 100 Mbit/s, 150 ms and
a declared rate at the link's, 5 of 12 downloads ended that way after 18 to 22
seconds with 16 MiB per stream, none of 30 with 8 MiB. (The count of pieces grows
with what waits behind a hole, not only with the holes: pieces that were merged once
are not merged again with what later fills the holes between them.) Windows set by hand
(`--receive-window`, or the fields of `BudTransport` with
`cap_windows_for_declared_rates` switched off) are used as given; whoever raises
them towards a Brutal sender should declare a rate the path carries. A sender that
answers loss (BBR, Cubic) was not seen to get there: 12 downloads with BBR at 10 and
15 % random loss, six with each pair of windows, all completed.

The target rate:

* Server: the receive rate in the client's hello, lowered to the server-wide limit
  and to the user's limit where those are set and smaller, and never more than
  1 250 000 000 bytes per second (10 Gbit/s) whatever the client declares. The
  limits are caps, not rates: a connection whose client declared no receive rate (0) is not sent to at a
  limit, since a limit says what a connection may get and not what the path to that
  client carries. Such a connection uses BBR instead and is not rate limited at all.
  A server that has to hold every user to a rate needs something else than Brutal.
* Client: its configured upload rate, lowered to the receive rate in the server's
  settings when that is non-zero and smaller. The settings arrive with message 2;
  the first flight is sent at the configured rate.

A configured rate below 65 536 bytes per second (0.525 Mbit/s) is refused. A rate
below that which arrives from the peer, or a user's limit below it, is paced at
65 536.

**Acknowledgement threshold.** An endpoint MAY ask its peer to acknowledge only every
n-th packet that asks for an acknowledgement (`ack_threshold`, 1 to 100; this
implementation asks for one per eleven packets by default, on both ends). It does so
with the ACK_FREQUENCY frame of the QUIC acknowledgement frequency extension, which
the QUIC library sends to a peer that announced `min_ack_delay` in its transport
parameters; a peer that did not announce it is not asked and acknowledges as before. Nothing else in this document depends on it. The
controllers above see acknowledgements in larger steps with it, and a controller
whose window follows the delivery rate has to allow for them (`held` in the window of
BBR above): without that, one acknowledgement per eleven packets left a download with
15 % of a line of 20 Mbit/s that has a round trip of 4 ms, and with 32 % of one of
5 Mbit/s with 10 ms. The measurements of `bench/RESULTS.md` were made with 10. A peer
still acknowledges within its `max_ack_delay` (25 ms) and at once when packets
arrive out of order, so below about 400 packets per second the threshold changes
nothing.

## 18. Proxy layer constants

| Name | Value |
|---|---|
| record types | `0x01` Hello, `0x02` Settings |
| stream command | `0x01` connect |
| stream error code | `0x01` relay aborted |
| padding in a request or response | at most 4096 bytes |
| flow table size | default 1024, at most 65536 |
| datagram forms | 0 compact, 1 full, 2 fragment, 3 control |
| control operations | `0x01` FlowAck, `0x02` FlowReset, `0x03` Probe |
| probe of a client with a port set | when data arrived and it asked for no acknowledgement for 1 to 1.5 s |
| datagrams sent at once after a change of port | 2, at most once in 250 ms per connection |
| FlowAck repetition | at most once per 20 ms and flow |
| FlowReset limit | burst 16, 20 per second, 100 ms per flow (the last 18 resets are remembered, which is all the limit lets through in 100 ms) |
| flow identifier reuse | not before 5 s without use |
| fragments per message | 2 to 255 |
| reassembly | 5 s, 64 messages, 4 MiB |
| UDP payload | at most 65535 bytes |
| session idle time | 60 s (default) |
| sessions per connection | 256 (default); the idlest makes room |
| datagram queue | 75 ms at the current rate, at least 32 datagrams |
| request timeout | 10 s |
| time for the confirmation of a first flight | 10 s (default) |
| stream receive window | 16 MiB (default; at most 16 MiB, section 5.7); 8 MiB towards a declared rate (section 17) |
| connection receive window | 128 MiB (default); 20 MiB towards a declared rate |
| idle timeout | 180 s (default, both sides; the lower one applies) |
| client keep-alive | 15 to 25 s, drawn once per connection |
| client gives up a silent server | after 15 s of sending without an answer (default) |
| client handshake timeout | 10 s (default) |
| first retransmission of a first flight | about 300 ms (initial round-trip estimate 100 ms) |
| QUIC versions recognised | `0x00000001`, `0x6b3343cf` |
| QUIC policy port | 443 |
| `auto`: start, stop, minimum duration, sample | 2 %, 0.5 %, 300 s, 50 packets |
| Brutal: history, minimum sample, lowest `ack_rate`, minimum window | 5 s, 50 packets, 0.8, 10 packets |
| Brutal pacer: burst, shortest timer | max(4 ms, 10 packets), 1 ms |
| Brutal: lowest rate | 65 536 B/s |
| Brutal: window slack | 25 ms |
| assumed stream credit before message 2 | 2097152 bytes |
