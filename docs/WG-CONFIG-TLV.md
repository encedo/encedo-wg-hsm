# WireGuard configuration as one binary TLV blob (proposal)

Status: the HEM profile below is **implemented** (`internal/profile`, Encedo WG
0.9.5, 2026-12-31); the standalone blob is still a proposal · 2026-12-22

A compact binary encoding of a complete WireGuard client configuration — every
option of `wg` and `wg-quick` — in one blob. It is meant for places where the
text `.conf` file is too large or too loose: a QR code, a field in a module, a
value passed between programs.

A typical client configuration takes **102 B** in this format against 236 B as
text. Compressing the text file does not help: gzip gives 232 B, because most of
the file is key material.

## Relation to the DESCR records

`ENCEDO-WG-CONFIGFREE-SPEC.md` §3 already defines a TLV encoding, split over
128 B `descr` records of keys in the module (`WG:if:` and `WG:pr:`). This
proposal is the same encoding in a single stream, for a configuration that does
not live in the module's key repository:

- the tags and value layouts of §3.1 and §3.2 are kept unchanged (`0x01`–`0x05`,
  `0x07`, `0x10`–`0x15`);
- the encoding rules of §3 are kept: ascending tags, no zero-valued optional
  numeric tag, one encoding per configuration, a decoder that rejects instead of
  normalising;
- new tags are added only for what the DESCR records do not need to carry: the
  keys themselves, and the `wg-quick` options the config-free client leaves out;
- tags that only make sense inside the key repository are not used here:
  `0x06` PEER_REF, `0x16` PSK_WRAPPED, `0x7F` MAC.

The two formats can share one codec.

## In a HEM key: the locked profile

Encedo WG (since 0.9.5) stores a whole configuration in the `descr` of its own identity
key, created in one `keymgmt/create` with `mode: "ECDH_RAW,DESCR_RO"` (firmware
1.4): the description is then read-only for the life of the key, so the
configuration needs no MAC. In that place the stream differs from the
standalone blob in two ways:

- **Framing.** `ETSWGC` (6 B) and version `0x01`, not `WG` and version: the
  device answers an anonymous key search only for a `descr` prefix of at least
  6 bytes, and that search is what lets a window list the profiles before
  anybody logs in. Like the standalone blob, no terminator and no padding; at
  most 255 B in all (firmware 1.4; 256 is refused).
- **Subset.** Only what the client applies: interface `0x01`-`0x05`, `0x07`;
  peer `0x30`, `0x10`-`0x15`. `PRIVATE_KEY` and `PSK` never belong in a
  module's description, and the `wg-quick` extras (`0x09`-`0x0F`, `0x20`) are
  nothing the tunnel carries out; a decoder refuses them by name. A peer must
  have an endpoint and at least one `AllowedIPs`.

**Two kinds** (owner, 2026-12-31: the person chooses, and an attestation shows
which): a *locked* profile is created with `mode: "ECDH_RAW,DESCR_RO"` and needs
nothing more; an *editable* one is on a key of mode `ECDH_RAW` alone, written by
`keymgmt/update` after the key exists, and carries two more tags - `0x16`
PSK_WRAPPED (40 B) in a peer section, the pre-shared key wrapped inside the
device under the identity's self-ECDH with context `ENC-WG-PSK-v2|<peer KID>`,
and `0x7F` MAC (32 B) as the very last TLV: HMAC-SHA2-256 computed by the device
with `ext_kid = kid` over `"ETSWGC-MAC-v1" || identity public key || record up to
the MAC`. A reader verifies it in the device before using the profile, so a
change needs `keymgmt:use` of that key, not only `keymgmt:upd`. Editing keeps the
key, so the servers keep its public key. The MAC and a PSK cost room: one peer
with a host name and a PSK, two with addresses.

A reader checks the key as well as the bytes: its type must carry `ATT` (made
in the device, so the KID cannot come back with another description) and
`ECDH_RAW`; `DESCR_RO` makes it locked, without it the MAC is required. Firmware 1.3 ignores a `mode` over 16 characters and would make a
plain key, so a writer reads the key back and deletes it when a flag is missing.
Peers have no names here; a peer is shown by its endpoint, and the profile by
its key's label, which `DESCR_RO` leaves changeable.

## Layout

| offset | size | content |
|---|---|---|
| 0 | 2 B | ASCII magic `WG` |
| 2 | 1 B | version = `0x01` |
| 3 | … | TLV stream: `tag(1 B) len(1 B) value(len B)`, to the end of the blob |

There is no terminator and no padding: the blob ends with its last TLV.

The stream is one **interface section** followed by zero or more **peer
sections**. Tag `0x30` PEER opens a peer section and carries that peer's public
key; everything up to the next `0x30` belongs to that peer. Peer order is kept.

Rules, on top of those of §3:

- Within a section tags MUST appear in ascending order. A repeatable tag may
  repeat; the order of its repetitions is kept (it is the order of the list in
  the text file).
- The interface section accepts tags `0x01`–`0x0F` and `0x20`; a peer section
  accepts `0x10`–`0x17`. A tag in the wrong section is an error.
- A decoder MUST reject an unknown tag. A new option means a new version byte.
- Integers are big-endian. Keys are the 32 raw bytes, not base64.

## Interface section

| tag | name | len | value | text option | notes |
|---|---|---|---|---|---|
| 0x01 | ADDR4 | 5 | addr(4) + prefixlen(1) | `Address` | repeatable |
| 0x02 | ADDR6 | 17 | addr(16) + prefixlen(1) | `Address` | repeatable |
| 0x03 | MTU | 2 | uint16 | `MTU` | optional; MUST NOT be 0 |
| 0x04 | DNS4 | 4 | addr(4) | `DNS` | repeatable |
| 0x05 | DNS6 | 16 | addr(16) | `DNS` | repeatable |
| 0x07 | LISTEN_PORT | 2 | uint16 | `ListenPort` | optional; MUST NOT be 0 |
| 0x08 | PRIVATE_KEY | 32 | Curve25519 private key | `PrivateKey` | optional, see below |
| 0x09 | FWMARK | 4 | uint32 | `FwMark` | optional; MUST NOT be 0 (`off` = absent) |
| 0x0A | TABLE | 4 | uint32 | `Table` | absent = `auto`; `0` = `off`; otherwise the table number |
| 0x0B | DNS_SEARCH | 1–253 | domain name, ASCII | `DNS` (a non-address entry) | repeatable |
| 0x0C | PRE_UP | 1–255 | command, UTF-8 | `PreUp` | repeatable |
| 0x0D | POST_UP | 1–255 | command, UTF-8 | `PostUp` | repeatable |
| 0x0E | PRE_DOWN | 1–255 | command, UTF-8 | `PreDown` | repeatable |
| 0x0F | POST_DOWN | 1–255 | command, UTF-8 | `PostDown` | repeatable |
| 0x20 | SAVE_CONFIG | 0 | — | `SaveConfig = true` | presence means true |

**PRIVATE_KEY is optional.** A blob without it describes an interface whose key
is held in a HEM — the normal case in this project — and the reader has to know
which key from elsewhere. A blob with it is a secret and has to be treated as
one.

`Address` and `DNS` lists that mix IPv4 and IPv6 lose the interleaving: all IPv4
entries come before all IPv6 entries. WireGuard does not depend on that order.

## Peer section

| tag | name | len | value | text option | notes |
|---|---|---|---|---|---|
| 0x30 | PEER | 32 | Curve25519 public key | `PublicKey` | opens the section; required |
| 0x10 | ENDPOINT4 | 6 | addr(4) + port(2) | `Endpoint` | at most one of 0x10/0x11/0x12 |
| 0x11 | ENDPOINT6 | 18 | addr(16) + port(2) | `Endpoint` | |
| 0x12 | ENDPOINT_HOST | 3–255 | port(2) + hostname, ASCII | `Endpoint` | hostname up to 253 B |
| 0x13 | AIP4 | 5 | addr(4) + prefixlen(1) | `AllowedIPs` | repeatable |
| 0x14 | AIP6 | 17 | addr(16) + prefixlen(1) | `AllowedIPs` | repeatable |
| 0x15 | KEEPALIVE | 1 or 2 | seconds | `PersistentKeepalive` | optional; MUST NOT be 0; 1 B up to 255, 2 B above |
| 0x17 | PSK | 32 | preshared key | `PresharedKey` | optional; a secret |

`0x15` keeps the 1 B form of the DESCR record and adds a 2 B form only for the
values that do not fit, so that one value still has one encoding.

## Sizes

Computed by encoding the examples; each TLV costs its value plus 2 B.

| Configuration | Binary | Text |
|---|---|---|
| Typical client: private key, one address, one peer with public key, endpoint `wg.ence.do:51820`, one AllowedIPs, keepalive | 102 B | 236 B |
| The same with the endpoint as an IPv4 address | 96 B | — |
| The same with the key held in a HEM (no PRIVATE_KEY) | 68 B | — |
| Typical plus preshared key, one DNS server, MTU | 146 B | 321 B |
| Every option once, one peer, dual stack, IPv6 endpoint, no scripts, no search domain | 227 B | — |
| The same plus an 11-character search domain and four 40-character scripts | 408 B | — |

There is no fixed maximum, because three things are unbounded:

- **peers** — each further peer costs 41 B (public key and one IPv4 AllowedIPs)
  to 118 B (every peer option, dual stack);
- **scripts** — their own length plus 2 B each;
- **an endpoint given as a host name** — up to 257 B for a name of the maximum
  length, against 8 B for an IPv4 address.

In the typical client 64 of the 102 bytes are the two keys, so there is little
left to save in the framing.

## Example

The typical client, with the bytes `01..20` standing for the private key and
`41..60` for the peer's public key:

```
[Interface]
PrivateKey = <01..20>
Address = 10.2.1.97/28

[Peer]
PublicKey = <41..60>
Endpoint = wg.ence.do:51820
AllowedIPs = 10.2.0.1/32
PersistentKeepalive = 25
```

```
57 47 01                               magic "WG", version 1
01 05  0a 02 01 61 1c                  ADDR4       10.2.1.97/28
08 20  01 02 03 … 1f 20                PRIVATE_KEY
30 20  41 42 43 … 5f 60                PEER        public key
12 0c  ca 6c  77 67 2e 65 6e 63 65 2e 64 6f
                                       ENDPOINT_HOST  port 51820, "wg.ence.do"
13 05  0a 02 00 01 20                  AIP4        10.2.0.1/32
15 01  19                              KEEPALIVE   25
```

102 bytes.

## Open questions

1. **Scripts longer than 255 B.** The 1 B length is kept so that the codec stays
   the one of the DESCR records. A longer `PreUp`/`PostUp`/`PreDown`/`PostDown`
   command cannot be encoded. Either accept that limit or give these four tags a
   2 B length.
2. **Integrity.** The blob has no checksum and no MAC. A QR code and a file
   system bring their own error detection; a blob stored in a module or sent
   over a network may want a CRC or a MAC as the last TLV, as `0x7F` is in the
   `WG:if:` record.
3. **Protecting a blob that carries secrets.** PRIVATE_KEY and PSK are in the
   clear. Where the blob leaves the machine it should be sealed as a whole
   rather than field by field.
4. **Naming the HEM key.** When PRIVATE_KEY is absent, the blob does not say
   which key in the module is the identity. A tag carrying its KID could be
   added if a consumer needs it.
5. **Scripts and `SaveConfig` from an untrusted source.** A reader that imports
   a blob it did not write should refuse or ask before accepting `0x0C`–`0x0F`,
   exactly as it should for the same lines of a text file.
