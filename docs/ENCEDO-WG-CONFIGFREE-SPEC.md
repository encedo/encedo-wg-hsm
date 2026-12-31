# Encedo HEM × WireGuard — Config-Free Client (Implementation Specification)

Version: 3.0 (2026-12-31) · Status: implemented in Encedo WG 0.9.6
Base: fork `github.com/encedo/encedo-wg-hsm` (wireguard-go with the private key held in HEM)
HEM FW: 1.4.0 or later — `descr` up to 255 B, key flag `DESCR_RO`, identity key of mode `ECDH_RAW`
SDK: `github.com/encedo/hem-sdk-go` — every call in §7 is implemented

Changes in 3.0 (**format change**): the configuration is one **VPN profile** in the
identity key's own `descr` — `ETSWGC`, version `0x01`, the TLV of `WG-CONFIG-TLV.md`
("In a HEM key") — in two kinds: **locked** (`DESCR_RO`, read-only for the life of
the key) and **editable** (under a MAC the device computes). The tree of records of
versions 1.x–2.x (`WG:if:` on the identity key, one imported `WG:pr:` key per peer,
one MAC over the tree) is gone: not written, not read. `wg-hem wipe` still finds the
keys it left so a device can be cleared. Version 2.4 of this document, in git, is the
last description of it.

Earlier changes that still hold: the identity key is of mode `ECDH_RAW` (2.3, DEV-520);
the PSK wrap context is per peer, `ENC-WG-PSK-v2|<peer KID>` (2.1); self-ECDH is
addressed by `ext_kid` (1.4); the PSK comes from stdin or a local CSPRNG (1.6); the
HEM's reachability is checked when the routes go in, and a HEM inside the tunnel is
informational (1.8, 1.9).

## 1. Goal

A WireGuard client that requires **no configuration file and no key material** on the machine.
All state lives inside the Encedo HEM (PPA/EPA):

- identity key (Curve25519 private, mode `ECDH_RAW`) — HEM object, non-exportable,
- the whole configuration — interface and peers, the peers' public keys included —
  binary-encoded (TLV) in that key's own `descr` (at most 255 B),
- its integrity — the device's `DESCR_RO` flag for a locked profile, an HMAC computed
  and verified **inside HEM** for an editable one,
- optional PSK (editable profiles) — random 32 B, stored as an AES-KW wrap in the profile.

On the host: a single `wg-hem` binary (wrapper + forked wireguard-go) + the physical HEM. Nothing else.

That holds for the command-line client and is a rule rather than a description — it does not change. The graphical client adds a window and a privileged component beside it, both of which are the same binary or ship with it; what runs privileged, and what crosses between them, is `docs/ARCHITECTURE-GUI.md`, which is the newer document wherever the two touch.

## 2. Architecture

```
┌─────────────┐   REST/TLS    ┌──────────────────────────────┐
│  Encedo HEM │◄─────────────►│  wg-hem (Go, single binary)  │
│  PPA / EPA  │               │  ├─ hemclient (API client)   │
│             │               │  ├─ profile codec (TLV)      │
│ key + descr │               │  ├─ provisioner              │
│ ECDH/HMAC/  │               │  ├─ runtime (netlink, DNS,   │
│ wrap inside │               │  │   routes, failover)       │
└─────────────┘               │  └─ wireguard-go fork (device│
                              │      → HEM ECDH per handshake)│
                              └──────────────────────────────┘
```

Object mapping: **1 identity key = 1 profile = 1 interface with N peers.** The peers
are not keys in the device: their public keys are in the profile, and each peer's KID
is computed locally (`KID = SHA-1(pubkey)[0:16]`, lowercase hex — what the device
would assign), which is how failover, the state file and the PSK context name it.

A device may hold **several profiles**: N private keys, N configurations, one
repository. They do not interact, so the only thing multiplicity changes is that
something has to choose. The rule is the one §6.2 applies to peers: a single profile
is used without asking, several are offered. `keymgmt:use:<kid>` names one key, so
that choice necessarily precedes the token.

**Room.** 255 B holds three or four peers in a locked profile. An editable profile
spends 34 B on its MAC and 42 B per wrapped PSK: with a PSK, one peer with a host
name or two with IP addresses. Where more servers are needed, more profiles are the
answer — the window lists them.

## 3. Data format — the profile (≤ 255 B, binary)

```
"ETSWGC" (6 B) || version 0x01 (1 B) || TLV stream
```

- The magic is 6 bytes because an anonymous key search (`allow_keysearch`) needs a
  `descr` prefix of at least 6: that search is what lets a window list the profiles
  before anybody logs in.
- TLV: `tag(1B) len(1B) value`. No terminator and no padding — the device stores the
  exact length.
- The interface section comes first: `0x01` ADDR4, `0x02` ADDR6, `0x03` MTU, `0x04`
  DNS4, `0x05` DNS6, `0x07` LISTEN_PORT. Then one section per peer, opened by `0x30`
  PEER (32 B public key) and followed by `0x10`–`0x12` (exactly one endpoint: IPv4,
  IPv6 or host name ≤ 253 B), `0x13`/`0x14` AllowedIPs, `0x15` KEEPALIVE, and in an
  editable profile `0x16` PSK_WRAPPED (40 B).
- An editable profile ends with `0x7F` MAC (32 B), always the last TLV.
- Value layouts are those of `WG-CONFIG-TLV.md`.

**Encoding rules (normative).** One configuration has exactly one encoding:

- Tags ascend within a section; a repeatable tag may repeat.
- An optional numeric tag (MTU, LISTEN_PORT, KEEPALIVE) never carries `0` — zero is
  how each says "absent", so the tag is omitted.
- An endpoint host name is a name, never an IP literal (those have their own tags).
- Anything else is refused: unknown tags, and by name the wg-quick extras and secrets
  (`0x06`, `0x08`–`0x0F`, `0x17`, `0x20`). A profile is applied whole or not at all.

Peer order is the **failover priority**.

## 4. Integrity

**Locked profile.** Written by one `keymgmt/create` with the profile as `descr` and mode
`ECDH_RAW,DESCR_RO`. The device refuses every later change to that `descr` (409), so
nothing has to be authenticated: the key and its description are bound for the life of
the key, and an attestation of the key shows the flag and the bytes. The loader
requires the key's type to carry `ATT` (made in the device, so its KID cannot return
with another `descr`), `ECDH_RAW` and `DESCR_RO`. Firmware 1.3 ignores a mode longer
than 16 characters and would make a plain key, so the flags are checked after the
create, and a key without them is deleted again.

**Editable profile.** A key of mode `ECDH_RAW` without `DESCR_RO`; its `descr` can be
rewritten by anybody holding `keymgmt:upd`, so the profile carries a MAC:

```
msg = "ETSWGC-MAC-v1" || identity_pubkey (32 B) || profile up to (not including) the MAC TLV
mac = HMAC-SHA2-256 computed inside the HEM, kid = ext_kid = <identity kid>   (self-ECDH)
```

- The identity's public key is in the message so a profile cannot be moved to another key.
- **Never key the MAC with ECDH(identity, peer)** — the holder of the peer's private key
  could compute it offline. Self-ECDH (the key against itself) never leaves the device.
- Forging needs `keymgmt:use:<kid>`, not only `keymgmt:upd`, and every attempt lands in
  the HEM's audit log.
- Startup verification is one `hmac/verify` call; a profile without a MAC, or with one
  that does not verify, is refused — no fallback.

```
POST /api/crypto/hmac/hash     {alg:"SHA2-256", kid:<kid>, ext_kid:<kid>, msg:b64(msg)} → {mac}
POST /api/crypto/hmac/verify   {alg:"SHA2-256", kid:<kid>, ext_kid:<kid>, msg:b64(msg), mac:…} → {verified}
```

(Firmware 1.3+ returns the verdict in a 200 body; a `false` is a failure.)

## 5. PSK (editable profiles)

- A locked profile carries none: the wrap needs the identity key, which does not exist
  until the create that writes the `descr`.
- `POST /api/crypto/cipher/wrap` / `unwrap`, `alg:"AES256"`, `kid` = `ext_kid` = the
  identity (**self-ECDH**, as §4), scope `keymgmt:use:<kid>`, no `iv` (NIST KW).
- **`hkdf_ctx = "ENC-WG-PSK-v2|" + <peer KID hex>`** (46 B, within the endpoint's 64).
  The peer in the context makes the wrap positional: a ciphertext moved to another
  peer's section derives a different KEK and fails to unwrap. One PSK shared by
  several peers is wrapped once per peer.
- The MAC covers TLV `0x16`: key wrap protects the ciphertext's integrity, not its
  presence.
- Source: supplied by the infrastructure (`--psk -`, stdin, never argv) or generated
  locally (`--psk generate`); the device has no randomness endpoint.
- Startup: `cipher/unwrap` → PSK into memory → UAPI → zeroize once the device is configured.

## 6. Flows

### 6.1 Provisioning (`wg-hem provision`)

Locked (the default):

1. Authenticate — one approval: `keymgmt:gen` + `keymgmt:search`.
2. Validate and encode the profile (≤ 255 B) before the device is touched.
3. `keymgmt/create` {label, type CURVE25519, mode `ECDH_RAW,DESCR_RO`, descr = profile}.
4. Read it back by search; require the flags (§4) and byte equality; read the public key.
5. Print the public key (stdout) and the server-side block (stderr).

Editable (`--editable`):

1. Authenticate: `keymgmt:gen` + `keymgmt:upd` + `keymgmt:search`, then the new key's
   `keymgmt:use:<kid>` (its KID is the device's answer to `gen`, hence a second
   approval). With `--kid` an existing `ECDH_RAW` key is used and it is one approval.
2. Create the key (mode `ECDH_RAW`); refuse a key with `DESCR_RO` or without `ECDH_RAW`.
3. (opt.) Wrap the PSK per peer (§5).
4. Encode without MAC, `hmac/hash` (§4), encode with MAC, `keymgmt/update` (label + descr).
5. Read back by search, compare bytes, `hmac/verify`.
6. On failure before the profile is written, a key this run created is deleted again
   (`keymgmt:del`, asked for only then); a `--kid` key is never deleted.

### 6.2 Client startup (`wg-hem up`)

1. Authenticate to HEM. For PPA the address is known (`https://my.ence.do`); for EPA from
   argument or env (still not a file).
2. `keymgmt/search` prefix `ETSWGC` → the profiles with their `descr` and flags. **One is
   used without asking; several are offered** (§2), before the `use` token that names it.
3. Ask for `keymgmt:use:<kid>` first (one approval covers the rest), read the identity's
   public key (checked against its KID), decode the profile, and for an editable one
   `hmac/verify`. **Failure = hard stop.**
4. **Peer selection:** with one peer no prompt; otherwise the profile's order is the
   suggestion.
5. (opt.) unwrap the PSK.
6. Resolve the endpoint, create the interface (wireguard-go in-process), configure via
   UAPI: private key = sentinel (HEM), the selected peer, AllowedIPs, keepalive, PSK.
7. Addresses, MTU, routes from AllowedIPs, DNS. With AllowedIPs covering the endpoint:
   a routing exception for it via the previous default gateway.
   **HEM reachability:** resolve the HEM's host and test it against AllowedIPs; after the
   interface is up confirm with an unauthenticated `GET /api/system/version`. Outside
   the tunnel: nothing to do. Inside but answering: inform and continue (rekeying uses
   the live session's 60 s overlap, §6.3). Unreachable once routes are in: refuse and
   restore the previous routing.
8. Runtime: handshake monitoring and failover (§6.4).

**With the graphical client these steps are split across two processes.** Steps 1–4
belong to the window, which ends by holding a `keymgmt:use:<kid>` token and nothing
privileged. Steps 2–3 are performed *again* by the privileged component, deliberately:
it reads and checks the profile it was named rather than trusting one it was handed.
Steps 5–8 are the component's alone. See `docs/ARCHITECTURE-GUI.md`.

### 6.3 Handshake (wireguard-go fork)

- `ss` (static-static): computed once per peer at configuration time —
  `POST /api/crypto/ecdh` (kid = identity, pubkey = the peer's public key from the profile).
- `se`/`es` (static × remote ephemeral): **live HEM call during the handshake** —
  initiator in ConsumeMessageResponse, responder in ConsumeMessageInitiation. The peer's
  ephemeral key arrives in the packet, so nothing can be precomputed; this is also why
  the device must accept any public key for ECDH and cannot be restricted to known peers.
- Timing: REKEY_TIMEOUT = 5 s, sessions valid to REJECT_AFTER_TIME = 180 s with rekey at
  ~120 s ⇒ 60 s of overlap. A HEM call takes tens to hundreds of ms. HTTP timeout 3 s,
  3 attempts with 2 s between, then a clean shutdown.
- The identity private key is **never** in process memory. Only raw ECDH is usable
  (Noise runs its own HKDF over BLAKE2s), hence mode `ECDH_RAW`; a 403 on ECDH is a key
  without it and is not retried.

### 6.4 Failover

WG has no native failover (cryptokey routing: active peers cannot share AllowedIPs). Active = 1 peer at a time.

**v1: interactive.** No successful handshake > 15 s after initiation ⇒ report "peer X
(endpoint) is not responding" and re-prompt (marking which one failed). Selecting one
replaces the peer through UAPI with the same AllowedIPs and a new `ss`.

**v2, part one — implemented, behind `--auto-failover` and unconditional for the
graphical client's privileged component.** The profile's peer order is the priority;
the walk moves to the next peer and says so, and gives up once every peer has had a
turn rather than cycling.

**v2, part two — still to write.** A health check with hysteresis for a peer that
answered and later went quiet, and the optional return to #1.

## 7. HEM endpoints used

| Operation | Endpoint | When |
|---|---|---|
| Auth | `/api/auth/*` (password / ExtAuth; up to 8 scopes in one token) | startup, provisioning |
| Search | `/api/keymgmt/search` (prefix `ETSWGC`, ≥ 6 B; no token where `allow_keysearch`) | startup, provisioning read-back, wipe |
| Create | `/api/keymgmt/create` (mode `ECDH_RAW,DESCR_RO` or `ECDH_RAW`; descr = profile for a locked one) | provisioning |
| Get pubkey | `/api/keymgmt/get/<kid>` (`keymgmt:get`, or the key's own `use` scope) | startup, provisioning |
| Update descr | `/api/keymgmt/update` (label + descr; 409 on a `DESCR_RO` key) | editable profiles |
| Delete | `/api/keymgmt/delete/<kid>` | `wipe`, a failed provisioning's own key |
| ECDH | `/api/crypto/ecdh` (raw) | `ss` + `se`/`es` per handshake, one check at provisioning |
| HMAC | `/api/crypto/hmac/hash` + `/verify` (self-ECDH) | editable profiles |
| Wrap/Unwrap | `/api/crypto/cipher/wrap` + `/unwrap` (AES256 NIST KW, self-ECDH, `hkdf_ctx`) | PSK |

## 8. Security invariants

1. The private key never leaves HEM; the MAC key and the KEK (self-ECDH) never exist outside HEM.
2. Treat the `descr` as public — the only secret in a profile is the **wrapped** PSK.
3. A locked profile without `ATT`/`ECDH_RAW`/`DESCR_RO`, or an editable one whose MAC
   does not verify ⇒ refuse to start; no degraded mode.
4. AllowedIPs and the endpoint are security-critical (routing) — hence read-only or
   under the MAC; the parser is strict (length bounds, ascending tags, unknown tag ⇒ error).
5. Zeroization: PSK, ECDH shared secrets, UAPI buffers.
6. Versioning: the version byte after the magic and `ETSWGC-MAC-v1` — a format change
   bumps both.
7. The format becomes part of a certified product (CC) — treat this spec as a controlled document.

## 9. Repo layout

```
encedo-wg-hsm/
├── cmd/wg-hem/            # CLI: provision | up | down | status | verify | peer | wipe
├── hem-sdk-go/            # HEM REST client (submodule)
├── internal/profile/      # the profile codec + size validation + round-trip tests
├── internal/config/       # load and check a profile (locked by flags, editable by MAC)
├── internal/provision/    # write a locked or an editable profile
├── internal/runtime/      # netlink, DNS, route exception, the HSM ECDH path
├── internal/tunnel/       # the tunnel's lifecycle, failover walk
├── _wireguard-go-encedo/  # overlay on wireguard-go: device → HEM ECDH (ss, se/es live)
└── docs/                  # this spec
```

## 10. CLI surface

### 10.1 Provisioning

```
wg-hem provision \
  --address 10.0.0.7/32 \
  --peer pubkey=BASE64,endpoint=vpn.acme.com:51820,allowed-ips=0.0.0.0/0[,keepalive=25] \
  [--peer …]                        # repeatable; order = failover priority
  [--editable]                      # editable profile instead of a locked one
  [--psk -|generate]                # editable only; stdin, never argv
  [--kid KID]                       # editable only: an existing ECDH_RAW key
  [--dns 10.0.0.1] [--mtu 1380] \
  [--hem https://my.ence.do]        # default PPA; EPA via flag or env WG_HEM_URL
```

- Output: the client public key, base64, **clean on stdout**; everything else on stderr.
- The window's "New VPN profile" page writes the same two kinds.

### 10.2 Runtime

```
wg-hem up [--identity KID|PREFIX]             # no flag: prompt when the device holds >1 profile (§2)
          [--peer N | --peer-pubkey PREFIX]   # no flag: prompt when >1 peer (§6.2 step 4)
wg-hem down
wg-hem status                                  # active peer, last handshake, transfer — reaches no device
```

### 10.3 Maintenance

```
wg-hem peer add|remove|update …    # editable profiles only: rewrites the profile under a new MAC,
                                   # same key; `peer update --psk -|generate|clear` is the PSK rotation
wg-hem verify                      # load + check + parsed dump; also says whether a running tunnel's
                                   # peer is still in the profile
wg-hem wipe [--kid KID]            # delete the profiles (and keys left by 0.9.4 and earlier), with
                                   # a typed confirmation
```

### 10.4 Conventions

1. Secrets only via stdin (`-`), never argv or env.
2. stdout = machine-readable payload only; human output = stderr.
3. Distinct exit codes: auth failure / integrity failure / network failure / usage error.
