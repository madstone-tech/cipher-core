# Madstone Cipher — CKD Protocol

**CKD (Cipher Key Directory)** is Cipher's email-based public-key discovery mechanism: given an
email address, find the recipient's public key so you can encrypt to them without exchanging keys
out of band. This document describes the protocol **as built today**, and then — clearly
separated — the **future federation** model that is designed but **not yet implemented**.

The directory binds `email → public key`. Because that binding is the entire value of CKD, the
security model (now and in the future) is centered on preventing **key poisoning**.

The companion guides describe the client surfaces: [docs/sdk-guide.md](sdk-guide.md)
for `Client.LookupKey` and the standalone resolver (recipient lookup from Go),
and [docs/cli.md](cli.md) for `mdstn-cipher lookup`, `keys publish`, and the exit
codes.


---

## What CKD is (built today)

CKD is a per-instance directory service. The server side (not part of this module) backs it with
a `published_keys` table holding `(email_hash, email, public_key, fingerprint, created_at)`,
keyed by `email_hash`. This module ships the CKD discovery **client**
(`internal/adapters/ckd`) and the cache/policy repositories.

- **`email_hash = sha256(lowercased, trimmed email)`** (hex). Emails are hashed so the directory
  never exposes addresses in its lookup key.
- **`fingerprint = sha256(public key)`** — used to identify a key (e.g. publish-status checks).
- **TOFU (trust-on-first-use).** The first key seen for a contact is pinned; later changes are
  surfaced to the user rather than silently accepted.

### Deployment scope

The same protocol has two very different scopes depending on auth mode:

| Mode | CKD scope | Who's in it |
|------|-----------|-------------|
| **Self-hosted** (local auth) | Local to the deployment | The org/individual running that instance |
| **Hosted** (Madstone-run) | Global | All hosted users |

A self-hosted user cannot currently look up a hosted-user's key (or another org's key) without a
federation mechanism — that gap is what the future work below addresses.

### Operations

CKD is exercised through these endpoints:

| Operation | Endpoint | Auth | Notes |
|-----------|----------|------|-------|
| Publish | `POST /api/v1/ckd/publish` | session / Bearer `kd_token` | Publishes the caller's key under their account email |
| Unpublish | `DELETE /api/v1/ckd/unpublish` | session / Bearer `kd_token` | Removes the caller's directory entry |
| Status | `GET /api/v1/ckd/status?fingerprint=…` | session / Bearer `kd_token` | Is this key published? |
| Lookup (authenticated) | `GET /api/v1/ckd/lookup/{email}` | session / API key | Audit-logged; **free, never gated** |
| Public discovery | `GET /.well-known/mdstn-cipher/{hash}` | **public** | Unauthenticated discovery by `email_hash` |

On the hosted directory (`keys.mdstn.dev`), publish, unpublish and status
authenticate with a directory token sent as `Authorization: Bearer <kd_token>`;
self-hosted instances keep their session/API-key auth.

**Lookup is always free** on every surface (CLI `lookup`, MCP `lookup_key`, API, and web) and is
never subject to plan gating.

### Wire format (JSON)

The public discovery endpoint `GET /.well-known/mdstn-cipher/{hash}` and the authenticated
lookup both return:

```json
{
  "email": "alice@example.com",
  "public_key": "<base64-encoded public key>",
  "fingerprint": "<sha256 hex of the public key>",
  "created_at": "2026-06-11T12:00:00Z"
}
```

Publish returns `{"status":"published","email":"…","email_hash":"…"}`; unpublish returns
`{"status":"unpublished"}`; status returns `{"published":<bool>,"fingerprint":"…"}`.

> **Forward-compatibility note.** The response format is designed to carry a `key_type` field
> and the TOFU cache keys on `(email_hash, key_type)`, so the directory can be extracted into a
> shared identity-discovery service without a breaking schema change. Honor `key_type` in any
> client that consumes these responses.

As a client sees it, a public lookup works like this:

- `200` returns the object above. `key_type` is optional in the body (`"x25519"`
  today); a client defaults an absent field to `x25519`, honors a known declared
  type, and treats an unknown type as an integrity failure rather than caching it.
- `404` means "no key published for this hash". The body carries no oracle: hit and
  miss are indistinguishable beyond the status, with uniform timing.
- `429` means the caller is rate limited and `5xx` means the directory is
  unavailable. Neither is a negative answer, so the client must not cache them as
  "not found".
- The client rejects a response whose returned `email` does not equal the requested
  address, caps the body at 16 KiB, and never follows redirects.

### DNS / self-hosting setup for the `.well-known` endpoint

The discovery endpoint is public and unauthenticated. To make your instance discoverable:

1. **DNS:** point your Cipher hostname (e.g. `cipher.example.com`) at the host running your
   reverse proxy, with valid TLS.
2. **Proxy:** do not block `/.well-known/` — the server serves the directory response there. Front
   the binary with Caddy/nginx.
3. **Rate limit:** keep `RATE_LIMIT_PER_MINUTE` set; never expose bulk enumeration of the
   directory.

Verify a published key resolves:

```bash
HASH=$(printf 'alice@example.com' | shasum -a 256 | cut -d' ' -f1)
curl -s "https://cipher.example.com/.well-known/mdstn-cipher/$HASH"
```

---

## Signed responses (hosted directory, additive)

Lookup responses from the hosted directory (`keys.mdstn.dev`) carry an
ed25519 service signature. The self-hosted `.well-known` endpoint stays
unsigned — clients verify signatures only on hosted-directory results.

| Header | Content |
|---|---|
| `X-Mdstn-Kd-Signature` | base64-std ed25519 signature |
| `X-Mdstn-Kd-Keyid` | service key id, currently `kd-2026-11` |

- **Covered content**: `email_hash + "\n" + raw_response_body` (the exact
  bytes the server sent — the signature is over the body, not the decoded
  fields).
- **Pinned service public key** (base64-std, 32 bytes):

  ```
  gqd2RnaBd5ZShK1AIVk5KGMzIemiQ+K2OPF3CLIASh8=
  ```

- **Client rules** (implemented in `internal/adapters/ckd/service_key.go`):
  verify the signature before using or caching a hosted-directory lookup
  result; compare the key id with a constant-time comparison; a missing
  header, a failed verification, or an unrecognized key id is surfaced as an
  integrity failure (exit 6) — never silently accepted and never cached. A
  changed key id is surfaced to the user (key-rotation signal).
- **Key rotation** (server side): publish the new public half and key id in
  this document, then bump the id; clients surface the id change rather than
  auto-trusting it.
- **Forward-compatibility**: the response body may carry a `key_type` field
  (`"x25519"` today). Clients absent-field default to `x25519`, honor a known
  declared type, and surface an unknown type as an integrity failure (nothing
  cached). The TOFU cache keys entries on `(email, key_type)`.
- **Publish rotation (hosted directory)**: `POST /api/v1/ckd/publish`
  accepts two additive fields beyond the frozen base shape — `fingerprint`
  (hex of the key being published) and `poc` (`{"type":"fingerprint_token"}`:
  fingerprint + current kd_token as the proof-of-possession factor). A
  pinned binding with token-only publish answers
  `409 {"error":"current_fingerprint_required","current_fingerprint":"…"}` —
  the CLI surfaces the returned fingerprint so the rotation can be rebuilt;
  it never retries automatically.

### Errors and exit codes

The CLI maps directory failures to the exit codes in
[docs/cli.md](cli.md): `401`/`403` are authentication failures (exit 2),
rotation conflicts are exit 5, and response-signature/key-id failures are
integrity failures (exit 6). `429` and network failures stay generic errors
(exit 1). The most specific class wins.

---

## Publishing to the hosted directory (as a client sees it)

### Getting a token: email verification

The hosted directory has no accounts. A user proves control of an email address
once, and receives a directory token (`kd_token`) that licenses publishing for
that address:

1. The user opens `https://keys.mdstn.dev`, enters the email, and completes the
   anti-abuse challenge. The directory emails a single-use link (10-minute TTL).
2. Opening the link confirms the address and shows the token once. It is stored
   only hashed by the directory, so it cannot be shown again; a lost token means
   re-verifying.
3. The CLI reads the token from `--kd-token` or the `KD_TOKEN` environment
   variable (the flag wins) and sends it as a Bearer header. The client never
   stores or logs it.

Re-verification is only needed to re-bind an address whose published key is gone.

### Rotation and proof of possession

A binding is **pinned** on first publish. After that, the token alone cannot
replace the key:

- A publish with the token and the current `fingerprint` plus a
  proof-of-possession (PoP) artifact rotates the binding.
- A token-only publish against a pinned binding is rejected with
  `409 {"error":"current_fingerprint_required","current_fingerprint":"…"}`.
  The CLI prints the returned fingerprint so the user can build the proof. This
  is the conflict class, **exit 5**. The CLI never retries automatically.
- For v1 the PoP artifact is `poc: {"type":"fingerprint_token"}`: the current
  fingerprint plus the current `kd_token` as a second factor. (X25519 keys
  cannot sign a rotation challenge.)
- Unpublish leaves a tombstone. Inside the 30-day tombstone window, re-publishing
  needs the token plus the tombstone fingerprint and PoP; after it, a token-only
  publish starts a fresh binding. A stolen token alone therefore cannot re-bind
  an address.

### Abuse controls a client can observe

- **No enumeration.** Lookup input is the hash only, there is no bulk export, and
  the directory never answers differently for "hash exists, email differs". Hit
  and miss take the same path and timing.
- **Rate limits.** Public lookup is limited per IP (30/minute, burst 10). Publish,
  unpublish and status are limited per token (60/minute). Verification start is
  challenge-gated and limited per IP (5/hour), with disposable email domains
  refused. A limited client sees `429`.

---

## Future: federation (design, not yet built)

> **Status:** the following is a **design**, not shipped behavior. None of the resolution
> chain, global registry, or transparency-log mechanics below exist in the current binary.

The goal is to let a self-hosted user look up a hosted-user's key (and vice-versa, and across
orgs) **without** turning the global directory into a single point of failure or a trust
bottleneck. The model combines **domain-authoritative discovery (WKD-style)**, a **global
registry fallback**, and **trust-on-first-use**.

### Lookup resolution order (for `alice@acme.com`)

The cache stays first; on a miss the discovery chain queries the three
domain methods **and** the hosted directory at the same time.

1. **Local TOFU cache** — fast, offline, pinned. If present, use it. The
   cache is never replaced by a network answer (see "Pinned keys and
   refresh" below).
2. In parallel, on a cache miss:
   - **TXT pointer** — TXT record `_mdstn-cipher.acme.com`
     `v=ckd1; url=https://keys.acme.com`. Exactly **one** `v=ckd1` record:
     zero means "no pointer"; two or more means ignore all. The target host
     must be the email domain, a subdomain of it, or the hosted directory
     (`keys.mdstn.dev`, override with `CIPHER_CKD_URL`). Any other host is
     **rejected**. A pointer to the hosted directory counts as a domain
     answer only when the response carries the signed `domain_verified: true`
     (see delegation below); otherwise it falls back to the global answer.
   - **Discovery subdomain** — `https://mdstn-cipher.acme.com/.well-known/mdstn-cipher/{hash}`
     with a valid certificate for that host.
   - **Apex path** — `https://acme.com/.well-known/mdstn-cipher/{hash}`
     (a reverse-proxy rule on the main website).
   - **Hosted directory** — `https://keys.mdstn.dev/.well-known/mdstn-cipher/{hash}`,
     signature-verified.
3. **Select** the first valid answer in the order TXT → subdomain → apex.
   When no domain method answers, use the hosted-directory answer.
4. **Conflicts (D3):** when a domain answer and the hosted-directory answer
   disagree on the fingerprint, the domain answer wins and the client prints
   a warning (`the domain key and the hosted-directory key differ`). The
   CLI and MCP report `"source"` with each answer, and the conflict object
   carries both fingerprints.
5. **Redirects are never followed**: a 3xx is recorded as `redirect_refused`.
   Response bodies are capped at 16 KiB, and the response `email` must equal
   the requested one.

**Privacy note.** The chain queries the hosted directory at the same time as
the domain methods (this is what makes conflict detection possible). Every
lookup therefore sends the unsalted email hash to `keys.mdstn.dev`. Unsalted
hashes of common emails can be reversed with a dictionary. This is a
deliberate trade-off, accepted in spec 069 (research R1), and limited by the
hosted directory's existing no-enumeration and rate controls.

**Non-ASCII domains.** The domain methods run only for ASCII domains (LDH
labels, `xn--` punycode allowed). For any other domain they are skipped and
recorded as `skipped_non_ascii`; the hosted directory still serves the key.

### Setup for organizations

- **TXT pointer** (recommended): publish
  `_mdstn-cipher.acme.com. 3600 IN TXT "v=ckd1; url=https://keys.acme.com"`
  and serve the `/.well-known/mdstn-cipher/{hash}` path on that host with a
  valid certificate.
- **Discovery subdomain**: add `mdstn-cipher.acme.com` with valid TLS
  (CNAME to your Cipher instance) — no TXT record needed.
- **Apex path**: serve the `/.well-known/` path through your main website's
  reverse proxy.
- **Delegation** (no infrastructure): verify the domain on
  `keys.mdstn.dev` (see "Domain delegation" below) and point the TXT record
  at `https://keys.mdstn.dev`.

### The same-domain rule (D1) and conflicts (rule details)

A TXT pointer may name only a host the email domain controls (or the
verified hosted directory). This keeps a DNS-only attacker — one who can
spoof or inject DNS answers but holds no TLS certificate, and cannot sign
hosted-directory responses — from steering lookups to their own server.

### Pinned keys and refresh (`lookup --refresh`)

The first key seen for an email is pinned (TOFU). Later lookups serve the
pin and never replace it with a network answer. To update a pin:

```bash
mdstn-cipher lookup alice@acme.com --refresh        # report + prompt
mdstn-cipher lookup alice@acme.com --refresh --yes  # accept without prompt
```

- **unchanged**: the pinned key matches the chain answer; the pin's
  last-seen time is touched.
- **changed**: the old and new fingerprints are shown, then the client asks
  `Replace the pinned key? [y/N]`. Nothing is written until you accept.
- **not found**: no source answered; the pin is kept.

### Domain delegation to the hosted directory

An organization with no infrastructure can verify its domain on
`keys.mdstn.dev` (a TXT-domain-ownership check) and publish its users' keys
there. The hosted-directory response then carries the signed field
`"domain_verified": true` for that email's domain, and a TXT pointer to
`https://keys.mdstn.dev` resolves those keys as a **domain** source instead
of a global one. Without the verification the same pointer still works, but
the keys stay a global answer with no domain precedence.

### Publish model

- A domain's own instance is authoritative for its addresses (publish locally → served from that
  domain's `.well-known`).
- For the **global** registry, **verified email ownership** (proof-of-control) gates publishing
  so the global index can't be spammed with fake bindings. The recommendation leans toward the
  global registry storing **pointers** (domain stays authoritative) rather than caching full
  keys.

### Security model (the threat is poisoning)

Defenses, strongest-first:

- **Domain-authoritative (WKD):** only `acme.com` can publish `@acme.com` keys — eliminates
  cross-domain impersonation by construction.
- **TOFU + pinning:** first lookup pins; later changes are flagged — detects post-hoc poisoning
  even within a domain.
- **Verified email ownership before global publish:** proof-of-control gate.
- **Key transparency log (advanced):** an append-only, verifiable log of bindings so clients can
  detect a directory serving different keys to different people (equivocation) — CT-log /
  Keybase-sigchain / Google Key Transparency style.

Privacy / abuse: keep emails hashed; never expose bulk enumeration; rate-limit lookups; use short
TTLs on directory responses plus a revocation signal that propagates (publish/unpublish
invalidates, TOFU periodically re-validates). **Conflict resolution:** domain-authoritative wins;
the global CKD defers to a domain that serves its own WKD; surface conflicts to the user rather
than auto-picking.

### Suggested phasing

1. **Phase 1 — Domain-authoritative resolution + TOFU (open, in the binary).** Add email-domain →
   endpoint resolution and the local→domain→(none) fallback chain on top of the existing
   `.well-known` endpoint and TOFU cache. Self-hosted ↔ self-hosted federation works with zero
   central dependency. The one concrete code gap is **email-domain → endpoint resolution + the
   fallback chain** on the lookup side; no schema change beyond honoring `key_type`.
2. **Phase 2 — Global CKD as registry + fallback (Madstone-run).** Verified-ownership publishing;
   index/pointer records; opt-in push from edges; fallback resolution for non-WKD domains.
3. **Phase 3 — Key transparency log (Madstone-run).** A verifiable directory; the high-assurance
   enterprise differentiator.

### Relationship to entitlement

Federation reinforces the "open edge, hosted control plane" split: nothing in the open
binary is gated, and **CKD lookup stays free everywhere**. The global directory and
transparency log are hosted-service capabilities; entitlement flows through the hosted
service, not an offline token, and federation does not reintroduce one.
