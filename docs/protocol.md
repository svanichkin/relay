# The relay: protocol, registration, waking

The relay wakes Say's phones. A phone whose Say is asleep listens to
nothing; only a push from Apple (APNs) or Google (FCM) starts it. The relay
keeps each phone's push token under its Yggdrasil address, and when a
caller asks, sends the push.

Parts 1–11 are what the relay and Say do (the code: this repository,
`keyvault`, `saycore/network/relay`, `saycore/api`, the apps in
`say/mobile`). Part 12 gives each talk with the relay by roles: who does what, with which key.
Part 13 is proposed: the relay as a node that answers `WHO`
(`sayproto/docs/asking.md`). Part 14: what the relay protects against, and
what it does not.

## 1. The parties

| Party | What it does |
| --- | --- |
| **Phone** | Say on iPhone or Android. Registers its push token; woken by a push, starts its Say and takes the call |
| **Caller** | any Say. Asks for the devices it calls to be woken |
| **Relay** | this program, on Flux. Keeps the tokens, sends the pushes |
| **Apple, Google** | carry the push to the phone |
| **Admin** | puts the relay's part of the push keys (`relay.kv`) |

The push keys (Apple's `.p8`, Google's service account) are split in two
(`keyvault`): the relay holds one part, Say's build the other. Neither
signs alone: each provider token is signed together, by the relay and a
caller's Say, over the caller's connection (part 6).

## 2. Transport

| | |
| --- | --- |
| Network | Yggdrasil. The relay has one Yggdrasil address (its seed in `/data/seed`); Say's builds know it (`saycore/network/relay`, `SAY_RELAY` overrides it) |
| Port | TCP 7777 (`RELAY_PORT`), as every Say node's (`sayproto/docs/protocol.md`, «The port») |
| Identity | the stream's address is the asker's: Yggdrasil derives it from the asker's key and encrypts the stream end to end. No passwords or tokens |
| Connection | one or more requests, each answered in turn; closed after 2 minutes quiet |

### 2.1. Frames

Every message is a `cosign` frame (`keyvault/cosign`):

```
kind     1 byte   0: control (the parties' JSON), 1: signing (part 6)
signing  4 bytes  big endian: the signing's number (0 for control)
length   4 bytes  big endian
payload  length bytes
```

A request and its answer are control frames carrying one JSON object.

### 2.2. The message

```json
{"op": "…", "platform": "…", "token": "…", "sandbox": false, "to": "…", "name": "…",
 "addrs": ["…"], "minute": 0, "nonce": 0, "data": "…", "error": "…"}
```

Only the keys an `op` uses are sent. An answer is `{"op":"ok", …}` or
`{"op":"error","error":"<why>"}`. A frame that is not JSON closes the
connection, unanswered.

## 3. Requests

| `op` | Who | Request | Answer |
| --- | --- | --- | --- |
| `register` | a phone | `platform`: `apns` or `fcm`; `token`: the push token (≤ 512 bytes); `sandbox`: APNs' development server | `ok`; `error: bad registration` |
| `policy` | a linked device | `to`, `policy`, `signer`, `signature` | `ok` even for an unknown target or unauthorized sender |
| `unregister` | a phone | — | `ok` |
| `ping` | anyone | — | `ok`: the relay is there |
| `wake` | anyone | `to`: the phone's address; `data`: a note for the phone, ≤ 2 KiB (part 7); `minute`, `nonce`: work (part 4) | `ok` once the push is accepted by Apple or Google; `ok` too where nothing is registered |
| `put` | an admin | `name`: `relay.kv`; `data`: the file, base64, ≤ 64 KiB | `ok` once checked and in use |

### 3.1. `register`

- The record is kept under the stream's address: a phone registers only
  itself, and a new registration replaces its old one.
- Checked: `platform` is `apns` or `fcm`, `token` not empty and at most
  512 bytes.
- The relay keeps the platform, token, sandbox flag, time and required
  `policy`. Its fields are `Public` (boolean), `Allow` and `Deny`
  (address tags mapped to true), and `Keys` (Ed25519 public keys mapped
  to Unix expiry seconds, zero for permanent). A tag is the first 16 bytes
  of SHA-256 over `say wake host 1\n<to>\n<caller>`. Binary fields use
  unpadded base64url.

The phone lists allowed writers in `writers` (up to 64 address tags mapped
to true) and identifies personal verification key holders in `owners`.
A writer sends `policy` with `to`, `signer`, `signature` and the complete
wake policy without writers. Its Ed25519 public key must match the Yggdrasil
stream address. The signature covers the bytes of `say wake policy 1\n`,
the canonical destination, a newline and the Go JSON encoding of wakePolicy.
The revision is the call setting's original Unix millisecond timestamp,
positive and at most five minutes in the future. Retrying keeps that revision.
Only a strictly newer delivery replaces the current policy. The phone
can refresh its token and its own rules at the same revision. A stale
registration preserves the newer policy unless it removes the writer.
Only the phone controls its writers and push token. Devices synchronize
directly or via iCloud. There is no policy read operation on the relay.

### 3.2. `unregister`

The stream's address's record is deleted.

### 3.3. `ping`

Answered `ok`, nothing else. Which addresses are phones is told to no one:
the `which` that Say before protocol 25 asked by is gone (`unknown op`).

### 3.4. `wake`

1. Checks the work (and that it was not taken before), `to` (an
   address), `data` (≤ 2 KiB).
2. Limits (part 5): one wake of the same phone by the same caller every
   3 s; 60 wakes per caller per hour; 6 wakes of one phone per minute and
   30 per hour, all callers together.
3. Finds `to`'s record: none, `ok`, as if woken: the answer does not tell a
   phone from a computer (how long it took still may).
   Missing policy means no push. Any Deny wins. Allow and unsigned legacy requests to a
   Public receiver pass directly. Otherwise `wakeKey` must be registered
   and unexpired. Verify `signature` with that key over the UTF-8 bytes
   of `say wake request 1\n<caller>\n<to>\n<minute>\n<nonce>\n<data>`
   using decimal numbers and the sealed data string. The caller derives
   the Ed25519 seed as SHA-256 of `say wake 1\n<to>\n` followed by the
   raw pass. A failed check returns `ok` without a push. The phone still
   applies current call rules after wake.
4. Makes a provider token if the one it has is old, signing it with the
   caller (part 6); while another wake is making one, uses the old one.
5. Sends the push (part 8), waiting up to 20 s in all.
6. Apple or Google says the token is dead: the record is deleted, `ok`.
   The provider token refused: it is dropped (the
   next wake makes another), `error: push failed`. Any other failure:
   `error: push failed`.

### 3.5. `put`

Only from an address in `RELAY_ADMIN`, only `relay.kv`. The file is read
as the relay's part (`keyvault`), put to use, and written into `/data`.
Until it is there the relay registers phones but wakes none.

### 3.6. Errors

| `error` | Request | Means |
| --- | --- | --- |
| `bad registration` | `register` | platform or token not valid |
| `no work` | `wake` | the work is missing, wrong, of another minute, or taken before |
| `bad wake` | `wake` | `to` not an address, or `data` too long |
| `too many wakes` | `wake` | a limit of the caller's or of the phone's (part 5) |
| `push failed` | `wake` | Apple or Google refused or did not answer; or no keys yet |
| `not an admin`, `only relay.kv`, `bad file` | `put` | |
| `unknown op` | any | |

## 4. Work

A Yggdrasil address costs nothing to make, so a limit per address alone
stops no one. A `wake` therefore costs the caller some work, as
Reticulum's stamps do:

```
minute = unix time / 60
hash   = SHA-256(caller address "|" op "|" minute "|" nonce as 8 bytes big endian)
```

`nonce` is any number that makes `hash` begin with 20 zero bits: about a
million hashes for the caller (a fraction of a second), one for the relay.
The relay takes the minute it is in, the one before or the one after (the
clocks differ).

Each work is taken once: the relay keeps the hashes taken while their
minute is still taken (three minutes at most), and refuses one again.
Otherwise one work, found once, would pay for every ask of its three
minutes. Say starts its search at a random number, so two asks of the same
minute (two devices of a person woken, a second call) find two works.

## 5. Limits

| | |
| --- | --- |
| `wake`, per caller | one per caller and phone every 3 s; 60 per caller per hour |
| `wake`, per phone | 6 per minute and 30 per hour, all callers together |
| work | each taken once |
| `data` of a wake | ≤ 2 KiB |
| a token | ≤ 512 bytes |
| `relay.kv` | ≤ 64 KiB |
| a quiet connection | closed after 2 min |
| a wake | 20 s in all, the provider token's making included |

## 6. Signing a provider token with the caller

Apple and Google take pushes only with a provider token signed by the push
key, and the relay holds only part of it. When its token is old, the relay
makes a new one during a `wake`, together with the caller's Say, on the
caller's connection.

| | APNs | Google |
| --- | --- | --- |
| The key | P-256 (`.p8`, ES256): two Lindell17 shards (`keyvault/ecdsa2p`) | RSA (service account, RS256): d = d1 + d2 (`keyvault/rsa2p`) |
| `kind` of the request | `apns-say` | `google` |
| Who ends the signature | Say, which sends it to the relay | the relay |
| Made again | after 40 min (Apple takes it an hour) | 5 min before its end |
| Used until | 55 min | 1 min before its end |

### 6.1. The steps

1. The relay sends a control frame `{"op":"cosign","id":n,"kind":…,"input":…}`:
   the token's signing input (`base64url(header) "." base64url(claims)`)
   and the signing's number.
2. The caller's Say checks it signs only an APNs or Google token made now
   (within 5 minutes), living at most an hour, of its key's team or
   account, for pushes alone.
3. **Google:** Say sends its partial signature (a frame of kind 1, the
   signing's number); the relay multiplies it by its own and checks the
   result with the key's public half.
4. **APNs:** the two run Lindell17's signing, its messages in frames of
   kind 1. Say ends with the signature and sends it in a control frame
   `{"op":"signed","id":n,"sig":"<r‖s, base64url>"}`; the relay checks it
   with the key's public half.
5. A signature that does not check, no answer, or the connection gone: no
   token, `push failed` for this wake.

### 6.2. Why Say ends the APNs signature

The party that ends a Lindell17 signing decrypts the other's last message,
which comes with no proof that it is honest. A malicious other party can
craft that message so that the signature comes out right or wrong by one
bit of the ending party's share, and read the bit from the outcome
(`push failed` or not). Some 256 signings give the whole share. Lindell's
paper has the ending party never sign again after a failure.

The relay signs with whichever Say calls, and any program can call. So the
relay does not end: it is the secondary, whose messages depend on nothing
the other party could use to learn its share. Say ends: its share is in
every build anyway (part 14).

Until relays built before are gone, Say still helps one that ends
(`kind: apns`): for Say that role is safe.

### 6.3. One making at a time

A caller's Say may stall its signing to the wake's end (20 s), or spoil it.
So one token is made at a time, and while one is being made:

- the old token still serves (APNs: until 55 min; Google: until 1 min
  before its end): the other wakes use it and do not wait;
- no token serves: they wait for the making, up to their own 20 s.

A making that fails leaves the old token in use while it serves.

## 7. The note: who calls

A wake's `data` is a note for the phone, opaque to the relay, Apple and
Google: who calls, so the phone shows the call with the caller's name and
picture from its first ring.

- **Sealed:** `"s1." + base64url(nacl box SealAnonymous(caller's address))`,
  sealed with the phone's Yggdrasil key taken as a Curve25519 key. Only the
  phone opens it (`relay.Open`, `api.WakePeer`).
- **The phone's key:** the caller knows it if its node ever had a
  Yggdrasil session with the phone (`network.KeyOf`, kept in
  `ygg-keys.json`).
- **No key known:** `data` is 8 random bytes in hex: the phone learns who
  calls from the call itself.

## 8. The pushes

**APNs** (iPhone), `POST https://api.push.apple.com/3/device/<token>`
(`api.sandbox.push.apple.com` when `sandbox`):

| Header | Value |
| --- | --- |
| `authorization` | `bearer <provider token>` |
| `apns-topic` | `<APNS_TOPIC>.voip` (`ru.at.say.voip`) |
| `apns-push-type` | `voip` |
| `apns-priority` | `10` |
| `apns-expiration` | `0`: now or never |

Body: `{"aps": {}, "say": "<data>"}`. A dead token: 410, or the reasons
`BadDeviceToken`, `Unregistered`.

**FCM** (Android), `POST https://fcm.googleapis.com/v1/projects/<project>/messages:send`,
`authorization: Bearer <access token>`:

```json
{"message": {"token": "<token>", "data": {"say": "<data>"}, "android": {"priority": "HIGH", "ttl": "0s"}}}
```

A dead token: 404, or `UNREGISTERED` in the answer.

## 9. Storage

`/data` is kept on Flux, Primary–Standby: one running copy, kept in step
on the standby ones.

| File | What |
| --- | --- |
| `seed` | the relay's Yggdrasil key; made on its first start |
| `relay.kv` | the relay's part of the push keys; put by an admin |
| `devices.json` | the registrations |
| `tokens.json` | which record holds each token: `sha256("tok|" platform "|" token)` → the record's name and its time; one device, one record |

**No address is kept**, in the file or in memory:

- a record's name is `sha256("id|" address)`;
- its content (platform, token, sandbox, time) is sealed with AES-GCM, the
  key `sha256("key|" address)`, the name as additional data (a record
  cannot be moved under another name);
- the relay learns an address from a request (`register`, `wake`)
  and finds its record then.

The file alone, or the whole folder, tells nothing of who is registered or
of their tokens; an address known is needed to read its one record. The
file is written whole and renamed into place: a standby copy taking over
finds the old file or the new, never half of one.

## 10. Registering a phone

| Step | iPhone | Android |
| --- | --- | --- |
| 1. The token | PushKit gives a VoIP push token | FCM gives a token (`onNewToken`) |
| 2. When | at each start; on each return to the foreground (not twice within 10 s with the same token); when PushKit gives a new token | when FCM gives the token, once Say's core is ready |
| 3. The call | `ApiRegisterPush("apns", token, sandbox)` (`sandbox`: a development build) | `Api.registerPush("fcm", token, false)` |
| 4. In the core | `api.RegisterPush` returns at once and asks the relay in the background: `register`; no answer or an error: again every 5 s (each try waits up to 20 s), until taken, the node stops, or another registration replaces it | the same |
| 5. Shown | Settings → Diagnostics: registering, registered, or why not | the same |

Turning pushes off: `api.UnregisterPush` → `unregister`.

A record is forgotten when the phone unregisters, or when Apple or Google
says its token is dead (part 3.4). It does not expire otherwise: the phone
registers again at every start anyway.

## 11. Waking a phone for a call

### 11.1. Before the call

Nothing is asked: neither the devices whether they are there, nor the
relay which of them are phones. A call goes to every device of the person,
and the relay is asked to wake each one that does not ring by itself.

### 11.2. The caller

`saycore/api/app.go` (`useDial`), `saycore/core/calls.go`:

| Step | What |
| --- | --- |
| 1 | All the person's devices are called at once |
| 2 | One whose call does not ring within 2 s is to be woken: a phone asleep, or a device that is off |
| 3 | `wake` to the relay, with the note (part 7). The relay not reached: again every 1 s, up to 25 s in all. Reached, it is asked once (the push may have gone, its answer lost). A computer, or a phone with no pushes, is called on all the same |
| 4 | Meanwhile the call: `HELLO` to each device again and again, 1 s, 2 s, then every 3 s apart, up to 45 s, until its Say answers `RING`; not reached by then: no answer |
| 5 | Then as any call: `RING`, `OK` or `DECLINED` (`sayproto/docs/protocol.md`) |

The first to answer is the call, the others stop ringing (`DialAll`). One
that declines, is busy or rings in vain ends the call for the devices not
reached yet; those ringing ring on.

### 11.3. The phone

| Step | iPhone | Android |
| --- | --- | --- |
| 1. The push | PushKit's `didReceiveIncomingPush` | FCM's `onMessageReceived` |
| 2. Who calls | `ApiWakePeer(key, contacts, payload["say"])`: opens the note with the phone's key, finds the caller in its contacts: name, label, picture (none: the call shows them when it comes) | — |
| 3. The ring | reported to CallKit at once (Apple requires it of a VoIP push): the phone rings with the caller's name | the incoming screen when the call comes |
| 4. Say | its core starts, joins Yggdrasil, listens | the same |
| 5. The call | the caller's next `HELLO` reaches it: `RING`; the user's answer on CallKit is the call's `OK` or `DECLINED` | the same, on Say's own screen |

## 12. Talks with the relay, by roles

Each step says who does it, with which key, and what goes to whom. A frame
is written `[kind|signing|…]` (part 2.1): `[0|0|…]` a control frame (JSON),
`[1|n|…]` a frame of signing `n`.

### 12.1. The keys

| Key | Whose | Kept | What it does |
| --- | --- | --- | --- |
| Say's Yggdrasil key (Ed25519) | each Say | its folder | its address. Yggdrasil encrypts the stream with it and proves it: the relay knows who asks with no signature in the message |
| The relay's Yggdrasil key | the relay | `/data/seed` | its address; Say knows it talks to the relay, not to someone else |
| The admin's Yggdrasil key | the admin | the admin's machine | its address is in `RELAY_ADMIN`: only it may `put` |
| The phone's Yggdrasil public key | the caller learns it from a session with the phone | `ygg-keys.json` | the note (who calls) is sealed to it |
| The push token | the phone, from Apple or Google | the relay, sealed | where a push goes |
| The record's key, `sha256("key\|" address)` | worked out from the address | nowhere | seals the phone's record on the relay |
| Say's part of the push keys: an APNs shard with Say's Paillier key, a Google share d2 | every official build | sealed in the binary (AES-GCM, `cmd/sealpart`), the key beside it | half of each push key |
| The relay's part: an APNs shard with the relay's Paillier key, a Google share d1 | the relay | `/data/relay.kv` | the other half |
| The APNs provider token (JWT, ES256) | the relay | memory | lets the relay push to Apple, an hour |
| The Google JWT (RS256), then the access token | the relay | memory | lets the relay push to FCM, its hour |

No message of Say's carries a signature of its own: who sent it is the
stream's address, proven by Yggdrasil. Say signs only one thing: a push
token, together with the relay (12.7, 12.8).

### 12.2. Who talks to the relay, and when

| Say | When | Request | Waits |
| --- | --- | --- | --- |
| a phone | at its start; back on the screen (iPhone: not twice in 10 s with one token); a new push token | `register` | 20 s a try; again 5 s later, until `ok` |
| a phone | the user turns pushes off | `unregister` | 20 s |
| any Say | Settings → Diagnostics: is the relay there | `ping` | again every 1 s, up to 25 s; repeated every 2 min while it answers, every 30 s while not |
| any Say | a call to a device that does not ring within 2 s | `wake` | again every 1 s while the relay is not reached, up to 25 s |
| the admin | once, to give the relay its part | `put` | 2 min |

A computer never registers: no push wakes it. A phone calling someone is
a caller like any other. A phone woken asks the relay nothing for the call
(12.9); once up, its Say asks `ping` as any Say does.

Each request is a connection of its own: Say connects, sends one request,
answers the relay's signing request if one comes, reads the answer and
closes.

### 12.3. A phone registers

1. **Apple** (PushKit) or **Google** (FCM) gives **Say on the phone** its
   push token.
2. **Say** opens a stream to the relay's address, port 7777. Yggdrasil
   encrypts it and proves it with Say's Yggdrasil key and the relay's.
3. **Say → relay:** `[0|0|…] {"op":"register","platform":"apns","token":"<push token>","sandbox":false}`.
4. **Relay** takes Say's address from the stream: the record is that
   address's, and no one else can write it.
5. **Relay** checks the platform and the token; seals `{platform, token,
   sandbox, time}` with AES-GCM, key `sha256("key|" address)`, under the
   name `sha256("id|" address)`; a record of another address holding the
   same token (this phone's address before) is deleted; writes
   `devices.json` and `tokens.json` whole.
6. **Relay → Say:** `[0|0|…] {"op":"ok"}`.
7. **Say** closes; Settings → Diagnostics: registered.

Refused (`{"op":"error","error":"bad registration"}`), not reached, no
answer in 20 s: Diagnostics says why, Say starts again from step 2 5 s
later.

### 12.4. A phone unregisters

1. **Say on the phone** (the user turned pushes off) stops a registration
   still being tried, opens a stream to the relay.
2. **Say → relay:** `[0|0|…] {"op":"unregister"}`.
3. **Relay** deletes the record of the stream's address.
4. **Relay → Say:** `[0|0|…] {"op":"ok"}`.

### 12.5. Say asks whether the relay is there

1. **Say → relay:** `[0|0|…] {"op":"ping"}`.
2. **Relay → Say:** `[0|0|…] {"op":"ok"}`.

Any answer counts as the relay being there, a refusal too.

### 12.6. Say wakes a phone (the push token fresh)

1. **Say (the caller)** seals who calls (its own address) to the phone's
   Yggdrasil key: the key taken as a Curve25519 one, nacl
   `box.SealAnonymous`, `"s1." + base64url`. The phone's key unknown: 8
   random bytes in hex instead.
2. **Say** finds work for `wake` this minute: a nonce, from a random
   number on, such that `sha256(own address "|wake|" minute "|" nonce)`
   begins with 20 zero bits (part 4). No key: hashes alone.
3. **Say → relay:** `[0|0|…] {"op":"wake","to":"201:…","data":"s1.…","minute":…,"nonce":…}`.
4. **Relay** checks the work and takes it; checks `to` and `data`; the
   limits (part 5); works out the phone's record from `to` and opens it
   with `sha256("key|" to)`: the push token.
5. **Relay** has a fresh provider token.
6. **Relay → Apple:** `POST /3/device/<push token>`, `authorization:
   bearer <APNs provider token>`, `{"aps":{},"say":"s1.…"}`. Or **relay →
   Google:** `messages:send`, `Bearer <access token>`,
   `{"message":{"token":"<push token>","data":{"say":"s1.…"}}}`.
7. **Apple / Google → relay:** 200.
8. **Relay → Say:** `[0|0|…] {"op":"ok"}`.
9. **Say** closes and calls the phone: `HELLO` again and again while it
   wakes (part 11.2). **Apple / Google** carry the push to the phone
   (12.9).

### 12.7. Say wakes an iPhone, and the APNs token is old

Steps 1–4 as 12.6. The relay's APNs token is older than 40 minutes, and no
other wake is making one (part 6.3).

5. **Relay** writes the token's signing input: `base64url({"alg":"ES256","kid":<key id>})
   "." base64url({"iss":<team>,"iat":<now>})`.
6. **Relay → Say:** `[0|0|…] {"op":"cosign","id":1,"kind":"apns-say","input":"<input>"}`.
7. **Say** checks the input: its key's id, its team, made now (within 5
   minutes), nothing else in it. Anything else: Say signs nothing and
   closes.
8. **Say ↔ relay:** the signing's session, `[1|1|…]` frames: four
   exchanges, a frame each way in each; they agree the session's seeds.
9. **Say** (with its APNs shard) picks its half of the nonce; **Say →
   relay:** `[1|1|…]` round 1: a commitment to it.
10. **Relay** (with its APNs shard) picks its half; **relay → Say:**
    `[1|1|…]` round 2: it, with a proof.
11. **Say → relay:** `[1|1|…]` round 3: its half opened, with a proof.
12. **Relay** with its shard and Say's share encrypted to Say's Paillier
    key works out its part of the signature, encrypted to Say's Paillier
    key; **relay → Say:** `[1|1|…]` round 4.
13. **Say** decrypts it with its Paillier key, ends the signature (r, s)
    and checks it.
14. **Say → relay:** `[0|0|…] {"op":"signed","id":1,"sig":"<r‖s, base64url>"}`.
15. **Relay** checks the signature with the APNs key's public half: the
    token is `<input>.<sig>`. Keeps it: made again after 40 minutes, used
    until 55.
16. **Relay → Apple:** the push, as 12.6 step 6; then **relay → Say:**
    `[0|0|…] {"op":"ok"}`.

Neither ever holds the whole key: Say never sees the relay's shard, the
relay never Say's. A relay built before `apns-say` sends `"kind":"apns"`
at step 6 and ends the signature itself: rounds 1 and 3 are the relay's,
2 and 4 Say's, and there is no step 14 (part 6.2).

### 12.8. Say wakes an Android, and the Google token is old

Steps 1–4 as 12.6. The relay's access token ends within 5 minutes.

5. **Relay** writes the JWT's signing input: `{"alg":"RS256","typ":"JWT","kid":…}`
   and `{"iss":<service account>,"scope":"…/firebase.messaging","aud":<token_uri>,"iat":<now>,"exp":<now + 1 h>}`.
6. **Relay → Say:** `[0|0|…] {"op":"cosign","id":1,"kind":"google","input":"<input>"}`.
7. **Say** checks the input: its account, its key's id, FCM's scope alone,
   made now, living at most an hour.
8. **Say** signs the input's hash with its share d2 (a partial RSA
   signature); **Say → relay:** `[1|1|…]` its partial signature.
9. **Relay** signs it with its share d1, multiplies the two, and checks the
   result with the key's public half: the JWT.
10. **Relay → Google:** `POST <token_uri>` with the JWT; **Google →
    relay:** an access token and its life.
11. **Relay** keeps it (made again 5 minutes before its end); **relay →
    Google:** the push, as 12.6 step 6; then **relay → Say:** `[0|0|…]
    {"op":"ok"}`.

### 12.9. The phone woken

The relay's part ends at the push.

1. **Apple → iPhone:** the VoIP push; PushKit hands it to Say. **Google →
   Android:** the data message to Say's service.
2. **Say on the iPhone** opens the note with its Yggdrasil key (as a
   Curve25519 one): the caller's address; finds the caller in its
   contacts; reports the call to CallKit: it rings with the caller's name.
3. **Say** starts its core, joins Yggdrasil, listens on 7777.
4. **Caller → phone:** `HELLO …` (one of its knocks); **phone → caller:**
   `RING`; the user answers: `OK` or `DECLINED`
   (`sayproto/docs/protocol.md`).

### 12.10. The admin gives the relay its part

1. **The admin** runs `relay -put relay.kv -to <relay's address> -key <admin's seed>`:
   checks the file is the relay's part, starts a Yggdrasil node with the
   admin's key.
2. **Admin → relay:** `[0|0|…] {"op":"put","name":"relay.kv","data":"<the file, base64>"}`.
3. **Relay** checks the stream's address is in `RELAY_ADMIN`, the name, the
   size; reads the file as the relay's part, puts it to use, writes it into
   `/data`.
4. **Relay → admin:** `[0|0|…] {"op":"ok"}`.

### 12.11. What goes wrong

| Where | Relay → Say |
| --- | --- |
| work missing, wrong or taken | `{"op":"error","error":"no work"}` |
| a limit | `{"op":"error","error":"too many wakes"}` / `"too many asks"` |
| no record for `to` | `{"op":"ok"}`, nothing sent |
| Say refuses to sign, a signature that does not check, 20 s passed | `{"op":"error","error":"push failed"}`; another wake makes the token |
| Apple or Google: the push token dead | `{"op":"ok"}`; the record deleted |
| Apple or Google: the provider token refused | `{"op":"error","error":"push failed"}`; the token dropped |
| not reached | nothing; Say connects again 1 s later, up to 25 s |
| reached, the answer lost | nothing; Say does not ask again (the push may have gone) |

Whatever the relay answers, the caller goes on calling the phone up to
45 s (part 11.2).

## 13. Proposed: the relay answers WHO (protocol 25)

`sayproto/docs/asking.md` adds `WHO`: any node says what it is and what it
can do now. The relay becomes such a node, and callers knock with `WHO`
instead of calls.

### 13.1. WHO on the relay's port

A first line beginning `WHO ` is answered with one `IAM` line and the
connection closed; anything else is the protocol above. The two do not
mix: a `cosign` frame begins with the byte 0 or 1, `WHO` with `W`.

```
→ WHO {"name":"say-gui","proto":25,"min":24,"app":"3.1.0","lang":"ru"}
← IAM {"name":"say-relay","proto":25,"min":25,"app":"<build>","api":{"wake":{"v":1,"state":"ready"}},"card":"BEGIN:VCARD…KIND:org…FN:Say relay…X-SAY-SERVICE:wake…"}
```

| `api.wake.state` | When |
| --- | --- |
| `ready` | `relay.kv` in use: it wakes |
| `off` | no `relay.kv` yet: it registers, wakes none |
| `down` | Apple's and Google's servers unreachable for its last wakes |

### 13.2. Registering, with WHO

| Step | What |
| --- | --- |
| 0 | `WHO` to the relay. `ready`: register. `off` or `down`: register all the same (the token is kept for when it is back), and Settings → Diagnostics says the relay does not wake now |
| 1–5 | as part 10 |

The registration carries nothing of the phone but its token: what the
phone is, it says itself by `WHO` once woken.

### 13.3. Waking, with WHO

| Step | Caller | Gets |
| --- | --- | --- |
| 1 | `WHO` to the phone | nothing: asleep |
| 2 | `wake` to the relay | the push sent; the iPhone rings at once (CallKit) |
| 3 | `WHO` to the phone again and again: 1 s, 2 s, then every 3 s, up to 45 s | `IAM` as soon as its Say is up |
| 4 | reads the `IAM`: versions, `api.voice`, `api.video`, `api.ghost` | the call it can have. Versions that do not fit: tell the user, give up (the phone shows a missed call) |
| 5 | `HELLO`, as step 4 allows | `RING`, then `OK` or `DECLINED` |

A knock is `WHO`, not `HELLO`: it rings nothing and does not take the line.
The call goes once, to a Say known to be up, of a version that fits.

## 14. Security: what the relay protects, and what it does not

| Threat | What stops it |
| --- | --- |
| Someone registers another's address | the address is the stream's, proven by Yggdrasil |
| Someone reads who is registered from the relay's disk | records named and sealed by address hashes (part 9) |
| Many asks from fresh addresses | work for each ask, each work taken once (part 4) |
| A phone rung again and again | 6 wakes per minute and 30 per hour, whoever asks (part 5) |
| The relay's APNs share drawn out through failed signings | Say ends the signature, the relay only helps (part 6.2) |
| A caller stalls or spoils the token's making | the old token serves meanwhile (part 6.3) |
| A caller makes Say sign something else | Say signs only a fresh push token of its key (part 6.1) |
| The limiter's memory grown by fresh addresses | what no longer counts is forgotten every minute |

What it does not stop:

- **Say's share is public in effect.** It is in every build, sealed with a
  key in the same binary. The split keeps the push keys from whoever has
  the relay's disk alone; the relay's part (`relay.kv`) is the one to keep
  secret. With both, the APNs key pushes to any token of the team's apps,
  and the Google key sends FCM messages for the project; tokens are only
  on the relay, each read with its phone's address.
- **Work only slows.** 20 bits on a graphics card is thousands of works a
  second. The limits per phone are what bound the rings.
- **The phone's limit is shared.** Someone using it up keeps others from
  waking that phone for up to a minute (or the hour's rest).
- **Wake permissions** reflect the last registered policy (part 3.4).
  Missing policies fail closed. The phone registers a new policy to change
  grants or remove a delegate. Until the update arrives the previous rules apply.
