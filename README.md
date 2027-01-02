# relay

Wakes Say's phones. A device registers its push token under its Yggdrasil
address; a caller asks the relay to wake that address, and the relay pushes
through APNs (a VoIP push) or FCM (a high-priority data message), with the
caller's sealed note in it. The relay holds only its part of the push keys
([keyvault](https://github.com/svanichkin/keyvault)): each provider token is signed together with a caller's Say,
an APNs token once in 40 minutes, a Google one once in its hour. An APNs
signing Say ends and the relay checks: the party that ends a Lindell17
signing must not be one anyone can play (the abort attack; `docs/protocol.md`).

Phones must register a [wake policy](docs/protocol.md#34-wake). The relay
checks it before contacting the push provider. Registrations without a
policy cannot trigger a push. An enrolled device can deliver newer signed rules for a sleeping phone.

Protocol (JSON over a TCP stream on Yggdrasil, port 7777, `cosign` frames; the
caller is the stream's address):

    → {"op":"register","platform":"apns"|"fcm","token":"…","sandbox":false,"policy":{"Public":false}}
    → {"op":"unregister"}
    → {"op":"wake","to":"200:…","data":"…"}
    → {"op":"ping"}                                      is the relay there
    → {"op":"put","name":"relay.kv","data":"<base64>"}   only from RELAY_ADMIN's addresses
    ← {"op":"ok"} | {"op":"error","error":"…"}

`wake` carries work, as Reticulum's stamps do (`github.com/svanichkin/sayproto/work`):
`"minute"` (unix time / 60) and `"nonce"`, such that
sha256(caller "|" op "|" minute "|" nonce as 8 bytes big-endian) begins with
20 zero bits: some million hashes for the caller, one for the relay. A new
Yggdrasil address costs nothing; an ask, then, does. Each work is taken
once (Say starts its search at a random number). Which addresses are phones
the relay tells no one: Say wakes every device it calls, and the answer for
one not registered is that for one woken.

While a wake is answered the relay may send a `cosign` request: the caller
answers it (`cosign.SayServe`) before the wake's answer comes. Limits
(`limits.go`): one wake of a device by a caller in 3 s, 60 wakes a caller in
an hour; 6 wakes of one phone in a minute and 30 in an hour, all callers
together; the note at most 2 KB.

The registrations (`/data/devices.json`) keep no address: a record's name is
sha256("id|" address), its platform and token sealed (AES-GCM) with
sha256("key|" address). The relay finds a record when an ask brings its
address; the volume alone (the node's operator, the standby copies) tells
nothing of who is registered, and reads one record only for an address
already known. An old file with open addresses is sealed on the start.

One device, one record: a phone whose address changed (its keys made anew)
registers its token from the new address, and the old address's record
goes, so no push is sent for the old address.
`/data/tokens.json` files each token under sha256("tok|" platform "|"
token): the name of the record holding it and when it was registered, no
address and no token. A record from before it is filed when its address
is next asked about; of two with one token the later registered stays.

## Build

```sh
make test          # go test -tags nobignum ./...
make image         # the image, built here to try it
go run -tags nobignum . -genkey > admin-seed   # the admin's Yggdrasil key; its address on the screen
go run -tags nobignum . -put relay.kv -to 201:… -key admin-seed   # relay.kv to the relay
```

The relay makes its own Yggdrasil key (`/data/seed`) on its first start and
shows its address on `/status`: that address is the one Say knows.

GitHub builds the image on every push to `main` (`.github/workflows/image.yml`):
`ghcr.io/svanichkin/say-relay:latest`, public.

## Flux

An app's environment on Flux is public (anyone can read it through Flux's
API), so the secrets are files on its volume: the relay makes `seed` itself,
and `relay.kv` comes over Yggdrasil from the admin (`-put`), whose address is
in `RELAY_ADMIN`; the environment holds only what is public. Flux's own
volume browser is not needed.

Register an app (Docker), one component:

| Field | Value |
| --- | --- |
| Image | `ghcr.io/svanichkin/say-relay:latest` (public: no registry login) |
| CPU / RAM / disk | 0.8 / 500 MB / 1 GB |
| Storage | `/data`, kept safe across node failures, Primary-Standby (`g`): one running copy, the data kept in step on the standby ones (never Master-Master: two copies would hold one Yggdrasil address) |
| Port | 8080: the status page (`/status`), nothing secret |
| Environment | `APNS_TOPIC=ru.at.say` (the iOS app's bundle id; the relay adds `.voip`), `RELAY_ADMIN=<the admin's address>` |
| Enterprise | off: nothing secret in the specification |

Then: `/status` says the relay's address and "waiting for relay.kv"; put it
with `-put` from the admin's machine, and `/status` says "keys loaded". The
standby copy gets `seed` and `relay.kv` with the rest of `/data`. Say's part
goes into Say's build, never here: neither part signs anything alone.

See [the protocol](docs/protocol.md) for registration, wake checks and
the limits of the last registered policy.

## License

Copyright (c) 2026 s.vanichkin

The relay is dual-licensed, as [Say](https://github.com/svanichkin/say) is:

- **AGPL-3.0-only** ([LICENSE](LICENSE)): free to use, change and distribute.
  If you distribute a program with the relay in it, or let people use a changed
  relay over a network, you must offer them the source of the whole program
  under the AGPL.
- **Commercial licence** ([COMMERCIAL.md](COMMERCIAL.md)) for closed-source
  products: s.vanichkin@me.com.
