# relay

Wakes Say's phones. A device registers its push token under its Yggdrasil
address; a caller asks the relay to wake that address, and the relay pushes
through APNs (a VoIP push) or FCM (a high-priority data message), with the
caller's sealed note in it. The relay holds only its part of the push keys
([keyvault](https://github.com/svanichkin/keyvault)): each provider token is signed together with a caller's Say,
an APNs token once in 40 minutes, a Google one once in its hour.

Protocol (JSON over a TCP stream on Yggdrasil, `cosign` frames; the caller is
the stream's address):

    → {"op":"register","platform":"apns"|"fcm","token":"…","sandbox":false}
    → {"op":"unregister"}
    → {"op":"wake","to":"200:…","data":"…"}
    ← {"op":"ok"} | {"op":"error","error":"…"}

while a wake is answered the relay may send a `cosign` request: the caller
answers it (`cosign.SayServe`) before the wake's answer comes. Limits: one
wake of a device by a caller in 3 s, 60 wakes a caller in an hour; the note at
most 2 KB.

## Build

```sh
make test          # go test -tags purego ./...
make image         # the image, built here to try it
go run -tags purego . -genkey > seed   # the relay's Yggdrasil key; its address on the screen
```

The address `-genkey` prints is the one Say knows: it goes into Say.

GitHub builds the image on every push to `main` (`.github/workflows/image.yml`):
`ghcr.io/svanichkin/say-relay:latest`, public.

## Flux

An app's environment on Flux is public (anyone can read it through Flux's
API), so the secrets are files on its volume, put there by hand with Flux's
volume browser; the environment holds only what is public.

Register an app (Docker), one component:

| Field | Value |
| --- | --- |
| Image | `ghcr.io/svanichkin/say-relay:latest` (public: no registry login) |
| CPU / RAM / disk | 0.8 / 500 MB / 1 GB |
| Storage | `/data`, kept safe across node failures, Primary-Standby (`g`): one running copy, the data kept in step on the standby ones (never Master-Master: two copies would hold one Yggdrasil address) |
| Port | 8080: the status page (`/status`), nothing secret |
| Environment | `APNS_TOPIC=ru.at.say` (the iOS app's bundle id; the relay adds `.voip`) |
| Enterprise | off: nothing secret in the specification |

Then, in the volume browser, into `/data`: first a harmless file (the log,
and `/status`, list what the relay sees there), then `seed` (from `-genkey`)
and `relay.kv` (the relay's part, from `kvsplit`). The relay starts once both
are there. Say's part goes into Say's build, never here: neither part signs
anything alone.

Not done yet: who may wake whom (now any caller may wake any registered
address, within the limits), and Say's side (registering, waking, answering
`cosign` requests).
