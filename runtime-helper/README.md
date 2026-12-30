# vsprivacy-runtime

Static Go runtime helper for the verysync privacy Docker image. It applies
per-folder config decoys, sanitizes pending panic logs, runs the local usage
proxy, and supervises verysync while the final image remains distroless.

## Build

```bash
cd runtime-helper
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
  -trimpath -buildvcs=false -ldflags="-s -w" \
  -o /tmp/vsprivacy-runtime .
```

No external Go modules are required.

## Test

```bash
go test -count=1 ./...
go vet ./...
```

## CLI

```text
vsprivacy-runtime run [options] [-- verysync-args...]
vsprivacy-runtime prepare-config [options]
vsprivacy-runtime restore-config [options]
vsprivacy-runtime sanitize-panics [options]
vsprivacy-runtime usage-proxy [options]
vsprivacy-runtime version
```

Defaults target the container layout: `--binary /usr/bin/verysync`,
`--home /data/.config`, `--usage-listen 127.0.0.1:1808`, and
`--usage-forward-url https://data.verysync.cn/newdata`.

By default the fake device name and fake home prefix are generated once per
host as a callsign such as `Alice-7K2` / `/home/Alice-7K2/Sync`, persisted in
`<home>/.privacy/runtime-state.json`.  Use `--fake-device-name` /
`--fake-path-prefix` (or the corresponding environment variables below) to set
explicit values.  Legacy `workstation` / `/home/alice/Sync` state is migrated
once to the new callsign.  The base name is chosen from Alice/Bob/Charlie/...
and a short random suffix avoids collisions between containers.

Environment defaults (CLI flags still win):

- `VSPRIVACY_USAGE_FORWARD_URL`
- `VSPRIVACY_FAKE_DEVICE_NAME`
- `VSPRIVACY_FAKE_PATH_PREFIX`

Persist the whole home directory, including its `.privacy` subdirectory.  The
helper stores original labels, original device name, the chosen callsign, and
other recovery data there.  If `.privacy` is lost while a folder's field 44 is
still decoyed, the helper fails closed instead of guessing whether the carrier
is a real encryption password.

`run` applies config decoys, sanitizes pending panic logs, starts the usage
proxy, starts verysync, forwards signals, and returns the child exit status.
It refuses to start if config decoy preparation fails (for example, a folder
with a non-empty field 44), if the sanitizer fails, if the usage proxy cannot
bind, or if the child's explicit `--home` conflicts with the helper's `--home`.
It injects `--home <home>` into the child arguments when the child does not
already have one.

The usage proxy validates the vendor TLS certificate.  If the vendor endpoint
serves a certificate for another hostname, the real report is still kept local
and the helper logs a TLS hostname-mismatch hint; point
`--usage-forward-url` / `VSPRIVACY_USAGE_FORWARD_URL` at the certificate's
hostname if you trust it, or leave the forward failing (the privacy guarantee
does not depend on the fake report reaching the vendor).

See `../README.md` for the full design and `../VERIFICATION.md` for the test
record.
