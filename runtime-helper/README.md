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

`run` applies config decoys, sanitizes pending panic logs, starts the usage
proxy, starts verysync, forwards signals, and returns the child exit status.
It refuses to start if config decoy preparation fails (for example, a folder
with a non-empty field 44), if the sanitizer fails, if the usage proxy cannot
bind, or if the child's explicit `--home` conflicts with the helper's `--home`.
It injects `--home <home>` into the child arguments when the child does not
already have one.

See `../README.md` for the full design and `../VERIFICATION.md` for the test
record.
