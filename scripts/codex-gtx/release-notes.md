codex-gtx is a Codex release plus this fork's change that makes macOS use TLS 1.3, built from the
`codex-gtx` branch. It has the version number of that release, so it can stand in for the official
package of the same version. It is not signed by OpenAI.

## Install (macOS on Apple Silicon)

```sh
curl -fsSL https://raw.githubusercontent.com/shenhab/codex/main/scripts/codex-gtx/install.sh | sh
```

The script installs the package under `~/.codex-gtx` and links `codex-gtx` into `~/.local/bin`,
which must be on `PATH`. Run the same command again to update to the newest release.

## Install by hand

Download `codex-gtx-aarch64-apple-darwin.tar.gz` and `SHA256SUMS` below, check the archive
against the checksum, and unpack it. The archive unpacks to a `codex-gtx` folder whose `bin/codex`
is the entrypoint. Put a `codex-gtx` link to that file on `PATH`.
