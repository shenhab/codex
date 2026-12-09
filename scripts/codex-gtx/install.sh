#!/bin/sh
# Installs codex-gtx, the Codex CLI built from github.com/shenhab/codex.
#
#   curl -fsSL https://raw.githubusercontent.com/shenhab/codex/main/scripts/codex-gtx/install.sh | sh
#
# Downloads the newest release, checks its checksum, installs it under
# CODEX_GTX_HOME, and links the `codex-gtx` command into CODEX_GTX_BIN_DIR.
#
# Environment variables:
#   CODEX_GTX_VERSION  Release tag to install. Default: the newest release.
#   CODEX_GTX_ARCHIVE  Install from this local archive instead of downloading.
#   CODEX_GTX_HOME     Install location. Default: ~/.codex-gtx
#   CODEX_GTX_BIN_DIR  Directory on PATH that receives the `codex-gtx` link.
#                      Default: ~/.local/bin
set -eu

repo="shenhab/codex"
home_dir="${CODEX_GTX_HOME:-${HOME}/.codex-gtx}"
bin_dir="${CODEX_GTX_BIN_DIR:-${HOME}/.local/bin}"

fail() {
  echo "codex-gtx: $1" >&2
  exit 1
}

[ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] \
  || fail "releases are built for macOS on Apple Silicon, not $(uname -s) $(uname -m)."

asset="codex-gtx-aarch64-apple-darwin.tar.gz"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

if [ -n "${CODEX_GTX_ARCHIVE:-}" ]; then
  version="${CODEX_GTX_VERSION:-local}"
  cp "${CODEX_GTX_ARCHIVE}" "${work}/${asset}"
  : > "${work}/SHA256SUMS"
  sums="$(dirname "${CODEX_GTX_ARCHIVE}")/SHA256SUMS"
  [ ! -f "${sums}" ] || cp "${sums}" "${work}/SHA256SUMS"
else
  version="${CODEX_GTX_VERSION:-}"
  if [ -z "${version}" ]; then
    version="$(curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
      | sed -n 's/.*"tag_name": *"*\([^"]*\)".*/\1/p' | head -n 1)"
  fi
  [ -n "${version}" ] || fail "could not find the newest release of ${repo}."
  base="https://github.com/${repo}/releases/download/${version}"
  curl -fsSL -o "${work}/${asset}" "${base}/${asset}" \
    || fail "could not download ${base}/${asset}."
  curl -fsSL -o "${work}/SHA256SUMS" "${base}/SHA256SUMS" \
    || fail "could not download ${base}/SHA256SUMS."
fi

expected="$(awk -v file="${asset}" '$2 == file { print $1 }' "${work}/SHA256SUMS")"
[ -n "${expected}" ] || fail "${asset} is missing from SHA256SUMS."
actual="$(shasum -a 256 "${work}/${asset}" | awk '{ print $1 }')"
[ "${actual}" = "${expected}" ] || fail "checksum mismatch for ${asset}."

# The folder name comes from a tag or a path, so keep only safe characters.
folder="$(printf '%s' "${version}" | tr -c 'A-Za-z0-9._-' '-')"
release_dir="${home_dir}/releases/${folder}"
rm -rf "${release_dir}"
mkdir -p "${release_dir}"
tar -xzf "${work}/${asset}" -C "${release_dir}" --strip-components=1
[ -x "${release_dir}/bin/codex" ] || fail "the archive does not contain a Codex package."

ln -sfn "releases/${folder}" "${home_dir}/current"
mkdir -p "${bin_dir}"
ln -sfn "${home_dir}/current/bin/codex" "${bin_dir}/codex-gtx"

echo "Installed ${version} in ${release_dir}"
case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *) echo "Add ${bin_dir} to PATH to run codex-gtx." ;;
esac
"${bin_dir}/codex-gtx" --version
