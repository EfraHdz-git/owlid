#!/bin/sh
# Owlid installer for macOS and Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.sh | sh
#
# Owlid's own policy treats "download and pipe to a shell" as high risk, so
# you may prefer to read this script first:
#   curl -fsSLO https://raw.githubusercontent.com/EfraHdz-git/owlid/main/install.sh
#   less install.sh && sh install.sh
#
# It downloads the release archive for this machine, checks its SHA-256
# against the release's checksums.txt (and that file's cosign signature when
# cosign is installed), and installs the owlid binary without root.
#
# Environment:
#   OWLID_VERSION       version to install, e.g. 1.0.0 (default: the latest release)
#   OWLID_INSTALL_DIR   where to put the binary (default: ~/.local/bin)
#   OWLID_BASE_URL      release download base (for mirrors and tests)
set -eu

REPO="EfraHdz-git/owlid"
INSTALL_DIR="${OWLID_INSTALL_DIR:-$HOME/.local/bin}"

fail() { echo "owlid install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required"; }
need curl
need tar

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

version="${OWLID_VERSION:-}"
if [ -z "$version" ]; then
  version=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" |
    sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$version" ] || fail "could not find the latest release"
fi
version="${version#v}"
base="${OWLID_BASE_URL:-https://github.com/$REPO/releases/download/v$version}"
archive="owlid_${version}_${os}_${arch}.tar.gz"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
echo "downloading owlid $version for $os/$arch"
curl -fsSL -o "$tmp/$archive" "$base/$archive" || fail "download failed: $base/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || fail "download failed: checksums.txt"

if command -v cosign >/dev/null 2>&1; then
  curl -fsSL -o "$tmp/checksums.txt.sigstore.json" "$base/checksums.txt.sigstore.json" ||
    fail "download failed: checksums.txt.sigstore.json"
  cosign verify-blob --bundle "$tmp/checksums.txt.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$tmp/checksums.txt" >/dev/null 2>&1 || fail "the checksums signature did not verify"
  echo "signature verified (cosign)"
else
  echo "cosign not found: checking SHA-256 only (install cosign to verify the release signature)"
fi

want=$(tr -d '\r' < "$tmp/checksums.txt" | grep " $archive\$" | cut -d ' ' -f 1)
[ -n "$want" ] || fail "$archive is not listed in checksums.txt"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/$archive" | cut -d ' ' -f 1)
else
  got=$(shasum -a 256 "$tmp/$archive" | cut -d ' ' -f 1)
fi
[ "$got" = "$want" ] || fail "checksum mismatch for $archive"
echo "checksum verified"

tar -xzf "$tmp/$archive" -C "$tmp" owlid
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmp/owlid" "$INSTALL_DIR/owlid" 2>/dev/null || { cp "$tmp/owlid" "$INSTALL_DIR/owlid" && chmod 0755 "$INSTALL_DIR/owlid"; }
echo "installed $INSTALL_DIR/owlid"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "add $INSTALL_DIR to your PATH, for example: echo 'export PATH=\"$INSTALL_DIR:\$PATH\"' >> ~/.profile" ;;
esac

cat <<EOF

Next steps:
  owlid init claude-code      # or codex, cursor, antigravity
  owlid service install       # start the daemon (and the tray on Linux) at logon
  owlid doctor                # check everything is in place
  owlid login https://your-hub.example.com   # optional: join your team's hub
EOF
