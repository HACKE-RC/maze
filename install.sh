#!/usr/bin/env sh
set -eu

REPO="github.com/HACKE-RC/maze"
VERSION="${MAZE_VERSION:-latest}"
INSTALL_DIR="${MAZE_INSTALL_DIR:-$HOME/.local/bin}"

# go_usable succeeds when go is Go 1.21 or newer. Older Go cannot read the go line of maze's
# go.mod, and only 1.21 and newer fetch the Go release it names (GOTOOLCHAIN=auto).
go_usable() {
  command -v go >/dev/null 2>&1 || return 1
  v=$(go env GOVERSION 2>/dev/null || true)
  case "$v" in
    devel*) return 0 ;;
    go[0-9]*) ;;
    *) return 1 ;; # Go before 1.16 has no GOVERSION
  esac
  v=${v#go}
  major=${v%%.*}
  minor=${v#*.}
  minor=${minor%%[!0-9]*}
  [ "$major" -gt 1 ] || [ "${minor:-0}" -ge 21 ]
}

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    echo "maze: curl or wget is needed to download Go." >&2
    exit 1
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# download_go fetches the current Go release from go.dev into a temporary directory, checks it
# against its published SHA-256, and points GO at it. The directory is removed on exit.
download_go() {
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) os="" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) arch="" ;;
  esac
  if [ -z "$os" ] || [ -z "$arch" ]; then
    echo "maze: there is no Go download for $(uname -s) $(uname -m) here. Install Go 1.21 or newer (https://go.dev/dl/) and run this again." >&2
    exit 1
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  fetch "https://go.dev/VERSION?m=text" "$tmp/VERSION"
  release=$(head -n 1 "$tmp/VERSION")
  archive="$release.$os-$arch.tar.gz"
  echo "Downloading $release from go.dev to build maze. It is deleted afterwards."
  fetch "https://dl.google.com/go/$archive" "$tmp/$archive"
  fetch "https://dl.google.com/go/$archive.sha256" "$tmp/$archive.sha256"
  if [ "$(sha256_of "$tmp/$archive")" != "$(cut -c1-64 "$tmp/$archive.sha256")" ]; then
    echo "maze: the Go download does not match its published SHA-256 checksum." >&2
    exit 1
  fi
  tar -C "$tmp" -xzf "$tmp/$archive"
  rm "$tmp/$archive"
  GO="$tmp/go/bin/go"
  unset GOROOT # an older Go's GOROOT would point the downloaded one at the wrong standard library
}

GO=go
if ! go_usable; then
  if command -v go >/dev/null 2>&1; then
    echo "maze needs Go 1.21 or newer to build, and $(go version) is older."
  else
    echo "Go is not installed, and maze is built from source with it."
  fi
  download_go
fi

mkdir -p "$INSTALL_DIR"
echo "Installing maze ($VERSION) into $INSTALL_DIR..."
GOBIN="$INSTALL_DIR" GOTOOLCHAIN=auto "$GO" install "$REPO/cmd/maze@$VERSION"

BIN="$INSTALL_DIR/maze"
"$BIN" version

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "Note: $INSTALL_DIR is not in your PATH. Add this to your shell profile:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo ""
echo "Next steps:"
echo "  1. Run 'maze' to create your encrypted vault and connect a mailbox."
echo "  2. In maze, press 's' (Settings) to enable OS keyring or Key file unlock."
echo "  3. Connect your agent:"
echo "       claude mcp add maze -- $BIN serve"
echo "       codex mcp add maze -- $BIN serve"
echo "  4. Optional skill: npx skills add HACKE-RC/maze -g"
