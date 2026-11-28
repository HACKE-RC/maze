#!/usr/bin/env sh
set -eu

REPO="github.com/HACKE-RC/maze"
VERSION="${MAZE_VERSION:-latest}"
INSTALL_DIR="${MAZE_INSTALL_DIR:-$HOME/.local/bin}"

if ! command -v go >/dev/null 2>&1; then
  echo "maze: Go is required to install from source (https://go.dev/dl/)." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
echo "Installing maze ($VERSION) into $INSTALL_DIR..."
GOBIN="$INSTALL_DIR" GOTOOLCHAIN=auto go install "$REPO/cmd/maze@$VERSION"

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
