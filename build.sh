#!/bin/sh
# Builds CECI: asks a few questions (where it runs, address, port, features),
# then makes one file to copy to the server, in the release folder.
#   ./build.sh                                                  with questions
#   ./build.sh build --target linux/amd64 --runner systemd      without
cd "$(dirname "$0")" || exit 1
if ! command -v go >/dev/null 2>&1; then
  echo "Go is not installed. Get it from https://go.dev/dl, then run this again."
  exit 1
fi
[ $# -gt 0 ] || echo "Starting. The first time takes a minute or two..."
# Left over from building by hand, GOOS and GOARCH would build the helper for another computer.
unset GOOS GOARCH
export CGO_ENABLED=0
exec go run ./cmd/cecipack "$@"
