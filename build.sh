#!/bin/sh
# Builds CECI. A page opens in your browser and asks where CECI will live,
# then makes one file to copy there, in the release folder.
#   ./build.sh                 in the browser, or in the terminal when there is no desktop
#   ./build.sh cli             always in the terminal
#   ./build.sh build -h        without questions, for scripts
cd "$(dirname "$0")" || exit 1
if ! command -v go >/dev/null 2>&1; then
  echo "Go is not installed. Get it from https://go.dev/dl, then run this again."
  exit 1
fi
if [ $# -eq 0 ]; then
  echo "Starting. The first time takes a minute or two..."
  set -- start
fi
# Left over from building by hand, GOOS and GOARCH would build the helper for another computer.
unset GOOS GOARCH
export CGO_ENABLED=0
exec go run ./cmd/cecipack "$@"
