#!/bin/sh
if [ "$1" = build ]; then
    shift
    exec "$GOROOT/bin/go" build -buildvcs=false "$@"
fi
exec "$GOROOT/bin/go" "$@"
