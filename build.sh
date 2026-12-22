#!/bin/sh
set -eu

case "$#:${1-}" in
    0:) ;;
    1:--local-icon-validation) export KEERUST_LOCAL_ICON_VALIDATION=1 ;;
    1:--help)
        printf '%s\n' 'Usage: ./build.sh [--local-icon-validation]' \
            'Build and verify the Linux Flatpak in dist/.' \
            'Use --local-icon-validation only when Bubblewrap cannot run.'
        exit 0 ;;
    *) printf '%s\n' 'Usage: ./build.sh [--local-icon-validation]' >&2; exit 2 ;;
esac

exec sh "$(dirname "$0")/scripts/package-linux.sh"
