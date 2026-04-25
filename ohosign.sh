#!/bin/bash
# ohosign - OpenHarmony signing tool
# Wrapper script that runs the ohosign binary from the same directory

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/ohosign" "$@"
