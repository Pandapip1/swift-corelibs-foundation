#!/bin/sh
set -eu
probe=$1
fixtures=$(dirname "$0")/fixtures
"$probe" "$fixtures"
"$probe" "$fixtures" | grep -v '^host \|^credential\|^persistence' | while IFS= read -r name; do
    timeout 60 "$probe" "$fixtures" "$name" || echo "$name: probe exit $?"
done
