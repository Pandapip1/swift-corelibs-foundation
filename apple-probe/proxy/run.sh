#!/bin/sh
set -eu
probe=$1
here=$(cd "$(dirname "$0")" && pwd)
fixtures=$2
"$probe" "$here" "$fixtures" | while IFS= read -r name; do
    timeout 60 "$probe" "$here" "$fixtures" "$name" || echo "$name: probe exit $?"
done
