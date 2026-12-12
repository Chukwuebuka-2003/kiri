#!/usr/bin/env bash
# Piece 3v-2: CI check enforcing KEEPER_PROTOCOL bump discipline (design.md K11).
#
# Fails if any commit in BASE..HEAD modifies crates/kiri-init/src/linux/ or
# crates/kiri-proto/src/ without either:
#   1. Changing KEEPER_PROTOCOL in crates/kiri-proto/src/lib.rs, OR
#   2. Including a `Keeper-compatible:` trailer explaining why the change is
#      wire- and state-compatible with running pod keepers.
#
# Usage: scripts/ci/keeper-protocol.sh [BASE_REF [HEAD_REF]]
set -euo pipefail

BASE="${1:-HEAD~1}"
HEAD="${2:-HEAD}"

changed=$(git diff --name-only "$BASE..$HEAD" -- crates/kiri-init/src/linux/ crates/kiri-proto/src/)
if [[ -z "$changed" ]]; then
    echo "keeper-protocol check: no keeper/proto files touched in $BASE..$HEAD"
    exit 0
fi

# Check whether KEEPER_PROTOCOL changed in crates/kiri-proto/src/lib.rs.
if git diff -U0 "$BASE..$HEAD" -- crates/kiri-proto/src/lib.rs | grep -qE '^\+pub const KEEPER_PROTOCOL:'; then
    echo "keeper-protocol check: KEEPER_PROTOCOL bumped in $BASE..$HEAD"
    exit 0
fi

# Otherwise require a `Keeper-compatible:` trailer on the commits touching those files.
commits=$(git rev-list "$BASE..$HEAD" -- crates/kiri-init/src/linux/ crates/kiri-proto/src/)
missing=""
for c in $commits; do
    if ! git log -1 --format=%B "$c" | grep -qiE '^Keeper-compatible:'; then
        missing="$missing $c"
    fi
done

if [[ -n "$missing" ]]; then
    echo "ERROR: commits touch crates/kiri-init/src/linux/ or crates/kiri-proto/src/ without bumping KEEPER_PROTOCOL or declaring 'Keeper-compatible: <reason>':" >&2
    for c in $missing; do
        git log -1 --oneline "$c" >&2
    done
    exit 1
fi

echo "keeper-protocol check: OK (Keeper-compatible trailer present)"
