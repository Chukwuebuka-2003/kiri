#!/bin/sh
# Regenerates NOTICE from Cargo.lock and the pinned non-Rust components.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
tmp=$(mktemp "${TMPDIR:-/tmp}/kiri-notice.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cargo about generate --all-features --workspace --locked about.hbs -o "$tmp"
notice() {
  title=$1 url=$2
  printf '\n%s\n%s\nSource: %s\n\n' "$title" '----------------------------------------------------------------------' "$url" >> "$tmp"
  curl -fsSL --retry 3 "$url" >> "$tmp"
  printf '\n' >> "$tmp"
}
notice 'Docker CLI 29.9.2 — Apache-2.0' 'https://raw.githubusercontent.com/docker/cli/v29.9.2/LICENSE'
notice 'Docker CLI 29.9.2 — upstream NOTICE' 'https://raw.githubusercontent.com/docker/cli/v29.9.2/NOTICE'
notice 'Docker Compose 5.8.0 — Apache-2.0' 'https://raw.githubusercontent.com/docker/compose/v5.8.0/LICENSE'
notice 'Docker Compose 5.8.0 — upstream NOTICE' 'https://raw.githubusercontent.com/docker/compose/v5.8.0/NOTICE'
notice 'Docker Buildx 0.38.1 — Apache-2.0' 'https://raw.githubusercontent.com/docker/buildx/v0.38.1/LICENSE'
# Protocol definitions vendored in crates/kiri-api-proto/proto (Kiri's
# containerd API and CRI): code is generated from them into the binary.
notice 'containerd 2.4.2 API protos — Apache-2.0' 'https://raw.githubusercontent.com/containerd/containerd/v2.4.2/LICENSE'
notice 'containerd 2.4.2 — upstream NOTICE' 'https://raw.githubusercontent.com/containerd/containerd/v2.4.2/NOTICE'
notice 'Kubernetes CRI API 0.37.2 protos — Apache-2.0' 'https://raw.githubusercontent.com/kubernetes/cri-api/v0.37.2/LICENSE'
notice 'Google APIs google/rpc/status.proto — Apache-2.0' 'https://raw.githubusercontent.com/googleapis/googleapis/master/LICENSE'
notice 'Grype 0.120.1 — Apache-2.0' 'https://raw.githubusercontent.com/anchore/grype/v0.120.1/LICENSE'
notice 'Phosphor Icons 2.1.1 — MIT' 'https://unpkg.com/@phosphor-icons/core@2.1.1/LICENSE'
notice 'Simple Icons 16.35.0 — CC0' 'https://unpkg.com/simple-icons@16.35.0/LICENSE.md'
notice 'Linux guest kernel — GPL-2.0-only' 'https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt'
printf '\nGuest kernel source offer\n----------------------------------------------------------------------\n\n' >> "$tmp"
cat guest/kernel/SOURCE_OFFER.md >> "$tmp"
# Notices kept by hand, in name order: bundled files that are not Rust
# crates, code ported into Kiri from other projects, and test material.
for f in docs/licensing/notices/*.txt; do
  printf '\n' >> "$tmp"
  cat "$f" >> "$tmp"
done
sed -e 's/\r$//' -e 's/[[:blank:]]*$//' "$tmp" > "$tmp.clean"
mv "$tmp.clean" "$tmp"
mv "$tmp" NOTICE
