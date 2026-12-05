# OpenCodex deployment

The base is upstream v2.100.11, commit 5c350d013261e84fd1b2d965c5b08976a8b7da24. Deploy tags use the form `ome-2.100.11-N`.

OpenCodex serves TypeScript directly with Bun. On a Linux arm64 guest, check out the exact pushed tag, run `bun install --frozen-lockfile`, run the focused usage tests with Bun 1.4.4, then run `bun run build:gui` and `npm pack --ignore-scripts`. Record the tag, commit and package SHA-256.

Install the resulting tarball with `pnpm add --global <absolute-tarball>`. Apply through `ocx service restart`, then check `ocx status --json` and send a Codex request through the proxy. To roll back use `pnpm add --global @bitkyc08/opencodex@2.100.11` followed by `ocx service restart`.
