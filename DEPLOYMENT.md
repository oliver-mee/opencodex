# OpenCodex deployment

The base is upstream v2.100.11, commit 5c350d013261e84fd1b2d965c5b08976a8b7da24. Deploy tags use the form `ome-2.100.11-N`.

OpenCodex serves TypeScript directly with Bun. On a Linux arm64 guest, check out the exact pushed tag, run `bun install --frozen-lockfile`, run the focused usage tests with Bun 1.4.4, then run `bun run build:gui` and `npm pack --ignore-scripts`. Record the tag, commit and package SHA-256.

Install the resulting tarball with `pnpm add --global <absolute-tarball>`. Apply through `ocx service restart`, then check `ocx status --json` and send a Codex request through the proxy. To roll back use `pnpm add --global @bitkyc08/opencodex@2.100.11` followed by `ocx service restart`.


## Installed release

omevps runs `ome-2.100.11-6`, installed via pnpm from a package built on omelaptop. The package SHA-256 is `174c570927956370446df64f87f6408a376882485279f4f339f5190ac5cbcba2`. Its archive is under `~/.local/share/opencodex/releases/2.100.11-ome.6/`.

For rollback, install the saved `~/.local/share/opencodex/releases/2.100.11-ome.5/opencodex-2.100.11-ome.5.tgz` with `pnpm add --global` and run `ocx service restart`. Confirm the CLI and proxy both report 2.100.11-ome.5.

## Remote Link recovery release

`ome-2.100.11-7` packages the reviewed Home carry `13d7fffcfc4d84e17bc29f420d81b36b213c296b` for Linux arm64. The Mac keeps its installed native Rust client and existing pairing. For this rollout, the immediate rollback is the verified `2.100.11-ome.6` tarball recorded above.
