# Deployment patches

| Patch | Reason | Upstream status |
|---|---|---|
| OpenViking usage attribution | Attribute the VLM, planner and VikingBot by explicit originator on the hub. | [Upstream draft #9363](https://github.com/lidge-jun/opencodex/pull/9363) against `dev`. |
| Hermes usage attribution | Apply the native Hermes classifier, client export, and usage report negotiation. Advertise the fork’s three OpenViking usage labels alongside Hermes. | [Upstream draft #9371](https://github.com/lidge-jun/opencodex/pull/9371) at `47f9bf40e`. |
| Team workspace credit balance | Read the Team workspace balance from remaining_balance when the usage probe omits it, so opted-in Team accounts can spend credits after the included limit. | [Upstream #9133](https://github.com/lidge-jun/opencodex/pull/9133) at `76ee9a271`. |
| Included usage before credits | Spend included pool usage before paid credits. | [Upstream #9149](https://github.com/lidge-jun/opencodex/pull/9149) at `0a2f8d5ae`. |
| Codex credit dashboard copy | Distinguish balances, overage and usage resets in the GUI. | [Upstream #9134](https://github.com/lidge-jun/opencodex/pull/9134) at `7527ac5c0`. |
| Claude child dotenv | Keep project .env files out of the Claude Code child process. | [Upstream #9289](https://github.com/lidge-jun/opencodex/pull/9289) at `1f85527f1`. |
| Claude command shim | Opt-in Claude command shim on Linux and macOS. | [Upstream #8958](https://github.com/lidge-jun/opencodex/pull/8958) at `f110c2a7b`. |
| Bundled operating skill | `ocx skills` reads the bundled operating skill offline. Help-text and docs conflicts resolved by keeping both sides. | [Upstream #9154](https://github.com/lidge-jun/opencodex/pull/9154) at `ecb0a3bf1`. |
| Remote Link reverse-forward recovery | Confirm a stalled new reverse forward while confirming local Home health, then replace only the owning SSH process. | Local carry of upstream-dev commits `1ebe788c7` and `598441c84`, `be9cd9e7d` and `eb772e973`; deployed in `ome-2.100.11-7` on 2026-12-13. Patched normal reconnect verified on the existing native Mac client; stall recovery covered by isolated regression tests. No upstream submission. |
| Claude inactive session window | Skip an inactive Anthropic session row so fiveHourPercent is not published (0) and legacy five_hour cannot resurrect it. | Upstream PR #9727 at f43f64c |
