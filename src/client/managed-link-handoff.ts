import { randomBytes } from "node:crypto";
import { lstatSync } from "node:fs";
import { readConfigDiagnostics } from "../config";
import { readServiceApiTokenState } from "../lib/service-secrets";
import { clientLinkStatePath, isChildInitiatedLink } from "./link-state";
import { pendingClientConnectMayOwnToken, readClientConnectionState, readClientConnectionStateWithEvidence } from "./state";

/** Emit only metadata for the Rust loopback relay. The credential stays in its service file. */
export function managedLinkHandoff() {
  const state = readClientConnectionState();
  if (state.kind !== "connected" || state.value.transport !== "link" || !state.value.link) {
    throw new Error("managed relay requires a connected Remote Link");
  }
  const { link, apiKeyId, tokenFingerprint } = state.value;
  // The managed data-plane bootstrap has no Child-initiated SSH supervisor yet.
  if (lstatSync(clientLinkStatePath(), { throwIfNoEntry: false }) || isChildInitiatedLink(link.linkId)) {
    throw new Error("managed relay requires a Home-initiated Remote Link");
  }
  const token = readServiceApiTokenState();
  if (token.kind !== "present" || token.fingerprint !== tokenFingerprint || pendingClientConnectMayOwnToken()) {
    throw new Error("managed relay could not verify the existing service credential");
  }
  const diagnostics = readConfigDiagnostics({ passive: true });
  const listenPort = diagnostics.config.port;
  const current = readClientConnectionStateWithEvidence();
  if (current.kind !== "connected" || current.value.tokenFingerprint !== tokenFingerprint
    || current.value.link?.linkId !== link.linkId || current.value.link.tunnelPort !== link.tunnelPort
    || current.value.apiKeyId !== apiKeyId || !Number.isInteger(listenPort)
    || listenPort < 1 || listenPort > 65535 || listenPort === link.tunnelPort) {
    throw new Error("managed relay configuration changed during startup");
  }
  return { schema: "ocx.full-link-handoff/1", generation: randomBytes(32).toString("hex"), listenPort, tunnelPort: link.tunnelPort,
    linkId: link.linkId, apiKeyId, tokenFingerprint };
}
