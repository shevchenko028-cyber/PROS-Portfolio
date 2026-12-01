import { invoke } from "@tauri-apps/api/core";
import { previewResources } from "./previewData";
import type { ActionResult, ResourceSnapshot, RunCommandRequest } from "./types";

export const isBrowserPreview = import.meta.env.VITE_BROWSER_PREVIEW === "true";

const previewSnapshot = (): ResourceSnapshot => ({
  resources: previewResources,
  discovery_errors: [],
});

export async function listResources(): Promise<ResourceSnapshot> {
  if (isBrowserPreview) {
    return previewSnapshot();
  }
  return invoke<ResourceSnapshot>("list_resources");
}

export async function refreshResources(): Promise<ResourceSnapshot> {
  if (isBrowserPreview) {
    return previewSnapshot();
  }
  return invoke<ResourceSnapshot>("refresh_resources");
}

export async function runCommand(request: RunCommandRequest): Promise<ActionResult> {
  if (isBrowserPreview) {
    throw new Error("Command execution is available only in the desktop runtime.");
  }
  return invoke<ActionResult>("run_command", { request });
}
