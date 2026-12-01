export type AttributeValue = string | number | boolean;

export interface Capability {
  id: string;
  supported_operations: string[];
  attributes: Record<string, AttributeValue>;
}

export interface Resource {
  id: string;
  connector_id: string;
  kind: string;
  display_name: string;
  owner_id: string;
  access: "Mine" | "Shared" | "Rented";
  available: boolean;
  attributes: Record<string, AttributeValue>;
  capabilities: Capability[];
}

export interface DiscoveryError {
  connector_id: string;
  message: string;
}

export interface ResourceSnapshot {
  resources: Resource[];
  discovery_errors: DiscoveryError[];
}

export interface RunCommandRequest {
  resource_id: string;
  program: string;
  arguments: string[];
}

export interface ActionResult {
  output: string;
  attributes: Record<string, AttributeValue>;
}
