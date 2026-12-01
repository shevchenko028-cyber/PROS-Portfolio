import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { isBrowserPreview, refreshResources, runCommand } from "./api";
import type {
  ActionResult,
  AttributeValue,
  DiscoveryError,
  Resource,
  ResourceSnapshot,
} from "./types";

type ViewId = "resources" | "workspaces" | "shared";

const attribute = (resource: Resource, key: string): AttributeValue | undefined =>
  resource.attributes[key];

const displayAttribute = (resource: Resource, key: string): string => {
  const value = attribute(resource, key);
  return value === undefined ? "Not reported" : String(value);
};

const formatBytes = (value: AttributeValue | undefined): string => {
  if (typeof value !== "number") return "Not reported";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = value;
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${amount.toFixed(unit > 1 ? 1 : 0)} ${units[unit]}`;
};

const storageCapacity = (resource: Resource): number | undefined => {
  const capacities = Object.entries(resource.attributes)
    .filter(([key, value]) => /^storage\.\d+\.capacity_bytes$/.test(key) && typeof value === "number")
    .map(([, value]) => value as number);
  return capacities.length > 0 ? capacities.reduce((total, value) => total + value, 0) : undefined;
};

const supportsCommandRun = (resource: Resource): boolean =>
  resource.capabilities.some(
    (capability) =>
      capability.id === "command.execute" && capability.supported_operations.includes("run"),
  );

function ResourceCard({
  resource,
  selected,
  onSelect,
}: {
  resource: Resource;
  selected: boolean;
  onSelect: () => void;
}) {
  const gpu = attribute(resource, "gpu.model");
  return (
    <button
      className={`resource-card${selected ? " resource-card--selected" : ""}`}
      onClick={onSelect}
      type="button"
      aria-pressed={selected}
    >
      <div className="card-heading">
        <div className="resource-mark" aria-hidden="true">
          {resource.display_name.slice(0, 1).toUpperCase()}
        </div>
        <div className="card-identity">
          <h3>{resource.display_name}</h3>
          <span className="access-badge">{resource.access}</span>
        </div>
        <span className={`availability${resource.available ? " availability--online" : ""}`}>
          <span className="status-dot" />
          {resource.available ? "Available" : "Unavailable"}
        </span>
      </div>
      <dl className="card-facts">
        <div>
          <dt>Operating system</dt>
          <dd>{displayAttribute(resource, "os.name")}</dd>
        </div>
        <div>
          <dt>Processor</dt>
          <dd>{displayAttribute(resource, "cpu.model")}</dd>
        </div>
        <div>
          <dt>Memory</dt>
          <dd>{formatBytes(attribute(resource, "memory.total_bytes"))}</dd>
        </div>
        <div>
          <dt>Storage</dt>
          <dd>{formatBytes(storageCapacity(resource))}</dd>
        </div>
        {gpu !== undefined && (
          <div className="card-fact-wide">
            <dt>Graphics</dt>
            <dd>{String(gpu)}</dd>
          </div>
        )}
      </dl>
    </button>
  );
}

function CommandPanel({ resource }: { resource: Resource }) {
  const [program, setProgram] = useState("");
  const [argumentsText, setArgumentsText] = useState("");
  const [result, setResult] = useState<ActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    setProgram("");
    setArgumentsText("");
    setResult(null);
    setError(null);
  }, [resource.id]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!program.trim()) return;
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const actionResult = await runCommand({
        resource_id: resource.id,
        program: program.trim(),
        arguments: argumentsText
          .split("\n")
          .map((line) => line.replace(/\r$/, ""))
          .filter((line) => line.length > 0),
      });
      setResult(actionResult);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setRunning(false);
    }
  };

  return (
    <form className="command-panel" onSubmit={submit}>
      <div className="command-fields">
        <label>
          Program
          <input
            value={program}
            onChange={(event) => setProgram(event.target.value)}
            placeholder="Executable available on this resource"
            autoComplete="off"
          />
        </label>
        <label>
          Arguments <span>one per line</span>
          <textarea
            value={argumentsText}
            onChange={(event) => setArgumentsText(event.target.value)}
            placeholder="Optional arguments"
            rows={3}
          />
        </label>
      </div>
      <div className="command-actions">
        <button type="submit" disabled={running || !program.trim() || isBrowserPreview}>
          {running ? "Running..." : "Run command"}
        </button>
        {isBrowserPreview && <span>Execution is available in the desktop app.</span>}
      </div>
      {error && <pre className="command-output command-output--error">{error}</pre>}
      {result && (
        <pre className="command-output">
          {result.output || "Command completed without output."}
          {`\n\nexit_code: ${String(result.attributes.exit_code ?? "not reported")}`}
        </pre>
      )}
    </form>
  );
}

function ResourceDetail({ resource, onClose }: { resource: Resource; onClose: () => void }) {
  const stableAttributes = useMemo(
    () => Object.entries(resource.attributes).sort(([left], [right]) => left.localeCompare(right)),
    [resource],
  );

  const overview = [
    ["OS", displayAttribute(resource, "os.name")],
    ["CPU", displayAttribute(resource, "cpu.model")],
    ["Architecture", displayAttribute(resource, "architecture")],
    ["RAM", formatBytes(attribute(resource, "memory.total_bytes"))],
    ["GPU", displayAttribute(resource, "gpu.model")],
    ["Storage", formatBytes(storageCapacity(resource))],
  ];

  return (
    <section className="detail-panel" aria-label={`${resource.display_name} details`}>
      <header className="detail-header">
        <div>
          <p className="eyebrow">Selected resource</p>
          <h2>{resource.display_name}</h2>
          <div className="detail-meta">
            <span className="access-badge">{resource.access}</span>
            <span className={`availability${resource.available ? " availability--online" : ""}`}>
              <span className="status-dot" />
              {resource.available ? "Available" : "Unavailable"}
            </span>
          </div>
        </div>
        <button className="close-detail" type="button" onClick={onClose} aria-label="Close details">
          Close
        </button>
      </header>

      <section className="detail-section">
        <div className="section-title">
          <p className="eyebrow">Overview</p>
          <h3>System information</h3>
        </div>
        <dl className="overview-grid">
          {overview.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      </section>

      <div className="detail-columns">
        <section className="detail-section">
          <div className="section-title">
            <p className="eyebrow">Capabilities</p>
            <h3>Available interfaces</h3>
          </div>
          <div className="capability-list">
            {resource.capabilities.length === 0 && <p className="muted-copy">No capabilities advertised.</p>}
            {resource.capabilities.map((capability) => (
              <article key={capability.id}>
                <code>{capability.id}</code>
                <div>
                  {capability.supported_operations.map((operation) => (
                    <span key={operation}>{operation}</span>
                  ))}
                </div>
              </article>
            ))}
          </div>
        </section>

        <section className="detail-section">
          <div className="section-title">
            <p className="eyebrow">Actions</p>
            <h3>Operate this resource</h3>
          </div>
          {supportsCommandRun(resource) ? (
            <CommandPanel resource={resource} />
          ) : (
            <p className="muted-copy">No interactive actions are advertised.</p>
          )}
        </section>
      </div>

      <details className="advanced-panel">
        <summary>
          <span>
            <strong>Advanced</strong>
            <small>Raw stable attributes and resource identity</small>
          </span>
          <span>{stableAttributes.length} attributes</span>
        </summary>
        <p className="resource-id">{resource.id}</p>
        <dl className="attribute-list">
          {stableAttributes.map(([key, value]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{typeof value === "boolean" ? (value ? "true" : "false") : String(value)}</dd>
            </div>
          ))}
        </dl>
      </details>
    </section>
  );
}

function DiscoveryIssues({ errors }: { errors: DiscoveryError[] }) {
  if (errors.length === 0) return null;
  return (
    <section className="discovery-issues" aria-label="Discovery issues">
      <strong>Some resource paths could not be refreshed.</strong>
      {errors.map((error) => (
        <p key={error.connector_id}>
          <code>{error.connector_id}</code>
          <span>{error.message}</span>
        </p>
      ))}
    </section>
  );
}

function EmptyView({ view }: { view: Exclude<ViewId, "resources"> }) {
  const content =
    view === "workspaces"
      ? {
          eyebrow: "Workspaces",
          title: "No workspaces yet",
          body: "Workspaces will let you organize resources around a project or purpose.",
        }
      : {
          eyebrow: "Shared with me",
          title: "Nothing shared with you",
          body: "Resources shared by other identities will appear here when that workflow is available.",
        };
  return (
    <section className="placeholder-view">
      <div className="placeholder-symbol" aria-hidden="true">{view === "workspaces" ? "W" : "S"}</div>
      <p className="eyebrow">{content.eyebrow}</p>
      <h1>{content.title}</h1>
      <p>{content.body}</p>
      <span>Not configured</span>
    </section>
  );
}

export default function App() {
  const [view, setView] = useState<ViewId>("resources");
  const [resources, setResources] = useState<Resource[]>([]);
  const [discoveryErrors, setDiscoveryErrors] = useState<DiscoveryError[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [fatalError, setFatalError] = useState<string | null>(null);

  const applySnapshot = useCallback((snapshot: ResourceSnapshot) => {
    setResources(snapshot.resources);
    setDiscoveryErrors(snapshot.discovery_errors);
    setSelectedId((current) =>
      current && snapshot.resources.some((resource) => resource.id === current) ? current : null,
    );
  }, []);

  useEffect(() => {
    refreshResources()
      .then(applySnapshot)
      .catch((reason) => setFatalError(reason instanceof Error ? reason.message : String(reason)))
      .finally(() => setLoading(false));
  }, [applySnapshot]);

  const refresh = async () => {
    setRefreshing(true);
    setFatalError(null);
    try {
      applySnapshot(await refreshResources());
    } catch (reason) {
      setFatalError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setRefreshing(false);
    }
  };

  const selected = resources.find((resource) => resource.id === selectedId);
  const computers = resources.filter((resource) => resource.kind === "compute-node");
  const otherResources = resources.filter((resource) => resource.kind !== "compute-node");

  const navigation: Array<{ id: ViewId; label: string; description: string }> = [
    { id: "resources", label: "My Resources", description: "Discovered systems" },
    { id: "workspaces", label: "Workspaces", description: "Organized collections" },
    { id: "shared", label: "Shared with me", description: "External access" },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">PR</div>
          <div>
            <strong>Personal Resource OS</strong>
            <span>Resource Explorer</span>
          </div>
        </div>
        <nav aria-label="Main navigation">
          {navigation.map((item, index) => (
            <button
              key={item.id}
              className={view === item.id ? "nav-item nav-item--active" : "nav-item"}
              type="button"
              onClick={() => setView(item.id)}
            >
              <span className="nav-index">0{index + 1}</span>
              <span>
                <strong>{item.label}</strong>
                <small>{item.description}</small>
              </span>
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <span className="status-dot" />
          <div>
            <strong>{resources.filter((resource) => resource.available).length} available</strong>
            <span>{resources.length} discovered</span>
          </div>
        </div>
      </aside>

      <div className="workspace-shell">
        <header className="toolbar">
          <div>
            <span>Resource Explorer</span>
            <strong>/ {navigation.find((item) => item.id === view)?.label}</strong>
          </div>
          {view === "resources" && (
            <button className="refresh-button" type="button" onClick={refresh} disabled={refreshing}>
              <span aria-hidden="true">↻</span>
              {refreshing ? "Discovering..." : "Refresh Resources"}
            </button>
          )}
        </header>

        <main className="content">
          {view === "resources" ? (
            <>
              <header className="page-heading">
                <div>
                  <p className="eyebrow">My Resources</p>
                  <h1>Everything you can use.</h1>
                </div>
                <p>Browse available systems and invoke only the operations each resource exposes.</p>
              </header>

              {loading && <div className="loading-state">Discovering resources...</div>}
              {fatalError && <div className="fatal-error">{fatalError}</div>}
              <DiscoveryIssues errors={discoveryErrors} />

              {!loading && (
                <>
                  <section className="resource-section">
                    <div className="resource-section-heading">
                      <div>
                        <p className="eyebrow">Computers</p>
                        <h2>Compute resources</h2>
                      </div>
                      <span>{computers.length}</span>
                    </div>
                    {computers.length === 0 ? (
                      <div className="loading-state">No computer resources discovered.</div>
                    ) : (
                      <div className="resource-grid">
                        {computers.map((resource) => (
                          <ResourceCard
                            key={resource.id}
                            resource={resource}
                            selected={resource.id === selectedId}
                            onSelect={() => setSelectedId(resource.id)}
                          />
                        ))}
                      </div>
                    )}
                  </section>

                  {otherResources.length > 0 && (
                    <section className="resource-section">
                      <div className="resource-section-heading">
                        <div>
                          <p className="eyebrow">Other resource kinds</p>
                          <h2>Additional resources</h2>
                        </div>
                        <span>{otherResources.length}</span>
                      </div>
                      <div className="resource-grid">
                        {otherResources.map((resource) => (
                          <ResourceCard
                            key={resource.id}
                            resource={resource}
                            selected={resource.id === selectedId}
                            onSelect={() => setSelectedId(resource.id)}
                          />
                        ))}
                      </div>
                    </section>
                  )}

                  {selected && <ResourceDetail resource={selected} onClose={() => setSelectedId(null)} />}
                </>
              )}
            </>
          ) : (
            <EmptyView view={view} />
          )}
        </main>
      </div>
    </div>
  );
}
