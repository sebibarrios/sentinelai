"use client";

import { ErrorState, PageHeader } from "@/components/states";
import { Skeleton } from "@/components/ui/table";
import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type { SystemStatus } from "@/lib/types";
import { cn, formatRelative } from "@/lib/utils";

type Health = "ok" | "warn" | "off";

const HEALTH = {
  ok: { label: "Healthy", text: "text-sev-low", dot: "bg-sev-low" },
  warn: { label: "Needs attention", text: "text-sev-high", dot: "bg-sev-high" },
  off: { label: "Off", text: "text-muted-foreground", dot: "bg-faint" },
} as const;

function Card({
  title,
  health,
  children,
}: {
  title: string;
  health: Health;
  children: React.ReactNode;
}) {
  const h = HEALTH[health];
  return (
    <section className="flex flex-col gap-3 rounded-lg border bg-panel p-5">
      <div className="flex items-center justify-between">
        <h2 className="font-medium">{title}</h2>
        <span className={cn("flex items-center gap-1.5 text-sm", h.text)}>
          <span className={cn("size-2 rounded-full", h.dot)} aria-hidden />
          {h.label}
        </span>
      </div>
      <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-1.5 text-sm">
        {children}
      </dl>
    </section>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-right font-mono">{value}</dd>
    </>
  );
}

export default function SystemStatusPage() {
  const status = useQuery({
    queryKey: ["system", "status"],
    queryFn: () => api.get<SystemStatus>("/system/status"),
    refetchInterval: 15_000,
  });

  return (
    <>
      <PageHeader
        title="System status"
        description="Database, background jobs and AI provider, refreshed every 15 seconds."
      />
      {status.error ? (
        <ErrorState error={status.error} onRetry={() => status.refetch()} />
      ) : status.isPending ? (
        <div className="grid gap-4 md:grid-cols-3" aria-busy>
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-44" />
          ))}
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-3">
          <Card
            title="Database"
            health={
              status.data.database.status === "ok" &&
              status.data.database.pgvector
                ? "ok"
                : "warn"
            }
          >
            <Row label="Connection" value={status.data.database.status} />
            <Row
              label="Vector search"
              value={
                status.data.database.pgvector
                  ? `pgvector ${status.data.database.pgvector}`
                  : "missing"
              }
            />
            <Row
              label="Schema"
              value={status.data.database.schema_revision ?? "—"}
            />
          </Card>
          <Card
            title="Background jobs"
            health={
              status.data.jobs.worker_running &&
              status.data.jobs.failed_last_24h === 0
                ? "ok"
                : "warn"
            }
          >
            <Row
              label="Worker"
              value={status.data.jobs.worker_running ? "running" : "stopped"}
            />
            <Row
              label="Last heartbeat"
              value={
                status.data.jobs.worker_last_heartbeat
                  ? formatRelative(status.data.jobs.worker_last_heartbeat)
                  : "—"
              }
            />
            <Row label="Queued" value={status.data.jobs.queued} />
            <Row label="Running" value={status.data.jobs.running} />
            <Row
              label="Failed (24h)"
              value={status.data.jobs.failed_last_24h}
            />
          </Card>
          <Card
            title="AI provider"
            health={status.data.ai.enabled ? "ok" : "off"}
          >
            <Row
              label="Status"
              value={status.data.ai.enabled ? "enabled" : "turned off"}
            />
            <Row label="Provider" value={status.data.ai.provider} />
            <Row label="Model" value={status.data.ai.model} />
          </Card>
        </div>
      )}
    </>
  );
}
