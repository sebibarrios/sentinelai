"use client";

import { useState } from "react";
import Link from "next/link";
import { ShieldCheck, Siren } from "lucide-react";

import { SeverityBadge } from "@/components/severity";
import { EmptyState, ErrorState } from "@/components/states";
import { Skeleton } from "@/components/ui/table";
import { useTimeline } from "@/hooks/use-investigation";
import type { SecurityEvent, TimelineAlert } from "@/lib/types";
import { cn } from "@/lib/utils";

const CATEGORY: Record<SecurityEvent["category"], string> = {
  auth: "Sign-in",
  network: "Network",
  process: "Process",
  service: "Service",
  dns: "DNS",
};
const BAD = new Set(["failure", "denied"]);

function basename(path: string | null) {
  return path ? (path.split(/[\\/]/).pop() ?? path) : "";
}

function summary(e: SecurityEvent): string {
  switch (e.category) {
    case "auth":
      return `${e.username ?? "unknown account"} ${e.outcome === "success" ? "signed in" : "failed to sign in"}${e.src_ip ? ` from ${e.src_ip}` : ""}${e.host ? ` on ${e.host}` : ""}`;
    case "network":
      return `${e.src_ip ?? "?"} → ${e.dst_ip ?? "?"}${e.dst_port != null ? `:${e.dst_port}` : ""} (${e.outcome})`;
    case "process":
      return `${e.parent_process ? `${basename(e.parent_process)} started ` : ""}${basename(e.process_name)}${e.username ? ` as ${e.username}` : ""}${e.host ? ` on ${e.host}` : ""}`;
    case "service":
      return `Service ${e.service_name ?? "?"} installed${e.host ? ` on ${e.host}` : ""}`;
    case "dns":
      return `${e.src_ip ?? e.host ?? "?"} looked up ${e.query_name ?? "?"}${e.query_type ? ` (${e.query_type}${e.response_code ? `, ${e.response_code}` : ""})` : ""}`;
  }
}

const time = (iso: string) =>
  new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });

/** Every evidence event behind the investigation's alerts, oldest first, with alert markers. */
export function InvestigationTimeline({ incidentId }: { incidentId: string }) {
  const { data, error, isPending, refetch } = useTimeline(incidentId);
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />;
  if (isPending)
    return (
      <div className="flex flex-col gap-3" aria-busy>
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-12 w-full" />
        ))}
      </div>
    );
  if (data.events.length === 0)
    return (
      <EmptyState
        title="No evidence yet"
        description="The timeline shows the log events behind this investigation's alerts. Open an investigation from an alert, or link alerts to this one."
      />
    );

  // Day headers and each alert's marker go before the first event they precede.
  type Row =
    | { kind: "day"; key: string; label: string }
    | { kind: "alert"; key: string; alert: TimelineAlert }
    | { kind: "event"; key: string; event: SecurityEvent; rules: string[] };
  const rows: Row[] = [];
  const pending = [...data.alerts];
  let lastDay = "";
  for (const { event, rule_ids } of data.events) {
    const d = day(event.occurred_at);
    if (d !== lastDay) rows.push({ kind: "day", key: `day-${d}`, label: d });
    lastDay = d;
    while (pending.length && pending[0].first_seen <= event.occurred_at) {
      const alert = pending.shift()!;
      rows.push({ kind: "alert", key: `alert-${alert.id}`, alert });
    }
    rows.push({ kind: "event", key: `event-${event.id}`, event, rules: rule_ids });
  }
  for (const alert of pending) rows.push({ kind: "alert", key: `alert-${alert.id}`, alert });

  return (
    <section aria-labelledby="timeline-heading" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="timeline-heading" className="flex items-center gap-2 font-medium">
          <ShieldCheck className="size-4 text-verified" aria-hidden />
          Evidence timeline
        </h2>
        <p className="text-sm text-muted-foreground">
          {data.total} event{data.total === 1 ? "" : "s"} from {data.alerts.length} alert
          {data.alerts.length === 1 ? "" : "s"},
          oldest first · verified log data
          {data.truncated && ` · showing the first ${data.events.length}`}
        </p>
      </div>
      <ol className="relative flex flex-col border-l border-border pl-5">
        {rows.map((row) =>
          row.kind === "day" ? (
            <li
              key={row.key}
              className="-ml-5 pb-1 pt-3 text-xs font-medium uppercase tracking-wide text-faint first:pt-0"
            >
              {row.label}
            </li>
          ) : row.kind === "alert" ? (
            <AlertMarker key={row.key} alert={row.alert} />
          ) : (
            <TimelineRow key={row.key} event={row.event} rules={row.rules} />
          ),
        )}
      </ol>
    </section>
  );
}

function AlertMarker({ alert }: { alert: TimelineAlert }) {
  return (
    <li className="relative py-2">
      <span className="absolute -left-[27px] top-3 flex size-3.5 items-center justify-center rounded-full bg-ink">
        <Siren className="size-3.5 text-sev-high" aria-hidden />
      </span>
      <Link
        href={`/alerts/${alert.id}`}
        className="flex flex-wrap items-center gap-2 rounded-md border bg-panel px-3 py-2 text-sm hover:bg-secondary/50"
      >
        <SeverityBadge severity={alert.severity} />
        <span className="font-mono text-xs text-muted-foreground">{alert.rule_id}</span>
        <span className="font-medium">{alert.title}</span>
        <span className="text-muted-foreground">
          · {alert.event_count} event{alert.event_count === 1 ? "" : "s"}
        </span>
      </Link>
    </li>
  );
}

function TimelineRow({ event, rules }: { event: SecurityEvent; rules: string[] }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="relative min-w-0 py-1.5">
      <span
        className={cn(
          "absolute -left-[23.5px] top-3.5 size-2 rounded-full",
          BAD.has(event.outcome) ? "bg-sev-high" : "bg-faint",
        )}
        aria-hidden
      />
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
        <time dateTime={event.occurred_at} className="w-20 shrink-0 font-mono text-xs text-muted-foreground">
          {time(event.occurred_at)}
        </time>
        <span className="w-16 shrink-0 text-xs text-muted-foreground">{CATEGORY[event.category]}</span>
        <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{summary(event)}</span>
        <span className="font-mono text-xs text-faint">{rules.join(" · ")}</span>
      </div>
      {event.command_line && (
        <div className="mt-1 min-w-0 pl-[5.75rem]">
          <button
            type="button"
            onClick={() => setOpen((o) => !o)}
            aria-expanded={open}
            className={cn(
              "block w-full rounded bg-secondary/60 px-2 py-1 text-left font-mono text-xs text-muted-foreground",
              open ? "whitespace-pre-wrap break-all" : "truncate",
            )}
            title={open ? "Collapse" : "Show the full command line"}
          >
            {event.command_line}
          </button>
        </div>
      )}
    </li>
  );
}
