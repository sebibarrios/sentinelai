import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { EventCategory, SecurityEvent } from "@/lib/types";
import { cn, formatDateTime } from "@/lib/utils";

const OUTCOME_STYLE: Record<SecurityEvent["outcome"], string> = {
  success: "text-sev-low",
  allowed: "text-sev-low",
  failure: "text-sev-high",
  denied: "text-sev-high",
};

const TYPE_LABEL: Record<EventCategory, string> = {
  auth: "Sign-in",
  network: "Network",
  process: "Process",
  service: "Service",
  dns: "DNS",
};

/** "C:\\Windows\\System32\\cmd.exe" -> "cmd.exe" */
function basename(path: string | null) {
  return path ? (path.split(/[\\/]/).pop() ?? path) : "";
}

function Faint() {
  return <span className="text-faint">—</span>;
}

/** What happened, in the terms that matter for this kind of event. */
function Details({ e }: { e: SecurityEvent }) {
  switch (e.category) {
    case "network":
    case "auth":
      return e.dst_ip ? (
        <span className="font-mono text-sm">
          → {e.dst_ip}
          {e.dst_port != null ? `:${e.dst_port}` : ""}
        </span>
      ) : (
        <Faint />
      );
    case "process":
      return (
        <span className="flex min-w-0 flex-col">
          <span className="font-mono text-sm">
            {e.parent_process && (
              <span className="text-muted-foreground">
                {basename(e.parent_process)} →{" "}
              </span>
            )}
            {basename(e.process_name)}
          </span>
          {e.command_line && (
            <span
              className="truncate font-mono text-xs text-muted-foreground"
              title={e.command_line}
            >
              {e.command_line}
            </span>
          )}
        </span>
      );
    case "service":
      return (
        <span className="flex min-w-0 flex-col">
          <span className="font-medium">{e.service_name}</span>
          <span
            className="truncate font-mono text-xs text-muted-foreground"
            title={e.process_name ?? undefined}
          >
            {e.process_name}
          </span>
        </span>
      );
    case "dns":
      return (
        <span className="flex min-w-0 items-baseline gap-2">
          <span
            className="truncate font-mono text-sm"
            title={e.query_name ?? undefined}
          >
            {e.query_name}
          </span>
          <span className="shrink-0 text-xs text-muted-foreground">
            {[e.query_type, e.response_code].filter(Boolean).join(" · ")}
          </span>
        </span>
      );
  }
}

export function EventsTable({
  events,
}: {
  events: SecurityEvent[];
  dense?: boolean;
}) {
  return (
    <Table className="table-fixed">
      <TableHeader>
        <TableRow>
          <TableHead className="w-36">Time (local)</TableHead>
          <TableHead className="w-24">Type</TableHead>
          <TableHead className="w-20">Outcome</TableHead>
          <TableHead className="w-36">Account / host</TableHead>
          <TableHead className="hidden w-36 md:table-cell">Source</TableHead>
          <TableHead>Details</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {events.map((e) => (
          <TableRow key={e.id}>
            <TableCell className="whitespace-nowrap text-muted-foreground">
              {formatDateTime(e.occurred_at)}
            </TableCell>
            <TableCell className="whitespace-nowrap">
              {TYPE_LABEL[e.category]}
              {e.event_code != null && (
                <span className="ml-1 font-mono text-xs text-muted-foreground">
                  {e.event_code}
                </span>
              )}
            </TableCell>
            <TableCell className={cn("font-medium", OUTCOME_STYLE[e.outcome])}>
              {e.outcome}
            </TableCell>
            <TableCell className="truncate">
              {e.username || e.host ? (
                <span className="flex flex-col leading-tight">
                  {e.username && <span>{e.username}</span>}
                  {e.host && (
                    <span className="text-xs text-muted-foreground">
                      {e.host}
                    </span>
                  )}
                </span>
              ) : (
                <Faint />
              )}
            </TableCell>
            <TableCell className="hidden truncate font-mono text-sm md:table-cell">
              {e.src_ip ?? <Faint />}
            </TableCell>
            <TableCell className="min-w-0">
              <Details e={e} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
