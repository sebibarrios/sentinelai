"use client";

import { useState } from "react";

import { Pagination } from "@/components/pagination";
import { EmptyState, ErrorState, PageHeader } from "@/components/states";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useDebounced } from "@/hooks/use-debounced";
import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type { AuditLogEntry, Page } from "@/lib/types";
import { cn, formatDateTime } from "@/lib/utils";

const PAGE_SIZE = 50;
const ALL = "all";

/** "auth.login_failed" -> "Login failed" */
function actionLabel(action: string) {
  const name = action.split(".").pop() ?? action;
  const text = name.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function isWarning(action: string) {
  return /failed|blocked|rejected|deactivated/.test(action);
}

function describe(entry: AuditLogEntry) {
  const d = entry.details;
  switch (entry.action) {
    case "user.role_changed":
      return `${d.email}: ${d.from} → ${d.to}`;
    case "user.deactivated":
    case "user.reactivated":
      return String(d.email ?? "");
    case "upload.ingested":
      return `${d.filename} · ${d.rows} rows · ${d.alerts} alerts`;
    case "upload.rejected":
      return `${d.filename} · ${d.reason}`;
    case "ai.generated":
      return `${d.kind} · ${d.model}`;
    case "auth.login_failed":
      return d.reason === "inactive"
        ? "Account deactivated"
        : "Wrong email or password";
    default:
      return "";
  }
}

export default function AuditLogPage() {
  const [action, setAction] = useState(ALL);
  const [actor, setActor] = useState("");
  const [page, setPage] = useState(1);
  const actorFilter = useDebounced(actor.trim());

  const actions = useQuery({
    queryKey: ["audit", "actions"],
    queryFn: () => api.get<string[]>("/audit-logs/actions"),
    staleTime: Infinity,
  });
  const log = useQuery({
    queryKey: ["audit", { action, actor: actorFilter, page }],
    queryFn: () =>
      api.get<Page<AuditLogEntry>>("/audit-logs", {
        page,
        page_size: PAGE_SIZE,
        ...(action !== ALL && { action }),
        ...(actorFilter && { actor: actorFilter }),
      }),
  });

  return (
    <>
      <PageHeader
        title="Audit log"
        description="Security-relevant actions: sign-ins, account changes, uploads and AI requests. Entries can't be edited or deleted."
      />
      <div className="mb-4 flex flex-col gap-3 sm:flex-row">
        <Select
          value={action}
          onValueChange={(v) => {
            setAction(v);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label="Action" className="sm:w-64">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>All actions</SelectItem>
            {actions.data?.map((a) => (
              <SelectItem key={a} value={a}>
                {actionLabel(a)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          aria-label="Actor email"
          placeholder="Exact email, e.g. analyst@sentinel.demo"
          value={actor}
          onChange={(e) => {
            setActor(e.target.value);
            setPage(1);
          }}
          className="sm:w-80"
        />
      </div>

      <div className="rounded-lg border bg-panel">
        {log.error ? (
          <div className="p-4">
            <ErrorState error={log.error} onRetry={() => log.refetch()} />
          </div>
        ) : log.isPending ? (
          <div className="flex flex-col gap-2 p-4" aria-busy>
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-10" />
            ))}
          </div>
        ) : log.data.items.length === 0 ? (
          <EmptyState
            title="No matching entries"
            description="Try another action or clear the email filter."
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-48">Time</TableHead>
                  <TableHead className="w-48">Action</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead className="hidden lg:table-cell">
                    Details
                  </TableHead>
                  <TableHead className="hidden w-36 md:table-cell">
                    IP
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {log.data.items.map((e) => (
                  <TableRow key={e.id}>
                    <TableCell className="text-muted-foreground">
                      {formatDateTime(e.occurred_at)}
                    </TableCell>
                    <TableCell
                      className={cn(isWarning(e.action) && "text-sev-high")}
                    >
                      {actionLabel(e.action)}
                    </TableCell>
                    <TableCell>{e.actor_email ?? "—"}</TableCell>
                    <TableCell className="hidden text-muted-foreground lg:table-cell">
                      {describe(e)}
                    </TableCell>
                    <TableCell className="hidden font-mono text-sm text-muted-foreground md:table-cell">
                      {e.ip ?? "—"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <Pagination
              page={page}
              pageSize={PAGE_SIZE}
              total={log.data.total}
              onPage={setPage}
            />
          </>
        )}
      </div>
    </>
  );
}
