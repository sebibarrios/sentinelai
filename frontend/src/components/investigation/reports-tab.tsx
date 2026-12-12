"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Download, FilePlus2, Loader2 } from "lucide-react";
import { toast } from "sonner";

import { ErrorState } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Label, Textarea } from "@/components/ui/input";
import { Skeleton, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { reportPdfUrl, useCreateReport, useReportDraft, useReports } from "@/hooks/use-investigation";
import { ApiError } from "@/lib/api";
import type { ReportDraft } from "@/lib/types";
import { formatDateTime, formatRelative } from "@/lib/utils";

/** Saved report versions for this investigation, and a form to save the next one. */
export function ReportsTab({ incidentId, canEdit }: { incidentId: string; canEdit: boolean }) {
  const { data, error, isPending, refetch } = useReports(incidentId);
  const [composing, setComposing] = useState(false);

  return (
    <section aria-labelledby="reports-heading" className="flex flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-[62ch]">
          <h2 id="reports-heading" className="font-medium">
            Reports
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Each saved version is a frozen snapshot of the evidence, the accepted AI findings and
            your conclusion. The PDF is always rendered from the saved version, and its SHA-256
            hash is printed on every page.
          </p>
        </div>
        {canEdit && !composing && (
          <Button onClick={() => setComposing(true)}>
            <FilePlus2 /> New version
          </Button>
        )}
      </div>

      {composing && <Composer incidentId={incidentId} onDone={() => setComposing(false)} />}

      {error ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <Skeleton className="h-24 w-full" />
      ) : data.length === 0 ? (
        <p className="text-muted-foreground">No reports saved yet.</p>
      ) : (
        <div className="rounded-lg border bg-panel">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-20">Version</TableHead>
                <TableHead>Saved by</TableHead>
                <TableHead>When</TableHead>
                <TableHead className="hidden md:table-cell">SHA-256</TableHead>
                <TableHead className="text-right">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>
                    <Link href={`/incidents/${incidentId}/reports/${r.version}`} className="font-medium hover:underline">
                      v{r.version}
                    </Link>
                  </TableCell>
                  <TableCell>{r.created_by.full_name}</TableCell>
                  <TableCell title={formatDateTime(r.created_at)}>{formatRelative(r.created_at)}</TableCell>
                  <TableCell className="hidden font-mono text-xs text-muted-foreground md:table-cell">
                    {r.content_sha256.slice(0, 16)}…
                  </TableCell>
                  <TableCell className="text-right">
                    <Button asChild size="sm" variant="outline">
                      <a href={reportPdfUrl(incidentId, r.version)} download>
                        <Download /> PDF<span className="sr-only"> of version {r.version}</span>
                      </a>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function Composer({ incidentId, onDone }: { incidentId: string; onDone: () => void }) {
  const draft = useReportDraft(incidentId, true);
  if (draft.error) return <ErrorState error={draft.error} onRetry={() => draft.refetch()} />;
  if (draft.isPending) return <Skeleton className="h-64 w-full" />;
  return <ComposerForm incidentId={incidentId} draft={draft.data} onDone={onDone} />;
}

function ComposerForm({ incidentId, draft, onDone }: { incidentId: string; draft: ReportDraft; onDone: () => void }) {
  const router = useRouter();
  const create = useCreateReport(incidentId);
  const [conclusion, setConclusion] = useState(draft.prefill.conclusion);
  const [steps, setSteps] = useState(draft.prefill.remediation.join("\n"));
  const c = draft.content;

  function save(e: React.FormEvent) {
    e.preventDefault();
    create.mutate(
      { conclusion, remediation: steps.split("\n").map((s) => s.trim()).filter(Boolean) },
      {
        onSuccess: (r) => {
          toast.success(`Report version ${r.version} saved`);
          onDone();
          router.push(`/incidents/${incidentId}/reports/${r.version}`);
        },
        onError: (err) => toast.error(err instanceof ApiError ? err.displayMessage : "Couldn't save the report"),
      },
    );
  }

  return (
    <form onSubmit={save} className="flex flex-col gap-4 rounded-lg border bg-panel p-5" aria-label="New report version">
      <div>
        <h3 className="font-medium">
          New version{draft.prefill.version ? ` (after v${draft.prefill.version})` : ""}
        </h3>
        <p className="mt-1 text-sm text-muted-foreground">
          It will include {c.verified.alerts.length} alert{c.verified.alerts.length === 1 ? "" : "s"},{" "}
          {c.verified.timeline_total} evidence events, {c.verified.techniques.length} verified technique
          {c.verified.techniques.length === 1 ? "" : "s"} and {c.ai.findings.length} accepted AI finding
          {c.ai.findings.length === 1 ? "" : "s"}.
        </p>
        {c.ai.unreviewed > 0 && (
          <p className="mt-2 text-sm text-sev-medium" role="status">
            {c.ai.unreviewed} proposed finding{c.ai.unreviewed === 1 ? " hasn't" : "s haven't"} been reviewed
            and won&apos;t be included.{" "}
            <Link href={`/incidents/${incidentId}?tab=findings`} className="underline underline-offset-2">
              Review findings
            </Link>
          </p>
        )}
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="report-conclusion">Conclusion</Label>
        <Textarea
          id="report-conclusion"
          value={conclusion}
          onChange={(e) => setConclusion(e.target.value)}
          rows={5}
          maxLength={5000}
          required
          placeholder="What happened, what was affected, and the current state."
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="report-steps">Remediation steps (one per line)</Label>
        <Textarea
          id="report-steps"
          value={steps}
          onChange={(e) => setSteps(e.target.value)}
          rows={5}
          placeholder={"Isolate the host and reimage it.\nReset the account's password and revoke sessions."}
        />
      </div>
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onDone}>
          Cancel
        </Button>
        <Button type="submit" disabled={create.isPending || !conclusion.trim()}>
          {create.isPending && <Loader2 className="animate-spin" />} Save version
        </Button>
      </div>
    </form>
  );
}
