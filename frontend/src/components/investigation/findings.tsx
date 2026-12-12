"use client";

import { useState } from "react";
import Link from "next/link";
import { Check, Loader2, Pencil, Sparkles, X } from "lucide-react";
import { toast } from "sonner";

import { SeverityBadge } from "@/components/severity";
import { ErrorState } from "@/components/states";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label, Textarea } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/table";
import { useFindings, useProposeFindings, useReviewFinding } from "@/hooks/use-investigation";
import { useAiStatus } from "@/hooks/use-security";
import { ApiError } from "@/lib/api";
import { SEVERITIES, type EvidenceRef, type Finding, type FindingValidation, type Severity } from "@/lib/types";
import { capitalize, cn, formatDateTime, formatRelative } from "@/lib/utils";

const errorText = (e: unknown, fallback: string) => (e instanceof ApiError ? e.displayMessage : fallback);

function validationSummary(v: FindingValidation): string {
  const removed: string[] = [];
  if (v.dropped_without_evidence) removed.push(`${v.dropped_without_evidence} without real evidence`);
  if (v.dropped_duplicates) removed.push(`${v.dropped_duplicates} duplicate`);
  if (v.leaks_blocked) removed.push(`${v.leaks_blocked} that quoted its instructions`);
  if (v.techniques_removed?.length) removed.push(`unknown techniques ${v.techniques_removed.join(", ")}`);
  if (v.evidence_removed?.length) removed.push(`${v.evidence_removed.length} invented evidence IDs`);
  return removed.length ? `Removed: ${removed.join("; ")}.` : "Every finding cited real evidence.";
}

/** AI-proposed findings for the analyst to accept (as is or edited) or reject. */
export function FindingsPanel({ incidentId, canEdit }: { incidentId: string; canEdit: boolean }) {
  const { data, error, isPending, refetch } = useFindings(incidentId);
  const ai = useAiStatus();
  const propose = useProposeFindings(incidentId);
  const [lastCheck, setLastCheck] = useState<FindingValidation | null>(null);

  function onPropose() {
    propose.mutate(undefined, {
      onSuccess: (r) => {
        setLastCheck(r.validation);
        toast.success(
          r.cached
            ? "No new evidence since the last proposal, so these are the same findings."
            : `${r.findings.length} finding${r.findings.length === 1 ? "" : "s"} proposed for review`,
        );
      },
      onError: (e) => toast.error(errorText(e, "Couldn't propose findings")),
    });
  }

  const proposed = data?.filter((f) => f.status === "proposed") ?? [];
  const accepted = data?.filter((f) => f.status === "accepted") ?? [];
  const rejected = data?.filter((f) => f.status === "rejected") ?? [];

  return (
    <section aria-labelledby="findings-heading" className="flex flex-col gap-5">
      <div className="rounded-lg border border-dashed border-primary/50 bg-primary/[0.04] p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-[62ch]">
            <h2 id="findings-heading" className="flex items-center gap-2 font-medium">
              <Sparkles className="size-4 text-primary" aria-hidden />
              AI findings
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">
              The AI reads this investigation&apos;s alerts, events and notes and proposes
              conclusions. They&apos;re suggestions: only findings an analyst accepts become part of
              the investigation and its reports. Each must cite real evidence, and ATT&amp;CK IDs are
              checked against MITRE&apos;s data.
            </p>
          </div>
          {canEdit && (
            <Button onClick={onPropose} disabled={propose.isPending || ai.data?.enabled === false}>
              {propose.isPending ? <Loader2 className="animate-spin" /> : <Sparkles />}
              {propose.isPending ? "Reading the evidence…" : data?.length ? "Propose again" : "Propose findings"}
            </Button>
          )}
        </div>
        {ai.data?.enabled === false && (
          <p className="mt-3 text-sm text-muted-foreground">AI is turned off on this server.</p>
        )}
        {propose.isPending && (
          <p className="mt-3 text-sm text-muted-foreground" aria-live="polite">
            This can take up to a minute on the free AI tier.
          </p>
        )}
        {lastCheck && !propose.isPending && (
          <p className="mt-3 text-sm text-muted-foreground" aria-live="polite">
            Server check: {lastCheck.kept} of {lastCheck.proposed} kept. {validationSummary(lastCheck)}
          </p>
        )}
      </div>

      {error ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : data.length === 0 ? (
        <p className="text-muted-foreground">
          No findings yet.{canEdit ? " Propose findings to have the AI draft some for review." : ""}
        </p>
      ) : (
        <>
          <Group title="Needs review" findings={proposed} incidentId={incidentId} canEdit={canEdit} />
          <Group title="Accepted" findings={accepted} incidentId={incidentId} canEdit={canEdit} />
          <Group title="Rejected" findings={rejected} incidentId={incidentId} canEdit={canEdit} />
        </>
      )}
    </section>
  );
}

function Group({
  title,
  findings,
  incidentId,
  canEdit,
}: {
  title: string;
  findings: Finding[];
  incidentId: string;
  canEdit: boolean;
}) {
  if (findings.length === 0) return null;
  return (
    <div className="flex flex-col gap-3">
      <h3 className="text-sm font-medium text-muted-foreground">
        {title} ({findings.length})
      </h3>
      <ul className="flex flex-col gap-3">
        {findings.map((f) => (
          <FindingCard key={f.id} finding={f} incidentId={incidentId} canEdit={canEdit} />
        ))}
      </ul>
    </div>
  );
}

function EvidenceLink({ evidence, incidentId }: { evidence: EvidenceRef; incidentId: string }) {
  const href =
    evidence.kind === "alert" && evidence.id
      ? `/alerts/${evidence.id}`
      : evidence.kind === "event"
        ? `/incidents/${incidentId}?tab=timeline`
        : null;
  const body = (
    <>
      <span className="font-mono">{evidence.ref}</span> {evidence.label}
    </>
  );
  const cls = "rounded border px-1.5 py-0.5 text-xs text-muted-foreground";
  return href ? (
    <Link href={href} className={cn(cls, "hover:bg-secondary hover:text-foreground")}>
      {body}
    </Link>
  ) : (
    <span className={cls}>{body}</span>
  );
}

function FindingCard({ finding: f, incidentId, canEdit }: { finding: Finding; incidentId: string; canEdit: boolean }) {
  const review = useReviewFinding(incidentId);
  const [editing, setEditing] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const [showOriginal, setShowOriginal] = useState(false);

  function decide(decision: "accept" | "reject", extra: Partial<Parameters<typeof review.mutate>[0]> = {}) {
    review.mutate(
      { findingId: f.id, decision, ...extra },
      {
        onSuccess: (r) => {
          toast.success(decision === "accept" ? (r.edited ? "Accepted with your edits" : "Accepted") : "Rejected");
          setEditing(false);
          setRejecting(false);
        },
        onError: (e) => toast.error(errorText(e, "Couldn't save the decision")),
      },
    );
  }

  return (
    <li
      aria-label={`Finding: ${f.title}`}
      className={cn(
        "rounded-lg border bg-panel p-4",
        f.status === "proposed" && "border-dashed border-primary/50",
        f.status === "rejected" && "opacity-70",
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h4 className="flex min-w-0 items-center gap-2 font-medium">
          {f.status !== "accepted" && <Sparkles className="size-3.5 shrink-0 text-primary" aria-label="AI-proposed" />}
          {f.status === "accepted" && <Check className="size-3.5 shrink-0 text-verified" aria-label="Accepted" />}
          {f.title}
        </h4>
        <div className="flex items-center gap-2">
          <SeverityBadge severity={f.severity} />
          <span className="text-xs text-muted-foreground">{capitalize(f.confidence)} confidence</span>
        </div>
      </div>
      <p className="mt-2 max-w-[75ch] [overflow-wrap:anywhere]">{f.statement}</p>

      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        {f.techniques.map((t) => (
          <span key={t} className="rounded bg-secondary px-1.5 py-0.5 font-mono text-xs">
            {t}
          </span>
        ))}
        {f.evidence.map((e) => (
          <EvidenceLink key={e.ref} evidence={e} incidentId={incidentId} />
        ))}
      </div>

      <details className="mt-3 text-sm">
        <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Why the AI proposed this</summary>
        <p className="mt-1 max-w-[75ch] text-muted-foreground [overflow-wrap:anywhere]">{f.rationale}</p>
      </details>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t pt-3">
        <p className="text-xs text-muted-foreground">
          {f.status === "proposed" && (
            <>
              Proposed by {f.model} {formatRelative(f.created_at)} for {f.requested_by.full_name}
            </>
          )}
          {f.status !== "proposed" && f.reviewed_by && (
            <>
              {f.status === "accepted" ? "Accepted" : "Rejected"} by {f.reviewed_by.full_name}{" "}
              <span title={formatDateTime(f.reviewed_at)}>{formatRelative(f.reviewed_at!)}</span>
              {f.edited && f.status === "accepted" && (
                <>
                  {" · "}
                  <button
                    type="button"
                    className="underline underline-offset-2 hover:text-foreground"
                    onClick={() => setShowOriginal((s) => !s)}
                    aria-expanded={showOriginal}
                  >
                    edited, {showOriginal ? "hide" : "show"} the AI&apos;s version
                  </button>
                </>
              )}
              {f.review_note && <> · &ldquo;{f.review_note}&rdquo;</>}
              {" · AI model "}
              {f.model}
            </>
          )}
        </p>
        {canEdit && (
          <div className="flex gap-2">
            {f.status !== "accepted" && (
              <Button size="sm" onClick={() => decide("accept")} disabled={review.isPending}>
                <Check /> Accept
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={() => setEditing(true)} disabled={review.isPending}>
              <Pencil /> {f.status === "accepted" ? "Edit" : "Edit & accept"}
            </Button>
            {f.status !== "rejected" && (
              <Button size="sm" variant="ghost" onClick={() => setRejecting(true)} disabled={review.isPending}>
                <X /> Reject
              </Button>
            )}
          </div>
        )}
      </div>
      {showOriginal && (
        <div className="mt-3 rounded-md border border-dashed border-primary/50 p-3 text-sm">
          <p className="text-xs font-medium text-muted-foreground">As the AI proposed it</p>
          <p className="mt-1 font-medium">{f.proposed.title}</p>
          <p className="mt-1 [overflow-wrap:anywhere]">{f.proposed.statement}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            {capitalize(f.proposed.severity)} severity
            {f.proposed.techniques.length > 0 && ` · ${f.proposed.techniques.join(", ")}`}
          </p>
        </div>
      )}

      <EditDialog
        open={editing}
        onOpenChange={setEditing}
        finding={f}
        pending={review.isPending}
        onSave={(edits) => decide("accept", edits)}
      />
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title={f.title}
        pending={review.isPending}
        onReject={(note) => decide("reject", { note })}
      />
    </li>
  );
}

function EditDialog({
  open,
  onOpenChange,
  finding,
  pending,
  onSave,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  finding: Finding;
  pending: boolean;
  onSave: (edits: { title: string; statement: string; severity: Severity; techniques: string[] }) => void;
}) {
  const [title, setTitle] = useState(finding.title);
  const [statement, setStatement] = useState(finding.statement);
  const [severity, setSeverity] = useState<Severity>(finding.severity);
  const [techniques, setTechniques] = useState(finding.techniques.join(", "));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Edit and accept finding</DialogTitle>
          <DialogDescription>
            Your version becomes the official finding. The AI&apos;s original is kept for comparison.
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            onSave({
              title,
              statement,
              severity,
              techniques: techniques.split(/[\s,]+/).filter(Boolean),
            });
          }}
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`title-${finding.id}`}>Title</Label>
            <Input id={`title-${finding.id}`} value={title} maxLength={200} required onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`statement-${finding.id}`}>Finding</Label>
            <Textarea
              id={`statement-${finding.id}`}
              value={statement}
              rows={4}
              maxLength={2000}
              required
              onChange={(e) => setStatement(e.target.value)}
            />
          </div>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor={`severity-${finding.id}`}>Severity</Label>
              <Select value={severity} onValueChange={(v) => setSeverity(v as Severity)}>
                <SelectTrigger id={`severity-${finding.id}`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {capitalize(s)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor={`techniques-${finding.id}`}>ATT&amp;CK technique IDs</Label>
              <Input
                id={`techniques-${finding.id}`}
                value={techniques}
                placeholder="T1059.001, T1204.002"
                className="font-mono"
                onChange={(e) => setTechniques(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={pending}>
              {pending && <Loader2 className="animate-spin" />} Save and accept
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function RejectDialog({
  open,
  onOpenChange,
  title,
  pending,
  onReject,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  pending: boolean;
  onReject: (note: string) => void;
}) {
  const [note, setNote] = useState("");
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Reject finding</DialogTitle>
          <DialogDescription>&ldquo;{title}&rdquo; won&apos;t be used in reports. The decision is recorded.</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            onReject(note);
          }}
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="reject-note">Reason (optional)</Label>
            <Textarea id="reject-note" value={note} rows={3} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="destructive" disabled={pending}>
              Reject
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
