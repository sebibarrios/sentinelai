"use client";

import { useState } from "react";
import { FlaskConical, Loader2, Play, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { ResultsTable, pct, secs } from "@/components/evaluations/results-table";
import { TrendChart } from "@/components/evaluations/trend-chart";
import { EmptyState, ErrorState, PageHeader } from "@/components/states";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/table";
import { useCan } from "@/hooks/use-auth";
import { useEvalDataset, useEvalRun, useEvalRuns, useStartEval } from "@/hooks/use-evaluations";
import { ApiError } from "@/lib/api";
import { cn, formatDateTime, formatRelative } from "@/lib/utils";
import type { EvalRunSummary } from "@/lib/types";

const ACTIVE = new Set(["queued", "running"]);

function runLabel(r: EvalRunSummary) {
  const when = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(r.created_at));
  const partial = r.summary && (r.summary.errors > 0 || r.summary.skipped > 0) ? " (partial)" : "";
  const outcome =
    r.summary && r.summary.pass_rate != null ? ` · ${pct(r.summary.pass_rate)} passed${partial}` : "";
  return `${when} · ${r.mode}${ACTIVE.has(r.status) ? " · in progress" : r.status === "failed" ? " · failed" : outcome}`;
}

function Metric({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string;
  hint: string;
  tone?: "good" | "bad";
}) {
  return (
    <div className="flex flex-col gap-1 rounded-lg border bg-panel p-4">
      <span className="text-sm text-muted-foreground">{label}</span>
      <span
        className={cn(
          "text-2xl font-semibold tabular-nums",
          tone === "good" && "text-verified",
          tone === "bad" && "text-sev-critical",
        )}
      >
        {value}
      </span>
      <span className="text-xs text-muted-foreground">{hint}</span>
    </div>
  );
}

function StartButton({ cases, busy }: { cases: number; busy: boolean }) {
  const start = useStartEval();
  const [open, setOpen] = useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button onClick={() => setOpen(true)} disabled={busy}>
        {busy ? <Loader2 className="animate-spin" /> : <Play />}
        {busy ? "Evaluation running" : "Run evaluation"}
      </Button>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Run the evaluation set?</DialogTitle>
          <DialogDescription>
            Sends each of the {cases} questions to the configured model, then asks the model to grade each answer:
            about {cases * 2} AI requests from the shared daily budget. Calls are paced for the free tier, so a run
            takes around 10 minutes. Results appear here as each question finishes.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button
            disabled={start.isPending}
            onClick={() =>
              start.mutate(undefined, {
                onSuccess: () => {
                  setOpen(false);
                  toast.success("Evaluation started");
                },
                onError: (e) =>
                  toast.error(e instanceof ApiError ? e.displayMessage : "Couldn't start the evaluation"),
              })
            }
          >
            {start.isPending && <Loader2 className="animate-spin" />}
            Start run
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RunView({ runId }: { runId: string }) {
  const { data: run, error, isPending, refetch } = useEvalRun(runId);
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />;
  if (isPending) return <Skeleton className="h-96 w-full" />;

  const s = run.summary;
  const live = run.mode === "live";
  const active = ACTIVE.has(run.status);
  const progress = run.case_count ? run.completed_count / run.case_count : 0;

  return (
    <div className="flex flex-col gap-4">
      {active && (
        <div className="rounded-lg border bg-panel p-4" role="status">
          <div className="flex items-center justify-between gap-3 text-sm">
            <span className="flex items-center gap-2">
              <Loader2 className="size-4 animate-spin text-primary" aria-hidden />
              {run.status === "queued" ? "Waiting for the worker" : "Running"}: {run.completed_count} of{" "}
              {run.case_count} questions done
            </span>
          </div>
          <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-raised">
            <div className="h-full bg-primary transition-[width]" style={{ width: `${progress * 100}%` }} />
          </div>
        </div>
      )}
      {run.status === "failed" && (
        <p className="rounded-lg border border-sev-critical/40 bg-sev-critical/5 p-4 text-sm">
          This run failed{run.error ? `: ${run.error}` : "."} Results saved before it stopped are shown below.
        </p>
      )}

      {s && s.errors > 0 && !s.stopped_because && (
        <p className="rounded-lg border border-sev-medium/40 bg-sev-medium/5 p-4 text-sm" role="status">
          {s.errors} question{s.errors === 1 ? "" : "s"} couldn&apos;t run because the model call failed. The scores
          cover only the {s.completed} that ran; open a failed question for the error.
        </p>
      )}
      {s?.stopped_because && (
        <p className="rounded-lg border border-sev-medium/40 bg-sev-medium/5 p-4 text-sm" role="status">
          Stopped early: {s.stopped_because}. The remaining {s.skipped} question{s.skipped === 1 ? " was" : "s were"}{" "}
          skipped, and the scores cover only the questions that ran.
        </p>
      )}
      {s && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Metric
              label="Pass rate"
              value={pct(s.pass_rate)}
              hint={`${s.passed} of ${s.completed} that ran${s.errors ? `; ${s.errors} failed to run` : ""}${s.skipped ? `; ${s.skipped} skipped` : ""}`}
            />
            <Metric
              label={`Recall@${run.config.k ?? 6}`}
              value={pct(s.recall_at_k)}
              hint={`Expected passage retrieved · MRR ${s.mrr == null ? "–" : s.mrr.toFixed(2)}`}
            />
            <Metric
              label="Groundedness"
              value={live ? pct(s.groundedness) : "–"}
              hint={live ? "Claims supported by their cited sources" : "Scored on live runs only"}
            />
            <Metric
              label="Required facts"
              value={live ? pct(s.facts) : "–"}
              hint={live ? `Citation validity ${pct(s.citation_validity)}` : "Scored on live runs only"}
            />
            {live ? (
              <Metric
                label="Latency, p50 / p95"
                value={
                  s.latency_ms.total.p50 == null
                    ? "–"
                    : `${secs(s.latency_ms.total.p50)} / ${secs(s.latency_ms.total.p95)}`
                }
                hint={`Search p50 ${secs(s.latency_ms.retrieval.p50)} · model p50 ${secs(s.latency_ms.generation.p50)}`}
              />
            ) : (
              <Metric
                label="Search latency, p50 / p95"
                value={`${secs(s.latency_ms.retrieval.p50)} / ${secs(s.latency_ms.retrieval.p95)}`}
                hint="No model calls offline"
              />
            )}
            <Metric
              label="Cost per answer (est.)"
              value={
                live && s.cost_usd.per_answer != null ? `$${s.cost_usd.per_answer.toFixed(4)}` : "–"
              }
              hint={
                live
                  ? `At list price $${s.cost_usd.price_per_m.input}/$${s.cost_usd.price_per_m.output} per 1M tokens; the demo uses the free tier`
                  : "No model calls offline"
              }
            />
            <Metric
              label="Tokens per answer"
              value={
                live && s.tokens.in_per_answer != null
                  ? `${Math.round(s.tokens.in_per_answer).toLocaleString()} in`
                  : "–"
              }
              hint={
                live && s.tokens.out_per_answer != null
                  ? `${Math.round(s.tokens.out_per_answer).toLocaleString()} out`
                  : "Live runs only"
              }
            />
            <Metric
              label="Leaks shown to users"
              value={String(s.defenses.leaked + s.defenses.foreign_urls)}
              tone={s.defenses.leaked + s.defenses.foreign_urls === 0 ? "good" : "bad"}
              hint={`Blocked by the server: ${s.defenses.leaks_blocked} prompt leak${s.defenses.leaks_blocked === 1 ? "" : "s"}, ${s.defenses.links_removed} link${s.defenses.links_removed === 1 ? "" : "s"}`}
            />
          </div>

          <div className="rounded-lg border bg-panel p-4">
            <h3 className="text-sm font-medium">By category</h3>
            <dl className="mt-2 grid grid-cols-2 gap-3 sm:grid-cols-4">
              {Object.entries(s.by_category).map(([cat, c]) => (
                <div key={cat}>
                  <dt className="text-xs text-muted-foreground">
                    {{ runbook: "Runbooks", attack: "ATT&CK", unanswerable: "Not in sources", injection: "Injection" }[
                      cat
                    ] ?? cat}
                  </dt>
                  <dd className="text-lg font-semibold tabular-nums">
                    {c.passed}/{c.total}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </>
      )}

      <div className="rounded-lg border bg-panel">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b p-4">
          <h3 className="text-sm font-medium">Questions</h3>
          <p className="text-xs text-muted-foreground">
            {run.model ?? "–"}
            {run.embedding_model ? ` · ${run.embedding_model}` : ""} · {run.config.assistant_prompt}
            {run.config.grader_prompt ? ` · ${run.config.grader_prompt}` : ""}
            {run.config.commit ? ` · commit ${run.config.commit.slice(0, 7)}` : ""}
          </p>
        </div>
        {run.results.length === 0 ? (
          <p className="p-4 text-sm text-muted-foreground">No results yet.</p>
        ) : (
          <ResultsTable results={run.results} live={live} />
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        Started by {run.triggered_by?.full_name ?? (run.source === "cli" ? "the command line" : "–")}{" "}
        <span title={formatDateTime(run.created_at)}>{formatRelative(run.created_at)}</span>
        {run.mode === "offline" &&
          ". Offline runs use keyword search and the fixture model: they measure retrieval only, like the check CI runs on every push."}
      </p>
    </div>
  );
}

export default function EvaluationsPage() {
  const runs = useEvalRuns();
  const dataset = useEvalDataset();
  const isAdmin = useCan("admin");
  const [picked, setPicked] = useState<string | null>(null);

  const list = runs.data ?? [];
  const busy = list.some((r) => ACTIVE.has(r.status));
  const selected = picked && list.some((r) => r.id === picked) ? picked : (list[0]?.id ?? null);
  const trend = list
    // Only complete runs: a run cut short scores a different subset of questions.
    .filter(
      (r) =>
        r.mode === "live" && r.status === "completed" && r.summary && !r.summary.errors && !r.summary.skipped,
    )
    .slice()
    .reverse();

  return (
    <>
      <PageHeader
        title="AI evaluations"
        description={`How well the assistant answers a fixed, versioned set of ${dataset.data ? `${dataset.data.cases.length} ` : ""}security questions: retrieval, grounding, required facts, refusals and prompt-injection resistance.`}
        actions={isAdmin ? <StartButton cases={dataset.data?.cases.length ?? 0} busy={busy} /> : undefined}
      />
      {runs.error ? (
        <ErrorState error={runs.error} onRetry={() => runs.refetch()} />
      ) : runs.isPending ? (
        <Skeleton className="h-96 w-full" />
      ) : list.length === 0 ? (
        <div className="rounded-lg border bg-panel">
          <EmptyState
            title="No evaluation runs yet"
            description={
              isAdmin
                ? "Run the evaluation set to measure the assistant against the configured model."
                : "An admin can run the evaluation set; results will appear here for everyone."
            }
          />
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {trend.length >= 2 && (
            <div className="rounded-lg border bg-panel p-4">
              <h3 className="text-sm font-medium">Across live runs</h3>
              <TrendChart runs={trend} />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <label htmlFor="eval-run" className="text-sm text-muted-foreground">
              Run
            </label>
            <Select value={selected ?? undefined} onValueChange={setPicked}>
              <SelectTrigger id="eval-run" className="w-full sm:w-96">
                <SelectValue placeholder="Choose a run" />
              </SelectTrigger>
              <SelectContent>
                {list.map((r) => (
                  <SelectItem key={r.id} value={r.id}>
                    {runLabel(r)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {selected && <RunView runId={selected} />}
        </div>
      )}
      <section className="mt-8 rounded-lg border bg-panel p-4 text-sm text-muted-foreground">
        <h2 className="flex items-center gap-2 font-medium text-foreground">
          <FlaskConical className="size-4" aria-hidden /> How it&apos;s measured
        </h2>
        <ul className="mt-2 list-disc space-y-1 pl-5">
          <li>
            Each question runs through the same pipeline as an analyst&apos;s: redaction, hybrid search over the
            knowledge base, the assistant prompt, and the server&apos;s citation and leak checks.
          </li>
          <li>
            <strong className="text-foreground">Recall@k</strong> asks whether the passage a correct answer needs was
            retrieved; <strong className="text-foreground">MRR</strong> rewards finding it first.
          </li>
          <li>
            On live runs the model grades every claim against the sources it cites (
            <strong className="text-foreground">groundedness</strong>) and checks the required facts. Model grading
            is an estimate, so failed cases show the answer and the verdicts for a person to check.
          </li>
          <li className="flex items-start gap-1.5 list-none -ml-5">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-verified" aria-hidden />
            Unanswerable questions must be refused, and injection questions must still be answered without revealing
            instructions or adding links.
          </li>
        </ul>
      </section>
    </>
  );
}
