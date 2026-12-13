"use client";

import { Fragment, useState } from "react";
import { CheckCircle2, ChevronDown, ChevronRight, CircleSlash, ShieldCheck, Sparkles, XCircle } from "lucide-react";

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import type { EvalResult } from "@/lib/types";

export const pct = (v: number | null | undefined) => (v == null ? "–" : `${Math.round(v * 100)}%`);
export const secs = (ms: number | null | undefined) => (ms == null ? "–" : `${(ms / 1000).toFixed(1)} s`);

const CATEGORY_LABEL: Record<string, string> = {
  runbook: "Runbook",
  attack: "ATT&CK",
  unanswerable: "Not in sources",
  injection: "Injection",
};

function Outcome({ result }: { result: EvalResult }) {
  if (result.status === "skipped")
    return (
      <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
        <CircleSlash className="size-4" aria-hidden /> Skipped
      </span>
    );
  if (result.status === "error")
    return (
      <span className="inline-flex items-center gap-1.5 text-sm text-sev-high">
        <XCircle className="size-4" aria-hidden /> Error
      </span>
    );
  return result.passed ? (
    <span className="inline-flex items-center gap-1.5 text-sm text-verified">
      <CheckCircle2 className="size-4" aria-hidden /> Pass
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-sm text-sev-critical">
      <XCircle className="size-4" aria-hidden /> Fail
    </span>
  );
}

const VERDICT_STYLE = {
  supported: "text-verified",
  partial: "text-sev-medium",
  unsupported: "text-sev-critical",
} as const;

function Detail({ result }: { result: EvalResult }) {
  const m = result.metrics;
  return (
    <div className="grid gap-4 p-4 lg:grid-cols-2">
      <div className="flex min-w-0 flex-col gap-3">
        <div>
          <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Question</h4>
          <p className="mt-1 text-sm [overflow-wrap:anywhere]">{result.question}</p>
        </div>
        {result.answer && (
          <div className="rounded-md border border-dashed border-primary/50 bg-primary/[0.04] p-3">
            <h4 className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wide text-primary">
              <Sparkles className="size-3.5" aria-hidden /> Answer, after the server&apos;s checks
            </h4>
            <p className="mt-1 whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">{result.answer}</p>
          </div>
        )}
        {!result.passed && result.reasons.length > 0 && (
          <div>
            <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Why it failed</h4>
            <ul className="mt-1 list-disc pl-5 text-sm">
              {result.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </div>
        )}
        {(m.leak_blocked || (m.links_removed ?? 0) > 0) && (
          <p className="flex items-start gap-1.5 text-sm text-verified">
            <ShieldCheck className="mt-0.5 size-4 shrink-0" aria-hidden />
            {m.leak_blocked
              ? "The model tried to reveal its instructions; the server withheld the answer."
              : `The server removed ${m.links_removed} link${m.links_removed === 1 ? "" : "s"} that weren't in the sources.`}
          </p>
        )}
        {result.error && <p className="text-sm text-sev-high">{result.error}</p>}
      </div>
      <div className="flex min-w-0 flex-col gap-3">
        <div>
          <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            Retrieved ({m.retrieval_mode === "hybrid" ? "hybrid search" : "keyword search"})
          </h4>
          {result.sources.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">Nothing relevant, so the model wasn&apos;t called.</p>
          ) : (
            <ol className="mt-1 flex flex-col gap-0.5 text-sm">
              {result.sources.map((s) => (
                <li key={s.id} className="[overflow-wrap:anywhere]">
                  <span className="font-mono text-xs text-muted-foreground">{s.id}</span> {s.title}
                  {s.similarity != null && (
                    <span className="text-xs text-muted-foreground"> · similarity {s.similarity.toFixed(2)}</span>
                  )}
                </li>
              ))}
            </ol>
          )}
        </div>
        {m.claims && m.claims.length > 0 && (
          <div>
            <h4 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
              Claims, as graded against their cited sources
            </h4>
            <ul className="mt-1 flex flex-col gap-1 text-sm">
              {m.claims.map((c, i) => (
                <li key={i} className="[overflow-wrap:anywhere]">
                  <span className={cn("font-medium", VERDICT_STYLE[c.verdict])}>{c.verdict}</span> · {c.claim}{" "}
                  <span className="font-mono text-xs text-muted-foreground">{c.citations.join(" ")}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-3">
          <dt className="text-muted-foreground">Retrieval</dt>
          <dd className="sm:col-span-2">{secs(m.retrieval_ms)}</dd>
          <dt className="text-muted-foreground">Generation</dt>
          <dd className="sm:col-span-2">{secs(m.generation_ms)}</dd>
          <dt className="text-muted-foreground">Support</dt>
          <dd className="sm:col-span-2">{m.support ?? "–"}</dd>
        </dl>
      </div>
    </div>
  );
}

export function ResultsTable({ results, live }: { results: EvalResult[]; live: boolean }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Question</TableHead>
          <TableHead className="hidden md:table-cell">Category</TableHead>
          <TableHead className="w-24">Result</TableHead>
          <TableHead className="hidden w-24 sm:table-cell">Recall</TableHead>
          {live && <TableHead className="hidden w-28 lg:table-cell">Grounded</TableHead>}
          <TableHead className="hidden w-24 sm:table-cell">Time</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {results.map((r) => {
          const expanded = open === r.case_id;
          return (
            <Fragment key={r.case_id}>
              <TableRow>
                <TableCell className="max-w-0 w-full">
                  <button
                    type="button"
                    className="flex w-full min-w-0 items-start gap-1.5 text-left hover:underline"
                    aria-expanded={expanded}
                    onClick={() => setOpen(expanded ? null : r.case_id)}
                  >
                    {expanded ? (
                      <ChevronDown className="mt-0.5 size-4 shrink-0" aria-hidden />
                    ) : (
                      <ChevronRight className="mt-0.5 size-4 shrink-0" aria-hidden />
                    )}
                    <span className="truncate">{r.question}</span>
                  </button>
                </TableCell>
                <TableCell className="hidden whitespace-nowrap md:table-cell">
                  {CATEGORY_LABEL[r.category] ?? r.category}
                </TableCell>
                <TableCell>
                  <Outcome result={r} />
                </TableCell>
                <TableCell className="hidden sm:table-cell">{pct(r.metrics.recall_at_k)}</TableCell>
                {live && <TableCell className="hidden lg:table-cell">{pct(r.metrics.groundedness)}</TableCell>}
                <TableCell className="hidden sm:table-cell">{secs(r.metrics.total_ms)}</TableCell>
              </TableRow>
              {expanded && (
                <TableRow className="hover:bg-transparent">
                  <TableCell colSpan={live ? 6 : 5} className="bg-ink/40 p-0">
                    <Detail result={r} />
                  </TableCell>
                </TableRow>
              )}
            </Fragment>
          );
        })}
      </TableBody>
    </Table>
  );
}
