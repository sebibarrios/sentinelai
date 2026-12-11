"use client";

import Link from "next/link";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  FileText,
  FolderKanban,
  HelpCircle,
  ListTree,
  ShieldOff,
  Siren,
  StickyNote,
  type LucideIcon,
} from "lucide-react";

import type {
  AssistantChecks,
  AssistantMessage,
  AssistantSource,
  Grounding,
  SourceKind,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const CITATION = /\[([KIANE]\d+)\]/g;
const INLINE = /(\*\*[^*]+\*\*|`[^`]+`|\[[KIANE]\d+\])/g;

/**
 * Renders model text as plain React elements: paragraphs, "- " bullets, **bold**,
 * `code`, and citation chips. Nothing is ever rendered as HTML, so text a model (or an
 * attacker, through a log field) produces can't inject markup or load remote content.
 */
export function AnswerText({
  text,
  sources,
  onCite,
}: {
  text: string;
  sources: AssistantSource[];
  onCite: (id: string) => void;
}) {
  const byId = new Map(sources.map((s) => [s.id, s]));
  const blocks: { type: "p" | "ul" | "ol"; lines: string[] }[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) {
      blocks.push({ type: "p", lines: [] });
      continue;
    }
    const bullet = line.match(/^[-*•]\s+(.*)$/);
    const numbered = line.match(/^\d+[.)]\s+(.*)$/);
    const type = bullet ? "ul" : numbered ? "ol" : "p";
    const content = bullet?.[1] ?? numbered?.[1] ?? line;
    const last = blocks.at(-1);
    if (last && last.type === type && (type !== "p" || last.lines.length > 0)) {
      last.lines.push(content);
    } else {
      blocks.push({ type, lines: [content] });
    }
  }

  const inline = (line: string, key: string) =>
    line.split(INLINE).map((part, i) => {
      const k = `${key}-${i}`;
      const cite = part.match(/^\[([KIANE]\d+)\]$/);
      if (cite) {
        const source = byId.get(cite[1]);
        return (
          <button
            key={k}
            type="button"
            onClick={() => onCite(cite[1])}
            title={source?.title}
            aria-label={`Source ${cite[1]}${source ? `: ${source.title}` : ""}`}
            className="mx-0.5 inline-flex h-5 items-center rounded border border-primary/40 bg-primary/10 px-1.5 align-baseline font-mono text-[11px] text-primary hover:bg-primary/20"
          >
            {cite[1]}
          </button>
        );
      }
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        return <strong key={k}>{part.slice(2, -2)}</strong>;
      }
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        return (
          <code
            key={k}
            className="rounded bg-secondary px-1 py-0.5 font-mono text-[0.85em]"
          >
            {part.slice(1, -1)}
          </code>
        );
      }
      return part;
    });

  return (
    <div className="flex flex-col gap-3 leading-relaxed">
      {blocks
        .filter((b) => b.lines.length > 0)
        .map((block, i) => {
          if (block.type === "p") {
            return <p key={i}>{inline(block.lines.join(" "), `p${i}`)}</p>;
          }
          const List = block.type === "ul" ? "ul" : "ol";
          return (
            <List
              key={i}
              className={cn(
                "flex flex-col gap-1 pl-5",
                block.type === "ul" ? "list-disc" : "list-decimal",
              )}
            >
              {block.lines.map((line, j) => (
                <li key={j}>{inline(line, `l${i}-${j}`)}</li>
              ))}
            </List>
          );
        })}
    </div>
  );
}

export function citedIds(text: string): string[] {
  return [...new Set([...text.matchAll(CITATION)].map((m) => m[1]))];
}

const GROUNDING: Record<
  Grounding,
  { label: string; detail: string; icon: LucideIcon; className: string }
> = {
  grounded: {
    label: "Grounded",
    detail: "Every statement cites a source that was provided.",
    icon: CheckCircle2,
    className: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  },
  partially_grounded: {
    label: "Partly grounded",
    detail:
      "Some statements aren't backed by a cited source. Verify them before acting.",
    icon: AlertTriangle,
    className: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  ungrounded: {
    label: "Not grounded",
    detail: "The answer cites no sources. Treat it as unverified.",
    icon: AlertTriangle,
    className: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  },
  insufficient_evidence: {
    label: "Not enough evidence",
    detail: "The sources don't answer this, so the assistant didn't guess.",
    icon: HelpCircle,
    className: "border-primary/40 bg-primary/10 text-primary",
  },
  withheld: {
    label: "Answer withheld",
    detail:
      "The answer tried to reveal the assistant's instructions, so it was blocked.",
    icon: ShieldOff,
    className: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  },
};

export function GroundingBadge({ checks }: { checks: AssistantChecks }) {
  const g = GROUNDING[checks.grounding ?? "ungrounded"];
  const Icon = g.icon;
  const notes: string[] = [];
  if (checks.uncited_statements) {
    notes.push(
      `${checks.uncited_statements} statement${checks.uncited_statements === 1 ? "" : "s"} without a citation`,
    );
  }
  if (checks.invalid_citations?.length) {
    notes.push(
      `removed citations to sources it wasn't given (${checks.invalid_citations.join(", ")})`,
    );
  }
  if (checks.links_removed) {
    notes.push(
      `${checks.links_removed} link${checks.links_removed === 1 ? "" : "s"} not found in the sources removed`,
    );
  }
  return (
    <div className={cn("rounded-md border px-3 py-2 text-sm", g.className)}>
      <p className="flex items-center gap-2 font-medium">
        <Icon className="size-4" aria-hidden /> {g.label}
      </p>
      <p className="mt-0.5 text-foreground/80">
        {g.detail}
        {notes.length > 0 && ` Server checks: ${notes.join("; ")}.`}
      </p>
      {checks.missing_evidence && checks.missing_evidence.length > 0 && (
        <div className="mt-2 text-foreground/80">
          <p className="font-medium text-foreground">What would help</p>
          <ul className="mt-1 list-disc pl-5">
            {checks.missing_evidence.map((m, i) => (
              <li key={i}>{m}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

const KIND: Record<SourceKind, { label: string; icon: LucideIcon }> = {
  knowledge: { label: "Knowledge base", icon: BookOpen },
  incident: { label: "Investigation", icon: FolderKanban },
  note: { label: "Analyst note", icon: StickyNote },
  alert: { label: "Alert", icon: Siren },
  event: { label: "Log event", icon: ListTree },
};

function sourceHref(s: AssistantSource): string | null {
  if (s.kind === "knowledge" && s.document_id)
    return `/knowledge/${s.document_id}#chunk-${s.chunk_id}`;
  if ((s.kind === "alert" || s.kind === "event") && s.alert_id)
    return `/alerts/${s.alert_id}`;
  if ((s.kind === "incident" || s.kind === "note") && s.incident_id)
    return `/incidents/${s.incident_id}`;
  return null;
}

export function SourceList({
  messageId,
  sources,
  cited,
  highlighted,
}: {
  messageId: string;
  sources: AssistantSource[];
  cited: string[];
  highlighted: string | null;
}) {
  if (sources.length === 0) return null;
  // Cited sources first, in citation order; the rest are what it was given but didn't use.
  const order = new Map(cited.map((id, i) => [id, i]));
  const sorted = [...sources].sort(
    (a, b) => (order.get(a.id) ?? 999) - (order.get(b.id) ?? 999),
  );
  const uncited =
    sources.length - sources.filter((s) => order.has(s.id)).length;
  return (
    <details
      className="group mt-3"
      open={cited.length > 0 && cited.length <= 4}
    >
      <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">
        <FileText className="mr-1.5 inline size-3.5" aria-hidden />
        {cited.length} cited source{cited.length === 1 ? "" : "s"}
        {uncited > 0 && ` · ${uncited} more provided`}
      </summary>
      <ol className="mt-2 flex flex-col gap-2">
        {sorted.map((s) => {
          const { label, icon: Icon } = KIND[s.kind];
          const href = sourceHref(s);
          const isCited = order.has(s.id);
          return (
            <li
              key={s.id}
              id={`src-${messageId}-${s.id}`}
              className={cn(
                "rounded-md border px-3 py-2 text-sm transition-colors",
                !isCited && "opacity-70",
                highlighted === s.id && "border-primary bg-primary/10",
              )}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-primary/15 px-1.5 font-mono text-xs text-primary">
                  {s.id}
                </span>
                <Icon className="size-3.5 text-muted-foreground" aria-hidden />
                <span className="text-xs text-muted-foreground">{label}</span>
                {s.similarity != null && (
                  <span className="text-xs text-muted-foreground">
                    · similarity {s.similarity.toFixed(2)}
                  </span>
                )}
                {s.keyword_terms && s.keyword_terms.length > 0 && (
                  <span className="text-xs text-muted-foreground">
                    · matched “{s.keyword_terms.join("”, “")}”
                  </span>
                )}
              </div>
              <p className="mt-1 font-medium">
                {href ? (
                  <Link href={href} className="hover:underline">
                    {s.title}
                  </Link>
                ) : (
                  s.title
                )}
              </p>
              <p className="mt-0.5 line-clamp-3 whitespace-pre-line text-muted-foreground">
                {s.excerpt}
              </p>
            </li>
          );
        })}
      </ol>
    </details>
  );
}

export function MessageMeta({ message }: { message: AssistantMessage }) {
  const c = message.checks;
  const parts: string[] = [];
  if (message.model_called && message.model)
    parts.push(`AI-generated by ${message.model}`);
  else parts.push("No model was called (nothing relevant to send)");
  if (message.latency_ms != null)
    parts.push(`${(message.latency_ms / 1000).toFixed(1)} s`);
  if (message.tokens_in != null && message.tokens_out != null)
    parts.push(
      `${message.tokens_in.toLocaleString()} → ${message.tokens_out.toLocaleString()} tokens`,
    );
  if (c.retrieval === "hybrid") parts.push("semantic + keyword search");
  if (c.retrieval === "keyword_only") parts.push("keyword search only");
  if (c.redacted)
    parts.push(
      `${c.redacted} sensitive value${c.redacted === 1 ? "" : "s"} masked before sending`,
    );
  return (
    <p className="mt-3 text-xs text-muted-foreground">{parts.join(" · ")}</p>
  );
}
