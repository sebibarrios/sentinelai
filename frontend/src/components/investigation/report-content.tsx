import { ShieldCheck, Sparkles, UserRound } from "lucide-react";

import { SeverityBadge } from "@/components/severity";
import type { ReportContent } from "@/lib/types";
import { capitalize, cn, formatDateTime } from "@/lib/utils";

function Section({
  tone,
  title,
  subtitle,
  children,
}: {
  tone: "analyst" | "verified" | "ai";
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  const Icon = tone === "verified" ? ShieldCheck : tone === "ai" ? Sparkles : UserRound;
  return (
    <section
      aria-label={title}
      className={cn(
        "rounded-lg border bg-panel p-5",
        tone === "verified" && "border-l-4 border-l-verified",
        tone === "ai" && "border-dashed border-primary/50 bg-primary/[0.04]",
      )}
    >
      <h2 className="flex items-center gap-2 text-md font-medium">
        <Icon
          className={cn("size-4", tone === "verified" ? "text-verified" : tone === "ai" ? "text-primary" : "text-muted-foreground")}
          aria-hidden
        />
        {title}
      </h2>
      <p className="mt-0.5 text-xs text-muted-foreground">{subtitle}</p>
      <div className="mt-4 flex flex-col gap-4">{children}</div>
    </section>
  );
}

const ENTITY_LABELS = {
  accounts: "Accounts",
  hosts: "Hosts",
  source_ips: "Source IPs",
  destinations: "Destinations",
  domains: "Domains",
} as const;

/** A stored report version, in the same three parts as its PDF. */
export function ReportContentView({ content: c }: { content: ReportContent }) {
  const v = c.verified;
  return (
    <div className="flex flex-col gap-5">
      {c.incident.description && (
        <p className="max-w-[75ch] whitespace-pre-wrap text-muted-foreground [overflow-wrap:anywhere]">{c.incident.description}</p>
      )}

      <Section tone="analyst" title="Analyst conclusion" subtitle={`Written by ${c.analyst.author}`}>
        <p className="max-w-[75ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{c.analyst.conclusion}</p>
        {c.analyst.remediation.length > 0 && (
          <div>
            <h3 className="text-sm font-medium">Remediation steps</h3>
            <ol className="mt-2 list-decimal space-y-1 pl-5 [overflow-wrap:anywhere]">
              {c.analyst.remediation.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </div>
        )}
      </Section>

      <Section
        tone="verified"
        title="Verified evidence"
        subtitle="From detection rules and log data. No AI was involved in this section."
      >
        <div>
          <h3 className="text-sm font-medium">Alerts ({v.alerts.length})</h3>
          <ul className="mt-2 flex flex-col gap-2">
            {v.alerts.map((a, i) => (
              <li key={i} className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <SeverityBadge severity={a.severity} />
                <span className="font-mono text-xs text-muted-foreground">{a.rule_id}</span>
                <span className="font-medium">{a.title}</span>
                <span className="text-sm text-muted-foreground">
                  {a.event_count} event{a.event_count === 1 ? "" : "s"} · {formatDateTime(a.first_seen)}
                </span>
              </li>
            ))}
          </ul>
        </div>
        {v.techniques.length > 0 && (
          <div>
            <h3 className="text-sm font-medium">ATT&amp;CK techniques (from detection rules)</h3>
            <ul className="mt-2 flex flex-col gap-1 text-sm">
              {v.techniques.map((t) => (
                <li key={t.id}>
                  <span className="font-mono text-primary">{t.id}</span> {t.name}
                  <span className="text-muted-foreground"> · {t.tactics.join(", ")} · {t.rules.join(", ")}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1 text-sm">
          {(Object.keys(ENTITY_LABELS) as (keyof typeof ENTITY_LABELS)[])
            .filter((k) => v.entities[k]?.length)
            .map((k) => (
              <div key={k} className="contents">
                <dt className="text-muted-foreground">{ENTITY_LABELS[k]}</dt>
                <dd className="break-all font-mono text-xs leading-5">{v.entities[k].join(", ")}</dd>
              </div>
            ))}
        </dl>
        <div>
          <h3 className="text-sm font-medium">
            Timeline ({v.timeline_total} event{v.timeline_total === 1 ? "" : "s"}
            {v.timeline_total > v.timeline.length ? `, first ${v.timeline.length} shown` : ""})
          </h3>
          <ol className="mt-2 flex flex-col gap-2 text-sm">
            {v.timeline.map((e, i) => (
              <li key={i}>
                <span className="font-mono text-xs text-muted-foreground">{formatDateTime(e.time)}</span>{" "}
                <span className="[overflow-wrap:anywhere]">
                  {e.category} {e.action} ({e.outcome})
                {[e.username, e.host, e.src_ip && `from ${e.src_ip}`, e.dst_ip && `to ${e.dst_ip}${e.dst_port ? `:${e.dst_port}` : ""}`, e.query_name]
                  .filter(Boolean)
                  .map((x) => ` · ${x}`)}
                </span>
                <span className="font-mono text-xs text-faint"> {e.rules.join(" · ")}</span>
                {e.command_line && (
                  <code className="mt-1 block break-all rounded bg-secondary/60 px-2 py-1 text-xs text-muted-foreground">
                    {e.command_line}
                  </code>
                )}
              </li>
            ))}
          </ol>
        </div>
      </Section>

      <Section
        tone="ai"
        title="AI interpretation"
        subtitle="Proposed by an AI model and accepted by an analyst. Check it against the verified evidence."
      >
        {c.ai.findings.length === 0 ? (
          <p className="text-muted-foreground">No AI findings were accepted for this version.</p>
        ) : (
          <ul className="flex flex-col gap-4">
            {c.ai.findings.map((f, i) => (
              <li key={i}>
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  {f.title} <SeverityBadge severity={f.severity} />
                </p>
                <p className="mt-1 max-w-[75ch] [overflow-wrap:anywhere]">{f.statement}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {capitalize(f.confidence)} confidence · accepted by {f.accepted_by ?? "an analyst"}{" "}
                  {formatDateTime(f.accepted_at)}
                  {f.edited && " · edited by the analyst"} · model {f.model}
                  {f.techniques.length > 0 && ` · ${f.techniques.join(", ")}`}
                </p>
              </li>
            ))}
          </ul>
        )}
        {c.ai.techniques.length > 0 && (
          <p className="text-sm">
            <span className="text-muted-foreground">ATT&amp;CK techniques suggested by AI and accepted: </span>
            {c.ai.techniques.map((t) => `${t.id} ${t.name}`).join("; ")}
          </p>
        )}
        {c.ai.unreviewed > 0 && (
          <p className="text-sm text-muted-foreground">
            {c.ai.unreviewed} proposed finding{c.ai.unreviewed === 1 ? " was" : "s were"} not reviewed
            and {c.ai.unreviewed === 1 ? "isn't" : "aren't"} included.
          </p>
        )}
      </Section>

      {c.analyst.notes.length > 0 && (
        <section aria-label="Investigation notes" className="rounded-lg border bg-panel p-5">
          <h2 className="text-md font-medium">Investigation notes ({c.analyst.notes.length})</h2>
          <ul className="mt-3 flex flex-col gap-3">
            {c.analyst.notes.map((n, i) => (
              <li key={i}>
                <p className="text-xs text-muted-foreground">
                  {formatDateTime(n.time)} · {n.author}
                </p>
                <p className="max-w-[75ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{n.body}</p>
              </li>
            ))}
          </ul>
        </section>
      )}
      <p className="text-xs text-muted-foreground">
        Secrets and personal data masked in this report: {c.masked_values}. ATT&amp;CK data: {c.attack_dataset}.
      </p>
    </div>
  );
}
