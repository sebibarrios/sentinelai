"use client";

import Link from "next/link";
import { ExternalLink, ShieldCheck, Sparkles } from "lucide-react";

import { EmptyState, ErrorState } from "@/components/states";
import { Skeleton } from "@/components/ui/table";
import { useTechniques } from "@/hooks/use-investigation";
import type { InvestigationTechnique } from "@/lib/types";
import { capitalize, cn } from "@/lib/utils";

// Enterprise ATT&CK tactics in kill-chain order (v20 split Defense Evasion into Stealth and
// Defense Impairment). Mirrors backend/app/attack TACTIC_ORDER.
const TACTIC_ORDER = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Stealth",
  "Defense Impairment",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

const BASIS = {
  verified: { label: "Verified", hint: "Mapped by a detection rule", icon: ShieldCheck, cls: "border-verified/60" },
  accepted: { label: "AI, accepted", hint: "Suggested by AI and accepted by an analyst", icon: Sparkles, cls: "border-primary/60" },
  suggested: { label: "AI suggestion", hint: "Suggested by AI, not reviewed yet", icon: Sparkles, cls: "border-dashed border-primary/50" },
} as const;

/** The investigation's techniques laid out by tactic, with where each one comes from. */
export function AttackView({ incidentId }: { incidentId: string }) {
  const { data, error, isPending, refetch } = useTechniques(incidentId);
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />;
  if (isPending) return <Skeleton className="h-48 w-full" />;
  if (data.length === 0)
    return (
      <EmptyState
        title="No techniques yet"
        description="Techniques appear here from the detection rules behind linked alerts, and from AI findings."
      />
    );

  const columns = TACTIC_ORDER.map((tactic) => ({
    tactic,
    techniques: data.filter((t) => t.tactics.includes(tactic)),
  })).filter((c) => c.techniques.length > 0);
  const counts = {
    verified: data.filter((t) => t.basis === "verified").length,
    accepted: data.filter((t) => t.basis === "accepted").length,
    suggested: data.filter((t) => t.basis === "suggested").length,
  };

  return (
    <section aria-labelledby="attack-heading" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <h2 id="attack-heading" className="font-medium">
          MITRE ATT&amp;CK
        </h2>
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Legend">
          {(Object.keys(BASIS) as (keyof typeof BASIS)[]).map((k) => {
            const b = BASIS[k];
            return (
              <li key={k} className="flex items-center gap-1.5" title={b.hint}>
                <span className={cn("inline-block h-3 w-4 rounded-sm border-2", b.cls)} aria-hidden />
                {b.label} ({counts[k]})
              </li>
            );
          })}
        </ul>
      </div>
      <div className="flex gap-3 overflow-x-auto pb-2">
        {columns.map(({ tactic, techniques }) => (
          <div key={tactic} className="flex w-56 shrink-0 flex-col gap-2">
            <h3 className="border-b pb-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground">
              {tactic}
            </h3>
            {techniques.map((t) => (
              <TechniqueCard key={t.id} technique={t} incidentId={incidentId} />
            ))}
          </div>
        ))}
      </div>
    </section>
  );
}

function TechniqueCard({ technique: t, incidentId }: { technique: InvestigationTechnique; incidentId: string }) {
  const basis = BASIS[t.basis];
  const Icon = basis.icon;
  const live = t.suggested.filter((s) => s.status === "proposed" || s.status === "accepted");
  return (
    <details className={cn("group rounded-md border-2 bg-panel text-sm", basis.cls)}>
      <summary className="cursor-pointer list-none p-2.5">
        <span className="flex items-center justify-between gap-2">
          <span className="font-mono text-xs text-primary">{t.id}</span>
          <span className="flex items-center gap-1 text-xs text-muted-foreground" title={basis.hint}>
            <Icon className={cn("size-3", t.basis === "verified" ? "text-verified" : "text-primary")} aria-hidden />
            {basis.label}
          </span>
        </span>
        <span className="mt-1 block font-medium leading-snug">{t.name}</span>
      </summary>
      <div className="flex flex-col gap-2 border-t px-2.5 pb-2.5 pt-2 text-xs">
        {t.verified.length > 0 && (
          <div>
            <p className="font-medium text-verified">Detection rules</p>
            <ul className="mt-1 flex flex-col gap-1">
              {t.verified.map((v) => (
                <li key={v.alert_id}>
                  <Link href={`/alerts/${v.alert_id}`} className="hover:underline">
                    <span className="font-mono">{v.rule_id}</span> {v.title}
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}
        {live.length > 0 && (
          <div>
            <p className="font-medium text-primary">AI findings</p>
            <ul className="mt-1 flex flex-col gap-1.5">
              {live.map((s) => (
                <li key={s.finding_id}>
                  <Link href={`/incidents/${incidentId}?tab=findings`} className="font-medium hover:underline">
                    {s.title}
                  </Link>
                  <span className="text-muted-foreground">
                    {" "}
                    · {s.status} · {capitalize(s.confidence)} confidence
                  </span>
                  <p className="text-muted-foreground">{s.rationale}</p>
                </li>
              ))}
            </ul>
          </div>
        )}
        <a href={t.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 text-muted-foreground hover:text-foreground">
          {t.tactics.join(" · ")} <ExternalLink className="size-3" aria-hidden />
          <span className="sr-only">(opens MITRE ATT&amp;CK in a new tab)</span>
        </a>
      </div>
    </details>
  );
}
