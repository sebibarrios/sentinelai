import { ExternalLink } from "lucide-react";

import type { AttackTechnique } from "@/lib/types";

/** MITRE ATT&CK techniques for an alert, linked to MITRE's own pages. */
export function AttackTechniques({
  techniques,
}: {
  techniques: AttackTechnique[];
}) {
  if (techniques.length === 0) return null;
  return (
    <div className="mt-5 border-t pt-4">
      <h3 className="text-sm font-medium">MITRE ATT&amp;CK</h3>
      <p className="mt-0.5 text-xs text-muted-foreground">
        Mapped by the detection rule (verified, not AI-suggested).
      </p>
      <ul className="mt-3 flex flex-col gap-2">
        {techniques.map((t) => (
          <li key={t.id}>
            <a
              href={t.url}
              target="_blank"
              rel="noopener noreferrer"
              className="group flex items-start gap-3 rounded-md border px-3 py-2 transition-colors hover:bg-secondary/60"
            >
              <span className="font-mono text-sm text-primary">{t.id}</span>
              <span className="flex min-w-0 flex-1 flex-col">
                <span className="font-medium">{t.name}</span>
                <span className="text-xs text-muted-foreground">
                  {t.tactics.join(" · ")}
                </span>
              </span>
              <ExternalLink
                className="mt-0.5 size-3.5 shrink-0 text-muted-foreground group-hover:text-foreground"
                aria-hidden
              />
              <span className="sr-only">
                (opens MITRE ATT&amp;CK in a new tab)
              </span>
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Compact technique IDs for tables. */
export function TechniqueIds({
  techniques,
}: {
  techniques: AttackTechnique[];
}) {
  if (techniques.length === 0) return null;
  return (
    <span
      className="font-mono text-xs text-muted-foreground"
      title={techniques.map((t) => `${t.id} ${t.name}`).join("\n")}
    >
      {techniques.map((t) => t.id).join(" · ")}
    </span>
  );
}
