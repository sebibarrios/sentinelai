"use client";

import { useRef } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

import { cn } from "@/lib/utils";

export interface WorkspaceTab {
  id: string;
  label: string;
  /** A count shown after the label (omitted while loading). */
  count?: number;
  /** Something here needs the analyst (e.g. findings waiting for review). */
  attention?: boolean;
}

/**
 * Accessible tabs whose selection lives in the URL (?tab=...), so a link can open a
 * specific tab and the back button works. Arrow keys move between tabs.
 */
export function WorkspaceTabs({
  tabs,
  render,
}: {
  tabs: WorkspaceTab[];
  render: (id: string) => React.ReactNode;
}) {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const requested = params.get("tab");
  const active = tabs.some((t) => t.id === requested) ? requested! : tabs[0].id;

  function select(id: string) {
    const next = new URLSearchParams(params.toString());
    if (id === tabs[0].id) next.delete("tab");
    else next.set("tab", id);
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  function onKeyDown(e: React.KeyboardEvent, index: number) {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    const jump = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : null;
    if (!step && jump === null) return;
    e.preventDefault();
    const target = jump ?? (index + step + tabs.length) % tabs.length;
    refs.current[target]?.focus();
    select(tabs[target].id);
  }

  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div
        role="tablist"
        aria-label="Investigation workspace"
        className="flex gap-1 overflow-x-auto border-b"
      >
        {tabs.map((tab, i) => {
          const selected = tab.id === active;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                refs.current[i] = el;
              }}
              role="tab"
              id={`tab-${tab.id}`}
              aria-selected={selected}
              aria-controls={`panel-${tab.id}`}
              tabIndex={selected ? 0 : -1}
              onClick={() => select(tab.id)}
              onKeyDown={(e) => onKeyDown(e, i)}
              className={cn(
                "-mb-px flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm transition-colors",
                selected
                  ? "border-primary font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {tab.label}
              {tab.count !== undefined && (
                <span
                  className={cn(
                    "rounded-full px-1.5 text-xs tabular-nums",
                    tab.attention ? "bg-primary text-primary-foreground" : "bg-secondary text-muted-foreground",
                  )}
                >
                  {tab.count}
                  {tab.attention && <span className="sr-only"> need review</span>}
                </span>
              )}
            </button>
          );
        })}
      </div>
      <div role="tabpanel" id={`panel-${active}`} aria-labelledby={`tab-${active}`} className="min-w-0">
        {render(active)}
      </div>
    </div>
  );
}
