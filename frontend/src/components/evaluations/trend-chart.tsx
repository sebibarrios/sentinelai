"use client";

import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import type { EvalRunSummary } from "@/lib/types";

const SERIES = [
  { key: "pass_rate", label: "Pass rate", color: "var(--accent)" },
  { key: "recall", label: "Recall@k", color: "var(--verified)" },
  { key: "groundedness", label: "Groundedness", color: "var(--sev-medium)" },
] as const;

const pct = (v: number | null | undefined) => (v == null ? null : Math.round(v * 100));

/** Quality across completed live runs, oldest first, so a change shows up as a step. */
export function TrendChart({ runs }: { runs: EvalRunSummary[] }) {
  const fmt = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const data = runs.map((r) => ({
    label: fmt.format(new Date(r.created_at)),
    pass_rate: pct(r.summary?.pass_rate),
    recall: pct(r.summary?.recall_at_k),
    groundedness: pct(r.summary?.groundedness),
    model: r.model,
  }));

  return (
    <div className="h-64 w-full" role="img" aria-label="Pass rate, recall and groundedness across live evaluation runs">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ left: -16, right: 12, top: 8, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--line)" />
          <XAxis
            dataKey="label"
            tickLine={false}
            axisLine={false}
            interval="preserveStartEnd"
            minTickGap={24}
            tick={{ fill: "var(--fg-muted)", fontSize: 12 }}
          />
          <YAxis
            domain={[0, 100]}
            tickLine={false}
            axisLine={false}
            width={44}
            tickFormatter={(v) => `${v}%`}
            tick={{ fill: "var(--fg-muted)", fontSize: 12 }}
          />
          <Tooltip
            contentStyle={{
              background: "var(--raised)",
              border: "1px solid var(--line)",
              borderRadius: 6,
              color: "var(--fg)",
            }}
            formatter={(value, name) => [value == null ? "–" : `${value}%`, name]}
          />
          <Legend wrapperStyle={{ fontSize: 12, color: "var(--fg-muted)" }} />
          {SERIES.map((s) => (
            <Line
              key={s.key}
              type="monotone"
              dataKey={s.key}
              name={s.label}
              stroke={s.color}
              strokeWidth={2}
              dot={{ r: 3 }}
              connectNulls
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
