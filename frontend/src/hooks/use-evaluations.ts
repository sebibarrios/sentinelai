"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type { EvalDataset, EvalRunDetail, EvalRunSummary } from "@/lib/types";

const ACTIVE = new Set(["queued", "running"]);

export function useEvalRuns() {
  return useQuery({
    queryKey: ["evaluations", "runs"],
    queryFn: () => api.get<EvalRunSummary[]>("/evaluations/runs"),
    // Poll while a run is in progress; its results appear as each question finishes.
    refetchInterval: (q) => (q.state.data?.some((r) => ACTIVE.has(r.status)) ? 4000 : false),
  });
}

export function useEvalRun(id: string | null) {
  return useQuery({
    queryKey: ["evaluations", "run", id],
    queryFn: () => api.get<EvalRunDetail>(`/evaluations/runs/${id}`),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.status) ? 4000 : false),
  });
}

export function useEvalDataset() {
  return useQuery({
    queryKey: ["evaluations", "dataset"],
    queryFn: () => api.get<EvalDataset>("/evaluations/dataset"),
    staleTime: Infinity,
  });
}

export function useStartEval() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<EvalRunSummary>("/evaluations/runs"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["evaluations", "runs"] }),
  });
}
