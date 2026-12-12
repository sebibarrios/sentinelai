"use client";

import { keepPreviousData, useMutation, useQueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type {
  Finding,
  InvestigationTechnique,
  Page,
  ProposeResult,
  ReportDetail,
  ReportDraft,
  ReportSummary,
  Severity,
  TimelineResult,
} from "@/lib/types";

const base = (id: string) => `/incidents/${id}`;

export function useTimeline(incidentId: string) {
  return useQuery({
    queryKey: ["incident", incidentId, "timeline"],
    queryFn: () => api.get<TimelineResult>(`${base(incidentId)}/timeline`),
  });
}

export function useTechniques(incidentId: string) {
  return useQuery({
    queryKey: ["incident", incidentId, "techniques"],
    queryFn: () => api.get<InvestigationTechnique[]>(`${base(incidentId)}/techniques`),
  });
}

export function useFindings(incidentId: string) {
  return useQuery({
    queryKey: ["incident", incidentId, "findings"],
    queryFn: () => api.get<Finding[]>(`${base(incidentId)}/findings`),
  });
}

/** Findings, techniques and history all change together when findings change. */
function useInvalidateWorkspace(incidentId: string) {
  const qc = useQueryClient();
  return () => {
    for (const part of ["findings", "techniques", "history", "reports"]) {
      qc.invalidateQueries({ queryKey: ["incident", incidentId, part] });
    }
  };
}

export function useProposeFindings(incidentId: string) {
  const invalidate = useInvalidateWorkspace(incidentId);
  return useMutation({
    mutationFn: () => api.post<ProposeResult>(`${base(incidentId)}/findings/propose`),
    onSuccess: invalidate,
  });
}

export interface ReviewInput {
  findingId: string;
  decision: "accept" | "reject";
  title?: string;
  statement?: string;
  severity?: Severity;
  techniques?: string[];
  note?: string;
}

export function useReviewFinding(incidentId: string) {
  const invalidate = useInvalidateWorkspace(incidentId);
  return useMutation({
    mutationFn: ({ findingId, ...body }: ReviewInput) =>
      api.post<Finding>(`${base(incidentId)}/findings/${findingId}/review`, body),
    onSuccess: invalidate,
  });
}

export function useReports(incidentId: string) {
  return useQuery({
    queryKey: ["incident", incidentId, "reports"],
    queryFn: () => api.get<ReportSummary[]>(`${base(incidentId)}/reports`),
  });
}

export function useReport(incidentId: string, version: number) {
  return useQuery({
    queryKey: ["incident", incidentId, "reports", version],
    queryFn: () => api.get<ReportDetail>(`${base(incidentId)}/reports/${version}`),
    enabled: Number.isInteger(version) && version > 0,
  });
}

export function useReportDraft(incidentId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["incident", incidentId, "reports", "draft"],
    queryFn: () => api.get<ReportDraft>(`${base(incidentId)}/reports/draft`),
    enabled,
  });
}

export function useCreateReport(incidentId: string) {
  const qc = useQueryClient();
  const invalidate = useInvalidateWorkspace(incidentId);
  return useMutation({
    mutationFn: (body: { conclusion: string; remediation: string[] }) =>
      api.post<ReportDetail>(`${base(incidentId)}/reports`, body),
    onSuccess: () => {
      invalidate();
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
  });
}

export function useAllReports(page: number, pageSize = 25) {
  return useQuery({
    queryKey: ["reports", page, pageSize],
    queryFn: () => api.get<Page<ReportSummary>>("/reports", { page, page_size: pageSize }),
    placeholderData: keepPreviousData,
  });
}

export function reportPdfUrl(incidentId: string, version: number) {
  return `/api/v1${base(incidentId)}/reports/${version}/pdf`;
}
