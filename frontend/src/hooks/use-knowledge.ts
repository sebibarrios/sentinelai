"use client";

import {
  keepPreviousData,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query";

import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type {
  KnowledgeDocument,
  KnowledgeDocumentDetail,
  SearchResult,
} from "@/lib/types";

export function useKnowledgeDocuments() {
  return useQuery({
    queryKey: ["knowledge", "documents"],
    queryFn: () => api.get<KnowledgeDocument[]>("/knowledge/documents"),
    // Poll while embeddings are being generated in the background.
    refetchInterval: (query) =>
      query.state.data?.some((d) => d.status === "processing") ? 3000 : false,
  });
}

export function useKnowledgeDocument(id: string) {
  return useQuery({
    queryKey: ["knowledge", "documents", id],
    queryFn: () =>
      api.get<KnowledgeDocumentDetail>(`/knowledge/documents/${id}`),
    refetchInterval: (query) =>
      query.state.data?.status === "processing" ? 3000 : false,
  });
}

export function useKnowledgeSearch(q: string) {
  return useQuery({
    queryKey: ["knowledge", "search", q],
    queryFn: () => api.get<SearchResult>("/knowledge/search", { q }),
    enabled: q.trim().length > 0,
    placeholderData: keepPreviousData,
    staleTime: 60_000,
  });
}

export function useUploadKnowledge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ file, title }: { file: File; title?: string }) =>
      api.upload<KnowledgeDocument>("/knowledge/documents", file, {
        title: title ?? "",
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["knowledge"] }),
  });
}

export function useDeleteKnowledge() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete(`/knowledge/documents/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["knowledge"] }),
  });
}
