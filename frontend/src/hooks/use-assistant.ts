"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { useQuery } from "@/lib/query";
import type {
  AssistantMessage,
  Conversation,
  ConversationDetail,
} from "@/lib/types";

export function useConversations(enabled = true) {
  return useQuery({
    queryKey: ["assistant", "conversations"],
    queryFn: () => api.get<Conversation[]>("/assistant/conversations"),
    enabled,
  });
}

export function useConversation(id: string | null) {
  return useQuery({
    queryKey: ["assistant", "conversation", id],
    queryFn: () =>
      api.get<ConversationDetail>(`/assistant/conversations/${id}`),
    enabled: !!id,
  });
}

export interface AskInput {
  question: string;
  conversation_id?: string | null;
  incident_id?: string | null;
}

export function useAsk() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AskInput) =>
      api.post<{ conversation: Conversation; message: AssistantMessage }>(
        "/assistant/ask",
        body,
      ),
    onSuccess: ({ conversation }) => {
      qc.invalidateQueries({ queryKey: ["assistant", "conversations"] });
      qc.invalidateQueries({
        queryKey: ["assistant", "conversation", conversation.id],
      });
    },
  });
}
