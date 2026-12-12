"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Bot, Loader2 } from "lucide-react";
import { toast } from "sonner";

import { AnswerText, GroundingBadge } from "@/components/assistant/answer";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { useAsk } from "@/hooks/use-assistant";
import { ApiError } from "@/lib/api";
import type { AssistantMessage } from "@/lib/types";

const SUGGESTIONS = ["Which accounts and hosts are affected?", "What should I do next to contain this?"];

/**
 * The assistant beside the investigation: questions are scoped to this incident's record,
 * notes, alerts and evidence (plus the knowledge base). Follow-ups continue the same
 * conversation; the full conversation, with every source, opens on the assistant page.
 */
export function AssistantPanel({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const ask = useAsk();
  const [question, setQuestion] = useState("");
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [answer, setAnswer] = useState<AssistantMessage | null>(null);

  const fullConversation = conversationId ? `/assistant?c=${conversationId}` : `/assistant?incident=${incidentId}`;

  function submit(q: string) {
    const text = q.trim();
    if (!text || ask.isPending) return;
    ask.mutate(
      { question: text, conversation_id: conversationId, incident_id: conversationId ? null : incidentId },
      {
        onSuccess: ({ conversation, message }) => {
          setConversationId(conversation.id);
          setAnswer(message);
          setQuestion("");
        },
        onError: (e) => toast.error(e instanceof ApiError ? e.displayMessage : "The assistant couldn't answer"),
      },
    );
  }

  return (
    <section aria-labelledby="assistant-panel" className="flex flex-col gap-3 rounded-lg border bg-panel p-5">
      <div className="flex items-center justify-between gap-2">
        <h2 id="assistant-panel" className="flex items-center gap-2 font-medium">
          <Bot className="size-4 text-primary" aria-hidden /> Assistant
        </h2>
        <Link href={fullConversation} className="text-xs text-muted-foreground hover:text-foreground">
          {conversationId ? "Open conversation" : "Open full view"}
        </Link>
      </div>
      <p className="text-xs text-muted-foreground">
        Answers from this investigation&apos;s evidence and the knowledge base, with sources.
      </p>

      {answer && (
        <div className="flex flex-col gap-2 text-sm" aria-live="polite">
          <AnswerText
            text={answer.content}
            sources={answer.sources}
            onCite={(id) => router.push(`${fullConversation}#src-${answer.id}-${id}`)}
          />
          <GroundingBadge checks={answer.checks} />
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit(question);
        }}
        className="flex flex-col gap-2"
      >
        <Textarea
          aria-label="Ask about this investigation"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              submit(question);
            }
          }}
          rows={2}
          maxLength={1000}
          placeholder={answer ? "Ask a follow-up…" : "Ask about this investigation…"}
        />
        <div className="flex items-center justify-between gap-2">
          {ask.isPending ? (
            <span className="text-xs text-muted-foreground" aria-live="polite">
              Reading the evidence…
            </span>
          ) : (
            <span />
          )}
          <Button type="submit" size="sm" disabled={ask.isPending || !question.trim()}>
            {ask.isPending && <Loader2 className="animate-spin" />} Ask
          </Button>
        </div>
      </form>
      {!answer && !ask.isPending && (
        <div className="flex flex-col gap-1.5">
          {SUGGESTIONS.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => submit(s)}
              className="rounded-md border px-2.5 py-1.5 text-left text-xs text-muted-foreground hover:bg-secondary hover:text-foreground"
            >
              {s}
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
