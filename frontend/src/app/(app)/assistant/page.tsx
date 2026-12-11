"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  Bot,
  FolderKanban,
  MessageSquarePlus,
  Send,
  Sparkles,
} from "lucide-react";

import {
  AnswerText,
  GroundingBadge,
  MessageMeta,
  SourceList,
  citedIds,
} from "@/components/assistant/answer";
import { EmptyState, ErrorState, PageHeader } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/table";
import {
  useAsk,
  useConversation,
  useConversations,
} from "@/hooks/use-assistant";
import { useCan } from "@/hooks/use-auth";
import { useIncident } from "@/hooks/use-incidents";
import { useAiStatus } from "@/hooks/use-security";
import { ApiError } from "@/lib/api";
import type { AssistantMessage } from "@/lib/types";
import { cn, formatRelative } from "@/lib/utils";

const SUGGESTIONS = [
  "How do I contain a password spraying attack?",
  "What does ATT&CK T1059.001 cover, and how do I investigate it?",
  "What are the signs of DNS tunneling?",
  "Word started PowerShell on a workstation. What should I do first?",
];

const INCIDENT_SUGGESTIONS = [
  "Summarize what happened in this investigation.",
  "Which accounts and hosts are affected?",
  "What should I do next to contain this?",
];

/**
 * The URL holds the state: ?c=<conversation> to continue one, ?incident=<id> to start one
 * about an investigation. Keyed by the query string so each link starts fresh.
 */
export default function AssistantPage() {
  const params = useSearchParams();
  return (
    <AssistantView
      key={params.toString()}
      conversationId={params.get("c")}
      incidentId={params.get("incident")}
    />
  );
}

function AssistantView({
  conversationId,
  incidentId,
}: {
  conversationId: string | null;
  incidentId: string | null;
}) {
  const canAsk = useCan("analyst");
  const ai = useAiStatus();
  const conversations = useConversations(canAsk);
  const conversation = useConversation(conversationId);

  return (
    <>
      <PageHeader
        title="AI assistant"
        description="Answers from the knowledge base and your investigations, with every claim linked to its source."
        actions={
          (conversationId || incidentId) && (
            <Button asChild variant="outline" size="sm">
              <Link href="/assistant">
                <MessageSquarePlus /> New conversation
              </Link>
            </Button>
          )
        }
      />
      <div className="grid gap-6 lg:grid-cols-[16rem_1fr]">
        <aside aria-label="Conversations" className="order-2 lg:order-1">
          <h2 className="mb-2 text-sm font-medium text-muted-foreground">
            Recent conversations
          </h2>
          {conversations.isPending ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-9" />
              <Skeleton className="h-9" />
            </div>
          ) : conversations.data?.length ? (
            <ul className="flex flex-col gap-0.5">
              {conversations.data.map((c) => (
                <li key={c.id}>
                  <Link
                    href={`/assistant?c=${c.id}`}
                    aria-current={c.id === conversationId ? "page" : undefined}
                    className={cn(
                      "flex flex-col rounded-md px-3 py-2 text-sm hover:bg-secondary/60",
                      c.id === conversationId && "bg-secondary",
                    )}
                  >
                    <span className="flex items-center gap-1.5 truncate">
                      {c.incident_id && (
                        <FolderKanban
                          className="size-3.5 shrink-0 text-primary"
                          aria-label="Investigation"
                        />
                      )}
                      <span className="truncate">{c.title}</span>
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {formatRelative(c.updated_at)}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">None yet.</p>
          )}
        </aside>

        <section className="order-1 min-w-0 lg:order-2">
          {ai.data && !ai.data.enabled ? (
            <EmptyState
              title="The AI assistant is turned off"
              description="This server has no AI provider key. The knowledge base can still be searched."
            />
          ) : conversation.error ? (
            <ErrorState
              error={conversation.error}
              onRetry={() => conversation.refetch()}
            />
          ) : conversationId && conversation.isPending ? (
            <div className="flex flex-col gap-3" aria-busy>
              <Skeleton className="h-16 w-2/3 self-end" />
              <Skeleton className="h-40 w-full" />
            </div>
          ) : (
            <Chat
              conversationId={conversationId}
              incidentId={conversation.data?.incident_id ?? incidentId}
              incidentLabel={
                conversation.data?.incident_reference
                  ? `${conversation.data.incident_reference} ${conversation.data.incident_title}`
                  : null
              }
              messages={conversation.data?.messages ?? []}
              canAsk={canAsk}
              model={ai.data?.model}
            />
          )}
        </section>
      </div>
    </>
  );
}

function Chat({
  conversationId,
  incidentId,
  incidentLabel,
  messages,
  canAsk,
  model,
}: {
  conversationId: string | null;
  incidentId: string | null;
  incidentLabel: string | null;
  messages: AssistantMessage[];
  canAsk: boolean;
  model?: string;
}) {
  const router = useRouter();
  const ask = useAsk();
  const [question, setQuestion] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const bottom = useRef<HTMLDivElement>(null);
  const incident = useIncident(
    incidentId ?? "",
    !!incidentId && !incidentLabel,
  );
  const scopeLabel =
    incidentLabel ??
    (incident.data
      ? `${incident.data.reference} ${incident.data.title}`
      : null);

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages.length, pending]);

  function submit(text: string) {
    const q = text.trim();
    if (!q || ask.isPending) return;
    setPending(q);
    setQuestion("");
    ask.mutate(
      { question: q, conversation_id: conversationId, incident_id: incidentId },
      {
        onSuccess: ({ conversation }) => {
          setPending(null);
          if (conversation.id !== conversationId)
            router.replace(`/assistant?c=${conversation.id}`);
        },
        onError: () => {
          setPending(null);
          setQuestion(q);
        },
      },
    );
  }

  const suggestions = incidentId ? INCIDENT_SUGGESTIONS : SUGGESTIONS;

  return (
    <div className="flex flex-col gap-4">
      {incidentId && (
        <p className="flex items-center gap-2 rounded-md border bg-panel px-3 py-2 text-sm">
          <FolderKanban className="size-4 text-primary" aria-hidden />
          <span>
            Asking about{" "}
            <Link
              href={`/incidents/${incidentId}`}
              className="font-medium hover:underline"
            >
              {scopeLabel ?? "this investigation"}
            </Link>
            . Its alerts, evidence events and notes are sources, alongside the
            knowledge base.
          </span>
        </p>
      )}

      {messages.length === 0 && !pending && (
        <div className="rounded-lg border border-dashed border-primary/50 bg-primary/[0.04] p-5">
          <p className="flex items-center gap-2 font-medium">
            <Sparkles className="size-4 text-primary" aria-hidden /> Ask a
            security question
          </p>
          <p className="mt-1 text-sm text-muted-foreground">
            The assistant answers only from retrieved sources and cites each
            one. If the sources don&apos;t cover it, it says so instead of
            guessing.
          </p>
          {canAsk && (
            <div className="mt-4 flex flex-wrap gap-2">
              {suggestions.map((s) => (
                <Button
                  key={s}
                  variant="outline"
                  size="sm"
                  onClick={() => submit(s)}
                  className="h-auto whitespace-normal py-1.5 text-left"
                >
                  {s}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}

      <ol className="flex flex-col gap-5" aria-label="Messages">
        {messages.map((m) =>
          m.role === "user" ? (
            <UserBubble key={m.id} text={m.content} />
          ) : (
            <AnswerCard key={m.id} message={m} />
          ),
        )}
        {pending && (
          <>
            <UserBubble text={pending} />
            <Thinking model={model} />
          </>
        )}
      </ol>
      <div ref={bottom} />

      {ask.error ? (
        <p role="alert" className="text-sm text-sev-critical">
          {ask.error instanceof ApiError
            ? ask.error.displayMessage
            : "The question couldn't be sent."}
        </p>
      ) : null}

      {canAsk ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit(question);
          }}
          className="sticky bottom-0 flex flex-col gap-2 border-t bg-background pt-3 pb-1"
        >
          <label htmlFor="question" className="sr-only">
            Your question
          </label>
          <Textarea
            id="question"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                submit(question);
              }
            }}
            maxLength={1000}
            placeholder={
              messages.length
                ? "Ask a follow-up…"
                : "Ask about an alert, technique or response step…"
            }
            className="min-h-20"
            disabled={ask.isPending}
          />
          <div className="flex items-center justify-between gap-3 text-xs text-muted-foreground">
            <span>
              Enter to send · Shift+Enter for a new line · secrets are masked
              before sending
            </span>
            <Button
              type="submit"
              size="sm"
              disabled={ask.isPending || !question.trim()}
            >
              <Send /> Ask
            </Button>
          </div>
        </form>
      ) : (
        <p className="text-sm text-muted-foreground">
          Viewers can read the knowledge base; analysts can ask the assistant.
        </p>
      )}
    </div>
  );
}

function UserBubble({ text }: { text: string }) {
  return (
    <li className="max-w-[85%] self-end whitespace-pre-wrap rounded-lg bg-secondary px-4 py-2.5">
      <span className="sr-only">You asked: </span>
      {text}
    </li>
  );
}

function AnswerCard({ message }: { message: AssistantMessage }) {
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const cited = citedIds(message.content);
  return (
    <li
      className="rounded-lg border border-dashed border-primary/50 bg-primary/[0.04] p-4"
      aria-label="Assistant answer"
    >
      <p className="mb-3 flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-primary">
        <Bot className="size-4" aria-hidden /> Assistant
      </p>
      <AnswerText
        text={message.content}
        sources={message.sources}
        onCite={(id) => {
          setHighlighted(id);
          const el = document.getElementById(`src-${message.id}-${id}`);
          const details = el?.closest("details");
          if (details) details.open = true;
          el?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }}
      />
      <div className="mt-4">
        <GroundingBadge checks={message.checks} />
      </div>
      <SourceList
        messageId={message.id}
        sources={message.sources}
        cited={cited}
        highlighted={highlighted}
      />
      <MessageMeta message={message} />
    </li>
  );
}

function Thinking({ model }: { model?: string }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, []);
  return (
    <li
      className="rounded-lg border border-dashed border-primary/50 bg-primary/[0.04] p-4"
      aria-live="polite"
      aria-busy
    >
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        <Sparkles className="size-4 animate-pulse text-primary" aria-hidden />
        Searching the knowledge base and asking {model ?? "the model"}…{" "}
        {seconds} s
      </p>
      {seconds >= 15 && (
        <p className="mt-1 text-xs text-muted-foreground">
          The free AI tier can take up to a minute, longer if the server was
          asleep.
        </p>
      )}
      <div className="mt-3 flex flex-col gap-2">
        <Skeleton className="h-4 w-full" />
        <Skeleton className="h-4 w-4/5" />
      </div>
    </li>
  );
}
