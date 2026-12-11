"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft } from "lucide-react";

import { DocumentStatus } from "@/components/knowledge/document-status";
import { ErrorState } from "@/components/states";
import { Skeleton } from "@/components/ui/table";
import { useKnowledgeDocument } from "@/hooks/use-knowledge";
import { cn, formatDateTime } from "@/lib/utils";

export default function KnowledgeDocumentPage() {
  const { id } = useParams<{ id: string }>();
  const doc = useKnowledgeDocument(id);
  const [target, setTarget] = useState<string | null>(null);

  // Citations link to #chunk-<id>: scroll to and highlight that section once loaded.
  useEffect(() => {
    const read = () => setTarget(window.location.hash.slice(1) || null);
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  useEffect(() => {
    if (target && doc.data)
      document.getElementById(target)?.scrollIntoView({ block: "center" });
  }, [target, doc.data]);

  return (
    <>
      <Link
        href="/knowledge"
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="size-4" /> Knowledge base
      </Link>
      {doc.error ? (
        <ErrorState error={doc.error} onRetry={() => doc.refetch()} />
      ) : doc.isPending ? (
        <div className="flex flex-col gap-3" aria-busy>
          <Skeleton className="h-8 w-1/2" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : (
        <>
          <h1 className="text-xl font-semibold tracking-tight">
            {doc.data.title}
          </h1>
          <p className="mt-1 flex flex-wrap gap-x-3 text-sm text-muted-foreground">
            <span>
              {doc.data.source === "bundled"
                ? "Built in"
                : `Uploaded · ${doc.data.origin}`}
            </span>
            <span>{doc.data.chunk_count} sections</span>
            <span>{doc.data.char_count.toLocaleString()} characters</span>
            {doc.data.redacted_count > 0 && (
              <span>{doc.data.redacted_count} values masked</span>
            )}
            <DocumentStatus doc={doc.data} />
            <span>Updated {formatDateTime(doc.data.updated_at)}</span>
          </p>
          {doc.data.embedding_model && (
            <p className="mt-1 text-xs text-muted-foreground">
              Embedded with {doc.data.embedding_model}
            </p>
          )}
          <ol className="mt-6 flex flex-col gap-3">
            {doc.data.chunks.map((c) => (
              <li
                key={c.id}
                id={`chunk-${c.id}`}
                className={cn(
                  "scroll-mt-20 rounded-lg border p-4",
                  target === `chunk-${c.id}` &&
                    "border-primary bg-primary/[0.06]",
                )}
              >
                <p className="text-xs text-muted-foreground">
                  Section {c.position + 1} · ~{c.token_count} tokens
                  {c.embedded ? "" : " · not embedded"}
                </p>
                {c.heading && <h2 className="mt-1 font-medium">{c.heading}</h2>}
                <p className="mt-2 whitespace-pre-line text-sm leading-relaxed">
                  {c.content}
                </p>
              </li>
            ))}
          </ol>
        </>
      )}
    </>
  );
}
