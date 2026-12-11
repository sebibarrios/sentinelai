import type { KnowledgeDocument } from "@/lib/types";

/** How a document can be found: semantic + keyword once embedded, else keywords only. */
export function DocumentStatus({ doc }: { doc: KnowledgeDocument }) {
  if (doc.status === "failed") {
    return (
      <span
        className="text-sm text-sev-critical"
        title={doc.error ?? undefined}
      >
        Embedding failed · keyword search only
      </span>
    );
  }
  if (doc.status === "processing") {
    return (
      <span className="text-sm text-sev-medium">
        Embedding {doc.embedded_chunks}/{doc.chunk_count}…
      </span>
    );
  }
  if (doc.embedded_chunks < doc.chunk_count) {
    return (
      <span className="text-sm text-muted-foreground">Keyword search only</span>
    );
  }
  return <span className="text-sm text-sev-low">Semantic + keyword</span>;
}
