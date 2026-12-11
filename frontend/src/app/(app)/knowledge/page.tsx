"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import { Search, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";

import { DocumentStatus } from "@/components/knowledge/document-status";
import { ErrorState, PageHeader } from "@/components/states";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Label } from "@/components/ui/input";
import {
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useCan } from "@/hooks/use-auth";
import { useDebounced } from "@/hooks/use-debounced";
import {
  useDeleteKnowledge,
  useKnowledgeDocuments,
  useKnowledgeSearch,
  useUploadKnowledge,
} from "@/hooks/use-knowledge";
import { ApiError } from "@/lib/api";
import type { KnowledgeDocument } from "@/lib/types";
import { cn, formatRelative } from "@/lib/utils";

export default function KnowledgePage() {
  const isAdmin = useCan("admin");
  const docs = useKnowledgeDocuments();
  return (
    <>
      <PageHeader
        title="Knowledge base"
        description="Runbooks and reference material the AI assistant searches and cites. Secrets are masked before anything is stored or sent to the AI provider."
        actions={isAdmin && <UploadDialog />}
      />
      <SearchPanel />
      <h2 className="mt-8 mb-3 font-medium">Documents</h2>
      {docs.error ? (
        <ErrorState error={docs.error} onRetry={() => docs.refetch()} />
      ) : (
        <div className="overflow-x-auto rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Title</TableHead>
                <TableHead>Source</TableHead>
                <TableHead className="text-right">Sections</TableHead>
                <TableHead>Search</TableHead>
                <TableHead>Updated</TableHead>
                {isAdmin && (
                  <TableHead className="w-12">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {docs.isPending
                ? Array.from({ length: 4 }, (_, i) => (
                    <TableRow key={i}>
                      <TableCell colSpan={isAdmin ? 6 : 5}>
                        <Skeleton className="h-5" />
                      </TableCell>
                    </TableRow>
                  ))
                : docs.data.map((d) => (
                    <TableRow key={d.id}>
                      <TableCell>
                        <Link
                          href={`/knowledge/${d.id}`}
                          className="font-medium hover:underline"
                        >
                          {d.title}
                        </Link>
                        {d.redacted_count > 0 && (
                          <span className="ml-2 text-xs text-muted-foreground">
                            {d.redacted_count} value
                            {d.redacted_count === 1 ? "" : "s"} masked
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <span className="text-sm text-muted-foreground">
                          {d.source === "bundled"
                            ? "Built in"
                            : `Uploaded · ${d.origin}`}
                        </span>
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {d.chunk_count}
                      </TableCell>
                      <TableCell>
                        <DocumentStatus doc={d} />
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatRelative(d.updated_at)}
                      </TableCell>
                      {isAdmin && (
                        <TableCell>
                          {d.source === "uploaded" && <DeleteButton doc={d} />}
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}

function SearchPanel() {
  const [q, setQ] = useState("");
  const query = useDebounced(q.trim(), 400);
  const search = useKnowledgeSearch(query);
  return (
    <section
      aria-labelledby="kb-search"
      className="rounded-lg border bg-panel p-4"
    >
      <h2 id="kb-search" className="font-medium">
        Search what the assistant would retrieve
      </h2>
      <p className="mt-0.5 text-sm text-muted-foreground">
        Hybrid search: meaning (embeddings) and exact terms such as T1059.001 or
        4625 (full text).
      </p>
      <div className="relative mt-3">
        <Search
          className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
          aria-hidden
        />
        <Input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="e.g. how to contain password spraying"
          aria-label="Search the knowledge base"
          maxLength={500}
          className="pl-9"
        />
      </div>
      {search.error ? (
        <p role="alert" className="mt-3 text-sm text-sev-critical">
          {search.error instanceof ApiError
            ? search.error.displayMessage
            : "Search failed."}
        </p>
      ) : search.data && query ? (
        <div className={cn("mt-4", search.isFetching && "opacity-60")}>
          <p className="text-xs text-muted-foreground">
            {search.data.mode === "hybrid"
              ? `Semantic + keyword search · similarity threshold ${search.data.min_similarity}`
              : "Keyword search only (semantic search is unavailable right now)"}
          </p>
          {search.data.hits.length === 0 ? (
            <p className="mt-2 text-sm">
              Nothing relevant. The assistant would say it doesn&apos;t have
              enough evidence.
            </p>
          ) : (
            <ol className="mt-2 flex flex-col gap-2">
              {search.data.hits.map((h) => (
                <li
                  key={h.chunk_id}
                  className="rounded-md border px-3 py-2 text-sm"
                >
                  <Link
                    href={`/knowledge/${h.document_id}#chunk-${h.chunk_id}`}
                    className="font-medium hover:underline"
                  >
                    {h.heading || h.document_title}
                  </Link>
                  <p className="text-xs text-muted-foreground">
                    {h.document_title}
                    {h.similarity != null &&
                      ` · similarity ${h.similarity.toFixed(2)}`}
                    {h.keyword_terms.length > 0 &&
                      ` · matched “${h.keyword_terms.join("”, “")}”`}
                  </p>
                  <p className="mt-1 line-clamp-2 text-muted-foreground">
                    {h.content}
                  </p>
                </li>
              ))}
            </ol>
          )}
        </div>
      ) : null}
    </section>
  );
}

function UploadDialog() {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const upload = useUploadKnowledge();
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) upload.reset();
      }}
    >
      <Button onClick={() => setOpen(true)}>
        <Upload /> Add document
      </Button>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Add a document</DialogTitle>
          <DialogDescription>
            Markdown, text or PDF, up to 5 MB. Headings become searchable
            sections. Passwords, keys, emails and card numbers are masked before
            it&apos;s stored or embedded.
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            const f = file.current?.files?.[0];
            if (!f) return;
            upload.mutate(
              { file: f, title: title.trim() || undefined },
              {
                onSuccess: (doc) => {
                  toast.success(
                    `Added “${doc.title}” (${doc.chunk_count} sections)`,
                  );
                  setOpen(false);
                  setTitle("");
                },
              },
            );
          }}
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="kb-file">File</Label>
            <Input
              id="kb-file"
              ref={file}
              type="file"
              accept=".md,.markdown,.txt,.pdf"
              required
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="kb-title">Title (optional)</Label>
            <Input
              id="kb-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              maxLength={200}
              placeholder="Defaults to the first heading or the file name"
            />
          </div>
          {upload.error ? (
            <p role="alert" className="text-sm text-sev-critical">
              {upload.error instanceof ApiError
                ? upload.error.displayMessage
                : "Upload failed."}
            </p>
          ) : null}
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="outline">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" disabled={upload.isPending}>
              {upload.isPending ? "Adding…" : "Add document"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function DeleteButton({ doc }: { doc: KnowledgeDocument }) {
  const [open, setOpen] = useState(false);
  const remove = useDeleteKnowledge();
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button
        variant="ghost"
        size="icon"
        onClick={() => setOpen(true)}
        aria-label={`Delete ${doc.title}`}
      >
        <Trash2 />
      </Button>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Delete “{doc.title}”?</DialogTitle>
          <DialogDescription>
            The assistant will stop citing it. Past answers keep their quoted
            excerpts.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button
            variant="destructive"
            disabled={remove.isPending}
            onClick={() =>
              remove.mutate(doc.id, {
                onSuccess: () => {
                  toast.success("Document deleted");
                  setOpen(false);
                },
                onError: (e) =>
                  toast.error(
                    e instanceof ApiError ? e.displayMessage : "Delete failed",
                  ),
              })
            }
          >
            Delete
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
