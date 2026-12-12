"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Download } from "lucide-react";

import { ReportContentView } from "@/components/investigation/report-content";
import { SeverityBadge, StatusBadge } from "@/components/severity";
import { ErrorState } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/table";
import { reportPdfUrl, useReport } from "@/hooks/use-investigation";
import { formatDateTime } from "@/lib/utils";

export default function ReportVersionPage() {
  const { id, version } = useParams<{ id: string; version: string }>();
  const v = Number(version);
  const { data, error, isPending, refetch } = useReport(id, v);

  return (
    <>
      <Link
        href={`/incidents/${id}?tab=reports`}
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="size-4" /> Investigation reports
      </Link>
      {error ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <div className="flex flex-col gap-4" aria-busy>
          <Skeleton className="h-10 w-2/3" />
          <Skeleton className="h-96 w-full" />
        </div>
      ) : (
        <article className="flex max-w-4xl flex-col gap-5">
          <header className="flex flex-col gap-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="text-sm text-muted-foreground">
                  {data.incident_reference} · report version {data.version}
                </p>
                <h1 className="mt-1 text-xl font-semibold tracking-tight">{data.content.incident.title}</h1>
              </div>
              <Button asChild>
                <a href={reportPdfUrl(id, data.version)} download>
                  <Download /> Download PDF
                </a>
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
              <SeverityBadge severity={data.content.incident.severity} />
              <StatusBadge status={data.content.incident.status} />
              <span>
                Saved by {data.created_by.full_name} {formatDateTime(data.created_at)}
              </span>
            </div>
            <p className="break-all font-mono text-xs text-muted-foreground">SHA-256 {data.content_sha256}</p>
          </header>
          <ReportContentView content={data.content} />
        </article>
      )}
    </>
  );
}
