"use client";

import { useState } from "react";
import Link from "next/link";
import { Download } from "lucide-react";

import { Pagination } from "@/components/pagination";
import { EmptyState, ErrorState, PageHeader } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Skeleton, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { reportPdfUrl, useAllReports } from "@/hooks/use-investigation";
import { formatDateTime, formatRelative } from "@/lib/utils";

const PAGE_SIZE = 25;

export default function ReportsPage() {
  const [page, setPage] = useState(1);
  const { data, error, isPending, refetch } = useAllReports(page, PAGE_SIZE);

  return (
    <>
      <PageHeader
        title="Reports"
        description="Every saved investigation report version, newest first. Each PDF is rendered from its saved version."
      />
      {error ? (
        <ErrorState error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <Skeleton className="h-64 w-full" />
      ) : data.items.length === 0 ? (
        <div className="rounded-lg border bg-panel">
          <EmptyState
            title="No reports yet"
            description="Open an investigation, review its AI findings, and save a report version from its Reports tab."
            action={
              <Button asChild variant="outline">
                <Link href="/incidents">Go to incidents</Link>
              </Button>
            }
          />
        </div>
      ) : (
        <>
          <div className="rounded-lg border bg-panel">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Investigation</TableHead>
                  <TableHead className="w-20">Version</TableHead>
                  <TableHead className="hidden sm:table-cell">Saved by</TableHead>
                  <TableHead>When</TableHead>
                  <TableHead className="text-right">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell>
                      <Link href={`/incidents/${r.incident_id}/reports/${r.version}`} className="hover:underline">
                        <span className="font-mono text-xs text-muted-foreground">{r.incident_reference}</span>{" "}
                        <span className="font-medium">{r.incident_title}</span>
                      </Link>
                    </TableCell>
                    <TableCell>v{r.version}</TableCell>
                    <TableCell className="hidden sm:table-cell">{r.created_by.full_name}</TableCell>
                    <TableCell title={formatDateTime(r.created_at)}>{formatRelative(r.created_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button asChild size="sm" variant="outline">
                        <a href={reportPdfUrl(r.incident_id, r.version)} download>
                          <Download /> PDF
                          <span className="sr-only">
                            {" "}
                            of {r.incident_reference} version {r.version}
                          </span>
                        </a>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          <Pagination page={page} pageSize={PAGE_SIZE} total={data.total} onPage={setPage} />
        </>
      )}
    </>
  );
}
