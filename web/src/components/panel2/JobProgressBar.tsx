import { Loader2, Square } from 'lucide-react';
import type { AnalyzerJobStatus } from '../../types/api';

export function JobProgressBar({
  job,
  onCancel,
}: {
  job: AnalyzerJobStatus | null;
  onCancel?: () => void;
}) {
  if (!job || (job.status !== 'queued' && job.status !== 'running')) {
    return null;
  }
  const pct = job.progress?.percent ?? (job.status === 'queued' ? 8 : 45);
  return (
    <div className="rounded-lg border border-blue-200 bg-blue-50/70 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-blue-950">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-600" />
          <span className="font-mono font-semibold">{job.job_id}</span>
          <span>
            {job.progress?.stage ? `[${job.progress.stage}] ` : ''}
            {job.progress?.message || (job.status === 'queued' ? '排队中...' : 'cvc5 求解中...')}
          </span>
          {job.elapsed_ms !== undefined && (
            <span className="font-mono text-[11px] text-blue-700">
              {(job.elapsed_ms / 1000).toFixed(1)}s
            </span>
          )}
        </div>
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex items-center gap-1 rounded border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
          >
            <Square className="h-3 w-3 fill-current" />
            取消任务 (DELETE)
          </button>
        )}
      </div>
      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-blue-100">
        <div
          className="h-full rounded-full bg-blue-600 transition-all duration-300"
          style={{ width: `${Math.min(100, Math.max(5, pct))}%` }}
        />
      </div>
    </div>
  );
}
