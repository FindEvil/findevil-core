import { GitBranch } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { contributingSignalCount, isCorrelatedFinding } from '@/lib/detection-findings-ui';
import type { FindingKindFields } from '@/lib/detection-findings-ui';
import { cn } from '@/lib/utils';

export function CorrelatedFindingBadge({
  finding,
  className,
}: {
  finding: FindingKindFields;
  className?: string;
}) {
  if (!isCorrelatedFinding(finding)) return null;
  const count = contributingSignalCount(finding);
  return (
    <Badge
      variant="outline"
      className={cn(
        'shrink-0 gap-1 border-violet-500/35 bg-violet-500/10 text-violet-700 dark:text-violet-300',
        className
      )}
      title="Correlated finding from multiple detection signals"
    >
      <GitBranch className="h-3 w-3" aria-hidden />
      Correlated
      {count > 0 ? (
        <span className="tabular-nums text-[10px] opacity-90">({count})</span>
      ) : null}
    </Badge>
  );
}