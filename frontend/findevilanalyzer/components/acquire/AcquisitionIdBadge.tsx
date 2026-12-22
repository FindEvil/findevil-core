import { Badge } from "@/components/ui/badge";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";

export function AcquisitionIdBadge({
  displayId,
  className = "font-mono text-[11px] border-border bg-muted/60 text-foreground",
}: {
  displayId: string;
  className?: string;
}) {
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <Badge variant="outline" className={className}>
            {displayId}
          </Badge>
        </TooltipTrigger>
        <TooltipContent>Acquisition ID</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
