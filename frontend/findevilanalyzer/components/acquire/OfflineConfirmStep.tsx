"use client";

import { Info } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { packageFilename, type OfflinePackage, type OfflineSystemDetails } from "./types";

interface OfflineConfirmStepProps {
  packages: OfflinePackage[];
  onChange: (packageId: string, field: keyof OfflineSystemDetails, value: string) => void;
  onSuggestedHostnameChange: (packageId: string, value: string) => void;
}

function suggestedHostnameValue(details: OfflineSystemDetails): string {
  return details.hostname || details.name;
}

export function OfflineConfirmStep({
  packages,
  onChange,
  onSuggestedHostnameChange,
}: OfflineConfirmStepProps) {
  const readyPackages = packages.filter((pkg) => pkg.phase === "ready" || pkg.phase === "confirmed");

  if (!readyPackages.length) {
    return (
      <p className="text-sm text-muted-foreground py-4">
        No packages are ready for confirmation yet.
      </p>
    );
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Review the suggested host name, OS, and IP detected from each collection package. Edit any
        field that looks incorrect before starting artifact parsing.
      </p>
      <div className="rounded-md border overflow-x-auto">
        <Table className="min-w-[760px]">
          <TableHeader>
            <TableRow>
              <TableHead className="min-w-[160px]">Package</TableHead>
              <TableHead className="min-w-[180px]">
                <span className="inline-flex items-center gap-1.5">
                  Suggested host name
                  <TooltipProvider>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <button
                          type="button"
                          className="text-muted-foreground hover:text-foreground"
                          aria-label="About suggested host name"
                        >
                          <Info className="h-3.5 w-3.5" />
                        </button>
                      </TooltipTrigger>
                      <TooltipContent className="max-w-xs">
                        Derived from registry artifacts. Edit if this looks wrong.
                      </TooltipContent>
                    </Tooltip>
                  </TooltipProvider>
                </span>
              </TableHead>
              <TableHead className="w-[120px]">OS</TableHead>
              <TableHead className="min-w-[150px]">Primary IP</TableHead>
              <TableHead className="min-w-[200px]">OS version</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {readyPackages.map((pkg) => (
              <TableRow key={pkg.id}>
                <TableCell className="align-top">
                  <div
                    className="font-medium text-sm max-w-[140px] truncate"
                    title={packageFilename(pkg)}
                  >
                    {packageFilename(pkg)}
                  </div>
                  {pkg.details.ip_addresses && pkg.details.ip_addresses.length > 0 && (
                    <p className="text-xs text-muted-foreground mt-1 break-all">
                      Detected:{" "}
                      {pkg.details.ip_addresses
                        .filter((ip) => ip && !["0.0.0.0", "127.0.0.1"].includes(ip))
                        .join(", ") || pkg.details.ip_addresses.join(", ")}
                    </p>
                  )}
                </TableCell>
                <TableCell className="align-top min-w-[180px]">
                  <Label className="sr-only">Suggested host name</Label>
                  <Input
                    className="min-w-[170px]"
                    value={suggestedHostnameValue(pkg.details)}
                    onChange={(e) => onSuggestedHostnameChange(pkg.id, e.target.value)}
                  />
                </TableCell>
                <TableCell className="align-top">
                  <Label className="sr-only">OS</Label>
                  <Select
                    value={pkg.details.os}
                    onValueChange={(value) => onChange(pkg.id, "os", value)}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="OS" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="Windows">Windows</SelectItem>
                      <SelectItem value="Linux">Linux</SelectItem>
                      <SelectItem value="macOS">macOS</SelectItem>
                    </SelectContent>
                  </Select>
                </TableCell>
                <TableCell className="align-top min-w-[140px]">
                  <Label className="sr-only">Primary IP</Label>
                  <Input
                    className="min-w-[140px] font-mono text-sm"
                    value={pkg.details.ip_address}
                    onChange={(e) => onChange(pkg.id, "ip_address", e.target.value)}
                  />
                </TableCell>
                <TableCell className="align-top min-w-[200px]">
                  <Label className="sr-only">OS version</Label>
                  <Input
                    className="min-w-[190px]"
                    value={pkg.details.os_display_name}
                    onChange={(e) => onChange(pkg.id, "os_display_name", e.target.value)}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
