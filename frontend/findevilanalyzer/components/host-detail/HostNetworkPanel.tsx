"use client";

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { HostFactGrid, type HostFact } from "@/components/host-detail/HostFactGrid";
import {
  adapterAddresses,
  hostNetworkFacts,
  ipScope,
  scopeLabel,
} from "@/lib/host-ip";
import type { NetworkInterfaceInfo } from "@/lib/system-detail";

export function HostNetworkPanel({
  ipAddresses,
  interfaces,
  metadata,
}: {
  ipAddresses?: string[];
  interfaces?: NetworkInterfaceInfo[];
  metadata?: Record<string, unknown> | null;
}) {
  const facts = hostNetworkFacts({ ipAddresses, metadata });
  const rows = (interfaces ?? []).map(adapterRow);
  const factItems = networkFactItems(facts);
  const hasAnything = factItems.length > 0 || rows.length > 0;

  if (!hasAnything) {
    return (
      <p className="text-sm text-muted-foreground">No network details on this host yet.</p>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {factItems.length > 0 ? <HostFactGrid facts={factItems} /> : null}
      <div>
        <h4 className="mb-2 text-sm font-medium text-muted-foreground">Network adapters</h4>
        {rows.length > 0 ? (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>MAC</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((row) => (
                    <TableRow key={row.key}>
                      <TableCell className="max-w-[8rem] truncate" title={row.name}>
                        {row.name}
                      </TableCell>
                      <TableCell>
                        <div className="whitespace-nowrap font-mono text-xs">{row.ip}</div>
                        {row.subnet ? (
                          <div className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                            {row.subnet}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">{row.mac}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <ul className="flex flex-col gap-2 md:hidden">
              {rows.map((row) => (
                <li key={row.key} className="rounded-md border border-border px-3 py-2">
                  <div className="truncate text-sm" title={row.name}>
                    {row.name}
                  </div>
                  <div className="mt-1 font-mono text-xs">IP {row.ip}</div>
                  {row.subnet ? (
                    <div className="font-mono text-[11px] text-muted-foreground">
                      Subnet {row.subnet}
                    </div>
                  ) : null}
                  <div className="font-mono text-xs">MAC {row.mac}</div>
                </li>
              ))}
            </ul>
          </>
        ) : (
          <p className="text-sm text-muted-foreground">No adapter details on this host yet.</p>
        )}
      </div>
    </div>
  );
}

function networkFactItems(facts: ReturnType<typeof hostNetworkFacts>): HostFact[] {
  const items: HostFact[] = [];
  if (facts.gatewayVisibleIp) {
    items.push(ipFact("Gateway-visible IP", facts.gatewayVisibleIp, true));
  }
  if (facts.lastReportedIp) {
    items.push(ipFact("Last reported IP", facts.lastReportedIp, true));
  }
  for (const entry of facts.ips) {
    items.push(ipFact("IP address", entry.ip, true));
  }
  return items;
}

function ipFact(label: string, ip: string, showScope = false): HostFact {
  const scope = scopeLabel(ipScope(ip));
  return {
    label,
    mono: true,
    wrap: true,
    copyText: ip,
    value: showScope ? (
      <span className="flex flex-wrap items-baseline gap-x-1">
        <span className="whitespace-nowrap">{ip}</span>
        <span className="whitespace-nowrap text-[11px] text-muted-foreground">{scope}</span>
      </span>
    ) : (
      ip
    ),
  };
}

function adapterRow(iface: NetworkInterfaceInfo, index: number) {
  const name = (iface.description || iface.guid || "Adapter").trim() || "Adapter";
  const ips = adapterAddresses(iface);
  const masks = (iface.subnet_masks ?? []).map((mask) => mask.trim()).filter(Boolean);
  const mac = iface.mac_address?.trim() || "";
  return {
    key: iface.guid || `${name}-${index}`,
    name,
    ip: ips.length > 0 ? ips.join(", ") : "—",
    subnet: masks.length > 0 ? masks.join(", ") : "",
    mac: mac || "—",
  };
}
