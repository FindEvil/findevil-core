'use client';

import * as React from 'react';
import { Check, Copy } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { formatUTCTimestamp } from '@/lib/formatUTCTimestamp';
import { cn } from '@/lib/utils';

interface ArtifactSidebarOverviewProps {
  recordType: string;
  source: Record<string, unknown>;
}

export const SIDEBAR_EXTENDED_ARTIFACTS = new Set([
  'amcache',
  'shimcache',
  'srum',
  'jumplist',
  'browser_activity',
  'activities_cache',
  'mpenginedb',
  'memory',
  'iis',
  'useraccesslogging',
]);

function asObj(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asStr(value: unknown): string {
  if (value == null) return '';
  const s = String(value).trim();
  return s === 'null' || s === 'undefined' ? '' : s;
}

function formatBytesCompact(value: unknown): string {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '';
  if (n === 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTs(value: unknown): string {
  if (value == null || value === '') return '';
  if (typeof value === 'number') {
    if (value <= 0) return '';
    return formatUTCTimestamp(new Date(value).toISOString());
  }
  const s = String(value).trim();
  if (!s) return '';
  const d = new Date(s);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1975) return s;
  return formatUTCTimestamp(d.toISOString());
}

function extractHashes(fileObj: Record<string, unknown>): Array<{ label: string; value: string }> {
  const out: Array<{ label: string; value: string }> = [];
  const hashes = fileObj.hashes;
  if (Array.isArray(hashes)) {
    for (const h of hashes) {
      const rec = asObj(h);
      const val = asStr(rec.value);
      if (!val) continue;
      const algo = asStr(rec.algorithm) || (rec.algorithm_id === 3 ? 'SHA-256' : rec.algorithm_id === 2 ? 'SHA-1' : rec.algorithm_id === 1 ? 'MD5' : 'Hash');
      out.push({ label: algo, value: val });
    }
  }
  return out;
}

function DetailSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-2 rounded-md border border-border bg-muted/15 p-3">
      <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
        {title}
      </h4>
      <dl className="space-y-2 text-xs">{children}</dl>
    </section>
  );
}

function DetailRow({
  label,
  value,
  mono = false,
  copyable = false,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
  copyable?: boolean;
}) {
  const [copied, setCopied] = React.useState(false);
  if (value == null || value === '' || value === false) return null;
  const textValue = typeof value === 'string' || typeof value === 'number' ? String(value) : '';

  const doCopy = async () => {
    if (!textValue) return;
    try {
      await navigator.clipboard.writeText(textValue);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-0.5 min-w-0">
      <div className="flex items-center justify-between gap-2">
        <dt className="text-[11px] text-muted-foreground">{label}</dt>
        {copyable && textValue ? (
          <button
            type="button"
            onClick={() => void doCopy()}
            className="inline-flex items-center gap-1 text-[10px] text-muted-foreground hover:text-foreground"
            aria-label={`Copy ${label}`}
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        ) : null}
      </div>
      <dd className={cn('text-foreground break-words', mono && 'font-mono text-[11px] break-all')}>
        {value}
      </dd>
    </div>
  );
}

export function ArtifactSidebarOverview({ recordType, source }: ArtifactSidebarOverviewProps) {
  const unmapped = asObj(source.unmapped);
  const file = asObj(source.file);
  const proc = asObj(source.process);
  const procFile = asObj(proc.file);
  const actor = asObj(source.actor);
  const actorUser = asObj(actor.user);
  const pkg = asObj(source.package);
  const srcEp = asObj(source.src_endpoint);
  const dstEp = asObj(source.dst_endpoint);

  if (recordType === 'amcache') {
    const cls = Number(source.class_uid ?? 0);
    const isApp = cls === 5020 || Boolean(pkg.name);
    const hashes = extractHashes(file);
    return (
      <div className="space-y-3 p-3">
        <DetailSection title={isApp ? 'Installed Application (Amcache)' : 'Amcache File Entry'}>
          <DetailRow label="Entry Kind" value={asStr(unmapped.entry_kind) || (isApp ? 'inventory_application' : 'inventory_application_file')} mono />
          {isApp ? (
            <>
              <DetailRow label="Application Name" value={asStr(pkg.name)} />
              <DetailRow label="Version" value={asStr(pkg.version)} mono />
              <DetailRow label="Vendor / Publisher" value={asStr(pkg.vendor_name)} />
              <DetailRow label="Install Date" value={formatTs(unmapped.install_date)} mono />
              <DetailRow label="Root Dir" value={asStr(unmapped.root_dir_path)} mono copyable />
              <DetailRow label="Uninstall String" value={asStr(unmapped.uninstall_string)} mono copyable />
            </>
          ) : (
            <>
              <DetailRow label="File Name" value={asStr(file.name)} mono />
              <DetailRow label="File Path" value={asStr(file.path)} mono copyable />
              <DetailRow
                label="Classification"
                value={
                  typeof unmapped.is_os_component === 'boolean' ? (
                    <Badge
                      variant="outline"
                      className={
                        unmapped.is_os_component
                          ? 'border-slate-500/35 bg-slate-500/15 text-slate-300'
                          : 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                      }
                    >
                      {unmapped.is_os_component ? 'OS Component' : '3rd-Party Binary'}
                    </Badge>
                  ) : null
                }
              />
              <DetailRow label="Publisher / Company" value={asStr(file.company_name ?? unmapped.publisher)} />
              <DetailRow label="Version" value={asStr(file.version)} mono />
              <DetailRow label="File Size" value={file.size != null ? formatBytesCompact(file.size) : ''} mono />
              <DetailRow label="Binary Type" value={asStr(unmapped.binary_type)} mono />
              <DetailRow label="Link Date" value={formatTs(unmapped.link_date)} mono />
              {hashes.map((h) => (
                <DetailRow key={h.label} label={h.label} value={h.value} mono copyable />
              ))}
            </>
          )}
        </DetailSection>
        <DetailSection title="Registry Provenance">
          <DetailRow label="Program ID" value={asStr(unmapped.program_id)} mono copyable />
          <DetailRow label="Key Path" value={asStr(unmapped.key_path)} mono copyable />
          <DetailRow label="Key Last Write" value={formatTs(unmapped.key_last_write)} mono />
          <DetailRow label="Hive Source" value={asStr(unmapped.hive_source ?? source.hive_source)} />
          <DetailRow label="Source Path" value={asStr(source.source_path)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'shimcache') {
    const pos = unmapped.position ?? source.position;
    const isCurrent = unmapped.is_current_control_set === true || source.is_current_control_set === true;
    const executed = unmapped.executed ?? source.executed;
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="ShimCache (AppCompatCache)">
          <DetailRow label="Executable Name" value={asStr(file.name)} mono />
          <DetailRow label="Executable Path" value={asStr(file.path ?? source.path)} mono copyable />
          <DetailRow
            label="Cache Position"
            value={
              pos != null ? (
                <Badge variant="outline" className="border-pink-500/35 bg-pink-500/15 text-pink-300 font-mono">
                  #{String(pos)}
                </Badge>
              ) : null
            }
          />
          <DetailRow label="File Last Modified" value={formatTs(unmapped.file_last_modified ?? source.last_modified ?? file.modified_time)} mono />
          <DetailRow
            label="Executed Flag"
            value={
              typeof executed === 'boolean' ? (
                <Badge variant="outline" className={executed ? 'border-amber-500/35 bg-amber-500/15 text-amber-300' : 'border-border text-muted-foreground'}>
                  {executed ? 'Executed (True)' : 'False'}
                </Badge>
              ) : (
                'Not recorded on this Windows layout'
              )
            }
          />
        </DetailSection>
        <DetailSection title="Hive Metadata">
          <DetailRow
            label="Control Set"
            value={
              <span className="inline-flex items-center gap-1.5">
                <span className="font-mono">{asStr(unmapped.control_set ?? source.control_set) || '—'}</span>
                {isCurrent ? (
                  <Badge variant="outline" className="h-4 px-1.5 text-[10px] border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                    Current
                  </Badge>
                ) : null}
              </span>
            }
          />
          <DetailRow label="OS Layout" value={asStr(unmapped.layout ?? source.layout)} mono />
          <DetailRow label="Hive Source" value={asStr(source.hive_source)} />
          <DetailRow label="Source Path" value={asStr(source.source_path)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'srum') {
    const srum = Object.keys(asObj(unmapped.srum)).length > 0 ? asObj(unmapped.srum) : unmapped;
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="SRUM Activity">
          <DetailRow label="Provider Table" value={asStr(srum.srum_table)} mono />
          <DetailRow label="Application" value={asStr(proc.name ?? srum.app_name)} mono copyable />
          <DetailRow label="Application Path" value={asStr(procFile.path)} mono copyable />
          <DetailRow label="User SID" value={asStr(actorUser.uid ?? srum.user_sid)} mono copyable />
          <DetailRow label="Timestamp" value={formatTs(srum.timestamp ?? source['@timestamp'])} mono />
          <DetailRow label="DB State" value={asStr(srum.db_state)} />
        </DetailSection>
        {(srum.bytes_sent != null || srum.bytes_recvd != null || srum.interface_luid != null) ? (
          <DetailSection title="Network Usage">
            <DetailRow label="Bytes Sent" value={formatBytesCompact(srum.bytes_sent)} mono />
            <DetailRow label="Bytes Received" value={formatBytesCompact(srum.bytes_recvd)} mono />
            <DetailRow label="Interface LUID" value={asStr(srum.interface_luid)} mono />
            <DetailRow label="L2 Profile" value={asStr(srum.l2_profile_id)} mono />
          </DetailSection>
        ) : null}
        <DetailSection title="Resource Counters">
          <DetailRow label="Foreground Read" value={formatBytesCompact(srum.foreground_bytes_read)} mono />
          <DetailRow label="Foreground Write" value={formatBytesCompact(srum.foreground_bytes_written)} mono />
          <DetailRow label="Background Read" value={formatBytesCompact(srum.background_bytes_read)} mono />
          <DetailRow label="Background Write" value={formatBytesCompact(srum.background_bytes_written)} mono />
          <DetailRow label="Foreground Cycles" value={srum.foreground_cycle_time != null ? Number(srum.foreground_cycle_time).toLocaleString() : ''} mono />
          <DetailRow label="Background Cycles" value={srum.background_cycle_time != null ? Number(srum.background_cycle_time).toLocaleString() : ''} mono />
          <DetailRow label="Face Time" value={srum.face_time != null ? Number(srum.face_time).toLocaleString() : ''} mono />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'jumplist') {
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="Jump List Target">
          <DetailRow label="Target Path" value={asStr(unmapped.destlist_path ?? unmapped.local_base_path ?? file.path)} mono copyable />
          <DetailRow label="File Name" value={asStr(file.name)} mono />
          <DetailRow label="File Size" value={file.size != null ? formatBytesCompact(file.size) : ''} mono />
          <DetailRow label="Application" value={asStr(unmapped.app_name || unmapped.app_id)} mono />
          <DetailRow label="App ID Hash" value={asStr(unmapped.app_id)} mono copyable />
          <DetailRow label="Type" value={asStr(unmapped.jumplist_type)} />
          <DetailRow label="Access Count" value={unmapped.access_count != null ? String(unmapped.access_count) : ''} mono />
          <DetailRow label="Pinned" value={typeof unmapped.pinned === 'boolean' ? (unmapped.pinned ? 'Yes' : 'No') : ''} />
          <DetailRow label="User" value={asStr(actorUser.name)} />
        </DetailSection>
        <DetailSection title="Provenance & Timestamps">
          <DetailRow label="Target Created" value={formatTs(file.created_time ?? unmapped.shell_item_created_time)} mono />
          <DetailRow label="Target Modified" value={formatTs(file.modified_time ?? unmapped.shell_item_modified_time)} mono />
          <DetailRow label="Target Accessed" value={formatTs(file.accessed_time ?? unmapped.shell_item_accessed_time)} mono />
          <DetailRow label="MFT Reference" value={asStr(unmapped.mft_reference)} mono copyable />
          <DetailRow label="Volume Serial" value={asStr(unmapped.volume_serial)} mono />
          <DetailRow label="Tracker Machine ID" value={asStr(unmapped.tracker_machine_id ?? unmapped.destlist_hostname)} mono />
          <DetailRow label="Content SHA-256" value={asStr(unmapped.content_sha256)} mono copyable />
          <DetailRow label="Source File" value={asStr(unmapped.source_path)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'browser_activity') {
    const httpReq = asObj(source.http_request);
    const urlObj = asObj(httpReq.url);
    const urlStr = asStr(urlObj.url_string ?? urlObj.path ?? unmapped.url ?? source.url);
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="Browser Activity">
          <DetailRow label="Activity Kind" value={asStr(unmapped.record_kind ?? unmapped.activity_type ?? source.activity_name)} />
          <DetailRow label="Browser" value={[asStr(unmapped.browser), asStr(unmapped.profile)].filter(Boolean).join(' · ')} />
          <DetailRow label="Title" value={asStr(unmapped.title ?? source.message)} />
          <DetailRow label="URL" value={urlStr} mono copyable />
          <DetailRow label="Referrer" value={asStr(httpReq.referrer ?? unmapped.referrer)} mono copyable />
          <DetailRow label="User" value={asStr(actorUser.name ?? unmapped.user)} />
          <DetailRow label="Visit Count" value={unmapped.visit_count != null ? String(unmapped.visit_count) : ''} mono />
          <DetailRow label="Transition" value={asStr(unmapped.transition_type ?? unmapped.transition)} />
        </DetailSection>
        {(file.path || unmapped.target_path || unmapped.danger_type) ? (
          <DetailSection title="Download Details">
            <DetailRow label="Target Path" value={asStr(file.path ?? unmapped.target_path)} mono copyable />
            <DetailRow label="Size" value={file.size != null ? formatBytesCompact(file.size) : ''} mono />
            <DetailRow label="Received Bytes" value={unmapped.received_bytes != null ? formatBytesCompact(unmapped.received_bytes) : ''} mono />
            <DetailRow label="State" value={asStr(unmapped.download_state ?? unmapped.state)} />
            <DetailRow label="Danger Type" value={asStr(unmapped.danger_type)} />
          </DetailSection>
        ) : null}
      </div>
    );
  }

  if (recordType === 'activities_cache') {
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="Windows Timeline (ActivitiesCache)">
          <DetailRow label="Application" value={asStr(proc.name ?? unmapped.app_id ?? unmapped.package_name)} mono copyable />
          <DetailRow label="Display Text" value={asStr(unmapped.display_text ?? source.message)} />
          <DetailRow label="Content URI / Path" value={asStr(unmapped.content_uri ?? file.path ?? file.name)} mono copyable />
          <DetailRow label="Activity Type" value={asStr(unmapped.activity_type)} />
          <DetailRow label="Source Table" value={asStr(unmapped.source_table)} mono />
          <DetailRow label="User" value={asStr(actorUser.name ?? unmapped.user)} />
          <DetailRow label="Start Time" value={formatTs(source.start_time ?? unmapped.start_time)} mono />
          <DetailRow label="End Time" value={formatTs(source.end_time ?? unmapped.end_time)} mono />
          <DetailRow label="Duration" value={unmapped.active_duration_seconds != null ? `${unmapped.active_duration_seconds}s` : ''} mono />
          <DetailRow label="Platform" value={asStr(unmapped.platform)} />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'mpenginedb') {
    const hashes = extractHashes(file);
    const finding = asObj(source.finding_info);
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="Defender MpEngineDb">
          <DetailRow label="Record Kind" value={asStr(unmapped.record_kind)} mono />
          <DetailRow label="Source Table" value={asStr(unmapped.source_table)} mono />
          <DetailRow label="Finding / Context" value={asStr(finding.title ?? unmapped.context ?? source.message)} />
          <DetailRow label="ASR Rule ID" value={asStr(unmapped.asr_rule_id)} mono copyable />
          <DetailRow label="MITRE Technique" value={asStr(unmapped.technique_id)} mono />
          <DetailRow label="File Name" value={asStr(file.name)} mono />
          <DetailRow label="File Path" value={asStr(file.path)} mono copyable />
          {hashes.map((h) => (
            <DetailRow key={h.label} label={h.label} value={h.value} mono copyable />
          ))}
        </DetailSection>
        {(proc.name || proc.pid || proc.cmd_line || unmapped.cmd_line) ? (
          <DetailSection title="Process Context">
            <DetailRow label="Process" value={asStr(proc.name ?? procFile.name)} mono />
            <DetailRow label="PID" value={proc.pid != null ? String(proc.pid) : ''} mono />
            <DetailRow label="Command Line" value={asStr(proc.cmd_line ?? proc.command_line ?? unmapped.cmd_line)} mono copyable />
          </DetailSection>
        ) : null}
        <DetailSection title="Storage Provenance">
          <DetailRow label="MFT Entry" value={asStr(unmapped.mft_entry)} mono />
          <DetailRow label="Volume Serial" value={asStr(unmapped.volume_serial)} mono />
          <DetailRow label="USN" value={asStr(unmapped.usn ?? unmapped.next_usn)} mono />
          <DetailRow label="Artifact Path" value={asStr(unmapped.artifact_path)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'memory') {
    const kind = asStr(source.kind ?? unmapped.kind) || 'process';
    const parent = asObj(proc.parent_process);
    const mod = asObj(source.module);
    const modFile = asObj(mod.file);
    const finding = asObj(source.finding_info);
    const analytic = asObj(source.analytic);
    return (
      <div className="space-y-3 p-3">
        <DetailSection title={`Memory (${kind})`}>
          <DetailRow label="Process Name" value={asStr(proc.name)} mono />
          <DetailRow label="PID" value={proc.pid != null ? String(proc.pid) : ''} mono />
          <DetailRow label="PPID" value={parent.pid != null ? String(parent.pid) : ''} mono />
          <DetailRow label="Image Path" value={asStr(procFile.path)} mono copyable />
          <DetailRow label="Command Line" value={asStr(proc.cmd_line ?? proc.command_line)} mono copyable />
          <DetailRow label="Created Time" value={formatTs(proc.created_time)} mono />
          <DetailRow label="Exit Time" value={formatTs(proc.exit_time)} mono />
          {kind === 'network' ? (
            <>
              <DetailRow label="Source Endpoint" value={[asStr(srcEp.ip), srcEp.port].filter(Boolean).join(':')} mono copyable />
              <DetailRow label="Destination Endpoint" value={[asStr(dstEp.ip), dstEp.port].filter(Boolean).join(':')} mono copyable />
              <DetailRow label="State" value={asStr(unmapped.state)} mono />
            </>
          ) : null}
          {kind === 'module' ? (
            <>
              <DetailRow label="Module Path" value={asStr(modFile.path)} mono copyable />
              <DetailRow label="Base Address" value={asStr(mod.base_address ?? unmapped.base_address)} mono />
            </>
          ) : null}
          {kind === 'suspicious' ? (
            <>
              <DetailRow label="Finding Title" value={asStr(finding.title)} />
              <DetailRow label="Analytic" value={asStr(analytic.name ?? unmapped.sign_type)} mono />
              <DetailRow label="Virtual Address" value={asStr(unmapped.virtual_address)} mono copyable />
            </>
          ) : null}
        </DetailSection>
        <DetailSection title="Capture Provenance">
          <DetailRow label="Engine" value={[asStr(unmapped.engine), asStr(unmapped.engine_version)].filter(Boolean).join(' ')} mono />
          <DetailRow label="OS Build" value={asStr(unmapped.os_build)} mono />
          <DetailRow label="Image SHA-256" value={asStr(unmapped.image_sha256)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'iis') {
    const httpReq = asObj(source.http_request);
    const httpResp = asObj(source.http_response);
    const urlObj = asObj(httpReq.url);
    const code = Number(httpResp.code ?? 0);
    const statusClass =
      code >= 500
        ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
        : code >= 400
          ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
          : code >= 300
            ? 'border-blue-500/40 bg-blue-500/15 text-blue-300'
            : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="IIS HTTP Request">
          <DetailRow
            label="Method & Status"
            value={
              <span className="inline-flex items-center gap-2">
                <Badge variant="outline" className="font-mono">{asStr(httpReq.http_method) || '—'}</Badge>
                {code > 0 ? <Badge variant="outline" className={cn('font-mono', statusClass)}>{code}</Badge> : null}
              </span>
            }
          />
          <DetailRow label="URL Path" value={asStr(urlObj.path)} mono copyable />
          <DetailRow label="Query String" value={asStr(urlObj.query_string ?? unmapped.cs_uri_query)} mono copyable />
          <DetailRow label="Client IP" value={asStr(srcEp.ip)} mono copyable />
          <DetailRow label="Server Endpoint" value={[asStr(dstEp.ip), dstEp.port].filter(Boolean).join(':')} mono />
          <DetailRow label="Username" value={asStr(actorUser.name ?? unmapped.cs_username)} />
          <DetailRow label="User Agent" value={asStr(httpReq.user_agent)} mono copyable />
        </DetailSection>
        <DetailSection title="Response & Transfer">
          <DetailRow label="Bytes Sent (sc-bytes)" value={httpResp.length != null ? formatBytesCompact(httpResp.length) : ''} mono />
          <DetailRow label="Bytes Recv (cs-bytes)" value={httpReq.length != null ? formatBytesCompact(httpReq.length) : ''} mono />
          <DetailRow label="Latency (time-taken)" value={httpResp.latency != null ? `${httpResp.latency} ms` : ''} mono />
          <DetailRow label="Substatus / Win32" value={[asStr(unmapped.sc_substatus), asStr(unmapped.sc_win32_status)].filter(Boolean).join(' / ')} mono />
          <DetailRow label="Site / Format" value={[asStr(unmapped.site_name), asStr(unmapped.log_format)].filter(Boolean).join(' · ')} />
        </DetailSection>
      </div>
    );
  }

  if (recordType === 'useraccesslogging') {
    const authUser = asStr(source.authenticated_user ?? actorUser.name);
    const role = asStr(source.role_description ?? unmapped.role_description);
    const ip = asStr(source.ip_address ?? srcEp.ip);
    return (
      <div className="space-y-3 p-3">
        <DetailSection title="User Access Logging (UAL)">
          <DetailRow label="Authenticated User" value={authUser} mono copyable />
          <DetailRow label="Client IP" value={ip} mono copyable />
          <DetailRow label="Role / Service" value={role} />
          <DetailRow label="Total Accesses" value={source.total_accesses != null ? Number(source.total_accesses).toLocaleString() : source.count != null ? Number(source.count).toLocaleString() : ''} mono />
          <DetailRow label="First Seen" value={formatTs(unmapped.first_seen ?? source.start_time)} mono />
          <DetailRow label="Last Seen" value={formatTs(unmapped.last_seen ?? source.end_time ?? source['@timestamp'])} mono />
          <DetailRow label="Tenant GUID" value={asStr(unmapped.tenant_id)} mono copyable />
          <DetailRow label="Source Database" value={asStr(unmapped.source_file ?? source.source_path)} mono copyable />
        </DetailSection>
      </div>
    );
  }

  return null;
}
