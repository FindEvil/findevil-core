import { describe, expect, it } from 'vitest';
import {
  classifyActivityHit,
  compactSystemLabel,
  extractEventKeyFields,
  formatArtifactSourceLabel,
  formatTimestamp,
  sanitizeEventForRawJson,
  truncateSidMiddle,
} from '@/lib/identity';

describe('identity formatting helpers', () => {
  it('returns em dash for null, empty, invalid, and epoch/FILETIME sentinel dates', () => {
    expect(formatTimestamp(null)).toBe('—');
    expect(formatTimestamp('')).toBe('—');
    expect(formatTimestamp('not-a-date')).toBe('—');
    expect(formatTimestamp('1970-01-01T00:00:00Z')).toBe('—');
    expect(formatTimestamp('1969-12-31T23:59:59Z')).toBe('—');
    expect(formatTimestamp('1601-01-01T00:00:00Z')).toBe('—');
    expect(formatTimestamp('2026-09-07T19:22:00Z')).toContain('26');
  });

  it('preserves short well-known SIDs and middle-truncates long AD SIDs with RID intact', () => {
    expect(truncateSidMiddle(null)).toBe('—');
    expect(truncateSidMiddle('')).toBe('—');
    expect(truncateSidMiddle('S-1-5-18')).toBe('S-1-5-18');
    expect(truncateSidMiddle('S-1-5-21-304286589-1440248189-965413785-15284')).toBe(
      'S-1-5-21-3042…-15284'
    );
  });

  it('strips 14-digit capture timestamp prefix from system labels while preserving normal names', () => {
    expect(compactSystemLabel(null)).toBe('—');
    expect(compactSystemLabel('WS-01')).toBe('WS-01');
    expect(compactSystemLabel('20260909154554-LELCO1D-MAORTI1')).toBe('LELCO1D-MAORTI1');
  });

  it('maps internal artifact slugs to plain-English labels', () => {
    expect(formatArtifactSourceLabel('evtx-v2')).toBe('Windows Event Logs');
    expect(formatArtifactSourceLabel('evtx')).toBe('Windows Event Logs');
    expect(formatArtifactSourceLabel('powershell')).toBe('PowerShell History');
    expect(formatArtifactSourceLabel('activities_cache')).toBe('Windows Timeline');
    expect(formatArtifactSourceLabel('registry_tsc')).toBe('RDP History (NTUSER)');
    expect(formatArtifactSourceLabel('registry_profilelist')).toBe('User Profiles (Registry)');
  });

  it('separates credential audit noise (5379/5061) from direct logons (4624/4647)', () => {
    expect(
      classifyActivityHit({ type: 'evtx', metadata: { event_code: '4624' } })
    ).toBe('logins');
    expect(
      classifyActivityHit({ type: 'evtx', metadata: { event_code: '4647' } })
    ).toBe('logins');
    expect(
      classifyActivityHit({ type: 'evtx', metadata: { event_code: '5379' } })
    ).toBe('credentials');
    expect(
      classifyActivityHit({ type: 'evtx', metadata: { event_code: '5061' } })
    ).toBe('credentials');
    expect(classifyActivityHit({ type: 'powershell' })).toBe('powershell');
    expect(classifyActivityHit({ type: 'ual' })).toBe('logins');
    expect(classifyActivityHit({ type: 'activities_cache' })).toBe('other');
  });

  it('extracts deduplicated readable key fields and strips search_blob from raw JSON', () => {
    const hit = {
      type: 'evtx',
      system_name: 'LELCO1D-RAPATE1',
      search_blob: '{"huge":"duplicate"}',
      metadata: { event_code: '5379', log_name: 'Security' },
      actor: {
        user: {
          name: 'rpatel',
          domain: 'llcp',
          uid: 'S-1-5-21-304286589-1440248189-965413785-2745',
        },
        session: { uid: '0x1ea69a' },
      },
      unmapped: {
        credential_target: 'MicrosoftOffice16_Data:SSPI:kgill@llcp.com',
        count_of_credentials_returned: 1,
        return_code: 0,
        search_blob: 'dup',
        evtx_event_data: {
          SubjectUserName: 'rpatel',
          SubjectDomainName: 'llcp',
          TargetName: 'MicrosoftOffice16_Data:SSPI:kgill@llcp.com',
        },
      },
    };
    const fields = extractEventKeyFields(hit);
    expect(fields.filter((f) => f.label === 'Actor')).toEqual([
      { label: 'Actor', value: 'llcp\\rpatel' },
    ]);
    expect(fields.find((f) => f.label === 'Credential Target')?.value).toBe(
      'MicrosoftOffice16_Data:SSPI:kgill@llcp.com'
    );
    const cleaned = sanitizeEventForRawJson(hit);
    expect('search_blob' in cleaned).toBe(false);
    expect('search_blob' in (cleaned.unmapped as Record<string, unknown>)).toBe(false);
  });
});
