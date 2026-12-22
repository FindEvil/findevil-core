import { describe, expect, it } from 'vitest';
import {
  fileVaultMftSearchHref,
  parseFileVaultMftMetadata,
} from '@/lib/filevault-mft-provenance';

describe('filevault-mft-provenance', () => {
  it('parses approx host path and basename from metadata', () => {
    const meta = parseFileVaultMftMetadata(
      {
        sanitized_path: 'Windows_Temp_NG1.bat',
        approx_host_path: 'Windows\\Temp\\NG1.bat',
        original_basename: 'NG1.bat',
        stream_name: '$DATA',
        stream_number: 0,
        reference_number: '108880-288',
      },
      null
    );
    expect(meta?.approx_host_path).toBe('Windows\\Temp\\NG1.bat');
    expect(meta?.original_basename).toBe('NG1.bat');
    expect(meta?.reference_number).toBe('108880-288');
  });

  it('builds MFT Search deep-link from reference_number (not basename)', () => {
    const href = fileVaultMftSearchHref(6, {
      host: 'WS-01_1',
      basename: 'NG1.bat',
      referenceNumber: '121363-21',
    });
    expect(href).toContain('/organization/6/search?');
    const qs = new URL(href!, 'http://localhost').searchParams;
    expect(qs.get('q')).toBeNull();
    expect(qs.get('index')).toBe('mft');
    expect(JSON.parse(qs.get('df')!)).toEqual([
      { f: 'reference_number', op: 'eq', v: '121363-21' },
    ]);
    expect(qs.get('hs')).toContain('WS-01_1');
  });

  it('falls back to basename query when reference missing', () => {
    const href = fileVaultMftSearchHref(6, {
      host: 'WS-01',
      basename: 'NG1.bat',
    });
    const qs = new URL(href!, 'http://localhost').searchParams;
    expect(qs.get('q')).toBe('NG1.bat');
    expect(qs.get('df')).toBeNull();
  });

  it('keeps real nested host paths without underscore flattening', () => {
    const meta = parseFileVaultMftMetadata(
      {
        approx_host_path:
          'Windows\\System32\\config\\systemprofile\\AppData\\Local\\ngrok\\ngrok.yml',
        original_basename: 'ngrok.yml',
        reference_number: '121363-21',
      },
      null
    );
    expect(meta?.approx_host_path).toBe(
      'Windows\\System32\\config\\systemprofile\\AppData\\Local\\ngrok\\ngrok.yml'
    );
  });
});
