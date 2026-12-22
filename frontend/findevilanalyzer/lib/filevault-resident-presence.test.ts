import { describe, expect, it } from 'vitest';
import {
  fileVaultResidentPresenceKey,
  orgFileVaultHref,
} from '@/lib/filevault-resident-presence';

describe('filevault-resident-presence', () => {
  it('builds stable host::ref keys (lowercased host)', () => {
    expect(fileVaultResidentPresenceKey('WS-01', '121363-21')).toBe(
      'ws-01::121363-21'
    );
  });

  it('builds FileVault deep-link with system and file id', () => {
    const href = orgFileVaultHref(6, { systemId: 3, fileId: 42 });
    expect(href).toBe('/organization/6/filevault?system_id=3&file_id=42');
  });
});
