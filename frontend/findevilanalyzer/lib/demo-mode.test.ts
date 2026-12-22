import { describe, expect, it } from 'vitest';

import { EXIT_DEMO_COMMAND, isDemoMode } from './demo-mode';

describe('isDemoMode', () => {
  it('is on only when the health payload says demo_mode true', () => {
    expect(isDemoMode({ demo_mode: true, status: 'ok' })).toBe(true);
    expect(isDemoMode({ demo_mode: false })).toBe(false);
    expect(isDemoMode({ demo_mode: '1' })).toBe(false);
    expect(isDemoMode(null)).toBe(false);
    expect(isDemoMode('yes')).toBe(false);
  });

  it('tells the operator to rerun install without a shell from the browser', () => {
    expect(EXIT_DEMO_COMMAND).toBe('./scripts/install.sh');
    expect(EXIT_DEMO_COMMAND.startsWith('docker')).toBe(false);
  });
});
