import { describe, expect, it } from 'vitest';
import {
  contributingSignalCount,
  formatSignalEntities,
  isCorrelatedFinding,
  rawSignalsHostFromSystemFilter,
} from './detection-findings-ui';

describe('detection-findings-ui', () => {
  it('detects correlated findings by kind or hydrated signals', () => {
    expect(isCorrelatedFinding({ finding_kind: 'correlated' })).toBe(true);
    expect(isCorrelatedFinding({ finding_kind: 'standalone' })).toBe(false);
    expect(
      isCorrelatedFinding({
        finding_kind: 'standalone',
        contributing_signals: [{ id: 's1' } as never],
      })
    ).toBe(true);
  });

  it('counts contributing signals from hydration or signal_ids', () => {
    expect(
      contributingSignalCount({
        signal_ids: ['a', 'b'],
        contributing_signals: [{ id: 'x' } as never],
      })
    ).toBe(1);
    expect(contributingSignalCount({ signal_ids: ['a', 'b'] })).toBe(2);
  });

  it('formats entity maps for display', () => {
    expect(
      formatSignalEntities({
        user_account: 'contoso\\alice',
        process_name: 'powershell.exe',
      })
    ).toContain('User: contoso\\alice');
    expect(formatSignalEntities(null)).toBe('—');
  });

  it('requires a concrete host for raw signals', () => {
    expect(rawSignalsHostFromSystemFilter('all')).toBeNull();
    expect(rawSignalsHostFromSystemFilter('WS-01')).toBe('WS-01');
  });
});