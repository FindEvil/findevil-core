import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ContributingSignalsList } from './ContributingSignalsList';
import type { DetectionContributingSignal } from '@/lib/detection-api';

const sampleSignal: DetectionContributingSignal = {
  id: 'sig-a',
  time: '2025-01-15T12:00:00.000Z',
  rule_id: 'rule-ctx',
  rule_title: 'Suspicious context',
  rule_level: 'high',
  system_name: 'WS-01',
  source_index: 'mft',
  source_doc_id: 'doc-abc123',
  entities: { user_account: 'contoso\\alice', process_name: 'cmd.exe' },
};

function render(signals: DetectionContributingSignal[]) {
  return renderToStaticMarkup(
    createElement(ContributingSignalsList, { orgId: '6', signals })
  );
}

describe('ContributingSignalsList', () => {
  it('renders rule, severity, artifact, time, entities, and search link', () => {
    const html = render([sampleSignal]);
    expect(html).toContain('data-testid="contributing-signals-list"');
    expect(html).toContain('Suspicious context');
    expect(html).toContain('rule=rule-ctx');
    expect(html).toContain('high');
    expect(html).toContain('mft');
    expect(html).toContain('User: contoso\\alice');
    expect(html).toContain('Process: cmd.exe');
    expect(html).toContain('/organization/6/search');
    expect(html).toContain('doc_id=doc-abc123');
  });

  it('shows empty state when no signals', () => {
    const html = render([]);
    expect(html).toContain('No contributing signals');
  });
});