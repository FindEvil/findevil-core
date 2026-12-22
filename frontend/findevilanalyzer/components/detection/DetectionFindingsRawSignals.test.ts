import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { DetectionFindingsBrowser } from '@/components/DetectionFindingsBrowser';

vi.mock('next/navigation', () => ({
  useRouter: () => ({ replace: vi.fn() }),
  usePathname: () => '/organization/6/detections',
  useSearchParams: () => new URLSearchParams(),
}));

vi.mock('@/lib/detection-api', () => ({
  listDetectionFindings: vi.fn().mockResolvedValue({
    page: 1,
    page_size: 25,
    total: 0,
    findings: [],
  }),
}));

describe('DetectionFindingsBrowser raw signals toggle', () => {
  it('renders opt-in show raw signals control (off by default)', () => {
    const html = renderToStaticMarkup(
      createElement(DetectionFindingsBrowser, { orgId: '6' })
    );
    expect(html).toContain('data-testid="show-raw-signals-toggle"');
    expect(html).toContain('Show raw signals');
    expect(html).not.toContain('data-testid="host-signals-drawer"');
  });
});