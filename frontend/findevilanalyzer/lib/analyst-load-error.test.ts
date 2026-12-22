import { describe, expect, it } from 'vitest';

import {
  SEARCH_UNAVAILABLE_MESSAGE,
  TIMELINE_UNAVAILABLE_MESSAGE,
  analystLoadErrorMessage,
} from '@/lib/analyst-load-error';

const HTML_ERROR_PAGE =
  '<!DOCTYPE html><html lang="en"><head><title>TypeError</title></head><body>Error</body></html>';

describe('analystLoadErrorMessage', () => {
  it('uses one sentence when search cannot load', () => {
    expect(analystLoadErrorMessage('search', HTML_ERROR_PAGE)).toBe(
      SEARCH_UNAVAILABLE_MESSAGE
    );
  });

  it('uses one sentence when the timeline cannot load', () => {
    expect(analystLoadErrorMessage('timeline', HTML_ERROR_PAGE)).toBe(
      TIMELINE_UNAVAILABLE_MESSAGE
    );
  });

  it('does not include raw server HTML', () => {
    for (const surface of ['search', 'timeline'] as const) {
      const message = analystLoadErrorMessage(surface, HTML_ERROR_PAGE);
      expect(message).not.toMatch(/<!doctype|<html|TypeError/i);
    }
  });
});
