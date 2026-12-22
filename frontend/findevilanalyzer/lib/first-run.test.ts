import { describe, expect, it } from 'vitest';

import { isFirstRunAvailable } from './first-run';

describe('isFirstRunAvailable', () => {
  it('is available only for HTTP 200 with available true', () => {
    expect(isFirstRunAvailable(200, { available: true })).toBe(true);
    expect(isFirstRunAvailable(200, { available: false })).toBe(false);
    expect(isFirstRunAvailable(404, { available: false })).toBe(false);
    expect(isFirstRunAvailable(201, { available: true })).toBe(false);
    expect(isFirstRunAvailable(200, null)).toBe(false);
    expect(isFirstRunAvailable(200, 'yes')).toBe(false);
  });
});
