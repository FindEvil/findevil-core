import { describe, expect, it } from 'vitest';
import { escapeVendorText } from '@/lib/escape-vendor-text';

describe('escapeVendorText', () => {
  it('escapes HTML special characters from vendor titles', () => {
    expect(escapeVendorText('<img src=x onerror=alert(1)>Contoso')).toBe(
      '&lt;img src=x onerror=alert(1)&gt;Contoso'
    );
    expect(escapeVendorText(`a&b"c'd`)).toBe('a&amp;b&quot;c&#39;d');
  });
});
