import { describe, expect, it } from 'vitest';
import {
  isZoneIdentifierStream,
  parseMotwFromPreview,
  parseMotwText,
} from '@/lib/motw';

describe('motw', () => {
  it('detects Zone.Identifier stream names', () => {
    expect(isZoneIdentifierStream('Zone.Identifier')).toBe(true);
    expect(isZoneIdentifierStream('zone.identifier')).toBe(true);
    expect(isZoneIdentifierStream('SmartScreen')).toBe(false);
  });

  it('parses ZoneTransfer MotW text with contoso placeholders', () => {
    const text =
      '[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.contoso.com/drop.zip\r\nReferrerUrl=https://mail.contoso.com/\r\n';
    const m = parseMotwText(text);
    expect(m.zoneId).toBe('3');
    expect(m.hostUrl).toBe('https://files.contoso.com/drop.zip');
    expect(m.referrerUrl).toBe('https://mail.contoso.com/');
  });

  it('parseMotwFromPreview requires Zone.Identifier stream', () => {
    expect(
      parseMotwFromPreview({
        streamName: 'SmartScreen',
        textPreview: 'ZoneId=3\nHostUrl=https://files.contoso.com/a.zip\n',
      })
    ).toBeNull();
    const m = parseMotwFromPreview({
      streamName: 'Zone.Identifier',
      textPreview: 'ZoneId=3\nHostUrl=https://files.contoso.com/a.zip\n',
    });
    expect(m?.zoneId).toBe('3');
    expect(m?.hostUrl).toBe('https://files.contoso.com/a.zip');
  });
});
