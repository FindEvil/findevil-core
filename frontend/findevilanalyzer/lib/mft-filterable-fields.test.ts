import { describe, expect, it } from 'vitest';
import {
  ARTIFACT_FILTERABLE_FIELDS,
  MFT_FILTERABLE_FIELDS,
} from '@/lib/artifact-filterable-fields';

describe('MFT filterable fields', () => {
  it('registers mft index fields for ADS / MotW', () => {
    expect(ARTIFACT_FILTERABLE_FIELDS.mft).toBe(MFT_FILTERABLE_FIELDS);
    const ids = MFT_FILTERABLE_FIELDS.map((d) => d.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'mft-is_ads',
        'mft-has_ads',
        'mft-stream_name',
        'mft-zone_id',
        'mft-host_url',
        'mft-reference_number',
      ])
    );
  });

  it('extracts MotW host_url and is_ads from ADS docs', () => {
    const adsDoc = {
      reference_number: '100-1',
      unmapped: {
        is_ads: true,
        stream_name: 'Zone.Identifier',
        zone_id: '3',
        host_url: 'https://files.contoso.com/drop.zip',
        reference_number: '100-1',
      },
    };
    const hostDef = MFT_FILTERABLE_FIELDS.find((d) => d.id === 'mft-host_url')!;
    const adsDef = MFT_FILTERABLE_FIELDS.find((d) => d.id === 'mft-is_ads')!;
    expect(adsDef.when?.(adsDoc)).toBe(true);
    expect(hostDef.filterValue(adsDoc)).toBe(
      'https://files.contoso.com/drop.zip'
    );
  });

  it('shows Has ADS on parent but not on ADS rows', () => {
    const hasAds = MFT_FILTERABLE_FIELDS.find((d) => d.id === 'mft-has_ads')!;
    expect(hasAds.when?.({ unmapped: { has_ads: true } })).toBe(true);
    expect(
      hasAds.when?.({ unmapped: { has_ads: true, is_ads: true } })
    ).toBe(false);
  });
});
