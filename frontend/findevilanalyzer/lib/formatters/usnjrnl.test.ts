import { createElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import {
  PATH_AS_OF_MFT_LABEL,
  PATH_MAY_BE_STALE_LABEL,
  usnjrnlFormatter,
  usnPathDisplayFromSource,
} from './usnjrnl';

const base = {
  '@timestamp': '2024-06-01T12:00:00Z',
  case_name: 'Acme',
  system_name: 'WS-01',
} as const;

function renderFormat(source: Parameters<typeof usnjrnlFormatter.format>[0]): string {
  const node = usnjrnlFormatter.format(source) as ReactNode;
  return renderToStaticMarkup(createElement(() => node as ReactElement));
}

describe('usnPathDisplayFromSource', () => {
  it('resolved: full path with as-of-MFT label', () => {
    const display = usnPathDisplayFromSource({
      ...base,
      file: {
        name: 'drop.exe',
        path: 'C:/Users/alice/Downloads/drop.exe',
      },
      unmapped: { path_status: 'resolved', reason: 'FILE_CREATE' },
    });
    expect(display).toEqual({
      status: 'resolved',
      displayPath: 'C:/Users/alice/Downloads/drop.exe',
      showAsOfMftLabel: true,
      showStaleMarker: false,
    });
  });

  it('stale: basename only with stale marker', () => {
    const display = usnPathDisplayFromSource({
      ...base,
      file: { name: 'drop.exe', path: 'drop.exe' },
      unmapped: {
        path_status: 'stale',
        path_note: PATH_MAY_BE_STALE_LABEL,
        reason: 'DATA_OVERWRITE',
      },
    });
    expect(display).toEqual({
      status: 'stale',
      displayPath: 'drop.exe',
      showAsOfMftLabel: false,
      showStaleMarker: true,
    });
  });

  it('parent_not_found: basename only, no markers', () => {
    const display = usnPathDisplayFromSource({
      ...base,
      file: { name: 'orphan.tmp', path: 'orphan.tmp' },
      unmapped: { path_status: 'parent_not_found', reason: 'FILE_CREATE' },
    });
    expect(display).toEqual({
      status: 'parent_not_found',
      displayPath: 'orphan.tmp',
      showAsOfMftLabel: false,
      showStaleMarker: false,
    });
  });

  it('no_mft: basename only, no markers', () => {
    const display = usnPathDisplayFromSource({
      ...base,
      file: { name: 'readme.txt', path: 'readme.txt' },
      unmapped: { path_status: 'no_mft', reason: 'CLOSE' },
    });
    expect(display).toEqual({
      status: 'no_mft',
      displayPath: 'readme.txt',
      showAsOfMftLabel: false,
      showStaleMarker: false,
    });
  });
});

describe('usnjrnlFormatter path enrichment UI', () => {
  it('renders full path and "path as of MFT collection" for resolved', () => {
    const html = renderFormat({
      ...base,
      file: {
        name: 'drop.exe',
        path: 'C:/Users/alice/Downloads/drop.exe',
      },
      unmapped: { path_status: 'resolved', reason: 'FILE_CREATE' },
    });
    expect(html).toContain('C:/Users/alice/Downloads/drop.exe');
    expect(html).toContain(PATH_AS_OF_MFT_LABEL);
    expect(html).toContain('usn-path-as-of-mft');
    expect(html).not.toContain(PATH_MAY_BE_STALE_LABEL);
    expect(html).toContain('FILE_CREATE');
  });

  it('renders basename and visible "path may be stale" marker for stale', () => {
    const html = renderFormat({
      ...base,
      file: { name: 'drop.exe', path: 'drop.exe' },
      unmapped: {
        path_status: 'stale',
        path_note: PATH_MAY_BE_STALE_LABEL,
        reason: 'RENAME',
      },
    });
    expect(html).toContain('drop.exe');
    expect(html).not.toContain('C:/Users');
    expect(html).toContain(PATH_MAY_BE_STALE_LABEL);
    expect(html).toContain('usn-path-stale-marker');
    expect(html).not.toContain(PATH_AS_OF_MFT_LABEL);
  });

  it('renders basename only for parent_not_found', () => {
    const html = renderFormat({
      ...base,
      file: { name: 'orphan.tmp', path: 'orphan.tmp' },
      unmapped: { path_status: 'parent_not_found', reason: 'FILE_CREATE' },
    });
    expect(html).toContain('orphan.tmp');
    expect(html).not.toContain(PATH_AS_OF_MFT_LABEL);
    expect(html).not.toContain(PATH_MAY_BE_STALE_LABEL);
  });

  it('renders basename only for no_mft', () => {
    const html = renderFormat({
      ...base,
      file: { name: 'readme.txt', path: 'readme.txt' },
      unmapped: { path_status: 'no_mft', reason: 'CLOSE' },
    });
    expect(html).toContain('readme.txt');
    expect(html).not.toContain(PATH_AS_OF_MFT_LABEL);
    expect(html).not.toContain(PATH_MAY_BE_STALE_LABEL);
  });
});
