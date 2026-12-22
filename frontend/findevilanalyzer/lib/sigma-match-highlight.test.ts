import { describe, expect, it } from 'vitest';
import {
  extractEvidenceTexts,
  extractSigmaMatchNeedles,
  findHighlightSpans,
} from './sigma-match-highlight';

const SAMPLE_RULE = `
title: Test
id: 11111111-2222-3333-4444-555555555555
detection:
  selection:
    ScriptBlockText|contains: 'Invoke-WMIExec'
    Image|endswith:
      - '\\\\cmd.exe'
    CommandLine|startswith: 'powershell'
    EventID: 4104
  condition: selection
level: high
`;

describe('extractSigmaMatchNeedles', () => {
  it('extracts contains/startswith/endswith/equals needles', () => {
    const needles = extractSigmaMatchNeedles(SAMPLE_RULE);
    const values = needles.map((n) => n.value);
    expect(values).toContain('Invoke-WMIExec');
    expect(values).toContain('powershell');
    expect(values).toContain('4104');
    expect(needles.find((n) => n.value === 'Invoke-WMIExec')?.modifier).toBe('contains');
    expect(needles.find((n) => n.value === 'powershell')?.modifier).toBe('startswith');
  });

  it('skips wildcard values', () => {
    const yaml = `
detection:
  selection:
    Image|contains: 'C:\\\\Temp\\\\*'
  condition: selection
`;
    expect(extractSigmaMatchNeedles(yaml)).toHaveLength(0);
  });
});

describe('findHighlightSpans', () => {
  it('highlights contains matches case-insensitively', () => {
    const text = 'function Invoke-WMIExec { Get-Process }';
    const spans = findHighlightSpans(text, [
      { value: 'invoke-wmiexec', modifier: 'contains' },
    ]);
    expect(spans).toHaveLength(1);
    expect(text.slice(spans[0].start, spans[0].end).toLowerCase()).toBe('invoke-wmiexec');
  });

  it('merges overlapping spans', () => {
    const text = 'abcdef';
    const spans = findHighlightSpans(text, [
      { value: 'abc', modifier: 'contains' },
      { value: 'bcd', modifier: 'contains' },
    ]);
    expect(spans).toHaveLength(1);
    expect(spans[0].start).toBe(0);
    expect(spans[0].end).toBe(4);
  });
});

describe("extractEvidenceTexts", () => {
  it("prefers script content and nested ScriptBlockText plus command line", () => {
    const rows = extractEvidenceTexts({
      script: { script_content: "Get-Process" },
      unmapped: {
        evtx_event_data: {
          ScriptBlockText: "powershell -e SQBFAFgAAAAAaaaaaaaaaaaaaaaa",
        },
      },
      process: { command_line: "powershell.exe -e SQBFAFgAAAAAaaaaaaaaaaaaaaaa" },
      file: { path: "C:\\Users\\alice\\Downloads\\payload.exe" },
    });
    expect(rows.map((row) => row.label)).toEqual([
      "Script content",
      "Script block",
      "Command line",
      "File path",
    ]);
  });
});
