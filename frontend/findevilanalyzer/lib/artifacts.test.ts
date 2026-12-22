import { Activity, MemoryStick, Server, Shield } from 'lucide-react';
import { describe, expect, it } from 'vitest';
import {
  canonicalArtifactIndex,
  getArtifactInfo,
  resolveArtifactIndexForDetails,
} from './artifacts';

describe('canonicalArtifactIndex', () => {
  it('maps evtx-v2 physical index to evtx', () => {
    expect(canonicalArtifactIndex('evtx-v2')).toBe('evtx');
    expect(resolveArtifactIndexForDetails('evtx-v2')).toBe('evtx');
  });

  it('returns null for unknown indices', () => {
    expect(canonicalArtifactIndex('unknown-index')).toBeNull();
  });

  it('registers SRUM so search can filter the srum Artifact family', () => {
    expect(canonicalArtifactIndex('srum')).toBe('srum');
    expect(canonicalArtifactIndex('srum-v1')).toBe('srum');
    expect(resolveArtifactIndexForDetails('srum')).toBe('srum');
    const info = getArtifactInfo('srum');
    expect(info.name).toBe('SRUM');
    expect(info.color).toBe('text-amber-500');
    expect(info.icon).toBe(Activity);
  });

  it('registers MpEngineDb so search can filter the mpenginedb Artifact family', () => {
    expect(canonicalArtifactIndex('mpenginedb')).toBe('mpenginedb');
    expect(canonicalArtifactIndex('mpenginedb-v1')).toBe('mpenginedb');
    expect(resolveArtifactIndexForDetails('mpenginedb')).toBe('mpenginedb');
    const info = getArtifactInfo('mpenginedb');
    expect(info.name).toBe('MpEngineDb');
    expect(info.color).toBe('text-rose-500');
    expect(info.icon).toBe(Shield);
  });

  it('registers IIS so search can filter the iis Artifact family', () => {
    expect(canonicalArtifactIndex('iis')).toBe('iis');
    expect(canonicalArtifactIndex('iis-v1')).toBe('iis');
    const info = getArtifactInfo('iis');
    expect(info.name).toBe('IIS');
    expect(info.icon).toBe(Server);
  });

  it('registers Memory so search can filter the memory Artifact family', () => {
    expect(canonicalArtifactIndex('memory')).toBe('memory');
    expect(canonicalArtifactIndex('memory-v1')).toBe('memory');
    expect(resolveArtifactIndexForDetails('memory')).toBe('memory');
    const info = getArtifactInfo('memory');
    expect(info.name).toBe('Memory');
    expect(info.color).toBe('text-cyan-600');
    expect(info.icon).toBe(MemoryStick);
  });
});
