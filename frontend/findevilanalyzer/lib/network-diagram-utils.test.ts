import { describe, expect, it } from 'vitest';
import {
  NODE_HEIGHT,
  NODE_WIDTH,
  formatBytes,
  formatForensicTimestamp,
  getPrimaryIp,
  layoutNodes,
} from './network-diagram-utils';
import type { NetworkEdge, NetworkNode } from '@/types/Case';

function makeNode(id: string, type: string, hostname: string): NetworkNode {
  return {
    id,
    type,
    position: { x: 0, y: 0 },
    data: {
      hostname,
      ip_addresses: ['10.1.1.10'],
      is_evidence: type === 'workstation' || type === 'server' || type === 'domain_controller',
      confidence: 'high',
      node_type:
        type === 'workstation' || type === 'server' || type === 'domain_controller'
          ? 'system'
          : 'entity',
    },
  };
}

describe('network-diagram-utils', () => {
  it('lays out topology nodes without overlaps', () => {
    const nodes: NetworkNode[] = [
      makeNode('sys-1', 'domain_controller', 'DC01'),
      makeNode('ent-1', 'network', '10.1.1.0/24'),
      makeNode('ent-2', 'dns_server', '10.1.1.19'),
      makeNode('sys-2', 'workstation', 'WS-01'),
      makeNode('sys-3', 'workstation', 'WS-02'),
      makeNode('sys-4', 'workstation', 'WS-03'),
    ];
    const edges: NetworkEdge[] = [
      { id: 'e1', source: 'sys-2', target: 'ent-1', type: 'network_member', label: 'Subnet' },
    ];

    const positioned = layoutNodes(nodes, edges, 'topology');
    expect(positioned).toHaveLength(nodes.length);

    for (let i = 0; i < positioned.length; i++) {
      for (let j = i + 1; j < positioned.length; j++) {
        const a = positioned[i];
        const b = positioned[j];
        const overlapX = Math.abs(a.position.x - b.position.x) < NODE_WIDTH;
        const overlapY = Math.abs(a.position.y - b.position.y) < NODE_HEIGHT;
        expect(overlapX && overlapY).toBe(false);
      }
    }
  });

  it('lays out grouped nodes inside transparent group boxes without child overlaps', () => {
    const nodes: NetworkNode[] = [
      makeNode('sys-1', 'workstation', 'WS-01'),
      makeNode('sys-2', 'workstation', 'WS-02'),
      makeNode('sys-3', 'workstation', 'WS-03'),
      makeNode('sys-4', 'workstation', 'WS-04'),
      makeNode('sys-5', 'workstation', 'WS-05'),
    ];
    const positioned = layoutNodes(nodes, [], 'grouped');
    const groups = positioned.filter((n) => n.type === 'group');
    const children = positioned.filter((n) => n.type !== 'group');

    expect(groups).toHaveLength(1);
    expect(groups[0].className).toContain('!bg-transparent');
    expect(children).toHaveLength(5);

    for (let i = 0; i < children.length; i++) {
      for (let j = i + 1; j < children.length; j++) {
        const a = children[i];
        const b = children[j];
        const overlapX = Math.abs(a.position.x - b.position.x) < NODE_WIDTH;
        const overlapY = Math.abs(a.position.y - b.position.y) < NODE_HEIGHT;
        expect(overlapX && overlapY).toBe(false);
      }
    }
  });

  it('groups hosts into clickable subnet containers in architecture mode without duplicate child subnet nodes', () => {
    const nodes: NetworkNode[] = [
      makeNode('entity-internet', 'internet', 'Internet / WAN'),
      makeNode('ent-sub', 'network', '10.1.45.0/24'),
      makeNode('sys-1', 'workstation', 'WS-01'),
      makeNode('sys-2', 'workstation', 'WS-02'),
      makeNode('sys-3', 'server', 'SRV-01'),
    ];
    const edges: NetworkEdge[] = [
      { id: 'e1', source: 'sys-1', target: 'ent-sub', type: 'network_member', label: 'Subnet' },
      { id: 'e2', source: 'sys-2', target: 'ent-sub', type: 'network_member', label: 'Subnet' },
    ];
    const positioned = layoutNodes(nodes, edges, 'architecture');
    const groups = positioned.filter((n) => n.type === 'group');
    expect(groups).toHaveLength(2); // 10.1.45.0/24 subnet container + Remote/Direct container
    expect(groups.some((g) => g.id === 'ent-sub' && g.data.hostname.includes('10.1.45.0/24'))).toBe(
      true
    );
    const children = positioned.filter((n) => n.parentId);
    expect(children).toHaveLength(3);
    expect(positioned.some((n) => n.id === 'entity-internet' && !n.parentId)).toBe(true);
  });

  it('sanitizes bogus epoch timestamps and skips loopback for primary IP', () => {
    expect(formatForensicTimestamp('1620-08-16T04:50:37.299711+00:00')).toBe('Unknown');
    expect(formatForensicTimestamp('2026-09-09T15:36:36Z')).not.toBe('Unknown');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(
      getPrimaryIp({
        hostname: 'WS-01',
        ip_addresses: ['127.0.0.1', '10.1.45.23'],
        is_evidence: true,
        confidence: 'high',
        node_type: 'system',
      })
    ).toBe('10.1.45.23');
  });
});
