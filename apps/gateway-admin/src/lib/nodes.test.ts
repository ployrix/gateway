import { describe, expect, it } from 'vitest';
import type { NodeState } from './api';
import { addressProblem, certificate, contentState, nodeState, remoteNameProblem, syncSummary, limitsState } from './nodes';

const base: NodeState = { name: 'b', address: '127.0.0.1:9902', kind: 'local', reachable: true, generation: 3, revision: 'admin-4', sequence: 4, node_id: null, ready: true, in_sync: true, error: null, cert_not_after: null, warnings: [] };

describe('nodes', () => {
  it('reads a node state', () => {
    expect(nodeState(base)).toEqual({ tone: 'ok', text: 'In sync' });
    expect(nodeState({ ...base, in_sync: false }).text).toBe('Drift');
    expect(nodeState({ ...base, ready: false }).text).toBe('Not ready');
    expect(nodeState({ ...base, reachable: false, in_sync: false }).text).toBe('Unreachable');
  });

  it('summarizes a sync', () => {
    expect(
      syncSummary([
        { name: 'a', outcome: 'applied', error: null },
        { name: 'b', outcome: 'failed', error: 'refused: bad' },
        { name: 'c', outcome: 'not_tried', error: 'stopped after a node failed' },
      ]),
    ).toBe('1 updated, 0 already in sync, b failed: refused: bad, 1 not tried.');
  });

  it('says what a node waits for', () => {
    expect(
      syncSummary([
        { name: 'a', outcome: 'waiting', error: 'its releases take longer; they are sent first' },
        { name: 'b', outcome: 'applied', error: null },
      ]),
    ).toBe('1 updated, 0 already in sync, 1 waiting: its releases take longer; they are sent first.');
  });

  it('says why nodes were held', () => {
    expect(
      syncSummary([
        { name: 'a', outcome: 'held', error: 'not served here: route llm' },
        { name: 'b', outcome: 'held', error: 'not served here: route llm' },
      ]),
    ).toBe('0 updated, 0 already in sync, 2 held: not served here: route llm.');
  });

  it('reads a remote certificate', () => {
    const now = 1_000_000;
    expect(certificate(base, now)).toBeNull();
    expect(certificate({ ...base, kind: 'remote', cert_not_after: now + 60 * 86_400 }, now)).toEqual({ text: '60 days left', tone: 'ok' });
    expect(certificate({ ...base, kind: 'remote', cert_not_after: now + 10 * 86_400 }, now)?.tone).toBe('warn');
    expect(certificate({ ...base, kind: 'remote', cert_not_after: now - 1 }, now)).toEqual({ text: 'Expired', tone: 'bad' });
  });

  it('checks invite fields like the server', () => {
    expect(remoteNameProblem('edge-2')).toBeNull();
    for (const bad of ['', 'Edge', 'a_b', '-a', 'a-', 'x'.repeat(64)]) expect(remoteNameProblem(bad)).not.toBeNull();
    expect(addressProblem('10.0.0.12:9901')).toBeNull();
    expect(addressProblem('node.example.net:9901')).toBeNull();
    expect(addressProblem('[fd00::2]:9901')).toBeNull();
    for (const bad of ['10.0.0.12', 'host:0', 'host:70000', 'a b:1', 'http://x:1']) expect(addressProblem(bad)).not.toBeNull();
  });

  it('reads the site content of a node', () => {
    expect(contentState(base)).toBeNull();
    expect(contentState({ ...base, content: { needed: 1, present: 1, missing: [] } })).toEqual({ tone: 'ok', text: '1 release in sync' });
    expect(contentState({ ...base, content: { needed: 1, present: 1, missing: [], shared: true } })?.text).toBe('Shared folder');
    const missing = contentState({ ...base, content: { needed: 5, present: 1, missing: ['a/1', 'a/2', 'b/3', 'c/4'] } });
    expect(missing).toEqual({ tone: 'warn', text: 'Missing 4 of 5', detail: 'a/1, a/2, b/3 and 1 more' });
    const problem = contentState({ ...base, content: { needed: 1, present: 0, missing: ['a/1'], problem: 'the node has no content folder' } });
    expect(problem).toEqual({ tone: 'bad', text: 'Cannot sync', detail: 'the node has no content folder' });
  });
});

describe('limitsState', () => {
  it('says whether limits count together, and why not', () => {
    expect(limitsState(base)).toBeNull();
    expect(limitsState({ ...base, limits: { shared: true } })).toEqual({ tone: 'ok', text: 'Shared' });
    expect(limitsState({ ...base, limits: { shared: false, problem: 'no answer within 3 s' } })).toEqual({
      tone: 'warn',
      text: 'On its own',
      detail: 'no answer within 3 s',
    });
  });
});
