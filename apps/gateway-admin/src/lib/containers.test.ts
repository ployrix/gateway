import { describe, expect, it } from 'vitest';
import { routing, targets, type SeenContainer } from './containers';

const c: SeenContainer = { name: 'shop-web-1', id: 'abc', networks: { shop_default: '172.18.0.3', other: null, v6: 'fd00::3' }, ports: [8080], opted_in: false };

describe('containers', () => {
  it('offers the name, then each address, with each port', () => {
    expect(targets(c)).toEqual(['shop-web-1:8080', '172.18.0.3:8080', '[fd00::3]:8080']);
    expect(targets({ ...c, ports: [], networks: {} })).toEqual(['shop-web-1:80']);
  });
  it('never calls an unlabelled container exposed', () => {
    expect(routing(c).text).toBe('not exposed');
    expect(routing({ ...c, opted_in: true, state: 'refused' }).tone).toBe('bad');
    expect(routing({ ...c, opted_in: true, state: 'routed' }).tone).toBe('ok');
  });
});
