import { describe, expect, it } from 'vitest';
import { child, crumbs, parent } from './browse';

describe('browse', () => {
  it('walks up and down', () => {
    expect(parent('')).toBeNull();
    expect(parent('shop')).toBe('');
    expect(parent('shop/public')).toBe('shop');
    expect(child('', 'shop')).toBe('shop');
    expect(child('shop', 'public')).toBe('shop/public');
    expect(crumbs('shop/public')).toEqual([['shop', 'shop'], ['public', 'shop/public']]);
  });
});
