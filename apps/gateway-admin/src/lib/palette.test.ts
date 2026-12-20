import { describe, expect, it } from 'vitest';
import { grouped, isPaletteShortcut, pieces, rank, type Entry } from './palette';

const e = (id: string, title: string, group: Entry['group'] = 'Go to'): Entry => ({ id, title, group, href: `#/${id}` });
const entries = [e('overview', 'Overview'), e('config', 'Configuration'), e('security', 'Security'), e('out', 'Sign out', 'Actions')];

describe('palette', () => {
  it('ranks a prefix above scattered matches and drops non-matches', () => {
    expect(rank('conf', entries).map((r) => r.entry.id)).toEqual(['config']);
    expect(rank('zzz', entries)).toEqual([]);
    expect(rank('ovw', entries)[0]?.entry.id).toBe('overview');
  });
  it('requires every word', () => {
    expect(rank('sign out', entries).map((r) => r.entry.id)).toEqual(['out']);
    expect(rank('sign security', entries)).toEqual([]);
  });
  it('groups in display order', () => {
    expect(grouped(rank('', entries), false).map((g) => g.group)).toEqual(['Go to', 'Actions']);
  });
  it('splits the title into matched pieces', () => {
    expect(pieces('Overview', [0, 1])).toEqual([{ text: 'Ov', hit: true }, { text: 'erview', hit: false }]);
  });
  it('recognises Ctrl/Cmd+K only', () => {
    expect(isPaletteShortcut({ key: 'k', metaKey: true, ctrlKey: false, altKey: false, shiftKey: false })).toBe(true);
    expect(isPaletteShortcut({ key: 'K', metaKey: false, ctrlKey: true, altKey: false, shiftKey: false })).toBe(true);
    expect(isPaletteShortcut({ key: 'k', metaKey: false, ctrlKey: false, altKey: false, shiftKey: false })).toBe(false);
  });
});
