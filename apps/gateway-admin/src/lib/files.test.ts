import { describe, expect, it } from 'vitest';
import { chosenText } from './files';

const field = (...files: File[]) => ({ files: files as unknown as FileList, value: 'C:\\fakepath\\key.pem' });

describe('a chosen file', () => {
  it('is read, and the same one can be chosen again', async () => {
    const f = field(new File(['PEM'], 'key.pem'));
    expect(await chosenText(f, 1024)).toEqual({ text: 'PEM' });
    // The browser tells nothing about a file that the field still names.
    expect(f.value).toBe('');
  });

  it('says why it cannot be taken', async () => {
    const big = field(new File(['x'.repeat(1025)], 'big.pem'));
    expect(await chosenText(big, 1024)).toBe('big.pem is larger than 1 KiB.');
    expect(big.value).toBe('');
    const locked = new File(['PEM'], 'privkey.pem');
    locked.text = () => Promise.reject(new DOMException('', 'NotReadableError'));
    expect(await chosenText(field(locked), 1024)).toBe('privkey.pem cannot be read. Does your account on this computer have access to it?');
  });

  it('is nothing when the choice was cancelled', async () => {
    expect(await chosenText(field(), 1024)).toBeNull();
  });

  it('can be chosen again in every file field of the panel', () => {
    const pages = import.meta.glob<string>('../**/*.svelte', { query: '?raw', import: 'default', eager: true });
    const fields = Object.entries(pages).filter(([, code]) => code.includes('type="file"'));
    expect(fields.length).toBeGreaterThan(0);
    // Read at once, or emptied before the next choice where the field goes on naming the file.
    for (const [file, code] of fields) expect(code, file).toMatch(/chosenText\(|onclick=\{forget\}/);
  });
});
