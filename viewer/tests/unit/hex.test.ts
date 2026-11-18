import { describe, it, expect } from 'vitest';
import { formatHexDump, hexToBytes, hexToBase64, bytesToBase64 } from '../../src/lib/hex';

describe('hexToBytes / Base64', () => {
  it('decodes hex with delimiters and 0x prefix into bytes', () => {
    expect(Array.from(hexToBytes('0x48:65-6c 6c6f'))).toEqual([0x48, 0x65, 0x6c, 0x6c, 0x6f]);
    expect(Array.from(hexToBytes('f'))).toEqual([0x0f]);
    expect(hexToBytes('')).toHaveLength(0);
  });

  it('produces standard padded Base64 for known vectors', () => {
    expect(hexToBase64('48656c6c6f')).toBe('SGVsbG8='); // "Hello"
    expect(hexToBase64('000102ff')).toBe('AAEC/w==');
    expect(hexToBase64('00112233445566778899aabbccddeeff')).toBe('ABEiM0RVZneImaq7zN3u/w==');
    expect(hexToBase64('')).toBe('');
  });

  it('encodes large buffers without overflowing the call stack', () => {
    const big = new Uint8Array(200_000).fill(0xab);
    const b64 = bytesToBase64(big);
    expect(b64.length).toBe(Math.ceil(big.length / 3) * 4);
    expect(atob(b64).charCodeAt(199_999)).toBe(0xab);
  });
});

describe('formatHexDump', () => {
  it('formats standard hex string into 16-byte lines with offset and ASCII', () => {
    // 16 bytes: 00..0f
    const hex = '000102030405060708090a0b0c0d0e0f';
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(16);
    expect(dump.lines).toHaveLength(1);
    expect(dump.lines[0].offset).toBe('00000000');
    expect(dump.lines[0].hexBytes).toEqual([
      '00', '01', '02', '03', '04', '05', '06', '07',
      '08', '09', '0a', '0b', '0c', '0d', '0e', '0f',
    ]);
    // Non-printable control characters represented as '.'
    expect(dump.lines[0].ascii).toBe('................');
  });

  it('renders printable ASCII characters correctly', () => {
    // "Hello World!" in hex: 48 65 6c 6c 6f 20 57 6f 72 6c 64 21
    const hex = '48656c6c6f20576f726c6421';
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(12);
    expect(dump.lines[0].ascii).toBe('Hello World!');
  });

  it('splits multiline buffers across 16-byte boundaries', () => {
    // 34 bytes (should produce 3 lines: 16, 16, 2)
    const hex = 'aa'.repeat(34);
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(34);
    expect(dump.lines).toHaveLength(3);
    expect(dump.lines[0].offset).toBe('00000000');
    expect(dump.lines[0].hexBytes).toHaveLength(16);
    expect(dump.lines[1].offset).toBe('00000010');
    expect(dump.lines[1].hexBytes).toHaveLength(16);
    expect(dump.lines[2].offset).toBe('00000020');
    expect(dump.lines[2].hexBytes).toHaveLength(2);
  });

  it('handles odd-length hex strings by padding leading nibble', () => {
    const hex = 'abc'; // 3 chars -> padded to '0abc'
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(2);
    expect(dump.lines[0].hexBytes).toEqual(['0a', 'bc']);
  });

  it('prepends 0 to single nibble hex input', () => {
    const dump = formatHexDump('f');
    expect(dump.byteCount).toBe(1);
    expect(dump.lines[0].hexBytes).toEqual(['0f']);
  });

  it('strips delimiters, 0x prefixes, spaces, and colons', () => {
    const hex = '0xDE:AD:BE:EF 01 02';
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(6);
    expect(dump.lines[0].hexBytes).toEqual(['de', 'ad', 'be', 'ef', '01', '02']);
  });

  it('handles non-hex characters gracefully by replacing them with 0', () => {
    const hex = 'zzff'; // 'zz' non-hex -> '00ff'
    const dump = formatHexDump(hex);

    expect(dump.byteCount).toBe(2);
    expect(dump.lines[0].hexBytes).toEqual(['00', 'ff']);
  });

  it('returns empty lines array for empty or non-string inputs', () => {
    expect(formatHexDump('')).toEqual({ lines: [], byteCount: 0 });
    expect(formatHexDump('   ')).toEqual({ lines: [], byteCount: 0 });
    expect(formatHexDump(null as unknown as string)).toEqual({ lines: [], byteCount: 0 });
  });
});
