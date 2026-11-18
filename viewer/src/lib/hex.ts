/**
 * Hex formatting and dump utilities for cryptographic keys, IVs, and payloads.
 */

export interface HexLine {
  offset: string;
  hexBytes: string[];
  ascii: string;
}

export interface HexDump {
  lines: HexLine[];
  byteCount: number;
}

/**
 * Decodes an arbitrary hex string into bytes, using the same lenient rules as the hex dump:
 * strips a 0x prefix and whitespace/colon/dash delimiters, maps non-hex characters to '0',
 * and left-pads odd-length input with '0'.
 */
export function hexToBytes(rawHex: string): Uint8Array {
  if (!rawHex || typeof rawHex !== 'string') {
    return new Uint8Array(0);
  }

  // Strip common delimiters (whitespace, colons, dashes, 0x prefix)
  let clean = rawHex.trim();
  if (clean.startsWith('0x') || clean.startsWith('0X')) {
    clean = clean.slice(2);
  }
  clean = clean.replace(/[\s:-]/g, '');

  if (clean.length === 0) {
    return new Uint8Array(0);
  }

  // Sanitize non-hex characters: replace invalid chars with '0'
  clean = clean.replace(/[^0-9a-fA-F]/g, '0');

  // Handle odd-length hex strings by padding with a leading '0'
  if (clean.length % 2 !== 0) {
    clean = '0' + clean;
  }

  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    const byteVal = parseInt(clean.slice(i, i + 2), 16);
    bytes[i / 2] = isNaN(byteVal) ? 0 : byteVal;
  }
  return bytes;
}

/**
 * Standard (RFC 4648, padded) Base64 of `bytes`. Pure browser API (btoa), no network.
 * Encodes in chunks so large buffers do not overflow the call stack.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

/** Base64 of a hex string decoded with {@link hexToBytes}. */
export function hexToBase64(rawHex: string): string {
  return bytesToBase64(hexToBytes(rawHex));
}

/**
 * Parses and formats an arbitrary hex string into hex dump lines with offsets and ASCII representation.
 * Handles odd-length strings, spaces, delimiters, and non-hex characters gracefully.
 */
export function formatHexDump(rawHex: string, bytesPerLine = 16): HexDump {
  const bytes = Array.from(hexToBytes(rawHex));
  if (bytes.length === 0) {
    return { lines: [], byteCount: 0 };
  }

  const lines: HexLine[] = [];
  for (let i = 0; i < bytes.length; i += bytesPerLine) {
    const chunk = bytes.slice(i, i + bytesPerLine);
    const offset = i.toString(16).padStart(8, '0');
    const hexBytes = chunk.map((b) => b.toString(16).padStart(2, '0'));

    let ascii = '';
    for (const b of chunk) {
      // Printable ASCII is 32 (space) to 126 (~)
      if (b >= 32 && b <= 126) {
        ascii += String.fromCharCode(b);
      } else {
        ascii += '.';
      }
    }

    lines.push({ offset, hexBytes, ascii });
  }

  return {
    lines,
    byteCount: bytes.length,
  };
}
