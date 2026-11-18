/**
 * Saves bytes as a local file. Works under the offline CSP: the Blob lives in memory and
 * is handed to the browser's download manager through a same-document blob: URL, so no
 * network request (connect-src 'none') is involved.
 */
export function downloadBytes(bytes: Uint8Array, fileName: string): void {
  // Copy into a fresh ArrayBuffer-backed view so the Blob never aliases a shared buffer.
  const blob = new Blob([bytes.slice()], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.rel = 'noopener';
  document.body.appendChild(a);
  try {
    a.click();
  } finally {
    a.remove();
    // Revoke on the next tick so the download has started before the URL goes away.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

/** Turns an arbitrary label (e.g. an arg key such as "key_hex") into a safe file name stem. */
export function safeFileStem(label: string | undefined, fallback = 'bytes'): string {
  const stem = (label ?? '').trim().replace(/[^\w.-]+/g, '_').replace(/^\.+/, '');
  return stem.length > 0 ? stem.slice(0, 80) : fallback;
}
