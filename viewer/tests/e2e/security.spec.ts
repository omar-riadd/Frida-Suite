import { test, expect, type Request } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test.describe('Security & Offline Sandboxing', () => {
  test('enforces offline CSP: zero external requests and no CSP violations during full session triage', async ({
    page,
  }) => {
    const requests: Request[] = [];
    const cspErrors: string[] = [];
    const pageErrors: Error[] = [];

    page.on('request', (req) => {
      requests.push(req);
    });

    page.on('console', (msg) => {
      const text = msg.text();
      if (
        text.toLowerCase().includes('content security policy') ||
        text.toLowerCase().includes('violates the following')
      ) {
        cspErrors.push(text);
      }
    });

    page.on('pageerror', (err) => {
      pageErrors.push(err);
    });

    // 1. Visit application
    await page.goto('/');
    await expect(page).toHaveTitle(/viewer/i);

    // Verify CSP meta tag exists in DOM
    const cspMeta = page.locator('meta[http-equiv="Content-Security-Policy"]');
    await expect(cspMeta).toHaveAttribute(
      'content',
      /default-src 'self'; connect-src 'none';/,
    );

    // 2. Load small.jsonl fixture
    const dropzone = page.locator('input[type="file"]');
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    // 3. Navigate through Overview, Timeline, and Event Detail
    await expect(page.getByText('com.example.bank').first()).toBeVisible();

    const algoRow = page.getByRole('button', { name: /AES\/CBC\/PKCS5Padding/i });
    await algoRow.click();

    const listbox = page.getByRole('listbox', { name: /events timeline/i });
    await expect(listbox).toBeVisible();

    await listbox.focus();
    await page.keyboard.press('ArrowDown');

    const detailRegion = page.getByRole('region', { name: /event details/i });
    await expect(detailRegion).toBeVisible();

    // 4. Assert zero external network requests
    for (const req of requests) {
      const url = req.url();
      const isLocalHost =
        url.startsWith('http://127.0.0.1:4173/') ||
        url.startsWith('http://localhost:4173/');
      const isDataOrBlob = url.startsWith('data:') || url.startsWith('blob:');

      expect(
        isLocalHost || isDataOrBlob,
        `Unexpected external network request detected: ${url}`,
      ).toBe(true);
    }

    // 5. Assert zero CSP violation errors or page runtime errors
    expect(cspErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('enforces in-memory session isolation: zero session/event leaks in localStorage or sessionStorage', async ({
    page,
  }) => {
    await page.goto('/');

    const dropzone = page.locator('input[type="file"]');
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    // Wait until parsed
    await expect(page.getByText('com.example.bank').first()).toBeVisible();

    // Inspect localStorage and sessionStorage
    const storage = await page.evaluate(() => {
      const local: Record<string, string> = {};
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k) local[k] = localStorage.getItem(k) ?? '';
      }

      const session: Record<string, string> = {};
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k) session[k] = sessionStorage.getItem(k) ?? '';
      }

      return { local, session };
    });

    // Session storage must be completely empty
    expect(Object.keys(storage.session)).toHaveLength(0);

    // Local storage must not contain any session data or sensitive strings
    // Must match STORAGE_KEY in src/components/HexView.tsx (the only persisted preference)
    const allowedKeys = new Set(['viewer:hex_show_ascii']);
    for (const [key, value] of Object.entries(storage.local)) {
      expect(
        allowedKeys.has(key),
        `Unexpected key found in localStorage: ${key}`,
      ).toBe(true);

      expect(value).not.toContain('com.example.bank');
      expect(value).not.toContain('3a1f318a-43dd-44cb-892a-bbaf4515fd68');
      expect(value).not.toContain('AES/CBC/PKCS5Padding');
    }
  });
});
