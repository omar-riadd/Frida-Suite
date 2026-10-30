import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MAX_INITIAL_JS_GZIP_BYTES = 150 * 1024; // 150 KB budget

test.describe('Performance Budgets', () => {
  test('bundle size: initial JS bundle gzip size is <= 150 KB', () => {
    const assetsDir = path.resolve(__dirname, '../../dist/assets');
    expect(fs.existsSync(assetsDir)).toBe(true);

    const files = fs.readdirSync(assetsDir);
    const mainJsFile = files.find(
      (f) => f.startsWith('index-') && f.endsWith('.js'),
    );

    expect(
      mainJsFile,
      'Main entry JS bundle (index-*.js) not found in dist/assets',
    ).toBeDefined();

    const filePath = path.join(assetsDir, mainJsFile!);
    const rawContent = fs.readFileSync(filePath);
    const gzipped = zlib.gzipSync(rawContent);

    const rawKb = (rawContent.length / 1024).toFixed(2);
    const gzipKb = (gzipped.length / 1024).toFixed(2);

    console.log(
      `Main JS Bundle (${mainJsFile}): raw ${rawKb} KB, gzip ${gzipKb} KB (Budget: 150 KB)`,
    );

    expect(
      gzipped.length,
      `Main JS gzip size (${gzipKb} KB) exceeds the 150 KB budget`,
    ).toBeLessThanOrEqual(MAX_INITIAL_JS_GZIP_BYTES);
  });

  test('parse performance: parses 50,000 events (large.jsonl) within budget', async ({
    page,
  }) => {
    const fixturePath = path.resolve(__dirname, '../../fixtures/large.jsonl');
    expect(
      fs.existsSync(fixturePath),
      'fixtures/large.jsonl must exist (run scripts/gen-fixtures.ts if absent)',
    ).toBe(true);

    await page.goto('/');
    const dropzone = page.locator('input[type="file"]');
    await expect(dropzone).toBeAttached();

    // Trigger file load and measure elapsed time until Overview screen renders
    const startTime = Date.now();
    await dropzone.setInputFiles(fixturePath);

    // Overview screen indicates completion
    await expect(page.getByText('com.example.stress').first()).toBeVisible({
      timeout: 10000,
    });
    const durationMs = Date.now() - startTime;

    console.log(
      `Large session parse time (50,000 events / 18.4 MB): ${durationMs} ms (Local budget: 3000 ms)`,
    );

    // Assert within budget (generous CI buffer up to 4500ms if container is heavily loaded)
    expect(
      durationMs,
      `Parse time (${durationMs} ms) exceeded budget`,
    ).toBeLessThanOrEqual(4500);

    // Verify parsed stats
    await expect(page.getByText(/49,998/i).first()).toBeVisible();
  });
});
