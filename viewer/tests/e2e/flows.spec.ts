import { test, expect } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test.describe('End-to-End Triage User Flow', () => {
  test('loads small.jsonl, inspects overview, filters by algorithm, navigates timeline with keyboard, and inspects event detail', async ({
    page,
  }) => {
    // 1. Visit application
    await page.goto('/');
    await expect(page).toHaveTitle(/viewer/i);

    // Verify S1 Load screen
    const dropzone = page.locator('input[type="file"]');
    await expect(dropzone).toBeAttached();

    // 2. Load small.jsonl fixture
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    // 3. Verify S2 Overview screen loads
    await expect(page.getByText('com.example.bank').first()).toBeVisible();
    await expect(page.getByRole('tab', { name: /overview/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );

    // Verify stat cards and algorithm table
    await expect(page.getByText('AES/CBC/PKCS5Padding')).toBeVisible();

    // 4. Click an algorithm row in the Overview table to filter timeline
    const algoRow = page.getByRole('button', { name: /AES\/CBC\/PKCS5Padding/i });
    await algoRow.click();

    // 5. Verify transition to S3 Timeline with filter pre-applied
    await expect(page.getByRole('tab', { name: /timeline/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    const searchInput = page.locator('#timeline-search-input');
    await expect(searchInput).toHaveValue('AES/CBC/PKCS5Padding');

    // 6. Keyboard navigation in Timeline listbox
    const listbox = page.getByRole('listbox', { name: /events timeline/i });
    await expect(listbox).toBeVisible();

    // Focus listbox and use ArrowDown to navigate
    await listbox.focus();
    await page.keyboard.press('ArrowDown');

    // Verify row selection
    const selectedRow = listbox.locator('[role="option"][aria-selected="true"]');
    await expect(selectedRow).toBeVisible();

    // Verify S4 Event Detail Pane displays on desktop
    const detailRegion = page.getByRole('region', { name: /event details/i });
    await expect(detailRegion).toBeVisible();
    await expect(detailRegion.getByText('crypto.cipher_getinstance')).toBeVisible();

    // Press ArrowDown again to move to crypto.cipher_init
    await page.keyboard.press('ArrowDown');
    await expect(detailRegion.getByText('crypto.cipher_init')).toBeVisible();
    await expect(detailRegion.getByText('key_hex')).toBeVisible();

    // 7. Press Escape to deselect and return focus
    await page.keyboard.press('Escape');
    await expect(page.getByText(/no event selected/i)).toBeVisible();
  });
});
