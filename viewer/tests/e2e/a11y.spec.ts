import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];

test.describe('Accessibility Audits (WCAG 2.2 AA)', () => {
  test('S1 Load Screen has zero WCAG 2.2 AA violations', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('input[type="file"]')).toBeAttached();

    const results = await new AxeBuilder({ page })
      .withTags(WCAG_TAGS)
      .analyze();

    expect(results.violations).toEqual([]);
  });

  test('S2 Overview Screen has zero WCAG 2.2 AA violations', async ({ page }) => {
    await page.goto('/');
    const dropzone = page.locator('input[type="file"]');
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    await expect(page.getByText('com.example.bank').first()).toBeVisible();
    await expect(page.getByRole('tab', { name: /overview/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );

    const results = await new AxeBuilder({ page })
      .withTags(WCAG_TAGS)
      .analyze();

    expect(results.violations).toEqual([]);
  });

  test('S3 Timeline Screen has zero WCAG 2.2 AA violations', async ({ page }) => {
    await page.goto('/');
    const dropzone = page.locator('input[type="file"]');
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    const timelineTab = page.getByRole('tab', { name: /timeline/i });
    await timelineTab.click();
    await expect(timelineTab).toHaveAttribute('aria-selected', 'true');

    const listbox = page.getByRole('listbox', { name: /events timeline/i });
    await expect(listbox).toBeVisible();

    const results = await new AxeBuilder({ page })
      .withTags(WCAG_TAGS)
      .analyze();

    expect(results.violations).toEqual([]);
  });

  test('S4 Event Detail Pane has zero WCAG 2.2 AA violations', async ({ page }) => {
    await page.goto('/');
    const dropzone = page.locator('input[type="file"]');
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    await dropzone.setInputFiles(fixturePath);

    const timelineTab = page.getByRole('tab', { name: /timeline/i });
    await timelineTab.click();

    const listbox = page.getByRole('listbox', { name: /events timeline/i });
    await expect(listbox).toBeVisible();

    // Select the first event using keyboard ArrowDown
    await listbox.focus();
    await page.keyboard.press('ArrowDown');

    const detailRegion = page.getByRole('region', { name: /event details/i });
    await expect(detailRegion).toBeVisible();

    const results = await new AxeBuilder({ page })
      .withTags(WCAG_TAGS)
      .analyze();

    expect(results.violations).toEqual([]);
  });
});
