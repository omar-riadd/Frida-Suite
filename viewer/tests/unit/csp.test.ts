import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { OFFLINE_CSP, offlineCspPlugin } from '../../vite.config';

function directives(csp: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const part of csp.split(';')) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name) map.set(name, values);
  }
  return map;
}

describe('offline production CSP', () => {
  const d = directives(OFFLINE_CSP);

  it('blocks all network egress', () => {
    expect(d.get('connect-src')).toEqual(["'none'"]);
    expect(d.get('form-action')).toEqual(["'none'"]);
    expect(d.get('object-src')).toEqual(["'none'"]);
    // Keeps the prefix the e2e security spec asserts on
    expect(OFFLINE_CSP.startsWith("default-src 'self'; connect-src 'none';")).toBe(true);
  });

  it('declares style-src explicitly, without unsafe-inline', () => {
    expect(d.get('style-src')).toEqual(["'self'"]);
    expect(d.get('script-src')).toEqual(["'self'"]);
    expect(d.get('worker-src')).toEqual(["'self'"]);
    expect(OFFLINE_CSP).not.toContain('unsafe-inline');
    expect(OFFLINE_CSP).not.toContain('unsafe-eval');
  });

  it('is injected into index.html by the build plugin', () => {
    const plugin = offlineCspPlugin();
    const transform = plugin.transformIndexHtml as (html: string) => string;
    const out = transform('<html><head><title>x</title></head></html>');
    expect(out).toContain(`<meta http-equiv="Content-Security-Policy" content="${OFFLINE_CSP}">`);
  });

  it('source never relies on CSP-governed inline styles (<style> / style attribute strings)', () => {
    const srcDir = path.resolve(__dirname, '../../src');
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(p);
        else if (/\.(tsx?|html)$/.test(entry.name)) {
          const text = fs.readFileSync(p, 'utf8');
          // style="..." string attributes / <style> elements / setAttribute('style', ...)
          if (/style="|<style[\s>]|setAttribute\(\s*['"]style['"]/.test(text)) offenders.push(p);
        }
      }
    };
    walk(srcDir);
    const indexHtml = fs.readFileSync(path.resolve(__dirname, '../../index.html'), 'utf8');
    if (/style="|<style[\s>]/.test(indexHtml)) offenders.push('index.html');
    expect(offenders).toEqual([]);
  });
});
