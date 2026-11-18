import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import { EventDetail } from '../../src/features/detail/EventDetail';
import { HexView } from '../../src/components/HexView';
import { StackTrace } from '../../src/components/StackTrace';
import { isPlatformFrame, findCallSiteIndex } from '../../src/lib/stack';
import { SessionProvider } from '../../src/state/session-store';
import { DEFAULT_FILTERS, type SessionStoreState } from '../../src/state/session-reducer';
import type { ParsedEvent } from '../../src/lib/parse';

function createMockState(
  events: ParsedEvent[],
  selectedId: number | null = null,
  options: { logRawKeys?: boolean; maxLoggedBytes?: number } = {},
): SessionStoreState {
  return {
    session: {
      fileName: 'test.jsonl',
      events,
      errors: [],
      meta: {
        package: 'com.example.bank',
        device_id: 'emulator-5554',
        mode: 'spawn',
        framework: 'dalvik',
        tool_version: '0.1.0',
        frida_version: '17.21.0',
        limits: {
          max_events_per_hook: 500,
          max_logged_bytes: options.maxLoggedBytes ?? 512,
        },
        log_raw_keys: options.logRawKeys ?? true,
        enabled_hooks: ['crypto.cipher_init'],
        disabled_hooks: [],
        interrupted: false,
        damaged: false,
        multipleSessions: false,
      },
      stats: {
        categories: { crypto: { count: 1, capped: false } },
        hooks: { 'crypto.cipher_init': { count: 1, capped: false } },
        algorithms: [],
        tamperChecks: [],
        disabledHooks: [],
        toolNotes: [],
      },
    },
    tab: 'timeline',
    filters: DEFAULT_FILTERS,
    selectedEventId: selectedId,
  };
}

describe('StackTrace component and call site detection', () => {
  it('correctly classifies platform vs app stack frames', () => {
    expect(isPlatformFrame('java.lang.reflect.Method.invoke(Native Method)')).toBe(true);
    expect(isPlatformFrame('javax.crypto.Cipher.init(Cipher.java:123)')).toBe(true);
    expect(isPlatformFrame('android.app.Activity.onCreate(Activity.java:456)')).toBe(true);
    expect(isPlatformFrame('androidx.appcompat.app.AppCompatActivity.onCreate(AppCompatActivity.java:789)')).toBe(true);
    expect(isPlatformFrame('com.android.internal.os.ZygoteInit.main(ZygoteInit.java:100)')).toBe(true);
    expect(isPlatformFrame('dalvik.system.VMRuntime.getRuntime()')).toBe(true);
    expect(isPlatformFrame('kotlin.coroutines.jvm.internal.BaseContinuationImpl')).toBe(true);

    // App frames
    expect(isPlatformFrame('com.example.bank.crypto.KeyManager.encrypt(KeyManager.kt:42)')).toBe(false);
    expect(isPlatformFrame('com.bank.network.ApiClient.request(ApiClient.java:88)')).toBe(false);
  });

  it('detects the first app frame as the call site', () => {
    const trace = [
      'javax.crypto.Cipher.init(Native Method)',
      'javax.crypto.Cipher.init(Cipher.java:123)',
      'com.example.bank.crypto.KeyManager.encrypt(KeyManager.kt:42)',
      'com.example.bank.ui.LoginViewModel.login(LoginViewModel.kt:15)',
      'android.view.View.performClick(View.java:7125)',
    ];

    const callSiteIdx = findCallSiteIndex(trace);
    expect(callSiteIdx).toBe(2);
    expect(trace[callSiteIdx]).toContain('com.example.bank.crypto.KeyManager.encrypt');
  });

  it('renders collapsed call site by default and expands full trace on click', () => {
    const trace = [
      'javax.crypto.Cipher.init(Cipher.java:123)',
      'com.example.bank.crypto.KeyManager.encrypt(KeyManager.kt:42)',
      'android.app.Activity.onCreate(Activity.java:456)',
    ];

    render(<StackTrace stackTrace={trace} />);

    // Shows call site in collapsed view
    expect(screen.getByText(/KeyManager\.kt:42/)).toBeTruthy();
    expect(screen.getByText(/Call site/i)).toBeTruthy();

    // Click expand
    const toggleButton = screen.getByRole('button', { name: /stack trace \(3 frames\)/i });
    fireEvent.click(toggleButton);

    // Now all 3 frames are visible in expanded list
    expect(screen.getByText(/Cipher\.java:123/)).toBeTruthy();
    expect(screen.getByText(/Activity\.java:456/)).toBeTruthy();

    // Toggle is wired to the (keyboard-scrollable) frames region
    const region = screen.getByRole('region', { name: /full stack trace/i });
    expect(toggleButton.getAttribute('aria-controls')).toBe(region.id);
    expect(region.getAttribute('tabindex')).toBe('0');
  });
});

describe('HexView component', () => {
  it('renders hex dump and toggles ASCII column with localStorage preference', () => {
    localStorage.clear();
    const hex = '48656c6c6f'; // "Hello"

    render(<HexView rawHex={hex} title="test_hex" />);

    // Hex and ASCII visible
    expect(screen.getByText('test_hex')).toBeTruthy();
    expect(screen.getByText(/Hello/)).toBeTruthy();

    // Toggle ASCII off
    const toggle = screen.getByRole('switch', { name: /ASCII on/i });
    fireEvent.click(toggle);

    // ASCII column hidden
    expect(screen.queryByText(/Hello/)).toBeNull();
    expect(localStorage.getItem('viewer:hex_show_ascii')).toBe('false');

    // Toggle ASCII on again
    fireEvent.click(screen.getByRole('switch', { name: /ASCII off/i }));
    expect(screen.getByText(/Hello/)).toBeTruthy();
    expect(localStorage.getItem('viewer:hex_show_ascii')).toBe('true');
  });

  it('copies the bytes as standard Base64', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    render(<HexView rawHex="48656c6c6f" title="data_hex" />);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /copy base64/i }));
    });
    expect(writeText).toHaveBeenCalledWith('SGVsbG8=');
  });

  it('downloads the raw bytes as <title>.bin via an in-memory blob URL', async () => {
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    let captured: Blob | null = null;
    URL.createObjectURL = vi.fn((b: Blob) => {
      captured = b;
      return 'blob:mock';
    }) as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function (this: HTMLAnchorElement) {
        expect(this.download).toBe('key_hex.bin');
        expect(this.href).toBe('blob:mock');
      });

    try {
      render(<HexView rawHex="000102ff" title="key_hex" />);
      fireEvent.click(screen.getByRole('button', { name: /download \.bin/i }));

      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(captured).not.toBeNull();
      const buf = await new Promise<ArrayBuffer>((resolve) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.readAsArrayBuffer(captured!);
      });
      expect(Array.from(new Uint8Array(buf))).toEqual([0x00, 0x01, 0x02, 0xff]);

      // The blob URL is revoked right after the download starts
      await new Promise((r) => setTimeout(r, 0));
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:mock');
    } finally {
      clickSpy.mockRestore();
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
    }
  });

  it('disables Download .bin for an empty buffer', () => {
    render(<HexView rawHex="" title="iv_hex" />);
    expect(
      (screen.getByRole('button', { name: /download \.bin/i }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it('renders truncation marker when isTruncated is true', () => {
    render(<HexView rawHex="01020304" isTruncated={true} limit={512} />);
    expect(screen.getByText(/⚠ truncated at 512 bytes/i)).toBeTruthy();
  });
});

describe('EventDetail component', () => {
  beforeEach(() => {
    // Mock clipboard writeText
    Object.assign(navigator, {
      clipboard: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders cipher_init event with opmode, key, IV, and HexViews', () => {
    const event: ParsedEvent = {
      id: 10,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: {
        opmode: 'ENCRYPT',
        key_hex: '00112233445566778899aabbccddeeff',
        iv_hex: '0102030405060708090a0b0c0d0e0f10',
      },
      stack_trace: [
        'javax.crypto.Cipher.init(Cipher.java:100)',
        'com.example.bank.crypto.CipherHelper.encrypt(CipherHelper.java:25)',
      ],
    };

    const state = createMockState([event], 10);

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    // Hook and target
    expect(screen.getByText('crypto.cipher_init')).toBeTruthy();
    expect(screen.getByText('javax.crypto.Cipher.init')).toBeTruthy();

    // Scalar argument
    expect(screen.getByText('ENCRYPT')).toBeTruthy();

    // HexViews for key and iv
    expect(screen.getByText('key_hex')).toBeTruthy();
    expect(screen.getByText('iv_hex')).toBeTruthy();
  });

  it('displays truncated banner when key_hex is marked in truncated array', () => {
    const event: ParsedEvent = {
      id: 11,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: {
        opmode: 'ENCRYPT',
        key_hex: 'aa'.repeat(600),
      },
      truncated: ['args.key_hex'],
    };

    const state = createMockState([event], 11, { maxLoggedBytes: 512 });

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    expect(screen.getByText(/⚠ truncated at 512 bytes/i)).toBeTruthy();
  });

  it('displays "key not logged (log_raw_keys: false)" when raw keys logging is disabled and key is absent', () => {
    const event: ParsedEvent = {
      id: 12,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: {
        opmode: 'ENCRYPT',
        algorithm: 'AES',
      },
    };

    const state = createMockState([event], 12, { logRawKeys: false });

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    expect(screen.getByText(/key not logged \(log_raw_keys: false\)/i)).toBeTruthy();
  });

  it('renders unknown hook with generic view and notice', () => {
    const event: ParsedEvent = {
      id: 13,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'custom.proprietary_crypto',
      class: 'com.vendor.SecurityModule',
      method: 'doSpecial',
      args: {
        seed: '998877',
        mode_flag: true,
      },
    };

    const state = createMockState([event], 13);

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    expect(screen.getByText(/args did not match the expected shape/i)).toBeTruthy();
    expect(screen.getByText('seed:')).toBeTruthy();
    expect(screen.getByText('998877')).toBeTruthy();
  });

  it('prevents XSS: renders arbitrary HTML strings strictly as plain text', () => {
    const xssPayload = '<img src="x" onerror="alert(1)">';
    const event: ParsedEvent = {
      id: 14,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: xssPayload,
      method: 'init',
      args: {
        opmode: xssPayload,
      },
    };

    const state = createMockState([event], 14);

    const { container } = render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    // There should be NO <img> element in the DOM
    expect(container.querySelector('img')).toBeNull();

    // The text content should literally match the raw string safely
    expect(screen.getByText(xssPayload)).toBeTruthy();
  });

  it('copies JSON to clipboard when clicking Copy JSON button', async () => {
    const event: ParsedEvent = {
      id: 15,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: { opmode: 'ENCRYPT' },
    };

    const state = createMockState([event], 15);

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} />
      </SessionProvider>,
    );

    const copyBtn = screen.getByRole('button', { name: /copy json/i });
    await act(async () => {
      fireEvent.click(copyBtn);
    });

    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      JSON.stringify(event, null, 2),
    );
  });

  it('invokes onClose when pressing Escape or clicking close button', () => {
    const event: ParsedEvent = {
      id: 16,
      timestamp: '2026-10-30T10:15:03.123Z',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: { opmode: 'ENCRYPT' },
    };

    const onClose = vi.fn();
    const state = createMockState([event], 16);

    render(
      <SessionProvider initialValue={state}>
        <EventDetail event={event} onClose={onClose} />
      </SessionProvider>,
    );

    const closeBtn = screen.getByRole('button', { name: /close detail pane/i });
    fireEvent.click(closeBtn);
    expect(onClose).toHaveBeenCalled();

    // Test Escape key
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});
