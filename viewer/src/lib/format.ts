/**
 * Timestamp and identifier formatting utilities for the timeline and event views.
 */

/**
 * Formats an ISO 8601 timestamp string into local time format HH:mm:ss.SSS.
 * Falls back to original string if unparseable.
 */
export function formatTimestampLocal(isoString: string): string {
  const date = new Date(isoString);
  if (isNaN(date.getTime())) {
    return isoString;
  }
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  const seconds = String(date.getSeconds()).padStart(2, '0');
  const ms = String(date.getMilliseconds()).padStart(3, '0');
  return `${hours}:${minutes}:${seconds}.${ms}`;
}

/**
 * Formats an ISO 8601 timestamp string into UTC ISO string for tooltip display.
 */
export function formatTimestampUtc(isoString: string): string {
  const date = new Date(isoString);
  if (isNaN(date.getTime())) {
    return isoString;
  }
  return `UTC: ${date.toISOString()}`;
}

/**
 * Extracts the sub-hook name after the first dot (e.g. "cipher_init" from "crypto.cipher_init").
 * If there is no dot, returns the entire hook string.
 */
export function shortHookName(hook: string): string {
  const dotIndex = hook.indexOf('.');
  if (dotIndex === -1) {
    return hook;
  }
  return hook.slice(dotIndex + 1);
}

/**
 * Formats a count with thousands separators (e.g., "1,204").
 */
export function formatCount(num: number): string {
  return num.toLocaleString('en-US');
}
