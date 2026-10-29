/**
 * Stack trace parsing and classification utilities.
 */

const PLATFORM_PREFIXES = [
  'java.',
  'javax.',
  'android.',
  'androidx.',
  'com.android.',
  'dalvik.',
  'kotlin.',
];

/**
 * Returns true if the stack frame belongs to the Android / Java runtime framework.
 */
export function isPlatformFrame(frame: string): boolean {
  const clean = frame.trim().replace(/^at\s+/, '');
  return PLATFORM_PREFIXES.some((prefix) => clean.startsWith(prefix));
}

/**
 * Finds the index of the first non-platform frame representing the caller within the app.
 * Returns -1 if no app frame is detected.
 */
export function findCallSiteIndex(frames: string[]): number {
  for (let i = 0; i < frames.length; i++) {
    if (!isPlatformFrame(frames[i])) {
      return i;
    }
  }
  return -1;
}
