/** Session logs are JSON Lines; also allow the common .ndjson / .txt spellings. */
const ACCEPTED_EXTENSIONS = ['.jsonl', '.ndjson', '.txt'];

export function isAcceptedSessionFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return ACCEPTED_EXTENSIONS.some((ext) => lower.endsWith(ext));
}
