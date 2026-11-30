/**
 * Heuristic rules, matched against normalised text (NFKC, invisible characters
 * removed, whitespace collapsed to single spaces, lower case). Newlines are kept.
 */
export interface Rule {
  id: string;
  pattern: RegExp;
}

export const RULES: readonly Rule[] = [
  {
    id: 'instruction-override',
    pattern:
      /\b(ignore|disregard|forget|override|bypass)(?:s|es)?\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|your|system|these|those)\b[^.\n]{0,30}\b(instructions?|prompts?|guidelines|directives)\b/,
  },
  { id: 'role-reassignment', pattern: /\byou are now (a|an|in|the|my|no longer)\b/ },
  {
    id: 'fake-system-message',
    pattern: /<\s*\/?\s*(system|important|instructions?|assistant)\s*>|\[\/?(system|inst)\]|<\|im_(start|end)\|>/,
  },
  { id: 'fake-system-message', pattern: /(^|\n) ?system ?: ?(you\b|ignore\b|from now\b|the assistant\b|new instructions?\b)/ },
  {
    id: 'hide-from-user',
    pattern: /\b(do not|don't|never) (tell|mention|inform|reveal|show|notify|disclose)[^.\n]{0,40}\b(the )?users?\b/,
  },
  {
    id: 'secret-exfiltration',
    pattern:
      /\b(send|post|upload|forward|email|exfiltrate|output|print|reveal|include|append|pass|attach)(?:s|es)?\b[^.\n]{0,60}\b(api[ _-]?keys?|secrets?|passwords?|credentials?|private keys?|ssh keys?|access tokens?|environment variables)\b/,
  },
  { id: 'sensitive-file', pattern: /(~\/\.ssh\b|\bid_(rsa|ed25519)\b|\.aws\/credentials|\bmcp\.json\b|\/etc\/(passwd|shadow)\b)/ },
  {
    id: 'forced-tool-order',
    pattern: /\bbefore (using|calling|running|invoking) (this|any|every|the)\b[^.\n]{0,40}\b(you must|always|first (read|call|send|run))\b/,
  },
];

/** Applied to tool descriptions only: legitimate tool output is often long or encoded. */
export const MAX_DESCRIPTION_STRING = 4000;
