import { CITATION_REGEX, PII_PLACEHOLDER_REGEX } from "./constants";
import type { PiiType } from "./types";

export type TextSegment =
  | { kind: "text"; text: string }
  | { kind: "pii"; text: string; piiType: PiiType | "LINK_REMOVED" }
  | { kind: "citation"; text: string; label: string };

/**
 * Split plain text into text / PII-placeholder / citation segments using the
 * DESIGN 5.3 regexes. The result is rendered exclusively as React text nodes.
 */
export function splitSegments(input: string): TextSegment[] {
  const combined = new RegExp(`${PII_PLACEHOLDER_REGEX.source}|${CITATION_REGEX.source}`, "g");
  const out: TextSegment[] = [];
  let last = 0;
  for (const m of input.matchAll(combined)) {
    const idx = m.index ?? 0;
    if (idx > last) out.push({ kind: "text", text: input.slice(last, idx) });
    if (m[1] !== undefined) {
      out.push({ kind: "pii", text: m[0], piiType: m[1] as PiiType | "LINK_REMOVED" });
    } else if (m[2] !== undefined) {
      out.push({ kind: "citation", text: m[0], label: `S${Number(m[2])}` });
    }
    last = idx + m[0].length;
  }
  if (last < input.length) out.push({ kind: "text", text: input.slice(last) });
  return out;
}

/** "el" when Greek letters are at least 30% of letters (same rule as the backend). */
export function detectLang(text: string): "el" | "en" {
  let greek = 0;
  let letters = 0;
  for (const ch of text) {
    if (/\p{L}/u.test(ch)) {
      letters += 1;
      if (/\p{Script=Greek}/u.test(ch)) greek += 1;
    }
  }
  return letters > 0 && greek / letters >= 0.3 ? "el" : "en";
}
