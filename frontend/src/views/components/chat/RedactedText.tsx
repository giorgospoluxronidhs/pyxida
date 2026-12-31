import { Fragment, useMemo } from "react";
import { PII_LABELS } from "../../../models/constants";
import { splitSegments } from "../../../models/textSegments";

/**
 * Renders untrusted model/user text. Everything becomes React text nodes:
 * no HTML, no markdown, no images, no auto-linking. PII placeholders and
 * [S#] citations are highlighted using the DESIGN 5.3 regexes.
 */
export function RedactedText({ text, knownLabels, onCitation }: {
  text: string;
  knownLabels?: ReadonlySet<string>;
  onCitation?: (label: string) => void;
}) {
  const segments = useMemo(() => splitSegments(text), [text]);
  return (
    <>
      {segments.map((s, i) => {
        if (s.kind === "text") return <Fragment key={i}>{s.text}</Fragment>;
        if (s.kind === "pii") {
          const isLink = s.piiType === "LINK_REMOVED";
          return (
            <mark key={i} className={isLink ? "pii-chip pii-link" : "pii-chip"} title={`Redacted: ${PII_LABELS[s.piiType]}`}>
              {s.text}
            </mark>
          );
        }
        const known = knownLabels?.has(s.label) ?? false;
        if (onCitation && known) {
          return (
            <button key={i} type="button" className="cite-chip" onClick={() => onCitation(s.label)} title={`Show source ${s.label}`}>
              {s.label}
            </button>
          );
        }
        return (
          <span key={i} className={known ? "cite-chip" : "cite-chip cite-unknown"} title={known ? `Source ${s.label}` : "Citation not among returned sources"}>
            {s.label}
          </span>
        );
      })}
    </>
  );
}
