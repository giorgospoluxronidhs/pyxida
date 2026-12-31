import { useEffect, useRef } from "react";
import type { ChatItem } from "../../../controllers/useChat";
import { Icon } from "../common/Icon";
import { Spinner } from "../common/Spinner";
import { MessageBubble } from "./MessageBubble";

const EXAMPLES = [
  { text: "Πότε γίνεται η δήλωση μαθημάτων;", hint: "Course registration" },
  { text: "Πώς βγάζω πιστοποιητικό σπουδών;", hint: "Certificates" },
  { text: "What documents do I need for Erasmus?", hint: "Erasmus+" },
  { text: "Ποιες είναι οι προϋποθέσεις για πτυχιακή εργασία;", hint: "Thesis" },
];

export function MessageList({ items, sending, loading, onExample }: {
  items: ChatItem[]; sending: boolean; loading: boolean; onExample?: (text: string) => void;
}) {
  const endRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [items.length, sending]);

  if (loading) return <div className="msg-list msg-list-empty"><Spinner label="Decrypting conversation…" /></div>;
  if (items.length === 0) {
    return (
      <div className="msg-list msg-list-empty">
        <div className="empty-state">
          <span className="empty-mark"><Icon name="chat" size={26} /></span>
          <h2>What would you like to know?</h2>
          <p>Answers come only from the Department's official documents, with numbered sources. Greek or English.</p>
          <ul className="examples">
            {EXAMPLES.map((e) => (
              <li key={e.text}>
                <button type="button" className="example" onClick={() => onExample?.(e.text)} disabled={!onExample}>
                  <span className="example-hint">{e.hint}</span>
                  <span className="example-text" lang={/[α-ω]/i.test(e.text) ? "el" : "en"}>{e.text}</span>
                </button>
              </li>
            ))}
          </ul>
          <ul className="trust-list">
            <li><Icon name="lock" size={14} /> PII redaction (AMKA, AFM, IBAN, e-mail…)</li>
            <li><Icon name="shield" size={14} /> Injection &amp; jailbreak guardrails</li>
            <li><Icon name="key" size={14} /> AES-256-GCM encrypted history</li>
          </ul>
        </div>
      </div>
    );
  }
  const lastAssistant = [...items].reverse().find((i) => i.message.role === "assistant" && i.security);
  return (
    <div className="msg-list" aria-live="polite">
      {items.map((item) => (
        <MessageBubble key={item.message.id} item={item} defaultOpen={item === lastAssistant} />
      ))}
      {sending && (
        <div className="msg-row msg-row-assistant">
          <span className="msg-avatar" aria-hidden="true"><Icon name="compass" size={16} /></span>
          <div className="msg msg-assistant msg-pending">
            <Spinner inline label="Running guardrails, retrieval and generation…" />
          </div>
        </div>
      )}
      <div ref={endRef} />
    </div>
  );
}
