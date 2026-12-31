import { useState, type FormEvent, type KeyboardEvent } from "react";
import { Icon } from "../common/Icon";

const SOFT_LIMIT = 2000; // MAX_INPUT_CHARS default; longer input is blocked server-side (input_validation)
const HARD_LIMIT = 20000; // MAX_REQUEST_CHARS

export function ChatInput({ onSend, disabled }: { onSend: (text: string) => Promise<boolean>; disabled: boolean }) {
  const [text, setText] = useState("");

  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!text.trim() || disabled) return;
    const ok = await onSend(text);
    if (ok) setText("");
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submit();
    }
  };

  const over = text.length > SOFT_LIMIT;
  return (
    <form className="chat-input" onSubmit={(e) => void submit(e)}>
      <label htmlFor="chat-text" className="sr-only">Message</label>
      <div className="composer">
      <textarea id="chat-text" value={text} maxLength={HARD_LIMIT} rows={2} placeholder="Ask about registration, certificates, exams, Erasmus…"
        onChange={(e) => setText(e.target.value)} onKeyDown={onKeyDown} disabled={disabled} autoComplete="off" spellCheck />
      <button type="submit" className="send-btn" disabled={disabled || !text.trim()} aria-label="Send message"><Icon name="send" size={18} /></button>
      </div>
      <div className="chat-input-bar">
        <span className="small muted"><Icon name="lock" size={13} /> Personal data is redacted before it reaches the model or storage · Enter to send, Shift+Enter for a new line</span>
        <span className={over ? "small warn-text" : "small muted"}>
          {text.length} / {SOFT_LIMIT}{over ? " — too long, will be rejected" : ""}
        </span>
      </div>
    </form>
  );
}
