import { useMemo, useRef, useState, type FormEvent } from "react";
import { ROLE_LABELS, ROLE_SENSITIVITY, ROLES, SENSITIVITIES } from "../../../models/constants";
import type { UploadInput } from "../../../models/services/documentService";
import type { Role, Sensitivity } from "../../../models/types";

const ACCEPT = ".txt,.md,.pdf,text/plain,text/markdown,application/pdf";

/** Client-side mirror of access_policy.normalize_access_metadata (hint only; the server enforces). */
export function accessProblem(roles: Role[], sens: Sensitivity): string | null {
  const set = new Set<Role>([...roles, "admin"]);
  for (const r of set) {
    if (!ROLE_SENSITIVITY[r].includes(sens)) return `Role "${r}" may not access ${sens} documents.`;
  }
  if (sens === "public" && !set.has("student")) return "Public documents must include the student role.";
  return null;
}

export function UploadForm({ userRole, maxUploadMb, uploading, onUpload }: {
  userRole: Role; maxUploadMb: number; uploading: boolean; onUpload: (input: UploadInput) => Promise<boolean>;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [roles, setRoles] = useState<Role[]>(["staff", "admin"]);
  const [sensitivity, setSensitivity] = useState<Sensitivity>("internal");
  const [lang, setLang] = useState<"el" | "en">("el");
  const fileRef = useRef<HTMLInputElement | null>(null);

  const allowedSens = SENSITIVITIES.filter((s) => userRole === "admin" || s !== "confidential");
  const problem = useMemo(() => accessProblem(roles, sensitivity), [roles, sensitivity]);
  const tooBig = file !== null && file.size > maxUploadMb * 1024 * 1024;

  const toggleRole = (r: Role) => {
    if (r === "admin") return; // admin is always included
    setRoles((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]));
  };

  const onSensitivity = (s: Sensitivity) => {
    setSensitivity(s);
    // Sensible defaults that satisfy the access policy.
    if (s === "public") setRoles(["student", "staff", "admin"]);
    if (s === "internal") setRoles(["staff", "admin"]);
    if (s === "confidential") setRoles(["admin"]);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file || problem || tooBig) return;
    const ok = await onUpload({ file, title, allowedRoles: ROLES.filter((r) => roles.includes(r) || r === "admin"), sensitivity, lang });
    if (ok) {
      setFile(null);
      setTitle("");
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  return (
    <form className="card form" onSubmit={(e) => void submit(e)}>
      <header className="card-head">
        <h3>Upload document</h3>
        <p className="muted small">.txt, .md or .pdf up to {maxUploadMb} MB. Files are type/magic-checked, chunked and scanned for prompt injection; suspicious chunks are quarantined and never indexed.</p>
      </header>
      <div className="form-row">
        <label htmlFor="up-file">File</label>
        <input id="up-file" ref={fileRef} type="file" accept={ACCEPT} required onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        {tooBig && <span className="field-error">File exceeds {maxUploadMb} MB.</span>}
      </div>
      <div className="form-row">
        <label htmlFor="up-title">Title <span className="muted">(optional)</span></label>
        <input id="up-title" type="text" maxLength={255} value={title} onChange={(e) => setTitle(e.target.value)} lang="el" />
      </div>
      <div className="form-grid">
        <div className="form-row">
          <label htmlFor="up-sens">Sensitivity</label>
          <select id="up-sens" value={sensitivity} onChange={(e) => onSensitivity(e.target.value as Sensitivity)}>
            {allowedSens.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div className="form-row">
          <label htmlFor="up-lang">Language</label>
          <select id="up-lang" value={lang} onChange={(e) => setLang(e.target.value as "el" | "en")}>
            <option value="el">Greek (el)</option>
            <option value="en">English (en)</option>
          </select>
        </div>
      </div>
      <fieldset className="form-row">
        <legend>Allowed roles</legend>
        <div className="checkbox-row">
          {ROLES.map((r) => (
            <label key={r} className="checkbox">
              <input type="checkbox" checked={r === "admin" || roles.includes(r)} disabled={r === "admin"} onChange={() => toggleRole(r)} />
              {ROLE_LABELS[r]}{r === "admin" ? " (always)" : ""}
            </label>
          ))}
        </div>
      </fieldset>
      {problem && <div className="field-error" role="alert">{problem}</div>}
      <button type="submit" className="btn btn-primary" disabled={!file || !!problem || tooBig || uploading}>
        {uploading ? "Uploading & scanning…" : "Upload"}
      </button>
    </form>
  );
}
