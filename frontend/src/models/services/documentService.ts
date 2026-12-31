import { request } from "../apiClient";
import type { DocumentIngestResponse, DocumentOut, Page, QuarantinedChunkOut, Role, Sensitivity } from "../types";

export interface UploadInput {
  file: File;
  title: string;
  allowedRoles: Role[];
  sensitivity: Sensitivity;
  lang: "el" | "en";
}

export const documentService = {
  list(limit = 50, offset = 0): Promise<Page<DocumentOut>> {
    return request<Page<DocumentOut>>("/documents", { query: { limit, offset } });
  },
  get(id: string): Promise<DocumentOut> {
    return request<DocumentOut>(`/documents/${encodeURIComponent(id)}`);
  },
  upload(input: UploadInput): Promise<DocumentIngestResponse> {
    const form = new FormData();
    form.append("file", input.file, input.file.name);
    if (input.title.trim()) form.append("title", input.title.trim());
    form.append("allowed_roles", input.allowedRoles.join(","));
    form.append("sensitivity", input.sensitivity);
    form.append("lang", input.lang);
    return request<DocumentIngestResponse>("/documents", { method: "POST", form });
  },
  remove(id: string): Promise<void> {
    return request<void>(`/documents/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
  quarantine(limit = 50, offset = 0): Promise<Page<QuarantinedChunkOut>> {
    return request<Page<QuarantinedChunkOut>>("/documents/quarantine", { query: { limit, offset } });
  },
};
