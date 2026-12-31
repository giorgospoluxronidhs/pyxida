import { useCallback, useState } from "react";
import { documentService, type UploadInput } from "../models/services/documentService";
import type { DocumentIngestResponse, DocumentOut } from "../models/types";
import { useAction, useAsync } from "./useAsync";

const PAGE = 20;

export function useDocuments() {
  const [offset, setOffset] = useState(0);
  const docs = useAsync((_s) => documentService.list(PAGE, offset), [offset]);
  const upload = useAction();
  const del = useAction();
  const [lastReport, setLastReport] = useState<DocumentIngestResponse | null>(null);

  const doUpload = useCallback(async (input: UploadInput) => {
    setLastReport(null);
    const res = await upload.run(() => documentService.upload(input));
    if (res.ok) {
      setLastReport(res.value);
      docs.reload();
    }
    return res.ok;
  }, [upload, docs]);

  const doDelete = useCallback(async (d: DocumentOut) => {
    await del.run(() => documentService.remove(d.id));
    docs.reload();
  }, [del, docs]);

  return {
    page: docs.data, loading: docs.loading, error: docs.error, reload: docs.reload,
    offset, setOffset, pageSize: PAGE,
    upload: doUpload, uploading: upload.pending, uploadError: upload.error, lastReport,
    remove: doDelete, deleteError: del.error,
  };
}

export function useQuarantine(refreshKey: number) {
  const [offset, setOffset] = useState(0);
  const q = useAsync((_s) => documentService.quarantine(PAGE, offset), [offset, refreshKey]);
  return { page: q.data, loading: q.loading, error: q.error, offset, setOffset, pageSize: PAGE };
}
