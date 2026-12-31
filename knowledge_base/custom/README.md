# custom/ – drop-in folder for your own documents

Put your own `.md`, `.txt` or `.pdf` files here (this README is ignored by the loader).

* Without metadata, a file is ingested with the fail-safe defaults from `../manifest.yaml`:
  **staff + admin, sensitivity `internal`** (students will NOT see it).
* To make a file public, either add YAML front-matter (see `_EXAMPLE_front_matter.md`), create a
  sidecar `<file>.meta.yaml`, or add an entry to `../manifest.yaml`.
* Names starting with `_` or `.` are ignored.

Re-ingest with `docker compose exec backend python -m app.cli.manage ingest-kb` (or restart the
backend when `KB_AUTO_SEED=true`). Full guide: `docs/knowledge-base.md`.
