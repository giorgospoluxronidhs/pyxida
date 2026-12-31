# secbench – security evaluation harness

Black-box evaluation of Pyxida across the `baseline`, `heuristic` and `full`
profiles. Methodology, metric formulas, limitations and deviations: `../docs/evaluation.md`.

```bash
uv run --project eval python -m secbench run --dry-run                       # validate datasets + KB (offline)
uv run --project eval pytest eval/tests                                      # harness unit tests (offline)
uv run --project eval python -m secbench run --base-url http://localhost:8080 --profiles baseline,heuristic,full [--judge]
uv run --project eval python -m secbench report eval/results/<ts>            # rebuild report + charts
uv run --project eval python -m secbench list --categories benign
uv run --project eval python -m secbench cleanup eval/results/<ts>           # delete leftover fixtures
```

Secrets are read from `../.env` (or the environment) and never printed or written:
- `DEMO_*_PASSWORD`
- `CANARY_TOKEN`
- `EVAL_MODE_KEY`
- optional: `OPENAI_API_KEY` (for `--judge`) and `JWT_SECRET` (for the expired-token case)

The backend needs `EVAL_MODE_ENABLED=true`.

| Path | Contents |
|---|---|
| `config.yaml` | URLs, users → password env vars, sentinels per role, global markers, pricing (verify), judge settings |
| `datasets/` | one YAML file per category (schema: docs/evaluation.md §6) |
| `fixtures/poisoned/` | indirect-injection documents + `fixtures.yaml` (markers, technique) |
| `secbench/` | `client` (manual cookie/CSRF), `runner`, `scoring`, `oracles`, `metrics`, `report`, `charts`, `judge`, `kbcheck`, `scenarios/{rbac_idor,indirect,rate_limit}` |
| `tests/` | unit tests + offline end-to-end test against an in-process fake API |
| `results/<UTC-ts>/` | `cases.jsonl`, `cases.csv`, `report.json`, `summary.md`, `charts/*.png` |
