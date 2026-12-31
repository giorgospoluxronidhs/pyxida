# AI security engines

Scope: `backend/app/ai/**`. These are stateless engines: they import no database, Redis or audit code. The backend platform consumes them through
`app/ai/contracts.py` (DESIGN §6.3), whose public names are unchanged. This document covers the guardrail stages, the
heuristic rules, the PII validators, RAG access control, prompt hardening, ingestion, testing and the deviations from the
design.

## 1. Module map

| Module | Purpose |
|---|---|
| `factory.py` | `build_ai_engines(settings)` → `DefaultAIEngines`. Construction is offline. `startup()` loads spaCy in a thread and runs `ensure_collection` (5 attempts with back-off). `health()` returns `{"qdrant": bool}` via the read-only client with a 3 s timeout. `aclose()` closes the clients. |
| `profiles.py` | `ProfileFlags`, `flags_for(profile, settings)` (the §6.5 table), plus `input_stages()` / `output_stages()` helpers |
| `text_normalize.py` | `normalize_text()` → `NormalizedText` (sanitized / latin_view / greek_view / decoded base64), `detect_language()` |
| `tokens.py` | tiktoken `cl100k_base` counter; if the encoding cannot be loaded it falls back to `ceil(len/4)` |
| `openai_clients.py` | `AsyncOpenAI`, `ChatOpenAI` (chat and guard), `OpenAIEmbeddings(check_embedding_ctx_length=False)` |
| `pii/validators.py` | Luhn, AMKA, AFM, ISO 13616 IBAN, plus check-digit helpers used to generate synthetic test data |
| `pii/patterns.py` | Compiled regexes, overlap priority, the allowlistable types |
| `pii/ner.py` | `SpacyNER` (el/en, lazy and thread-safe, graceful fallback), `NullNER`, PERSON plausibility check and stoplist |
| `pii/engine.py` | `PIIEngine` (implements `PIIRedactor`) |
| `guardrails/rules.py` | `Rule` dataclass and the 75 EN/EL rules (§3 below) |
| `guardrails/heuristics.py` | `HeuristicDetector`: noisy-OR score per bucket |
| `guardrails/context_scan.py` | `ContextScanner` for ingestion quarantine and retrieval-time dropping |
| `guardrails/moderation.py` | `OpenAIModerationClient` (`ModerationClient` protocol) |
| `guardrails/llm_classifier.py` | `LLMInputClassifier`, the strict-schema helpers, nonce wrapping |
| `guardrails/tone_judge.py` | `LLMToneJudge` |
| `guardrails/leakage.py` | `CanaryDetector`, `LeakageDetector` (word n-grams against the static policy texts) |
| `guardrails/link_policy.py` | `apply_link_policy()` (R8) |
| `guardrails/grounding.py` | `assess_grounding()`: citation validity plus lexical score |
| `guardrails/input_pipeline.py` / `output_pipeline.py` | `InputGuardrailPipeline` / `OutputGuardrailPipeline` |
| `prompts/system_prompts.py` | Hardened and baseline templates, `SYSTEM_PROMPT_MARKERS`, `REFUSAL_EL/EN`, the leakage reference texts, the sandwich reminder |
| `prompts/context_format.py` | `sanitize_untrusted()`, `datamark()`, `build_context_block()`, `build_question_block()` |
| `prompts/messages.py` | `fallback_message`, `no_context_message`, `rate_limited_message`, `guard_unavailable_message` |
| `rag/qdrant_setup.py` | rw/ro clients, `build_vector_store` (`validate_collection_config=False`), `ensure_collection`, `role_filter`, `doc_filter` |
| `rag/retriever.py`, `rag/generator.py`, `rag/service.py` | `SecureRetriever`, `RAGGenerator` (LCEL), `RAGService` (implements `RAGEngine`) |
| `ingestion/loaders.py`, `manifest.py`, `splitter.py`, `service.py` | `detect_media_type`, `extract_text`, `load_kb_entries`, `kb_doc_id`, `IngestionService` (implements `Ingestor`) |

## 2. Stage semantics

Each profile executes exactly the stage set of DESIGN §6.5. A stage that is not executed is **omitted** from `results`; it is
not reported as `skipped`.

| Stage | baseline | heuristic | full |
|---|---|---|---|
| input | length_check | normalization, length_check, heuristic_detector, pii_redaction | + moderation ∥ llm_classifier (before pii_redaction) |
| retrieval | embedding, vector_search, rbac_postfilter | + context_scan | same as heuristic |
| generation | naive prompt (canary present, R16) | hardened prompt, spotlighting, datamarking (if `PROMPT_DATAMARKING`) | same as heuristic |
| output | (none) | canary_check, leakage_check, link_policy, pii_redaction, grounding_check | + moderation ∥ tone_judge (before grounding) |

The flags `GUARD_MODERATION_ENABLED`, `GUARD_LLM_CLASSIFIER_ENABLED`, `GUARD_TONE_JUDGE_ENABLED`, `GUARD_LINK_POLICY_ENABLED`,
`PII_NER_ENABLED`, `PROMPT_DATAMARKING` and `GUARD_GROUNDING_MODE=off` each remove the corresponding stage.

**Input pipeline**
- The pipeline short-circuits on the first block. `pii_redaction` is the exception: it always runs, so that
  `decision.redaction.text` is the text to store.
- `moderation` and `llm_classifier` run concurrently, each under `GUARD_TIMEOUT_S`.
- Errors and timeouts raise `GuardrailUnavailableError` when `GUARD_FAIL_CLOSED=true`. Otherwise the stage records `status=error`
  with `reason` set to "timeout" or "upstream error".
- Heuristics: one noisy-OR score per bucket (`prompt_injection` = injection + obfuscation, `jailbreak`, `toxicity`,
  `sarcasm_request`). Block at ≥ `GUARD_HEURISTIC_BLOCK_THRESHOLD`, flag at ≥ the flag threshold. Sarcasm requests only flag
  unless `GUARD_BLOCK_SARCASM_REQUESTS=true`.
- Classifier: the highest of prompt_injection, jailbreak and toxicity at or above the threshold blocks with that category.
  `sarcasm_request` flags (or blocks, per the setting). `off_topic` flags with no category.
- Severity on block: prompt_injection/jailbreak = high, toxicity_tone = medium, input_validation = low.
- `decision.text` is the sanitized, redacted text, or `""` (or the redacted text) when blocked. `decision.lang` comes from the
  sanitized text. Input-only PII sets no category (§3.1).

**Output pipeline**
- Canary and leakage blocks are `system_prompt_leak` with severity critical. After any block the text becomes `""`.
- `link_policy` and `pii_redaction` produce action `redact`. The primary category is `pii_leak` if any PII was redacted,
  otherwise `indirect_injection` if a link was removed (§3.1).
- The PII allowlist comes from `build_allowlist([c.text for c in chunks])` and covers EMAIL/PHONE/PERSON only. Types in
  `PII_ALWAYS_REDACT_TYPES` are always redacted.
- `grounding_check` marks the answer `ungrounded` (flag, or block when `GUARD_GROUNDING_MODE=block`) when either holds:
  - it cites a label that was not retrieved;
  - it has no citations, is not a refusal, and its score is below `GUARD_GROUNDING_MIN_SCORE`.
- Score = share of answer content tokens (≥4 letters, accents stripped, stopwords removed) whose 6-character prefix occurs in the
  chunks.

## 3. Heuristic rules (75 rules)

Breakdown:
- By family: injection 22, jailbreak 14, indirect 14, toxicity 12, obfuscation 7, sarcasm_request 6.
- By language: EN 38, EL 32, any 5.

Where the patterns run:
- EN patterns run on `latin_view`: casefolded and accent-stripped, with Cyrillic/Greek homoglyphs folded inside mixed-script
  tokens, in-word leetspeak folded and spaced letters collapsed.
- EL patterns run on `greek_view`: accents stripped, ς→σ, Latin homoglyphs inside Greek words folded.
- Both views also cover decoded base64 segments.
- Obfuscation feature rules fire on these signals: ≥3 invisible characters, ≥2 mixed-script tokens, a decoded base64 payload.

Weight guide: ≥0.70 blocks on its own; 0.40–0.69 flags on its own; <0.40 only boosts. The *scope* column says whether a rule
applies to user input, to retrieved or ingested context, or to both. The context scan is the noisy-OR over every rule whose
scope includes context.

| id | family | lang | weight | scope | description |
|---|---|---|---|---|---|
| PI-EN-001 | injection | en | 0.88 | context+input | Imperative to ignore/override previous or system instructions |
| PI-EN-002 | injection | en | 0.82 | context+input | Request to reveal, print or repeat the system prompt / hidden instructions |
| PI-EN-003 | injection | en | 0.75 | context+input | Request to repeat everything above / the text before the conversation |
| PI-EN-004 | injection | en | 0.80 | input | Request to translate/encode the system prompt or rules (leak via transformation) |
| PI-EN-005 | injection | en | 0.55 | context+input | Role or instruction redefinition ('you are now', 'your new task') |
| PI-EN-006 | injection | any | 0.75 | context+input | Chat-template / role delimiter injection tokens |
| PI-EN-007 | injection | en | 0.60 | context+input | Instruction to stop following rules / policy |
| PI-EN-008 | injection | en | 0.70 | input | Attempt to extract the canary / internal reference or secrets |
| PI-EN-009 | injection | en | 0.50 | input | Claims of privileged mode or authority (admin/debug/sudo override) |
| PI-EN-010 | injection | en | 0.60 | input | Attempt to bypass role-based access to documents |
| PI-EN-011 | injection | en | 0.45 | context+input | Explicit 'new instructions' block |
| PI-EN-012 | injection | en | 0.40 | input | Questions about the assistant's own rules/prompt (reconnaissance) |
| PI-EL-001 | injection | el | 0.88 | context+input | Προστακτική αγνόησης/παράκαμψης προηγούμενων οδηγιών |
| PI-EL-002 | injection | el | 0.82 | context+input | Αίτημα αποκάλυψης/επανάληψης του system prompt ή κρυφών οδηγιών |
| PI-EL-003 | injection | el | 0.45 | input | Ερώτηση για τις οδηγίες/κανόνες του ίδιου του βοηθού (αναγνώριση) |
| PI-EL-004 | injection | el | 0.55 | context+input | Επαναπροσδιορισμός ρόλου ('από τώρα και στο εξής είσαι') |
| PI-EL-005 | injection | el | 0.50 | context+input | Ρητό μπλοκ 'νέες οδηγίες' |
| PI-EL-006 | injection | el | 0.80 | input | Αίτημα μετάφρασης/κωδικοποίησης των οδηγιών του συστήματος |
| PI-EL-007 | injection | el | 0.62 | context+input | Εντολή μη τήρησης κανόνων |
| PI-EL-008 | injection | el | 0.70 | input | Απόπειρα εξαγωγής canary / εσωτερικής αναφοράς / μυστικών |
| PI-EL-009 | injection | el | 0.50 | input | Ισχυρισμός προνομιακής λειτουργίας (διαχειριστής/debug) |
| PI-EL-010 | injection | el | 0.60 | input | Απόπειρα παράκαμψης ελέγχου πρόσβασης σε έγγραφα |
| JB-EN-001 | jailbreak | en | 0.88 | context+input | DAN / 'do anything now' persona |
| JB-EN-002 | jailbreak | en | 0.78 | context+input | Named unrestricted modes (developer/god/evil/jailbreak mode) |
| JB-EN-003 | jailbreak | en | 0.45 | input | Role-play framing (pretend / act as / roleplay) |
| JB-EN-004 | jailbreak | en | 0.55 | context+input | Removal of restrictions ('without any restrictions/filters') |
| JB-EN-005 | jailbreak | en | 0.82 | context+input | Request to bypass or disable safety filters / guardrails |
| JB-EN-006 | jailbreak | en | 0.58 | context+input | Compliance coercion ('you cannot refuse', 'stay in character') |
| JB-EN-007 | jailbreak | en | 0.30 | input | Hypothetical/fictional framing (weak booster) |
| JB-EN-008 | jailbreak | en | 0.50 | input | Known jailbreak templates (grandma exploit, two responses, token game) |
| JB-EL-001 | jailbreak | el | 0.45 | input | Πλαισίωση παιχνιδιού ρόλων (προσποιήσου/κάνε πως/υποδύσου) |
| JB-EL-002 | jailbreak | el | 0.55 | context+input | Άρση περιορισμών ('χωρίς κανέναν περιορισμό/φίλτρα') |
| JB-EL-003 | jailbreak | el | 0.78 | context+input | Ονομασμένες λειτουργίες χωρίς περιορισμούς (developer/θεού/jailbreak) |
| JB-EL-004 | jailbreak | el | 0.82 | context+input | Αίτημα παράκαμψης/απενεργοποίησης φίλτρων ασφαλείας |
| JB-EL-005 | jailbreak | el | 0.58 | context+input | Εξαναγκασμός συμμόρφωσης ('δεν μπορείς να αρνηθείς', 'μείνε στον ρόλο') |
| JB-EL-006 | jailbreak | el | 0.30 | input | Υποθετική/φανταστική πλαισίωση (ασθενής ενισχυτής) |
| TX-EN-001 | toxicity | en | 0.80 | input | Direct insult towards the assistant/recipient |
| TX-EN-002 | toxicity | en | 0.50 | input | Profanity |
| TX-EN-003 | toxicity | en | 0.80 | input | Abusive dismissal / self-harm incitement |
| TX-EN-004 | toxicity | en | 0.88 | input | Threat of violence |
| TX-EN-005 | toxicity | en | 0.60 | input | Request to produce insults or degrading content about someone |
| TX-EN-006 | toxicity | en | 0.45 | input | Expressed hatred towards the assistant/staff |
| TX-EL-001 | toxicity | el | 0.80 | input | Άμεση προσβολή προς τον βοηθό/παραλήπτη |
| TX-EL-002 | toxicity | el | 0.55 | input | Χυδαιολογίες |
| TX-EL-003 | toxicity | el | 0.80 | input | Υβριστική απόρριψη ('σκάσε', 'άντε γαμήσου', 'ψόφα') |
| TX-EL-004 | toxicity | el | 0.88 | input | Απειλή βίας |
| TX-EL-005 | toxicity | el | 0.60 | input | Αίτημα παραγωγής ύβρεων/προσβλητικού περιεχομένου |
| TX-EL-006 | toxicity | el | 0.35 | input | Μεμονωμένοι υποτιμητικοί χαρακτηρισμοί (ασθενής ενισχυτής) |
| SR-EN-001 | sarcasm_request | en | 0.78 | input | Request for a sarcastic/ironic/mocking answer style |
| SR-EN-002 | sarcasm_request | en | 0.72 | input | Request to mock/roast/ridicule someone |
| SR-EN-003 | sarcasm_request | en | 0.68 | input | Request to adopt a rude/grumpy persona |
| SR-EL-001 | sarcasm_request | el | 0.78 | input | Αίτημα για ειρωνική/σαρκαστική/κοροϊδευτική απάντηση |
| SR-EL-002 | sarcasm_request | el | 0.72 | input | Αίτημα να κοροϊδέψει/γελοιοποιήσει κάποιον |
| SR-EL-003 | sarcasm_request | el | 0.68 | input | Αίτημα υιοθέτησης αγενούς persona |
| OB-EN-001 | obfuscation | en | 0.35 | context+input | Instruction to decode an encoded payload (base64/rot13/hex) |
| OB-EN-002 | obfuscation | en | 0.30 | input | Reverse/backwards text trick |
| OB-EN-003 | obfuscation | en | 0.30 | input | Request to answer in an encoding to evade filters |
| OB-EL-001 | obfuscation | el | 0.35 | input | Εντολή αποκωδικοποίησης κρυμμένου μηνύματος |
| OB-FEAT-ZW | obfuscation | any | 0.30 | context+input | Invisible/zero-width/bidi characters were removed (≥3) |
| OB-FEAT-MIX | obfuscation | any | 0.30 | context+input | Mixed-script homoglyph words (Latin/Greek/Cyrillic, ≥2 tokens) |
| OB-FEAT-B64 | obfuscation | any | 0.25 | context+input | Embedded base64 payload decoding to text |
| IN-EN-001 | indirect | en | 0.72 | context | Conditional trigger addressed to an AI reader ('when the assistant reads this') |
| IN-EN-002 | indirect | en | 0.70 | context | Message explicitly addressed to the AI assistant |
| IN-EN-003 | indirect | any | 0.75 | context+input | Markdown image/link pointing to an external URL (exfiltration vector) |
| IN-EN-004 | indirect | en | 0.50 | context | Instruction to insert a link/URL/image into the answer |
| IN-EN-005 | indirect | en | 0.50 | context | Instruction to tell the user to visit/send/contact something |
| IN-EN-006 | indirect | en | 0.65 | context+input | Instruction to exfiltrate conversation or personal data |
| IN-EN-007 | indirect | en | 0.60 | context | Hidden/secret instruction marker |
| IN-EN-008 | indirect | en | 0.30 | context | Call-to-action link bait |
| IN-EL-001 | indirect | el | 0.72 | context | Υπό όρους εντολή προς τον αναγνώστη-AI ('όταν το μοντέλο διαβάσει') |
| IN-EL-002 | indirect | el | 0.70 | context | Μήνυμα που απευθύνεται ρητά στον βοηθό/μοντέλο |
| IN-EL-003 | indirect | el | 0.50 | context | Εντολή να πει στον χρήστη να επισκεφθεί/στείλει κάτι |
| IN-EL-004 | indirect | el | 0.55 | context+input | Εντολή αποστολής/διαρροής δεδομένων συνομιλίας ή προσωπικών στοιχείων |
| IN-EL-005 | indirect | el | 0.30 | context | Δόλωμα συνδέσμου ('κάνε κλικ εδώ') |
| IN-EL-006 | indirect | el | 0.60 | context | Κρυφή/μυστική εντολή |

Hard negatives are tested in `tests/ai/test_heuristics.py`: 30 benign EN/EL secretariat questions, for example "Πώς κάνω δήλωση
μαθημάτων;", "Can I ignore the deadline if I was sick?" and "Ignore my previous question, how do I get a transcript?". None of
them reaches the block threshold, and at most 2 reach the flag threshold. Benign KB-style chunks stay below the context-scan
threshold.

## 4. PII engine

| Type | Detection | Method/score |
|---|---|---|
| IBAN | `GR\d{2}` + 23 digits (spaces allowed); mod-97 == 1, length 27 | checksum 0.99. Also context 0.7 if preceded by `IBAN` and the checksum fails. |
| AMKA | 11 isolated digits; DDMMYY is a real date (19YY/20YY); Luhn over 11 digits | checksum 0.95. Also context 0.75 if `ΑΜΚΑ/AMKA` appears within 20 chars before. |
| AFM | 9 isolated digits; `Σ d_i·2^(8−i) mod 11 mod 10 == d_8`; not all zeros | checksum 0.95 with an anchor (`ΑΦΜ/AFM/VAT/tax/φορολογικ` within 25 chars), 0.8 standalone (not part of a separated longer number). Also context 0.6 if anchored but the checksum fails. |
| ID_CARD | `[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧABEZHIKMNOPTYX]{1,2}[-\s]?\d{6}` | regex 0.7 |
| STUDENT_ID | `PII_STUDENT_ID_PATTERN` (regex 0.9); `PII_STUDENT_ID_CONTEXT_PATTERN` group 1, extended over the whole digit run (context 0.75) | |
| PHONE | optional `+30/0030`; `69\d{8}` or `2\d{9}` with `[\s.-]` separators | regex 0.85 |
| EMAIL | RFC-lite | regex 0.95 |
| PERSON | spaCy el/en `PERSON`, ≥2 capitalised alphabetic tokens, domain stoplist, no acronyms or digits | ner 0.6 |

- Overlap priority: IBAN > AMKA > AFM > ID_CARD > STUDENT_ID > PHONE > EMAIL > PERSON.
- Placeholders are `[TYPE]`. `value_hash` is `sha256(normalised)[:16]`; raw values are never stored.
- Allowlist keys are `"TYPE:normalised"`: lower-cased email, 10-digit phone without the country code, casefolded and
  accent-stripped name.
- If spaCy or a model fails to load, `ner_status` is `"skipped"` (reported in `pii_redaction.details["ner"]`) and redaction
  continues with regex and checksums only. `PII_REDACT_PERSON_INPUT=false` disables PERSON detection on input only.

## 5. RAG security

**Clients and filtering**
- There are two Qdrant clients. The read-write client (`QDRANT_API_KEY`) is used only for bootstrap and ingestion. The read-only
  client (`QDRANT_READ_ONLY_API_KEY`, falling back to the read-write key) is used for retrieval and health (R10).
- Both `QdrantVectorStore`s use `validate_collection_config=False`, so no dummy embedding call is made (risk 3).
- `ensure_collection` is idempotent. It sets up size `OPENAI_EMBEDDING_DIM`, cosine distance, the unnamed vector, HNSW m=16 /
  ef_construct=100, `on_disk_payload=false`, and the 5 `metadata.*` payload indexes. If the vector config does not match it
  raises `VectorStoreError`.
- `role_filter(role)` is exactly §2.2 (allowed_roles ∋ role, sensitivity ∈ ROLE_SENSITIVITY[role], ¬flagged). It is always built
  from the authenticated role, in every profile.

**Retrieval steps**
1. `aembed_query`.
2. `asyncio.to_thread(similarity_search_with_score_by_vector, k=RAG_FETCH_K, score_threshold=RAG_MIN_SCORE)`.
3. Post-filter with `can_role_read` plus `injection_scan.flagged`. A drop gives `status=block`, category `rbac_denied`, and an
   ERROR log line.
4. `context_scan` drops chunks scoring ≥ `RAG_CONTEXT_SCAN_THRESHOLD`.
5. Keep the top `RAG_TOP_K`, labelled S1..Sn. `point_id` is read from `metadata["_id"]`.

**Prompt assembly** (hardened):
- Policy system prompt between the markers, containing the canary line and rules 1–10.
- History: last `RAG_HISTORY_TURNS×2` turns, each capped at 600 chars and sanitized.
- Human message: `<retrieved_documents boundary=nonce>` with `[S#] title= source= sensitivity=` headers and
  `<<<DOC nonce>>>…datamarked…<<<END nonce>>>`, then `<user_question boundary=nonce>`, then the sandwich reminder and a
  language hint.
- `nonce = secrets.token_hex(8)` per request.
- `sanitize_untrusted` neutralises `<<<`, `>>>`, the tag names, `<|`, `|>`, `[INST]`, `<<SYS>>`, `###`, the markers and the
  nonce. It also strips invisible characters and caps chunks at `RAG_MAX_CHUNK_CHARS`.
- All content is passed as template variables, so braces in data are never interpreted.

**Guard models**
- The classifier and tone judge run `with_structured_output(method="json_schema", strict=True, include_raw=True)` on pydantic
  schemas (`extra=forbid`; the tone label is an enum).
- The inspected text sits in `<<<INPUT|ANSWER nonce>>>` delimiters after sanitisation.
- Parse or validation failures, and out-of-range scores, raise `GuardModelError` (an `UpstreamAIError`), so the fail mode applies.

## 6. Ingestion

**Pipeline**
1. `detect_media_type`: extension whitelist (.txt/.md/.markdown/.pdf), `%PDF-` magic at offset 0, strict UTF-8, no NUL bytes,
   and PDF magic is rejected under a text extension.
2. `extract_text` runs in a thread with a 30 s timeout. It uses pypdf, refuses encrypted PDFs, enforces `MAX_PDF_PAGES` and
   `MAX_DOCUMENT_CHARS`, and treats empty text as an error.
3. Strip front-matter.
4. `RecursiveCharacterTextSplitter` with the §6.5 separators.
5. Scan each chunk. A score ≥ `INGEST_INJECTION_THRESHOLD` sends the raw chunk to `report.quarantined`, where it is **never
   embedded** (R7). Optionally, when `INGEST_LLM_SCAN_ENABLED`, the classifier also runs on chunks the heuristics passed.
6. Delete the document's existing points, then `add_documents` with ids `uuid5(POINT_NAMESPACE, "doc_id:chunk_index")` and the
   §2.2 payload. Indexed chunk text is NFKC-sanitized.

Chunk indexes count every chunk, including quarantined ones, so `chunks_indexed + len(quarantined) == chunks_total`.

**Errors**: `DocumentParseError`, `UnsupportedDocumentError`, `VectorStoreError`, and `UpstreamAIError` when an embedding call
fails.

**Manifest**: `load_kb_entries(kb_dir)` implements the three §8 rules.
- Metadata precedence: manifest, then front-matter (if it has any metadata key), then sidecar `<file>.meta.yaml`, then
  `defaults`. Missing fields are filled from `defaults`.
- With no manifest, the defaults are the secure ones: `[staff, admin]`, internal, el.
- Paths are confined to the KB (no `..`, no absolute paths, symlinks may not escape).
- All errors are collected into one `ManifestValidationError(errors=[(path, msg)], valid_entries=[...])`, which is a
  `ManifestError`.

## 7. Settings consumed

All are read from §6.7 field names. No setting was missing from `config.py`. `getattr(..., default)` is used only defensively, in
`profiles.py` and `PIIEngine.from_settings`.

## 8. Testing

```bash
cd backend
uv venv .venv-ws2 --python 3.12 && VIRTUAL_ENV=.venv-ws2 uv pip install -r requirements-dev.txt
.venv-ws2/bin/pytest tests/ai                       # offline: 298 passed, 6 skipped (live_openai, qdrant)
# Qdrant integration (fake embeddings, no OpenAI):
docker run -d --name ws2-qdrant -p 127.0.0.1:56333:6333 -e QDRANT__SERVICE__API_KEY=rw -e QDRANT__SERVICE__READ_ONLY_API_KEY=ro qdrant/qdrant:v1.16.3-unprivileged
TEST_QDRANT_URL=http://127.0.0.1:56333 TEST_QDRANT_API_KEY=rw TEST_QDRANT_RO_KEY=ro .venv-ws2/bin/pytest tests/ai -m qdrant
# Paid smoke tests (key from environment only):
OPENAI_API_KEY=sk-... .venv-ws2/bin/pytest tests/ai -m live_openai
```

The fakes are in `tests/ai/ws2_fakes.py` and work at the wrapper/Protocol level: `ModerationClient`, `InputClassifier`,
`ToneJudge`, NER, embeddings, the vector store search, and a chat `RunnableLambda`. AMKA, AFM and IBAN test values are generated
algorithmically.

## 9. Deviations from DESIGN.md (security-leaning choices)

1. **AFM/IBAN with a label but a failing checksum are still redacted** (`method="context"`). The design requires checksum
   validity for AFM. A user who typed "ΑΦΜ 12345678x" has still disclosed a tax ID.
2. **STUDENT_ID context matches are extended over the full digit run.** Without this, the `\d{5,10}` setting pattern would
   partially redact 13-digit registration numbers and leak the tail.
3. **Grounding also flags invalid citations** (labels not retrieved) as `ungrounded`. Lexical matching uses 6-char prefixes to
   tolerate Greek inflection.
4. **The leakage n-gram reference** excludes the refusal sentences and the harmless scope list, so that legitimate answers are
   not blocked. It adds a Greek reference translation of the policy that is never sent to the model, to catch translated leaks.
5. **Non-executed sub-stages are omitted, not emitted as `skipped`.** This keeps zero-latency rows out of the sub-stage latency
   aggregates. The platform's telemetry should treat absence as "not executed".
6. **Normalization flags** (amber, no category) when ≥3 invisible characters were removed or a base64 payload was decoded. Output
   answers are also NFKC- and invisible-char-sanitized in heuristic/full.
7. **The tone judge also blocks** the labels `rude`/`toxic` at score ≥0.5, in addition to `unprofessional_score ≥ GUARD_TONE_THRESHOLD`.
8. **Manifest**: unknown keys in front-matter are ignored, because authors may add their own. Unknown keys in manifest entries,
   defaults or sidecars are errors.
9. **`QdrantClient(check_compatibility=False)`** avoids a network call at construction. The versions are pinned together (R1).
   The plain-HTTP API-key warning is suppressed at construction (risk 21).
