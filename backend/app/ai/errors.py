class AIEngineError(Exception):
    code = "ai_error"
class UpstreamAIError(AIEngineError):
    code = "upstream_unavailable"
class GuardrailUnavailableError(AIEngineError):
    code = "guardrail_unavailable"
class VectorStoreError(AIEngineError):
    code = "upstream_unavailable"
class DocumentParseError(AIEngineError):
    code = "document_parse_error"
class UnsupportedDocumentError(AIEngineError):
    code = "unsupported_media_type"
class ManifestError(AIEngineError):
    code = "manifest_error"
