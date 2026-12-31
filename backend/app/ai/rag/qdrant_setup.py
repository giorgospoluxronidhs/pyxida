"""Qdrant clients (read-write / read-only), collection bootstrap, payload indexes and role filter (§2.2)."""
from __future__ import annotations

import logging
import warnings
from typing import Any

from langchain_core.embeddings import Embeddings
from langchain_qdrant import QdrantVectorStore
from qdrant_client import QdrantClient, models

from app.ai.errors import VectorStoreError
from app.core.access_policy import ROLE_SENSITIVITY
from app.core.enums import Role

log = logging.getLogger(__name__)

# LangChain nests payload under "metadata." (risk 2).
PAYLOAD_INDEXES: tuple[tuple[str, models.PayloadSchemaType], ...] = (
    ("metadata.allowed_roles", models.PayloadSchemaType.KEYWORD),
    ("metadata.doc_id", models.PayloadSchemaType.KEYWORD),
    ("metadata.sensitivity", models.PayloadSchemaType.KEYWORD),
    ("metadata.injection_scan.flagged", models.PayloadSchemaType.BOOL),
    ("metadata.sha256", models.PayloadSchemaType.KEYWORD),
)


def build_qdrant_client(settings: Any, *, read_only: bool) -> QdrantClient:
    key = settings.qdrant_ro_key if read_only else settings.qdrant_api_key
    with warnings.catch_warnings():
        # Plain HTTP with an API key on the internal-only `data` network is accepted (risk 21).
        warnings.filterwarnings("ignore", message="Api key is used with an insecure connection")
        return QdrantClient(
            url=settings.qdrant_url,
            api_key=key.get_secret_value() if key is not None else None,
            timeout=int(settings.qdrant_timeout_s),
            prefer_grpc=False,
            check_compatibility=False,    # avoid a network call at construction; versions pinned (R1)
        )


def build_vector_store(client: QdrantClient, collection: str, embedding: Embeddings) -> QdrantVectorStore:
    """``validate_collection_config=False`` avoids a paid dummy embedding call at construction (risk 3)."""
    return QdrantVectorStore(
        client=client,
        collection_name=collection,
        embedding=embedding,
        vector_name="",
        content_payload_key="page_content",
        metadata_payload_key="metadata",
        distance=models.Distance.COSINE,
        validate_collection_config=False,
    )


def role_filter(role: Role) -> models.Filter:
    """Server-side retrieval filter, always built from the authenticated role."""
    role = Role(role)
    return models.Filter(
        must=[
            models.FieldCondition(key="metadata.allowed_roles", match=models.MatchAny(any=[role.value])),
            models.FieldCondition(key="metadata.sensitivity",
                                  match=models.MatchAny(any=sorted(s.value for s in ROLE_SENSITIVITY[role]))),
        ],
        must_not=[
            models.FieldCondition(key="metadata.injection_scan.flagged", match=models.MatchValue(value=True)),
        ],
    )


def doc_filter(doc_id: str) -> models.Filter:
    return models.Filter(must=[models.FieldCondition(key="metadata.doc_id", match=models.MatchValue(value=doc_id))])


def ensure_collection(client: QdrantClient, collection: str, dim: int) -> bool:
    """Create the collection and payload indexes idempotently. Returns True if the collection was created."""
    created = False
    try:
        if not client.collection_exists(collection):
            client.create_collection(
                collection_name=collection,
                vectors_config=models.VectorParams(size=dim, distance=models.Distance.COSINE),
                hnsw_config=models.HnswConfigDiff(m=16, ef_construct=100),
                on_disk_payload=False,
            )
            created = True
            log.info("created Qdrant collection %s (dim=%d)", collection, dim)
        info = client.get_collection(collection)
    except Exception as exc:  # noqa: BLE001
        raise VectorStoreError(f"cannot ensure collection: {type(exc).__name__}") from exc

    vectors = info.config.params.vectors
    if isinstance(vectors, dict):
        raise VectorStoreError("collection uses named vectors; expected the unnamed default vector")
    if vectors is None or vectors.size != dim or vectors.distance != models.Distance.COSINE:
        raise VectorStoreError("collection vector configuration does not match settings")

    existing = set((info.payload_schema or {}).keys())
    for field, schema in PAYLOAD_INDEXES:
        if field in existing:
            continue
        try:
            client.create_payload_index(collection_name=collection, field_name=field, field_schema=schema, wait=True)
        except Exception as exc:  # noqa: BLE001
            raise VectorStoreError(f"cannot create payload index {field}: {type(exc).__name__}") from exc
    return created
