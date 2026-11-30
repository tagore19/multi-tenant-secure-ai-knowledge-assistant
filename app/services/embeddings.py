"""Vector embedding service supporting SentenceTransformers and deterministic local fallback."""

from __future__ import annotations

import hashlib
import math
import os
import re
from functools import lru_cache

from app.config import get_settings

EMBEDDING_DIMENSION = 384
_TOKEN_RE = re.compile(r"[a-z0-9]+")


@lru_cache(maxsize=1)
def _load_sentence_transformer(model_name: str):
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(model_name)


def _hash_embedding(text: str, dimension: int = EMBEDDING_DIMENSION) -> list[float]:
    """Produce a deterministic L2-normalized 384-dim feature-hashed embedding."""
    vector = [0.0] * dimension
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return vector

    features = list(tokens)
    if len(tokens) > 1:
        features.extend(f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1))

    for feature in features:
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "big") % dimension
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        weight = 1.5 if "_" in feature else 1.0
        vector[index] += sign * weight

    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        return vector
    return [v / norm for v in vector]


def create_embeddings(texts: list[str]) -> list[list[float]]:
    """Generate 384-dimensional embeddings for a batch of text strings."""
    if not texts:
        return []

    settings = get_settings()
    provider = os.getenv("EMBEDDING_PROVIDER", settings.embedding_provider).strip().lower()

    if provider == "sentence-transformers":
        try:
            model = _load_sentence_transformer(settings.embedding_model_name)
            encoded = model.encode(texts, normalize_embeddings=True)
            return [vec.tolist() for vec in encoded]
        except Exception:
            # Fall back to deterministic feature hashing if SentenceTransformer weights are unavailable offline.
            return [_hash_embedding(t, settings.embedding_dimension) for t in texts]

    return [_hash_embedding(t, settings.embedding_dimension) for t in texts]


def create_embedding(text: str) -> list[float]:
    """Generate a single 384-dimensional embedding vector."""
    return create_embeddings([text])[0]
