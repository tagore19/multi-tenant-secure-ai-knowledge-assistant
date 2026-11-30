"""Deterministic document text chunking utility."""

from __future__ import annotations


def chunk_text(text: str, *, chunk_size: int = 500, overlap: int = 80) -> list[str]:
    """Split text into overlapping chunks preserving word boundaries where possible."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return []
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if overlap < 0 or overlap >= chunk_size:
        raise ValueError("overlap must be >= 0 and < chunk_size")
    if len(cleaned) <= chunk_size:
        return [cleaned]

    chunks: list[str] = []
    start = 0
    length = len(cleaned)

    while start < length:
        end = min(start + chunk_size, length)
        if end < length:
            split_at = cleaned.rfind(" ", start, end)
            if split_at > start + chunk_size // 2:
                end = split_at

        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)

        if end >= length:
            break

        next_start = max(end - overlap, start + 1)
        if next_start < length and cleaned[next_start] != " ":
            space_after = cleaned.find(" ", next_start)
            if space_after != -1 and space_after < end:
                next_start = space_after + 1
        start = next_start

    return chunks
