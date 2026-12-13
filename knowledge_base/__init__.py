import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

"""
Knowledge Base Package for AI Code Review & Security Analysis Agent.

Exports:
    - DocumentChunker: Splits text and markdown documents into semantically coherent chunks.
    - EmbeddingManager: Computes dense vector embeddings for texts and queries.
    - VectorStoreManager: Manages persistent ChromaDB vector storage and semantic retrieval.
    - RAGPipeline: Coordinates chunking, embedding, storage, and retrieval for LLM context.
"""

try:
    from knowledge_base.chunker import DocumentChunker
    from knowledge_base.embedder import EmbeddingManager
    from knowledge_base.vector_store import VectorStoreManager
    from knowledge_base.rag_pipeline import RAGPipeline
except ImportError:
    from .chunker import DocumentChunker
    from .embedder import EmbeddingManager
    from .vector_store import VectorStoreManager
    from .rag_pipeline import RAGPipeline

__all__ = [
    "RAGPipeline",
    "DocumentChunker",
    "EmbeddingManager",
    "VectorStoreManager",
]
