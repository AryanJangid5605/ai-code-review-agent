"""Tests for the RAG Pipeline module."""

import sys
import os
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from knowledge_base.rag_pipeline import RAGPipeline
from knowledge_base.chunker import DocumentChunker
from knowledge_base.embedder import EmbeddingManager
from knowledge_base.vector_store import VectorStoreManager


class TestRAGPipelineInit:
    """Tests for RAGPipeline initialization."""

    def test_pipeline_init(self, tmp_path):
        """Verify pipeline initializes with default parameters."""
        pipeline = RAGPipeline(persist_dir=str(tmp_path))

        assert pipeline is not None
        assert pipeline.chunker is not None
        assert pipeline.embedder is not None
        assert pipeline.vector_store is not None
        assert pipeline.top_k == 5

    def test_pipeline_custom_params(self, tmp_path):
        """Verify pipeline initializes with custom parameters."""
        pipeline = RAGPipeline(
            persist_dir=str(tmp_path),
            collection_name="test_collection",
            top_k=10,
        )

        assert pipeline.top_k == 10


class TestEmbeddingManager:
    """Tests for EmbeddingManager (mocked)."""

    def test_embedder_init(self):
        """EmbeddingManager initializes without loading model."""
        embedder = EmbeddingManager()
        assert embedder.model_name == "all-MiniLM-L6-v2"
        # Model should not be loaded yet (lazy loading)
        assert embedder._model is None

    def test_embed_texts_mock(self):
        """Test embed_texts with mocked model."""
        embedder = EmbeddingManager()
        mock_model = MagicMock()
        mock_model.encode.return_value = [[0.1, 0.2, 0.3], [0.4, 0.5, 0.6]]
        embedder._model = mock_model

        results = embedder.embed_texts(["hello", "world"])
        assert len(results) == 2
        mock_model.encode.assert_called_once()

    def test_embed_query_mock(self):
        """Test embed_query with mocked model."""
        embedder = EmbeddingManager()
        mock_model = MagicMock()
        mock_model.encode.return_value = [0.1, 0.2, 0.3]
        embedder._model = mock_model

        result = embedder.embed_query("test query")
        assert result is not None


class TestVectorStoreManager:
    """Use pytest-managed paths because Chroma holds Windows files open."""

    def test_store_init(self, tmp_path):
        """VectorStoreManager initializes with temp directory."""
        store = VectorStoreManager(
            collection_name="test_col",
            persist_dir=str(tmp_path),
        )
        assert store is not None

    def test_collection_stats(self, tmp_path):
        """Get stats from an empty collection."""
        store = VectorStoreManager(
            collection_name="test_stats",
            persist_dir=str(tmp_path),
        )
        stats = store.get_collection_stats()
        assert isinstance(stats, dict)
        assert "count" in stats
        assert stats["count"] == 0

    def test_add_and_query(self, tmp_path):
        """Add documents and query them."""
        store = VectorStoreManager(
            collection_name="test_add_query",
            persist_dir=str(tmp_path),
        )

        chunks = [
            {"text": "SQL injection prevention", "metadata": {"source": "test", "chunk_index": 0}},
            {"text": "Cross-site scripting XSS", "metadata": {"source": "test", "chunk_index": 1}},
        ]
        # Simple dummy embeddings
        embeddings = [[0.1, 0.2, 0.3, 0.4], [0.5, 0.6, 0.7, 0.8]]

        count = store.add_documents(chunks, embeddings)
        assert count == 2

        stats = store.get_collection_stats()
        assert stats["count"] == 2

        # Query with a dummy embedding
        results = store.query([0.1, 0.2, 0.3, 0.4], top_k=2)
        assert len(results) > 0


class TestDocumentChunkerIntegration:
    """Integration tests for DocumentChunker with real documents."""

    def test_chunk_actual_knowledge_base(self):
        """Test chunking the actual knowledge base documents (if available)."""
        docs_dir = os.path.join(
            os.path.dirname(__file__), "..", "knowledge_base", "documents"
        )
        if not os.path.exists(docs_dir):
            pytest.skip("Knowledge base documents not found")

        chunker = DocumentChunker(chunk_size=500, chunk_overlap=50)
        chunks = chunker.chunk_directory(docs_dir)

        assert len(chunks) > 10, "Expected many chunks from knowledge base"

        # Verify chunk structure
        for chunk in chunks:
            assert "text" in chunk
            assert "metadata" in chunk
            assert len(chunk["text"]) > 0
            assert len(chunk["text"]) <= 600  # chunk_size + some tolerance

    def test_owasp_document_chunking(self):
        """Test chunking the OWASP Top 10 document specifically."""
        owasp_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "knowledge_base",
            "documents",
            "owasp_top10.md",
        )
        if not os.path.exists(owasp_path):
            pytest.skip("OWASP document not found")

        chunker = DocumentChunker(chunk_size=500, chunk_overlap=50)
        chunks = chunker.chunk_markdown(owasp_path)

        assert len(chunks) > 5
        # Verify OWASP content is preserved
        all_text = " ".join(c["text"] for c in chunks)
        assert "injection" in all_text.lower() or "sql" in all_text.lower()


class TestRAGPipelineContextFormatting:
    """Tests for context formatting in RAGPipeline."""

    def test_get_context_format(self, tmp_path):
        """Test that context formatting produces readable output."""
        pipeline = RAGPipeline(persist_dir=str(tmp_path))

        # Mock the query method
        mock_results = [
            {
                "text": "SQL injection occurs when user input is concatenated into SQL queries.",
                "metadata": {"source": "owasp_top10.md", "section": "Injection"},
                "score": 0.95,
            },
            {
                "text": "Use parameterized queries to prevent SQL injection.",
                "metadata": {"source": "secure_coding_python.md", "section": "SQL Prevention"},
                "score": 0.88,
            },
        ]

        with patch.object(pipeline, "query", return_value=mock_results):
            context = pipeline.get_context_for_query("How to prevent SQL injection?")

        assert isinstance(context, str)
        assert "SQL injection" in context
        assert "parameterized" in context
        assert len(context) > 50
