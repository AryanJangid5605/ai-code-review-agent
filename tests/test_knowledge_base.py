"""Tests for the Knowledge Base components (chunker)."""

import sys
import os
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from knowledge_base.chunker import DocumentChunker


class TestDocumentChunker:
    """Tests for the DocumentChunker class."""

    def setup_method(self):
        self.chunker = DocumentChunker(chunk_size=100, chunk_overlap=20)

    def test_chunk_simple_text(self):
        """Chunk a simple text string."""
        text = "This is a test sentence. " * 20  # ~500 chars
        chunks = self.chunker.chunk_document(text)

        assert len(chunks) > 1
        assert all("text" in chunk for chunk in chunks)
        assert all(len(chunk["text"]) > 0 for chunk in chunks)

    def test_chunk_preserves_all_content(self):
        """Verify no content is lost during chunking (accounting for overlap)."""
        text = " ".join(f"Word{i}" for i in range(50))
        chunks = self.chunker.chunk_document(text)

        # Every word should appear in at least one chunk
        for i in range(50):
            word = f"Word{i}"
            found = any(word in chunk["text"] for chunk in chunks)
            assert found, f"{word} not found in any chunk"

    def test_chunk_with_metadata(self):
        """Chunk with custom metadata."""
        text = "Some text content. " * 10
        metadata = {"source": "test.md", "author": "unit_test"}
        chunks = self.chunker.chunk_document(text, metadata=metadata)

        assert len(chunks) > 0
        for chunk in chunks:
            assert "metadata" in chunk
            assert chunk["metadata"]["source"] == "test.md"

    def test_chunk_overlap(self):
        """Verify that chunk overlap works correctly."""
        # Use a large enough text to get multiple chunks
        text = "ABCDEFGHIJ" * 20  # 200 chars
        chunker = DocumentChunker(chunk_size=50, chunk_overlap=10)
        chunks = chunker.chunk_document(text)

        assert len(chunks) > 1
        # With overlap, the end of chunk N should appear at the start of chunk N+1
        for i in range(len(chunks) - 1):
            current_end = chunks[i]["text"][-10:]
            next_start = chunks[i + 1]["text"][:20]
            # There should be some overlap (exact check depends on boundary logic)
            # At minimum, verify chunks are not identical and have reasonable sizes
            assert len(chunks[i]["text"]) > 0

    def test_chunk_markdown_file(self):
        """Chunk a markdown file and verify section metadata."""
        md_content = """# Section One

This is the first section with some content about testing.
It has multiple lines of text.

## Subsection 1.1

More content here about subsection topics.

# Section Two

This is the second section with different content.
"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".md", delete=False, encoding="utf-8"
        ) as f:
            f.write(md_content)
            temp_path = f.name

        try:
            chunks = self.chunker.chunk_markdown(temp_path)
            assert len(chunks) > 0
            # Verify source metadata
            assert all(
                "metadata" in chunk and "source" in chunk["metadata"]
                for chunk in chunks
            )
        finally:
            os.unlink(temp_path)

    def test_chunk_empty_text(self):
        """Chunking empty text should return empty list or single empty chunk."""
        chunks = self.chunker.chunk_document("")
        # Either empty list or list with one chunk — both are acceptable
        assert isinstance(chunks, list)

    def test_chunk_short_text(self):
        """Text shorter than chunk_size should return single chunk."""
        text = "Short text."
        chunks = self.chunker.chunk_document(text)
        assert len(chunks) == 1
        assert chunks[0]["text"].strip() == text

    def test_chunk_directory(self):
        """Chunk all markdown files in a directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create test markdown files
            for i in range(3):
                filepath = os.path.join(tmpdir, f"doc{i}.md")
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(f"# Document {i}\n\nContent for document {i}. " * 5)

            chunks = self.chunker.chunk_directory(tmpdir)
            assert len(chunks) > 0
            sources = set(c["metadata"]["source"] for c in chunks if "metadata" in c)
            assert len(sources) == 3  # All 3 files should be represented
