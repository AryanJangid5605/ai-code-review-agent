import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

"""
Embedding Manager for AI Code Review & Security Analysis Agent.

Handles dense vector embeddings using SentenceTransformer models with lazy loading,
batched inference, and graceful dependency handling.
"""

from typing import List, Optional

from pathlib import Path


class EmbeddingManager:
    """Manages dense text embedding generation using SentenceTransformer models."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        """
        Initialize the EmbeddingManager.

        Args:
            model_name: HuggingFace model identifier for sentence embeddings.
        """
        self.model_name: str = model_name
        self._model: Optional[object] = None

    def _load_model(self) -> object:
        """
        Lazy-load the SentenceTransformer model on first use.

        Returns:
            SentenceTransformer instance.

        Raises:
            ImportError: If sentence-transformers is not installed.
        """
        if self._model is None:
            # Keep model libraries out of the static review startup path.
            from sentence_transformers import SentenceTransformer

            cache = Path(__file__).resolve().parents[1] / ".model-cache" / "hub"
            options = {"cache_folder": str(cache)} if cache.is_dir() and not os.getenv("HF_HOME") else {}
            try:
                try:
                    self._model = SentenceTransformer(self.model_name, local_files_only=True, **options)
                except OSError:
                    self._model = SentenceTransformer(self.model_name, **options)
            except Exception as e:
                raise RuntimeError(
                    f"Failed to load embedding model '{self.model_name}': {e}"
                ) from e

        return self._model

    def embed_texts(self, texts: List[str], batch_size: int = 32) -> List[List[float]]:
        """
        Encode a list of text strings into embedding vectors in batches.

        Args:
            texts: List of strings to encode.
            batch_size: Batch size for model inference.

        Returns:
            List of embedding vectors, where each vector is a list of floats.
        """
        if not texts:
            return []

        model = self._load_model()
        try:
            embeddings = model.encode(
                texts,
                batch_size=batch_size,
                show_progress_bar=False,
                convert_to_numpy=True
            )
            return [list(map(float, vec)) for vec in embeddings]
        except Exception as e:
            raise RuntimeError(f"Error generating text embeddings: {e}") from e

    def embed_query(self, query: str) -> List[float]:
        """
        Embed a single query string into an embedding vector.

        Args:
            query: Query string to encode.

        Returns:
            List of float values representing the query vector.
        """
        if not query or not query.strip():
            query = " "

        model = self._load_model()
        try:
            embedding = model.encode(
                query,
                show_progress_bar=False,
                convert_to_numpy=True
            )
            return [float(x) for x in embedding]
        except Exception as e:
            raise RuntimeError(f"Error generating query embedding: {e}") from e
