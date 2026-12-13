import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

"""
Vector Store Manager for AI Code Review & Security Analysis Agent.

Manages persistent ChromaDB vector storage, document indexing, similarity queries,
and collection lifecycle with graceful dependency checking.
"""

from typing import Any, Dict, List, Optional

class VectorStoreManager:
    """Manages persistent ChromaDB vector storage and semantic retrieval."""

    def __init__(
        self,
        collection_name: str = "secure_coding_kb",
        persist_dir: str = "./chroma_db"
    ) -> None:
        """
        Initialize the VectorStoreManager.

        Args:
            collection_name: Name of the ChromaDB collection.
            persist_dir: Local filesystem path where the vector database is persisted.

        Raises:
            ImportError: If chromadb is not installed.
        """
        import chromadb

        self.collection_name: str = collection_name
        self.persist_dir: str = os.path.abspath(persist_dir)

        os.makedirs(self.persist_dir, exist_ok=True)
        self.client = chromadb.PersistentClient(path=self.persist_dir)
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"}
        )

    def add_documents(
        self,
        chunks: List[Dict[str, Any]],
        embeddings: List[List[float]]
    ) -> int:
        """
        Add document chunks and their embeddings to the ChromaDB collection.

        Args:
            chunks: List of chunk dictionaries containing 'text' and 'metadata'.
            embeddings: List of embedding vectors matching chunks.

        Returns:
            Count of documents successfully added or updated.

        Raises:
            ValueError: If lengths of chunks and embeddings do not match.
        """
        if not chunks:
            return 0

        if len(chunks) != len(embeddings):
            raise ValueError(
                f"Mismatch: received {len(chunks)} chunks and {len(embeddings)} embeddings."
            )

        ids: List[str] = []
        documents: List[str] = []
        metadatas: List[Dict[str, Any]] = []
        seen_ids = set()

        for idx, chunk in enumerate(chunks):
            text = chunk.get("text", "")
            raw_meta = chunk.get("metadata", {})

            source = raw_meta.get("source", chunk.get("source", "doc"))
            chunk_idx = raw_meta.get("chunk_index", chunk.get("chunk_index", idx))

            # Sanitize document ID
            base_id = f"{source}_{chunk_idx}"
            doc_id = base_id
            counter = 1
            while doc_id in seen_ids:
                doc_id = f"{base_id}_{counter}"
                counter += 1
            seen_ids.add(doc_id)

            # Sanitize metadata for ChromaDB compatibility (primitives only)
            clean_meta: Dict[str, Any] = {}
            for k, v in raw_meta.items():
                if isinstance(v, (str, int, float, bool)):
                    clean_meta[k] = v
                elif v is None:
                    clean_meta[k] = ""
                else:
                    clean_meta[k] = str(v)

            if not clean_meta:
                clean_meta = {"source": str(source)}

            ids.append(doc_id)
            documents.append(text)
            metadatas.append(clean_meta)

        # Batch upsert to respect ChromaDB limits
        batch_size = 1000
        for i in range(0, len(ids), batch_size):
            self.collection.upsert(
                ids=ids[i:i + batch_size],
                documents=documents[i:i + batch_size],
                embeddings=embeddings[i:i + batch_size],
                metadatas=metadatas[i:i + batch_size]
            )

        return len(ids)

    def query(self, query_embedding: List[float], top_k: int = 5) -> List[Dict[str, Any]]:
        """
        Query the collection for the nearest chunks using an embedding vector.

        Args:
            query_embedding: Dense embedding vector of the search query.
            top_k: Number of most similar chunks to return.

        Returns:
            List of result dicts containing id, text, metadata, distance, and score.
        """
        count = self.collection.count()
        if count == 0:
            return []

        actual_k = min(top_k, count)
        results = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=actual_k,
            include=["documents", "metadatas", "distances"]
        )

        output: List[Dict[str, Any]] = []
        if results and "documents" in results and results["documents"]:
            docs = results["documents"][0]
            metas = results.get("metadatas", [[]])[0] or [{}] * len(docs)
            distances = results.get("distances", [[]])[0] or [0.0] * len(docs)
            ids = results.get("ids", [[]])[0] or [f"id_{i}" for i in range(len(docs))]

            for i in range(len(docs)):
                dist = distances[i] if i < len(distances) else 0.0
                # Cosine distance ranges [0, 2]; similarity score = 1 - distance
                score = round(1.0 - dist, 4) if dist is not None else 1.0
                output.append({
                    "id": ids[i],
                    "text": docs[i],
                    "metadata": metas[i] if i < len(metas) else {},
                    "distance": dist,
                    "score": score
                })

        return output

    def get_collection_stats(self) -> Dict[str, Any]:
        """
        Retrieve summary statistics and metadata for the collection.

        Returns:
            Dictionary with count, collection_name, metadata, and persist_dir.
        """
        return {
            "name": self.collection_name,
            "collection_name": self.collection_name,
            "count": self.collection.count(),
            "metadata": self.collection.metadata,
            "persist_dir": self.persist_dir,
        }

    def delete_collection(self) -> None:
        """Delete the collection and reset it empty for rebuilding."""
        try:
            self.client.delete_collection(name=self.collection_name)
        except Exception:
            pass

        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"}
        )

    def collection_exists(self) -> bool:
        """
        Check if the collection exists and contains indexed documents.

        Returns:
            True if collection has one or more documents, False otherwise.
        """
        try:
            return self.collection.count() > 0
        except Exception:
            return False
