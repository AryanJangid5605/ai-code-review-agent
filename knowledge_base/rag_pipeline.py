import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

"""
RAG Pipeline for AI Code Review & Security Analysis Agent.

Orchestrates document chunking, embedding generation, vector storage, and semantic
context retrieval for injection into LLM prompts.
"""

import re
from typing import Any, Dict, List, Optional

try:
    from knowledge_base.chunker import DocumentChunker
    from knowledge_base.embedder import EmbeddingManager
    from knowledge_base.vector_store import VectorStoreManager
except ImportError:
    from .chunker import DocumentChunker
    from .embedder import EmbeddingManager
    from .vector_store import VectorStoreManager


def _terms(text):
    # Normalize common inflections without changing identifiers such as XSS or CSRF.
    aliases = {"hardcoded": "hardcode", "passwords": "password", "secrets": "secret",
               "credentials": "credential", "passphrases": "password"}
    return {aliases.get(term, term) for term in re.findall(r"[a-z0-9]{3,}", text.lower())}


def rank_passages(question, passages, limit):
    """Rerank semantic candidates using matching terms, language and useful content."""
    terms = _terms(question)
    terms -= {"the", "and", "for", "how", "what", "this", "should", "can", "from", "why", "with", "avoid", "instead", "was", "use"}
    candidates = {}
    for item in passages:
        content = item["text"].strip()
        body = re.sub(r"^#+[^\n]*", "", content).strip(" \n`")
        if len(body) < 24:
            continue
        meta = item.get("metadata", {})
        tokens = _terms(content + " " + meta.get("section", ""))
        overlap = terms.intersection(tokens) - {"python", "java"}
        if not overlap and "score" not in item:
            continue
        language = any(lang in terms and lang in meta.get("source", "").lower()
                       for lang in ("python", "java"))
        rank = item.get("score", 0) + .06 * len(overlap) + .08 * language
        if "hardcode" in overlap and overlap.intersection({"password", "secret", "credential"}):
            rank += .16
        key = " ".join(content.split()).lower()
        if key not in candidates or rank > candidates[key][0]:
            candidates[key] = (rank, item)
    ranked = sorted(candidates.values(), key=lambda entry: entry[0], reverse=True)
    return [item for _, item in ranked[:limit]]


class RAGPipeline:
    """End-to-end RAG pipeline for knowledge base ingestion and semantic retrieval."""

    def __init__(
        self,
        persist_dir: str = "./chroma_db",
        collection_name: str = "secure_coding_kb",
        embedding_model: str = "all-MiniLM-L6-v2",
        top_k: int = 5
    ) -> None:
        """
        Initialize the RAG pipeline.

        Args:
            persist_dir: Directory where the vector database is stored.
            collection_name: Name of the vector collection.
            embedding_model: Identifier for the SentenceTransformer model.
            top_k: Default number of top results to retrieve per query.
        """
        self.persist_dir: str = persist_dir
        self.collection_name: str = collection_name
        self.embedding_model: str = embedding_model
        self.top_k: int = top_k

        self.chunker: DocumentChunker = DocumentChunker()
        self.embedder: EmbeddingManager = EmbeddingManager(model_name=embedding_model)
        self.vector_store: VectorStoreManager = VectorStoreManager(
            collection_name=collection_name,
            persist_dir=persist_dir
        )

    def build_knowledge_base(self, documents_dir: str) -> Dict[str, Any]:
        """
        Chunk all markdown documents in a directory, generate embeddings, and store them.

        Args:
            documents_dir: Directory containing markdown documentation files.

        Returns:
            Dictionary containing indexing statistics: total_chunks, total_docs, collection_name.

        Raises:
            FileNotFoundError: If documents_dir does not exist.
        """
        if not os.path.isdir(documents_dir):
            raise FileNotFoundError(f"Documents directory does not exist: {documents_dir}")

        print(f"[RAG Pipeline] Scanning markdown documents in '{documents_dir}'...")
        chunks = self.chunker.chunk_directory(documents_dir)

        unique_docs = {
            c.get("metadata", {}).get("source", c.get("source"))
            for c in chunks
            if c.get("metadata", {}).get("source") or c.get("source")
        }

        print(f"[RAG Pipeline] Discovered {len(unique_docs)} document(s), generated {len(chunks)} chunk(s).")

        if not chunks:
            print("[RAG Pipeline] Warning: No markdown chunks found to index.")
            return {
                "total_chunks": 0,
                "total_docs": 0,
                "collection_name": self.collection_name
            }

        print(f"[RAG Pipeline] Computing embeddings for {len(chunks)} chunks using model '{self.embedding_model}'...")
        texts = [c.get("text", "") for c in chunks]
        embeddings = self.embedder.embed_texts(texts)

        print(f"[RAG Pipeline] Storing chunks and vectors in collection '{self.collection_name}'...")
        added_count = self.vector_store.add_documents(chunks, embeddings)
        print(f"[RAG Pipeline] Successfully indexed {added_count} chunks into knowledge base.")

        return {
            "total_chunks": added_count,
            "total_docs": len(unique_docs),
            "collection_name": self.collection_name
        }

    def query(self, question: str, top_k: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Embed the question and query the vector store for matching knowledge chunks.

        Args:
            question: Search query or code snippet to analyze.
            top_k: Number of relevant results to return (defaults to self.top_k).

        Returns:
            List of matching chunk dicts with id, text, metadata, distance, and score.
        """
        if not question or not question.strip():
            return []

        k = top_k if top_k is not None else self.top_k
        query_embedding = self.embedder.embed_query(question)
        candidates = self.vector_store.query(query_embedding, top_k=k * 4)
        return rank_passages(question, candidates, k)

    def get_context_for_query(self, question: str, top_k: Optional[int] = None) -> str:
        """
        Query the knowledge base and format results into a structured context string.

        Args:
            question: Question or query text.
            top_k: Optional number of results to fetch.

        Returns:
            Formatted context string ready for LLM prompt injection with source attribution.
        """
        results = self.query(question, top_k=top_k)
        if not results:
            return "No relevant context found in knowledge base."

        formatted_sections: List[str] = []
        for idx, item in enumerate(results, start=1):
            meta = item.get("metadata", {})
            source = meta.get("source", "Unknown Document")
            section = meta.get("section", "General")
            score = item.get("score")
            score_info = f" | Similarity: {score:.4f}" if score is not None else ""

            header = f"--- [Reference {idx}: {source} | Section: {section}{score_info}] ---"
            body = item.get("text", "").strip()
            formatted_sections.append(f"{header}\n{body}")

        return "\n\n".join(formatted_sections)

    def is_initialized(self) -> bool:
        """
        Check whether the knowledge base has been built and contains documents.

        Returns:
            True if collection exists and has at least one document, False otherwise.
        """
        return self.vector_store.collection_exists()


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        docs_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "documents")
        pipeline = RAGPipeline()
        stats = pipeline.build_knowledge_base(docs_dir)
        print(f"Knowledge base built: {stats}")
    elif len(sys.argv) > 1 and sys.argv[1] == "query":
        query = " ".join(sys.argv[2:])
        pipeline = RAGPipeline()
        context = pipeline.get_context_for_query(query)
        print(context)
    else:
        print("Usage: python rag_pipeline.py build [docs_dir]")
        print("       python rag_pipeline.py query <question>")
