import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

"""
Document Chunker for AI Code Review & Security Analysis Agent.

Provides smart text and markdown chunking with paragraph, sentence, and word boundary
preservation, section metadata extraction, and batch directory processing.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional, Any


class DocumentChunker:
    """Chunks raw text and markdown documents into semantically coherent segments."""

    def __init__(self, chunk_size: int = 500, chunk_overlap: int = 50) -> None:
        """
        Initialize the DocumentChunker.

        Args:
            chunk_size: Maximum character count for each chunk.
            chunk_overlap: Number of characters to overlap between adjacent chunks.

        Raises:
            ValueError: If chunk_size <= 0 or chunk_overlap < 0 or chunk_overlap >= chunk_size.
        """
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        if chunk_overlap < 0:
            raise ValueError(f"chunk_overlap cannot be negative, got {chunk_overlap}")
        if chunk_overlap >= chunk_size:
            raise ValueError(
                f"chunk_overlap ({chunk_overlap}) must be strictly less than chunk_size ({chunk_size})"
            )

        self.chunk_size: int = chunk_size
        self.chunk_overlap: int = chunk_overlap

    def _find_split_point(self, text: str, start: int, max_end: int) -> int:
        """
        Find the optimal breakpoint in text[start:max_end].

        Priority order:
        1. Paragraph boundary: double newline ('\n\n')
        2. Sentence boundary: ('. ', '! ', '? ', '.\n', '!\n', '?\n', or end-of-string)
        3. Line break: single newline ('\n')
        4. Word boundary: space (' ')
        5. Fallback: hard break at max_end

        Args:
            text: Entire source text string.
            start: Starting character index of the current chunk.
            max_end: Maximum allowable end character index.

        Returns:
            The selected integer cut position within text.
        """
        if max_end >= len(text):
            return len(text)

        # Search preferentially in the second half of the chunk window
        search_start = start + max(1, self.chunk_size // 2)
        window = text[search_start:max_end]

        if not window:
            return max_end

        # 1. Paragraph boundary: '\n\n'
        p_idx = window.rfind("\n\n")
        if p_idx != -1:
            return search_start + p_idx + 2

        # 2. Sentence boundary: '. ', '! ', '? ' or sentence end with whitespace
        sentence_matches = list(re.finditer(r'[.!?](?:\s+|$)', window))
        if sentence_matches:
            return search_start + sentence_matches[-1].end()

        # 3. Line break: '\n'
        n_idx = window.rfind("\n")
        if n_idx != -1:
            return search_start + n_idx + 1

        # 4. Word boundary: ' '
        w_idx = window.rfind(" ")
        if w_idx != -1:
            return search_start + w_idx + 1

        # Broader search from start + 1 to max_end if window had no clean delimiter
        broader_window = text[start + 1:max_end]
        for delim in ["\n\n", "\n", " "]:
            d_idx = broader_window.rfind(delim)
            if d_idx != -1:
                return start + 1 + d_idx + len(delim)

        # 5. Hard break fallback
        return max_end

    def chunk_document(self, text: str, metadata: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """
        Split raw text into chunks with smart boundary detection and overlap.

        Args:
            text: Raw input text to split.
            metadata: Base metadata dictionary to attach to each chunk.

        Returns:
            List of chunk dictionaries with 'text' and 'metadata' keys.
        """
        if not text or not text.strip():
            return []

        base_meta = dict(metadata) if metadata else {}
        text_len = len(text)
        chunks: List[Dict[str, Any]] = []

        start = 0
        chunk_idx = 0

        while start < text_len:
            # If the remaining portion fits in a single chunk
            if text_len - start <= self.chunk_size:
                chunk_str = text[start:].strip()
                if chunk_str:
                    chunk_meta = dict(base_meta)
                    chunk_meta["chunk_index"] = chunk_idx
                    chunks.append({
                        "text": chunk_str,
                        "metadata": chunk_meta,
                        "source": chunk_meta.get("source", ""),
                        "section": chunk_meta.get("section", ""),
                        "chunk_index": chunk_idx,
                    })
                break

            max_end = start + self.chunk_size
            cut_point = self._find_split_point(text, start, max_end)
            chunk_str = text[start:cut_point].strip()

            if chunk_str:
                chunk_meta = dict(base_meta)
                chunk_meta["chunk_index"] = chunk_idx
                chunks.append({
                    "text": chunk_str,
                    "metadata": chunk_meta,
                    "source": chunk_meta.get("source", ""),
                    "section": chunk_meta.get("section", ""),
                    "chunk_index": chunk_idx,
                })
                chunk_idx += 1

            # Determine next start position applying overlap
            next_start = cut_point - self.chunk_overlap
            if next_start <= start:
                next_start = cut_point

            # Advance past any leading whitespace
            while next_start < text_len and text[next_start].isspace():
                next_start += 1

            if next_start <= start:
                next_start = start + 1

            start = next_start

        return chunks

    def chunk_markdown(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Read and chunk a markdown file while preserving section headers in metadata.

        Args:
            filepath: Path to the .md file.

        Returns:
            List of chunk dictionaries with text, source filename, section, chunk_index.

        Raises:
            FileNotFoundError: If the file does not exist.
        """
        path = Path(filepath)
        if not path.is_file():
            raise FileNotFoundError(f"Markdown file not found: {filepath}")

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()

        if not content.strip():
            return []

        filename = path.name
        header_pattern = re.compile(r'^(#{1,6})\s+(.*)$')
        lines = content.splitlines(keepends=True)

        sections: List[tuple[str, str]] = []
        current_section = "Overview"
        current_lines: List[str] = []

        for line in lines:
            match = header_pattern.match(line.strip())
            if match:
                section_text = "".join(current_lines).strip()
                if section_text:
                    sections.append((current_section, section_text))
                current_section = match.group(2).strip()
                current_lines = [line]
            else:
                current_lines.append(line)

        # Append final section
        section_text = "".join(current_lines).strip()
        if section_text:
            sections.append((current_section, section_text))

        all_chunks: List[Dict[str, Any]] = []
        global_index = 0

        for section_title, sec_content in sections:
            sec_metadata = {
                "source": filename,
                "filepath": str(path.resolve()),
                "section": section_title,
            }
            sec_chunks = self.chunk_document(sec_content, metadata=sec_metadata)
            for chunk in sec_chunks:
                chunk["metadata"]["chunk_index"] = global_index
                chunk["chunk_index"] = global_index
                chunk["source"] = filename
                chunk["section"] = section_title
                all_chunks.append(chunk)
                global_index += 1

        return all_chunks

    def chunk_directory(self, directory: str) -> List[Dict[str, Any]]:
        """
        Process all markdown (.md) files in a directory and return combined chunks.

        Args:
            directory: Directory path containing markdown files.

        Returns:
            Combined list of chunk dictionaries from all discovered markdown files.

        Raises:
            FileNotFoundError: If directory does not exist.
        """
        dir_path = Path(directory)
        if not dir_path.is_dir():
            raise FileNotFoundError(f"Directory not found: {directory}")

        md_files = sorted(
            [p for p in dir_path.rglob("*.md") if p.is_file()],
            key=lambda p: str(p).lower()
        )

        all_chunks: List[Dict[str, Any]] = []
        for md_file in md_files:
            try:
                chunks = self.chunk_markdown(str(md_file))
                all_chunks.extend(chunks)
            except Exception as e:
                print(f"[Warning] Failed to chunk markdown file {md_file}: {e}", file=sys.stderr)

        return all_chunks
