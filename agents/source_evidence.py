"""Translate scanner offsets to report coordinates and render safe evidence excerpts."""

import re
from bisect import bisect_right

from models.findings import SourceEvidence


class EvidenceIndex:
    def __init__(self, source):
        self.source = source
        self.lines = [0, *(m.end() for m in re.finditer(r"\r\n?|\n", source))]
        self.private = []
        self.pending = []

    def position(self, offset):
        line = bisect_right(self.lines, offset)
        return line, offset - self.lines[line - 1] + 1

    def node_span(self, node):
        def offset(line, byte_column):
            start = self.lines[line - 1]
            end = self.lines[line] if line < len(self.lines) else len(self.source)
            prefix = self.source[start:end].encode("utf-8")[:byte_column]
            return start + len(prefix.decode("utf-8"))

        return offset(node.lineno, node.col_offset), offset(node.end_lineno, node.end_col_offset)

    def match_span(self, match, rule_id):
        """Register private literals even if another finding already occupies the line."""
        if "literal" in match.groupdict() and match.start("literal") >= 0:
            start, end = match.span("literal")
            self.private.append((start + 1, end - 1))
            return start, end
        if rule_id in {"SEC-CRED-003", "SEC-CRED-006"}:
            self.private.append(match.span())
        return match.span()

    def attach(self, finding, rule_id, span, prefix=""):
        finding.rule_id = rule_id
        self.pending.append((finding, span, prefix))
        return finding

    def finish(self):
        # Rules can overlap. Redact every intersecting secret in every excerpt.
        intervals = []
        for start, end in sorted(self.private):
            if intervals and start <= intervals[-1][1]:
                intervals[-1] = (intervals[-1][0], max(intervals[-1][1], end))
            else:
                intervals.append((start, end))
        ends = [end for _, end in intervals]
        for finding, (start, end), prefix in self.pending:
            cursor = start
            parts = []
            i = bisect_right(ends, start)
            while i < len(intervals) and intervals[i][0] < end:
                left, right = intervals[i]
                parts.extend((self.source[cursor:max(cursor, left)], "[REDACTED]"))
                cursor = min(end, right)
                i += 1
            display = "".join(parts) + self.source[cursor:end]
            line, column = self.position(start)
            last_line, last_column = self.position(end - 1)
            finding.evidence = SourceEvidence(
                start_line=line, start_column=column, end_line=last_line, end_column=last_column,
                prefix=prefix, highlighted_text=display,
                masked_literal=display if finding.rule_id == "SEC-CRED-001" else None,
            )
            finding.code_snippet = prefix + display
