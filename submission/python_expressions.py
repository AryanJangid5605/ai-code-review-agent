"""Static Python expression repairs. Never import or execute the submitted program."""
import ast
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ExpressionFix:
    node: ast.expr | ast.Return
    replacement: str
    rule: str
    needs_import: bool = False
    guard: tuple[ast.Compare, str] | None = None


_REPAIR_DETAILS = {
    "sqlite": "bound SQLite query parameters",
    "hmac": "verified the signature with hmac.compare_digest",
    "pickle": "blocked pickle responses before deserialization. Send JSON instead",
}
_KNOWN_MODULES = {"sqlite3", "hmac", "pickle"}


def _sqlite_arguments(query):
    """Bind complete values only. Reject identifiers, partial literals and mixed bindings."""
    parts = []
    arguments = []
    for part in query.values:
        if isinstance(part, ast.Constant):
            if "\x00" in part.value:
                return None
            parts.append(part.value)
        elif (isinstance(part, ast.FormattedValue) and part.conversion == -1
              and part.format_spec is None and isinstance(part.value, (ast.Name, ast.Attribute, ast.Subscript))):
            parts.append("\x00")
            arguments.append(ast.unparse(part.value))
        else:
            return None
    sql = "".join(parts)
    if not arguments or not re.match(r"\s*(?:SELECT|UPDATE|INSERT|DELETE)\b", sql, re.I):
        return None
    if re.search(r"--|/\*|\?|[:@$]\w|;\s*\S", sql):
        return None

    # Tokenize quoted SQL before substituting. A marker inside a longer string
    # (for example a LIKE pattern) cannot be replaced by a single placeholder.
    tokens = re.compile(r"""'(?:''|[^'])*'|"(?:""|[^"])*"|[\x00'"\[\x60]""")
    output = []
    start = 0
    for token in tokens.finditer(sql):
        text = token.group()
        if len(text) == 1 and text != "\x00":
            return None
        if "\x00" not in text:
            continue
        if text not in ("\x00", "'\x00'"):
            return None
        before = sql[:token.start()].rstrip()
        after = sql[token.end():].lstrip()
        comparison = re.search(r"(?:[=<>]|\bLIKE|\bLIMIT|\bOFFSET)$", before, re.I)
        values = re.search(r"\b(?:VALUES|IN)\s*\([^()]*$", before, re.I)
        if not comparison and not (values and before.endswith(("(", ","))):
            return None
        if after and not re.match(r"[,);]|(?:AND|OR|ORDER|GROUP|LIMIT|OFFSET|WHERE|RETURNING)\b", after, re.I):
            return None
        output.extend([sql[start:token.start()], "?"])
        start = token.end()
    output.append(sql[start:])
    bound = "".join(output)
    if bound.count("?") != len(arguments):
        return None
    params = ", ".join(arguments) + ("," if len(arguments) == 1 else "")
    return f"{bound!r}, ({params})"


class _ExpressionReview(ast.NodeVisitor):
    """Track known imports and assignments in source order within each block."""

    def __init__(self, tree):
        self.bindings = {}
        self.fixes = []
        self.names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.names.update(n.arg for n in ast.walk(tree) if isinstance(n, ast.arg))

    def _kind(self, expr):
        if isinstance(expr, ast.Name):
            return self.bindings.get(expr.id)
        if isinstance(expr, ast.Attribute):
            owner = self._kind(expr.value)
            if owner:
                return f"{owner}.{expr.attr}"
        if isinstance(expr, ast.Call):
            return {
                "sqlite3.connect": "connection", "connection.cursor": "cursor",
                "hmac.new": "mac", "hmac.HMAC": "mac", "mac.hexdigest": "hex",
                "mac.digest": "bytes", "hmac.digest": "bytes",
            }.get(self._kind(expr.func))
        return None

    def visit_Import(self, node):
        for alias in node.names:
            kind = alias.name if alias.name in _KNOWN_MODULES else None
            self.bindings[alias.asname or alias.name.split(".")[0]] = kind

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if alias.name == "*":
                self.bindings.clear()
                return
            known = not node.level and node.module in _KNOWN_MODULES
            self.bindings[alias.asname or alias.name] = f"{node.module}.{alias.name}" if known else None

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bindings.pop(node.id, None)

    def visit_Assign(self, node):
        self.visit(node.value)
        kind = self._kind(node.value)
        for target in node.targets:
            self.visit(target)
            if isinstance(target, ast.Name):
                self.bindings[target.id] = kind

    def visit_AnnAssign(self, node):
        if node.value:
            self.visit_Assign(ast.Assign(targets=[node.target], value=node.value))

    def visit_FunctionDef(self, node):
        self.bindings.pop(node.name, None)
        outer = self.bindings
        self.bindings = outer.copy()
        for parameter in ast.walk(node.args):
            if isinstance(parameter, ast.arg):
                self.bindings.pop(parameter.arg, None)
        for statement in node.body:
            self.visit(statement)
        self.bindings = outer

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.bindings.pop(node.name, None)
        outer = self.bindings
        self.bindings = outer.copy()
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.visit(statement)
        self.bindings = outer

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if isinstance(item.optional_vars, ast.Name):
                self.bindings[item.optional_vars.id] = self._kind(item.context_expr)
        for statement in node.body:
            self.visit(statement)

    def _branch(self, node):
        # Each path starts independently. Forget names written by conditional paths.
        outer = self.bindings
        for field in ("body", "orelse", "handlers", "finalbody"):
            self.bindings = outer.copy()
            for statement in getattr(node, field, []):
                self.visit(statement)
        self.bindings = outer
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                self.visit_Name(child)
            elif isinstance(child, ast.alias):
                self.bindings.pop(child.asname or child.name, None)

    def visit_If(self, node):
        if isinstance(node, ast.If):
            self._check_pickle_response(node)
        self.visit(node.test)
        self._branch(node)

    def _check_pickle_response(self, node):
        """Reject explicit pickle media types without guessing a new decoder for binary data."""
        test = node.test
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], ast.Eq) and len(node.body) == 1
                and isinstance(node.body[0], ast.Return)):
            return
        header, mime = test.left, test.comparators[0]
        if isinstance(header, ast.Constant):
            header, mime = mime, header
        if not (isinstance(mime, ast.Constant) and isinstance(mime.value, str)
                and mime.value.lower() in {"application/x-python-pickle", "application/x-pickle"}
                and isinstance(header, ast.Call) and isinstance(header.func, ast.Attribute)
                and header.func.attr == "get" and not header.keywords and len(header.args) in (1, 2)
                and isinstance(header.args[0], ast.Constant)
                and str(header.args[0].value).lower() == "content-type"):
            return
        statement = node.body[0]
        call = statement.value
        if not (isinstance(call, ast.Call) and self._kind(call.func) == "pickle.loads"
                and len(call.args) == 1 and isinstance(call.args[0], ast.Name) and not call.keywords):
            return
        # Match casing and optional MIME parameters, keeping the existing fallback intact.
        normalized = f'str({ast.unparse(header)}).partition(";")[0].strip().lower() == {mime.value.lower()!r}'
        self.fixes.append(ExpressionFix(
            statement, 'raise ValueError("Pickle responses are unsupported. Send JSON instead.")',
            "pickle", guard=(test, normalized),
        ))

    visit_While = visit_If
    visit_Try = _branch
    visit_TryStar = _branch

    def visit_For(self, node):
        self.visit(node.target)
        self._branch(node)

    visit_AsyncFor = visit_For

    def visit_Lambda(self, node):
        # Local arguments and iteration targets may shadow outer bindings.
        return

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_Lambda

    def visit_Call(self, node):
        if (self._kind(node.func) in ("cursor.execute", "connection.execute")
                and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.JoinedStr)):
            arguments = _sqlite_arguments(node.args[0])
            if arguments:
                call = f"{ast.unparse(node.func)}({arguments})"
                self.fixes.append(ExpressionFix(node, call, "sqlite"))
                return
        self.generic_visit(node)

    def visit_Compare(self, node):
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return
        left, right = node.left, node.comparators[0]
        if self._kind(left) not in ("hex", "bytes"):
            left, right = right, left
        kind = self._kind(left)
        if kind not in ("hex", "bytes") or not isinstance(right, ast.Name):
            return
        compare = next((name + ".compare_digest" if value == "hmac" else name
                        for name, value in self.bindings.items() if value in ("hmac", "hmac.compare_digest")), None)
        needs_import = not compare
        if needs_import and "_review_hmac" in self.names:
            return
        compare = compare or "_review_hmac.compare_digest"
        # compare_digest rejects non-ASCII strings and incompatible types.
        actual = right.id
        guard = (f"isinstance({actual}, str) and {actual}.isascii()" if kind == "hex"
                 else f"isinstance({actual}, (bytes, bytearray))")
        expression = f"({guard} and {compare}({ast.unparse(left)}, {actual}))"
        if isinstance(node.ops[0], ast.NotEq):
            expression = f"(not {expression})"
        self.fixes.append(ExpressionFix(node, expression, "hmac", needs_import))


def expression_fixes(tree):
    visitor = _ExpressionReview(tree)
    visitor.visit(tree)
    return visitor.fixes


def apply_expression_fixes(source):
    """Use UTF-8 offsets to preserve comments, indentation and surrounding calls."""
    encoded = source.encode("utf-8")
    offsets = [0] + [match.end() for match in re.finditer(rb"\r\n?|\n", encoded)]
    edits = []
    changes = []
    tree = ast.parse(source)
    needs_import = False
    for fix in expression_fixes(tree):
        node = fix.node
        start = offsets[node.lineno - 1] + node.col_offset
        end = offsets[node.end_lineno - 1] + node.end_col_offset
        if b"#" in encoded[start:end]:
            continue
        if fix.guard:
            guard, replacement = fix.guard
            a = offsets[guard.lineno - 1] + guard.col_offset
            b = offsets[guard.end_lineno - 1] + guard.end_col_offset
            if b"#" not in encoded[a:b]:
                edits.append((a, b, replacement.encode("utf-8")))
        edits.append((start, end, fix.replacement.encode("utf-8")))
        needs_import |= fix.needs_import
        detail = _REPAIR_DETAILS[fix.rule]
        changes.append(f"Line {node.lineno}: {detail}.")
    if not edits:
        return source, []
    if needs_import:
        # Keep module docstrings, __future__ imports and encoding declarations first.
        first = next(stmt for stmt in tree.body
                     if not (isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__")
                     and not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)))
        first_line = min([first.lineno] + [d.lineno for d in getattr(first, "decorator_list", [])])
        position = offsets[first_line - 1]
        newline = b"\r\n" if b"\r\n" in encoded else b"\n"
        edits.append((position, position, b"import hmac as _review_hmac" + newline))
    pieces = []
    position = 0
    for start, end, replacement in sorted(edits):
        pieces.extend([encoded[position:start], replacement])
        position = end
    pieces.append(encoded[position:])
    return b"".join(pieces).decode("utf-8"), changes
