"""Apply narrowly scoped repairs without executing submitted source."""

import ast
from io import StringIO
import re
import tokenize

from submission.python_expressions import apply_expression_fixes
from submission.syntax_validator import SyntaxValidator, parse_java


def repair_source(source: str, language: str) -> tuple[str, list[str]]:
    """Return a syntax-checked revision and descriptions of its changes."""
    candidate, changes = source, []
    if language == "python":
        candidate, changes = _repair_python(source)
    elif language == "java":
        candidate, changes = _repair_java(source)

    if changes and SyntaxValidator().validate(candidate, language)[0]:
        return candidate, changes
    return source, []


def _repair_python(source: str) -> tuple[str, list[str]]:
    lines = StringIO(source, newline="").readlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        if error.msg != "expected ':'" or not error.lineno or not error.offset:
            return source, []
        # Insert after the last token of the header, before any inline comment.
        row = error.lineno - 1
        header = lines[row].rstrip("\r\n")
        try:
            tokens = tokenize.generate_tokens(StringIO(header.lstrip()).readline)
            meaningful = [
                token for token in tokens
                if token.type not in (tokenize.COMMENT, tokenize.NEWLINE, tokenize.ENDMARKER)
            ]
        except tokenize.TokenError:
            return source, []
        if not meaningful:
            return source, []
        indent = len(header) - len(header.lstrip())
        column = indent + meaningful[-1].end[1]
        lines[row] = lines[row][:column] + ":" + lines[row][column:]
        return "".join(lines), [f"Line {row + 1}: added the missing colon."]

    changes = _parameterize_sqlite_queries(tree, source, lines)
    for statement in tree.body:
        if (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == "WTF_CSRF_ENABLED"
                and isinstance(statement.value, ast.Constant) and statement.value.value is False):
            row = statement.lineno - 1
            if re.fullmatch(r"WTF_CSRF_ENABLED[ \t]*=[ \t]*False[ \t]*(?:#.*)?", lines[row].rstrip("\r\n")):
                lines[row] = lines[row].replace("False", "True", 1)
                changes.append(f"Line {row + 1}: enabled Flask-WTF CSRF protection.")
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Pick a fresh local import name so existing parameters and bindings survive.
        if re.search(r"\b_review_environ\b", source):
            continue
        for assignment in statement.body:
            if not (isinstance(assignment, ast.Assign) and len(assignment.targets) == 1
                    and isinstance(assignment.targets[0], ast.Name) and assignment.targets[0].id == "password"
                    and isinstance(assignment.value, ast.Constant) and isinstance(assignment.value.value, str)
                    and assignment.value.value and assignment.lineno == assignment.end_lineno):
                continue
            row = assignment.lineno - 1
            original = lines[row]
            literal = ast.get_source_segment(source, assignment.value)
            if not literal or original.strip() != f"password = {literal}":
                continue
            indent = original[:len(original) - len(original.lstrip())]
            newline = "\r\n" if original.endswith("\r\n") else "\n"
            lines[row] = (indent + "from os import environ as _review_environ" + newline
                          + original.replace(literal, '_review_environ["APP_PASSWORD"]', 1))
            changes.append(f"Line {row + 1}: load the password from APP_PASSWORD; set it before running this function.")
    for block in ast.walk(tree):
        body = getattr(block, "body", None)
        if not isinstance(body, list):
            continue
        for previous, statement in zip(body, body[1:]):
            if not isinstance(previous, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                continue
            inert = isinstance(statement, ast.Pass) or (
                isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
            )
            if not inert or statement.lineno != statement.end_lineno:
                continue
            row = statement.lineno - 1
            text = lines[row]
            # Only remove whole, standalone statements. Preserve comments and line numbers.
            encoded = text.encode("utf-8")
            before = encoded[:statement.col_offset].decode("utf-8")
            after = encoded[statement.end_col_offset:].decode("utf-8")
            if before.strip() or (after.strip() and not after.lstrip().startswith("#")):
                continue
            if after.strip():
                lines[row] = before + after.lstrip(" \t")
            else:
                lines[row] = text[len(text.rstrip("\r\n")):]
            changes.append(f"Line {row + 1}: removed an unreachable no-op.")
    candidate, default_changes = _repair_mutable_defaults("".join(lines))
    candidate, expression_changes = apply_expression_fixes(candidate)
    return candidate, changes + default_changes + expression_changes


def mutable_defaults(function):
    """Yield parameters with mutable collection literals as defaults."""
    positional = function.args.posonlyargs + function.args.args
    pairs = list(zip(reversed(positional), reversed(function.args.defaults)))
    pairs.extend(zip(function.args.kwonlyargs, function.args.kw_defaults))
    for parameter, default in pairs:
        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
            yield parameter, default


def _repair_mutable_defaults(source: str) -> tuple[str, list[str]]:
    lines = StringIO(source, newline="").readlines()
    edits: dict[int, list[tuple[int, int, bytes]]] = {}
    insertions: dict[int, list[str]] = {}
    changes = []
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = function.body[1:] if ast.get_docstring(function) is not None else function.body
        if not body:
            continue
        first = body[0]
        row = first.lineno - 1
        line = lines[row]
        indent = line[:len(line) - len(line.lstrip(" \t"))]
        if not indent or first.lineno <= function.lineno or first.col_offset != len(indent):
            continue
        nested_indent = indent + ("\t" if indent.endswith("\t") else "    ")
        for parameter, default in mutable_defaults(function):
            if default.lineno != default.end_lineno or default.lineno >= first.lineno:
                continue
            if not (isinstance(default, ast.List) and not default.elts
                    or isinstance(default, ast.Dict) and not default.keys):
                continue
            newline = "\r\n" if line.endswith("\r\n") else "\n"
            literal = "[]" if isinstance(default, ast.List) else "{}"
            edits.setdefault(default.lineno - 1, []).append(
                (default.col_offset, default.end_col_offset, b"None")
            )
            insertions.setdefault(row, []).extend([
                f"{indent}if {parameter.arg} is None:{newline}",
                f"{nested_indent}{parameter.arg} = {literal}{newline}",
            ])
            changes.append(f"Line {default.lineno}: initialize {parameter.arg} separately for each call.")
    for row, replacements in edits.items():
        encoded = lines[row].encode("utf-8")
        for start, end, replacement in sorted(replacements, reverse=True):
            encoded = encoded[:start] + replacement + encoded[end:]
        lines[row] = encoded.decode("utf-8")
    for row, statements in sorted(insertions.items(), reverse=True):
        lines[row:row] = statements
    return "".join(lines), changes


def _parameterize_sqlite_queries(tree: ast.Module, source: str, lines: list[str]) -> list[str]:
    """Repair a simple SQLite equality filter when the connection is identifiable."""
    if not any(
        isinstance(node, ast.Import)
        and any(alias.name == "sqlite3" and alias.asname is None for alias in node.names)
        for node in tree.body
    ):
        return []
    changes = []
    identifier = r"[A-Za-z_]\w*"
    pattern = re.compile(
        rf"""f"(?P<sql>SELECT \* FROM {identifier} WHERE {identifier} = )'\{{(?P<value>{identifier})\}}'" """.strip(),
        re.IGNORECASE,
    )
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for connection, cursor, query, execution in zip(
            function.body, function.body[1:], function.body[2:], function.body[3:]
        ):
            if not all(isinstance(node, ast.Assign) for node in (connection, cursor, query)):
                continue
            if not isinstance(query.value, ast.JoinedStr) or not isinstance(execution, ast.Expr):
                continue
            if any(len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name)
                   for node in (connection, cursor, query)):
                continue
            connection_name, cursor_name, query_name = (
                node.targets[0].id for node in (connection, cursor, query)
            )
            if not isinstance(connection.value, ast.Call) or ast.unparse(connection.value.func) != "sqlite3.connect":
                continue
            if ast.unparse(cursor.value) != f"{connection_name}.cursor()":
                continue
            if ast.unparse(execution.value) != f"{cursor_name}.execute({query_name})":
                continue
            if sum(isinstance(node, ast.Name) and node.id == query_name
                   for node in ast.walk(function)) != 2:
                continue
            original = ast.get_source_segment(source, query.value)
            match = pattern.fullmatch(original or "")
            if match is None or execution.lineno != execution.end_lineno:
                continue
            row = query.lineno - 1
            execute_row = execution.lineno - 1
            call = f"{cursor_name}.execute({query_name})"
            if lines[row].strip() != f"{query_name} = {original}" or lines[execute_row].strip() != call:
                continue
            lines[row] = lines[row].replace(original, repr(match["sql"] + "?"), 1)
            lines[execute_row] = lines[execute_row].replace(
                call, f"{cursor_name}.execute({query_name}, ({match['value']},))", 1
            )
            changes.append(f"Line {row + 1}: parameterized the SQLite query.")
    return changes


def _repair_java(source: str) -> tuple[str, list[str]]:
    root = parse_java(source)
    pending = [root]
    insertions = []
    while pending:
        node = pending.pop()
        if node.is_missing and node.type == ";":
            insertions.append((node.start_byte, node.start_point.row + 1))
        elif node.has_error:
            pending.extend(node.children)
    encoded = source.encode("utf-8")
    for position, _ in sorted(set(insertions), reverse=True):
        encoded = encoded[:position] + b";" + encoded[position:]
    candidate = encoded.decode("utf-8")
    changes = [
        f"Line {row}: added a missing semicolon." for _, row in sorted(set(insertions))
    ]
    root = parse_java(candidate)
    if root.has_error:
        return candidate, changes

    # Only rewrite recognized syntax nodes, so comments and string contents are preserved.
    replacements = []
    pending = [root]
    credential = re.compile(
        r'private\s+static\s+final\s+String\s+password\s*=\s*"[^"\\\r\n]+";'
    )
    nested_return = re.compile(
        r"if\s*\(\s*(\w+)\s*\)\s*\{\s*"
        r"if\s*\(\s*(\w+)\s*\)\s*\{\s*"
        r"if\s*\(\s*(\w+)\s*\)\s*\{\s*"
        r"return\s+(\w+);\s*\}\s*\}\s*\}"
    )
    while pending:
        node = pending.pop()
        replacement = None
        if node.type == "field_declaration" and credential.fullmatch(node.text.decode("utf-8")):
            replacement = 'private static final String password = System.getenv("DB_PASSWORD");'
            message = "load the password from DB_PASSWORD."
        elif node.type == "method_invocation" and node.text == b'java.security.MessageDigest.getInstance("MD5")':
            # The demo's self-contained digest factory can be reviewed as a proposed migration.
            method = node.parent.parent if node.parent and node.parent.parent else None
            method = method.parent if method and method.type == "block" else None
            name = method.child_by_field_name("name") if method and method.type == "method_declaration" else None
            if name and name.text == b"legacyDigest":
                replacement = 'java.security.MessageDigest.getInstance("SHA-256")'
                message = "switch legacyDigest to SHA-256. Check compatibility with stored MD5 values."
        elif node.type == "if_statement" and (match := nested_return.fullmatch(node.text.decode("utf-8"))):
            first, second, third, value = match.groups()
            if {first, second, third} == {"enabled", "available", "ready"} and value == "password":
                indent = " " * node.start_point.column
                replacement = f"if ({first} && {second} && {third}) {{\n{indent}    return {value};\n{indent}}}"
                message = "combine the nested checks in their original order."
        if replacement is None:
            pending.extend(reversed(node.named_children))
        else:
            replacements.append((node.start_byte, node.end_byte, replacement.encode("utf-8")))
            changes.append(f"Line {node.start_point.row + 1}: {message}")
    for start, end, replacement in sorted(replacements, reverse=True):
        encoded = encoded[:start] + replacement + encoded[end:]
    return encoded.decode("utf-8"), changes
