"""Behavior checks use only these fixed, local test programs."""
import ast
import hashlib
import hmac
import json
from unittest.mock import patch
import pytest

from agents.security_agent import SecurityAgent
from submission.source_repair import repair_source


@pytest.mark.parametrize(("imports", "decoder"), [
    ("import pickle", "pickle.loads"),
    ("import pickle as pk", "pk.loads"),
    ("from pickle import loads as unpack", "unpack"),
])
def test_response_rejects_pickle_and_keeps_json(imports, decoder):
    source = f'''import json
{imports}
def parse(headers, raw):
    if headers.get("Content-Type") == "application/x-python-pickle":
        return {decoder}(
            raw
        )  # untrusted response
    return json.loads(raw.decode("utf-8"))
'''
    findings = SecurityAgent().analyze(source, "python")
    assert [f.cwe_id for f in findings].count("CWE-502") == 1
    revised = _repair(source)
    assert "# untrusted response" in revised
    assert not any(f.cwe_id == "CWE-502" for f in SecurityAgent().analyze(revised, "python"))
    # This is a fixed local test function. No uploaded source or live web request runs here.
    with patch("pickle.loads", side_effect=AssertionError("unexpected unpickle")) as decoder_spy:
        namespace = {}
        exec(revised, namespace)
        parse = namespace["parse"]
        payload = b'{"version": 1}'
        for mime in ("application/x-python-pickle", "Application/X-Python-Pickle; version=1"):
            with pytest.raises(ValueError, match="Pickle responses"):
                parse({"Content-Type": mime}, payload)
        assert parse({"Content-Type": "application/json"}, payload) == {"version": 1}
        assert parse({}, payload) == {"version": 1}
        with pytest.raises(json.JSONDecodeError):
            parse({"Content-Type": "application/json"}, b"invalid")
        decoder_spy.assert_not_called()


@pytest.mark.parametrize("body", [
    "return pickle.loads(raw)",
    "if headers.get('Content-Type') == 'application/octet-stream': return pickle.loads(raw)",
    "if headers.get('Content-Type') == 'application/x-python-pickle': return other.loads(raw)",
    "if headers.get('Content-Type') == 'application/x-python-pickle': return pickle.loads(read())",
    "pickle = other\n    if headers.get('Content-Type') == 'application/x-python-pickle': return pickle.loads(raw)",
])
def test_no_guessing_at_other_deserialization_contracts(body):
    source = f"import pickle\ndef parse(headers, raw):\n    {body}\n"
    assert repair_source(source, "python") == (source, [])


def _repair(source, count=1):
    revised, changes = repair_source(source, "python")
    assert len(changes) == count
    assert repair_source(revised, "python") == (revised, [])
    return revised


def test_direct_sqlite_values_execute_in_order():
    source = """import sqlite3 as db
with db.connect(':memory:') as conn:
    conn.execute("CREATE TABLE entries (name TEXT, qty INTEGER)")
    cur = conn.cursor()
    cur.execute(f"INSERT INTO entries VALUES ('{label}', {qty})")
    cur.execute(
        (F'''UPDATE entries SET qty={updated}
             WHERE name = '{label}' '''),
    )
    answer = conn.execute(
        "SELECT qty FROM entries "
        f"WHERE name = '{label}' AND qty >= {qty}"
    ).fetchone()
    conn.cursor().execute(f"DELETE FROM entries WHERE name = '{label}'")
    left = conn.execute("SELECT count(*) FROM entries").fetchone()
conn.close()
"""
    revised = _repair(source, 4)
    values = dict(label="O'Connor", qty=3, updated=7)
    exec(revised, values)
    assert values["answer"] == (7,)
    assert values["left"] == (0,)
    assert not [f for f in SecurityAgent().analyze(revised, "python") if f.cwe_id == "CWE-89"]


def test_preserves_unicode_tabs_crlf_and_comments():
    source = ("from sqlite3 import connect as open_db\r\n"
              "def lookup(path, row):\r\n"
              "\tcn = open_db(path)\r\n"
              "\t结果 = cn.execute(f'SELECT x FROM t WHERE id={row.id}')  # café\r\n")
    revised = _repair(source)
    assert "结果 = cn.execute('SELECT x FROM t WHERE id=?', (row.id,))  # café\r\n" in revised
    assert revised.count("\r\n") == 4


@pytest.mark.parametrize("sql", [
    "SELECT * FROM {table} WHERE id={uid}",
    "SELECT * FROM t WHERE name LIKE '%{uid}%'",
    "SELECT * FROM t WHERE id={uid:03d}",
    "SELECT * FROM t WHERE id={uid!r}",
    "SELECT * FROM t WHERE id={uid} AND other=?",
    "SELECT * FROM t WHERE id={uid} -- comment",
    "SELECT * FROM t ORDER BY {column}",
    "SELECT * FROM t WHERE id={get_id()}",
])
def test_ambiguous_sql_unchanged(sql):
    source = 'import sqlite3\ndb = sqlite3.connect(path)\ndb.execute(f"' + sql + '")'
    assert repair_source(source, "python") == (source, [])


@pytest.mark.parametrize("prefix", [
    "import sqlite3\nc = other.cursor()",
    "import sqlite3\nc = sqlite3.connect(path)\nc = other",
    "import sqlite3\nc = sqlite3.connect(path)\nif cond: c = other",
    "import sqlite3\ndef fn(sqlite3):\n    c = sqlite3.connect(path)",
])
def test_unknown_driver_unchanged(prefix):
    source = prefix + '\nc.execute(f"SELECT x FROM t WHERE id={uid}")'
    assert repair_source(source, "python") == (source, [])


def test_from_import_preserves_future_and_invalid_signatures_fail_closed():
    source = '''"""Signature helper."""
from __future__ import annotations
from hmac import new as sign

def check(key, msg, sig):
    mac = sign(key, msg, "sha256")
    expected: str = mac.hexdigest()
    return sig == expected
'''
    revised = _repair(source)
    assert ast.get_docstring(ast.parse(revised)) == "Signature helper."
    values = {}
    exec(revised, values)
    check = values["check"]
    expected = hmac.new(b"k", b"m", hashlib.sha256).hexdigest()
    assert check(b"k", b"m", expected)
    for invalid in (None, expected.encode(), "é", "wrong"):
        assert check(b"k", b"m", invalid) is False


def test_bytes_and_inequality_with_alias():
    source = """import hmac as hm
def reject(key, msg, sig):
    return hm.digest(key, msg, "sha256") != sig
"""
    revised = _repair(source)
    assert "hm.compare_digest(" in revised
    values = {}
    exec(revised, values)
    expected = hmac.digest(b"k", b"m", "sha256")
    assert not values["reject"](b"k", b"m", expected)
    assert values["reject"](b"k", b"m", b"other")
    assert values["reject"](b"k", b"m", None)


def test_unrelated_comparisons_and_already_bound_queries_untouched():
    source = '''import hmac, sqlite3
conn = sqlite3.connect(path)
conn.execute("SELECT x FROM t WHERE id=?", (uid,))
expected = hmac.new(k, data, "sha256").hexdigest()
ok = hmac.compare_digest(expected, sig)
expected = "x"
ok = expected == sig
def same(expected, sig):
    return expected == sig
'''
    assert repair_source(source, "python") == (source, [])
