#!/usr/bin/env python3
"""Verify the mapped identity/rekey slice and require detected negative controls."""

import argparse
from bisect import bisect_right
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
DIRECTORY = Path(__file__).resolve().parent
MODEL = DIRECTORY / "rekey_identity.pv"
CONTRACTS = DIRECTORY / "source_contracts.json"
TOOL_VERSION = "2.05"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _lex_rust(text):
    """Tokenize Rust source while tracking comment, string, and char byte spans."""
    tokens = []
    comment_spans = []
    literal_spans = []
    n = len(text)
    i = 0

    def is_ident_start(ch):
        return ch.isalpha() or ch == "_"

    def is_ident_continue(ch):
        return ch.isalnum() or ch == "_"

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment: // ...
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            start = i
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            comment_spans.append((start, i))
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start = i
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise ValueError("Unterminated Rust block comment")
            comment_spans.append((start, i))
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and text[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            while j < n and text[j] == "#":
                j += 1
            hashes = j - (i + raw_prefix)
            if j < n and text[j] == '"':
                start = i
                i = j + 1
                closing = '"' + ("#" * hashes)
                end_pos = text.find(closing, i)
                if end_pos < 0:
                    raise ValueError("Unterminated Rust raw string literal")
                i = end_pos + len(closing)
                literal_spans.append((start, i))
                tokens.append(("STR", text[start:i], start, i))
                continue
            # Raw identifier: r#ident
            if raw_prefix == 1 and hashes == 1 and j < n and is_ident_start(text[j]):
                start = i
                i = j + 1
                while i < n and is_ident_continue(text[i]):
                    i += 1
                tokens.append(("IDENT", text[start:i], start, i))
                continue

        # Standard, byte, or C string literal: "...", b"...", c"..."
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and text[i + 1] == '"'):
            start = i
            i += 1 if ch == '"' else 2
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 2
                else:
                    i += 1
            if i >= n:
                raise ValueError("Unterminated Rust string literal")
            i += 1
            literal_spans.append((start, i))
            tokens.append(("STR", text[start:i], start, i))
            continue

        # Byte character literal: b'...'
        if ch == "b" and i + 1 < n and text[i + 1] == "'":
            start = i
            i += 2
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 2
                else:
                    i += 1
            if i >= n:
                raise ValueError("Unterminated Rust byte literal")
            i += 1
            literal_spans.append((start, i))
            tokens.append(("CHAR", text[start:i], start, i))
            continue

        # Character literal or lifetime starting with '
        if ch == "'":
            start = i
            if i + 1 < n and text[i + 1] == "\\":
                i += 1
                while i < n and text[i] != "'":
                    if text[i] == "\\":
                        i += 2
                    else:
                        i += 1
                if i >= n:
                    raise ValueError("Unterminated Rust character literal")
                i += 1
                literal_spans.append((start, i))
                tokens.append(("CHAR", text[start:i], start, i))
                continue
            if i + 2 < n and text[i + 1] not in ("'", "\n") and text[i + 2] == "'":
                i += 3
                literal_spans.append((start, i))
                tokens.append(("CHAR", text[start:i], start, i))
                continue
            if i + 1 < n and is_ident_start(text[i + 1]):
                i += 2
                if text[start:i] == "'r" and i + 1 < n and text[i] == "#" and is_ident_start(text[i + 1]):
                    i += 2
                while i < n and is_ident_continue(text[i]):
                    i += 1
                tokens.append(("LIFETIME", text[start:i], start, i))
                continue
            tokens.append(("PUNCT", ch, i, i + 1))
            i += 1
            continue

        if is_ident_start(ch):
            start = i
            i += 1
            while i < n and is_ident_continue(text[i]):
                i += 1
            tokens.append(("IDENT", text[start:i], start, i))
            continue

        if ch.isdigit():
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            tokens.append(("NUM", text[start:i], start, i))
            continue

        tokens.append(("PUNCT", ch, i, i + 1))
        i += 1

    return tokens, comment_spans, literal_spans


def _match_delim(tokens, open_idx, open_ch, close_ch):
    depth = 0
    for idx in range(open_idx, len(tokens)):
        if tokens[idx][0] == "PUNCT":
            if tokens[idx][1] == open_ch:
                depth += 1
            elif tokens[idx][1] == close_ch:
                depth -= 1
                if depth == 0:
                    return idx
    raise ValueError(f"Unmatched delimiter {open_ch!r}")


def _match_delim_back(tokens, close_idx, open_ch, close_ch):
    depth = 0
    for idx in range(close_idx, -1, -1):
        if tokens[idx][0] == "PUNCT":
            if tokens[idx][1] == close_ch:
                depth += 1
            elif tokens[idx][1] == open_ch:
                depth -= 1
                if depth == 0:
                    return idx
    return None


def _is_cfg_attr_tokens(attr_tokens):
    if not attr_tokens:
        return False
    # Match #[cfg(...)] or #[cfg_attr(..., cfg(...))] (or core::cfg...).
    idx = 0
    if (
        len(attr_tokens) >= 2
        and attr_tokens[0][0] == "PUNCT"
        and attr_tokens[0][1] == ":"
        and attr_tokens[1][0] == "PUNCT"
        and attr_tokens[1][1] == ":"
    ):
        idx = 2
    last_ident = None
    while idx < len(attr_tokens) and attr_tokens[idx][0] == "IDENT":
        last_ident = _norm_ident(attr_tokens[idx][1])
        idx += 1
        if (
            idx + 1 < len(attr_tokens)
            and attr_tokens[idx][0] == "PUNCT"
            and attr_tokens[idx][1] == ":"
            and attr_tokens[idx + 1][0] == "PUNCT"
            and attr_tokens[idx + 1][1] == ":"
        ):
            idx += 2
        else:
            break
    if last_ident == "cfg":
        return True
    if last_ident != "cfg_attr":
        return False
    # Inspect cfg_attr(predicate, attr1, attr2, ...): only conditionally omits
    # the item when one of the conditional attributes is itself cfg/cfg_attr.
    if idx >= len(attr_tokens) or attr_tokens[idx][0] != "PUNCT" or attr_tokens[idx][1] != "(":
        return True
    try:
        close_idx = _match_delim(attr_tokens, idx, "(", ")")
    except ValueError:
        return True
    inner = attr_tokens[idx + 1:close_idx]
    parts = []
    cur = []
    depth = 0
    for tok in inner:
        if tok[0] == "PUNCT":
            if tok[1] in ("(", "[", "{"):
                depth += 1
            elif tok[1] in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif tok[1] == "," and depth == 0:
                parts.append(cur)
                cur = []
                continue
        cur.append(tok)
    if cur:
        parts.append(cur)
    # parts[0] is the predicate; parts[1:] are the emitted attributes.
    return any(_is_cfg_attr_tokens(part) for part in parts[1:])


_NON_MACRO_KEYWORDS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "dyn",
    "else", "enum", "extern", "fn", "for", "if", "impl", "in", "let", "loop",
    "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "type", "unsafe", "use", "where",
    "while", "yield",
})


def _shadows_tokio_select(tokens):
    """Return True if the file defines/imports a local `tokio` namespace or `select` macro."""
    n = len(tokens)
    for idx, (kind, val, _s, _e) in enumerate(tokens):
        if kind != "IDENT":
            continue
        if val == "mod" and idx + 1 < n and tokens[idx + 1][0] == "IDENT" and _norm_ident(tokens[idx + 1][1]) == "tokio":
            return True
        if val == "as" and idx + 1 < n and tokens[idx + 1][0] == "IDENT" and _norm_ident(tokens[idx + 1][1]) == "tokio":
            return True
        if (
            val == "macro_rules"
            and idx + 2 < n
            and tokens[idx + 1][0] == "PUNCT"
            and tokens[idx + 1][1] == "!"
            and tokens[idx + 2][0] == "IDENT"
            and _norm_ident(tokens[idx + 2][1]) == "select"
        ):
            return True
        # Conservatively treat any `use` statement that imports `tokio` from a
        # non-root path (e.g. `use crate::fake::tokio;`, `use foo::{bar, tokio};`,
        # `use self::tokio;`) as shadowing the external `tokio` crate, while
        # continuing to allow top-level `use tokio::...;` and `use ::tokio::...;`.
        if val == "use":
            j = idx + 1
            if (
                j + 1 < n
                and tokens[j][0] == "PUNCT"
                and tokens[j][1] == ":"
                and tokens[j + 1][0] == "PUNCT"
                and tokens[j + 1][1] == ":"
            ):
                j += 2
            if j < n and tokens[j][0] == "IDENT" and _norm_ident(tokens[j][1]) == "tokio":
                j += 1
            depth = 0
            while j < n:
                tk_kind, tk_val, _ts, _te = tokens[j]
                if tk_kind == "PUNCT" and tk_val == "{":
                    depth += 1
                elif tk_kind == "PUNCT" and tk_val == "}":
                    depth = max(0, depth - 1)
                elif tk_kind == "PUNCT" and tk_val == ";" and depth == 0:
                    break
                elif tk_kind == "IDENT" and _norm_ident(tk_val) == "tokio":
                    return True
                j += 1
    return False


def _is_trusted_tokio_select(tokens, i, brace_stack, shadows_tokio):
    if shadows_tokio or len(brace_stack) <= 1 or i < 5:
        return False
    if not (
        tokens[i - 1][0] == "PUNCT"
        and tokens[i - 1][1] == "!"
        and tokens[i - 2][0] == "IDENT"
        and _norm_ident(tokens[i - 2][1]) == "select"
        and tokens[i - 3][0] == "PUNCT"
        and tokens[i - 3][1] == ":"
        and tokens[i - 4][0] == "PUNCT"
        and tokens[i - 4][1] == ":"
        and tokens[i - 5][0] == "IDENT"
        and _norm_ident(tokens[i - 5][1]) == "tokio"
    ):
        return False
    # Allow only `tokio::select!` or `::tokio::select!`, never `other::tokio::select!`.
    if i >= 6 and tokens[i - 6][0] == "PUNCT" and tokens[i - 6][1] == ":":
        if not (i >= 7 and tokens[i - 7][0] == "PUNCT" and tokens[i - 7][1] == ":"):
            return False
        if i >= 8 and tokens[i - 8][0] == "IDENT":
            return False
    return True


def _analyze_scopes(tokens):
    """Map each token index to (paren_depth, bracket_depth, in_cfg_scope, in_macro_scope)
    and collect byte spans of cfg-gated or macro_rules! blocks."""
    n = len(tokens)
    meta = [None] * n
    excluded_spans = []
    shadows_tokio = _shadows_tokio_select(tokens)

    paren_depth = 0
    bracket_depth = 0
    brace_stack = [{"cfg": False, "macro": False, "start": 0}]
    pending_cfg = False
    pending_cfg_start = None
    pending_macro = False
    pending_macro_start = None

    i = 0
    while i < n:
        kind, val, start, _end = tokens[i]
        cur = brace_stack[-1]
        in_cfg = cur["cfg"]
        in_macro = cur["macro"]

        # Inner attribute #![...] applies to the current brace scope.
        if (
            paren_depth == 0
            and bracket_depth == 0
            and kind == "PUNCT"
            and val == "#"
            and i + 2 < n
            and tokens[i + 1] == ("PUNCT", "!", tokens[i + 1][2], tokens[i + 1][3])
            and tokens[i + 2][0] == "PUNCT"
            and tokens[i + 2][1] == "["
        ):
            close_idx = _match_delim(tokens, i + 2, "[", "]")
            if _is_cfg_attr_tokens(tokens[i + 3:close_idx]):
                brace_stack[-1]["cfg"] = True
                in_cfg = True
            for k in range(i, close_idx + 1):
                meta[k] = (paren_depth, bracket_depth, in_cfg, in_macro)
            i = close_idx + 1
            continue

        # Outer attribute #[...] applies to the upcoming item/block.
        if (
            paren_depth == 0
            and bracket_depth == 0
            and kind == "PUNCT"
            and val == "#"
            and i + 1 < n
            and tokens[i + 1][0] == "PUNCT"
            and tokens[i + 1][1] == "["
        ):
            close_idx = _match_delim(tokens, i + 1, "[", "]")
            if _is_cfg_attr_tokens(tokens[i + 2:close_idx]):
                if not pending_cfg:
                    pending_cfg_start = start
                pending_cfg = True
            for k in range(i, close_idx + 1):
                meta[k] = (paren_depth, bracket_depth, in_cfg, in_macro)
            i = close_idx + 1
            continue

        # macro_rules! name { ... } (or (...), [...])
        if (
            paren_depth == 0
            and bracket_depth == 0
            and kind == "IDENT"
            and val == "macro_rules"
            and i + 1 < n
            and tokens[i + 1][0] == "PUNCT"
            and tokens[i + 1][1] == "!"
        ):
            pending_macro = True
            pending_macro_start = start

        meta[i] = (paren_depth, bracket_depth, in_cfg, in_macro)

        if kind == "PUNCT":
            prev_is_macro_bang = (
                i >= 2
                and tokens[i - 1][0] == "PUNCT"
                and tokens[i - 1][1] == "!"
                and tokens[i - 2][0] == "IDENT"
                and tokens[i - 2][1] not in _NON_MACRO_KEYWORDS
            )
            is_tokio_select = prev_is_macro_bang and _is_trusted_tokio_select(
                tokens, i, brace_stack, shadows_tokio
            )
            if val == "(":
                if pending_macro or (prev_is_macro_bang and not is_tokio_select):
                    close_idx = _match_delim(tokens, i, "(", ")")
                    span_start = pending_macro_start if pending_macro else tokens[i - 2][2]
                    excluded_spans.append((span_start, tokens[close_idx][3]))
                    for k in range(i, close_idx + 1):
                        meta[k] = (paren_depth + 1, bracket_depth, in_cfg, True)
                    pending_macro = False
                    pending_macro_start = None
                    pending_cfg = False
                    pending_cfg_start = None
                    i = close_idx + 1
                    continue
                paren_depth += 1
            elif val == ")":
                paren_depth = max(0, paren_depth - 1)
            elif val == "[":
                if pending_macro or (prev_is_macro_bang and not is_tokio_select):
                    close_idx = _match_delim(tokens, i, "[", "]")
                    span_start = pending_macro_start if pending_macro else tokens[i - 2][2]
                    excluded_spans.append((span_start, tokens[close_idx][3]))
                    for k in range(i, close_idx + 1):
                        meta[k] = (paren_depth, bracket_depth + 1, in_cfg, True)
                    pending_macro = False
                    pending_macro_start = None
                    pending_cfg = False
                    pending_cfg_start = None
                    i = close_idx + 1
                    continue
                bracket_depth += 1
            elif val == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif val == "{":
                new_cfg = in_cfg or pending_cfg
                new_macro = in_macro or pending_macro or (prev_is_macro_bang and not is_tokio_select)
                span_start = pending_macro_start if pending_macro else (
                    pending_cfg_start if pending_cfg else (
                        tokens[i - 2][2] if prev_is_macro_bang else start
                    )
                )
                brace_stack.append({
                    "cfg": new_cfg,
                    "macro": new_macro,
                    "start": span_start,
                    "outer_depths": (paren_depth, bracket_depth),
                    "own_excluded": pending_cfg or pending_macro or (prev_is_macro_bang and not is_tokio_select),
                })
                # A block may declare items even inside an argument or array.
                paren_depth = bracket_depth = 0
                pending_cfg = False
                pending_cfg_start = None
                pending_macro = False
                pending_macro_start = None
            elif val == "}":
                if len(brace_stack) > 1:
                    popped = brace_stack.pop()
                    paren_depth, bracket_depth = popped["outer_depths"]
                    if popped.get("own_excluded") or (popped["cfg"] and not brace_stack[-1]["cfg"]):
                        excluded_spans.append((popped["start"], tokens[i][3]))
                pending_cfg = False
                pending_cfg_start = None
                pending_macro = False
                pending_macro_start = None
            elif val in (";", ",") and paren_depth == 0 and bracket_depth == 0:
                if val == ";" and pending_cfg and pending_cfg_start is not None:
                    excluded_spans.append((pending_cfg_start, tokens[i][3]))
                pending_cfg = False
                pending_cfg_start = None
                if val == ";":
                    pending_macro = False
                    pending_macro_start = None
        i += 1

    if brace_stack[0]["cfg"]:
        excluded_spans.append((0, tokens[-1][3] if tokens else 0))
    return meta, excluded_spans


def _is_arrow_gt(tokens, idx):
    return (
        idx > 0
        and tokens[idx - 1][0] == "PUNCT"
        and tokens[idx - 1][1] in ("-", "=")
        and tokens[idx - 1][3] == tokens[idx][2]
    )


def _skip_generics(tokens, lt_idx):
    """Advance past a `<...>` generic parameter list, returning the index after `>`."""
    angle = 0
    paren = 0
    bracket = 0
    brace = 0
    idx = lt_idx
    while idx < len(tokens):
        kind, val, _s, _e = tokens[idx]
        if kind == "PUNCT":
            if val == "(":
                paren += 1
            elif val == ")":
                paren = max(0, paren - 1)
            elif val == "[":
                bracket += 1
            elif val == "]":
                bracket = max(0, bracket - 1)
            elif val == "{":
                brace += 1
            elif val == "}":
                brace = max(0, brace - 1)
            elif paren == 0 and bracket == 0 and brace == 0:
                if val == "<":
                    angle += 1
                elif val == ">" and not _is_arrow_gt(tokens, idx):
                    angle -= 1
                    if angle == 0:
                        return idx + 1
        idx += 1
    raise ValueError("Unterminated generic parameter list")


def _norm_ident(value):
    return value[2:] if value.startswith("r#") else value


def _extract_fn_spans(text, name):
    """Find all executable Rust function definitions with the exact given name."""
    tokens, _comments, _literals = _lex_rust(text)
    meta, _excluded = _analyze_scopes(tokens)
    n = len(tokens)
    matches = []

    for k in range(n - 2):
        if tokens[k][0] != "IDENT" or tokens[k][1] != "fn":
            continue
        if tokens[k + 1][0] != "IDENT" or _norm_ident(tokens[k + 1][1]) != name:
            continue
        if tokens[k + 2][0] != "PUNCT" or tokens[k + 2][1] not in ("(", "<"):
            continue
        paren_depth, bracket_depth, in_cfg_scope, in_macro_scope = meta[k]
        # Keep scanning inside macro invocations (e.g. `emit!(pub fn name() {})`)
        # so macro-emitted definitions still count and fail the uniqueness/macro
        # checks instead of being invisibly bypassed behind a dead-code decoy.
        if (paren_depth != 0 or bracket_depth != 0) and not in_macro_scope:
            continue

        # Walk backward over Rust function qualifiers:
        # [outer attrs] [pub[(...)]] [default] [const] [async] [unsafe] [extern [ABI]] fn
        j = k - 1
        if j >= 0 and tokens[j][0] == "STR" and j - 1 >= 0 and tokens[j - 1][0] == "IDENT" and tokens[j - 1][1] == "extern":
            j -= 2
        elif j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "extern":
            j -= 1
        if j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "unsafe":
            j -= 1
        if j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "async":
            j -= 1
        if j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "const":
            j -= 1
        if j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "default":
            j -= 1
        if j >= 0 and tokens[j][0] == "PUNCT" and tokens[j][1] == ")":
            open_p = _match_delim_back(tokens, j, "(", ")")
            if open_p is not None and open_p - 1 >= 0 and tokens[open_p - 1][0] == "IDENT" and tokens[open_p - 1][1] == "pub":
                j = open_p - 2
        elif j >= 0 and tokens[j][0] == "IDENT" and tokens[j][1] == "pub":
            j -= 1

        # Include preceding outer attributes #[...] and detect #[cfg(...)] / #[cfg_attr(...)].
        item_cfg = False
        while j >= 0 and tokens[j][0] == "PUNCT" and tokens[j][1] == "]":
            open_b = _match_delim_back(tokens, j, "[", "]")
            if open_b is not None and open_b - 1 >= 0 and tokens[open_b - 1][0] == "PUNCT" and tokens[open_b - 1][1] == "#":
                if _is_cfg_attr_tokens(tokens[open_b + 1:j]):
                    item_cfg = True
                j = open_b - 2
            else:
                break

        first_tok = j + 1
        if first_tok > 0:
            prev_kind, prev_val, _ps, _pe = tokens[first_tok - 1]
            allowed_prev = ("{", "}", ";", "]", "(", "[") if in_macro_scope else ("{", "}", ";", "]")
            if prev_kind != "PUNCT" or prev_val not in allowed_prev:
                continue

        # Advance past optional generics and required parameter list.
        idx = k + 2
        if tokens[idx][1] == "<":
            idx = _skip_generics(tokens, idx)
        if idx >= n or tokens[idx][0] != "PUNCT" or tokens[idx][1] != "(":
            continue
        idx = _match_delim(tokens, idx, "(", ")") + 1

        # Scan signature tail (return type / where clause) to `{` or `;`,
        # skipping nested generics and braced const arguments like `Foo<{ 1 + 1 }>`.
        sig_paren = 0
        sig_bracket = 0
        sig_angle = 0
        sig_brace = 0
        body_open = None
        while idx < n:
            tk_kind, tk_val, _ts, _te = tokens[idx]
            if tk_kind == "PUNCT":
                if tk_val == "(":
                    sig_paren += 1
                elif tk_val == ")":
                    sig_paren = max(0, sig_paren - 1)
                elif tk_val == "[":
                    sig_bracket += 1
                elif tk_val == "]":
                    sig_bracket = max(0, sig_bracket - 1)
                elif tk_val == "{":
                    if sig_paren == 0 and sig_bracket == 0 and sig_angle == 0 and sig_brace == 0:
                        if (
                            idx >= 2
                            and tokens[idx - 1][0] == "PUNCT"
                            and tokens[idx - 1][1] == "!"
                            and tokens[idx - 2][0] == "IDENT"
                            and tokens[idx - 2][1] not in _NON_MACRO_KEYWORDS
                        ):
                            idx = _match_delim(tokens, idx, "{", "}") + 1
                            continue
                        body_open = idx
                        break
                    sig_brace += 1
                elif tk_val == "}":
                    sig_brace = max(0, sig_brace - 1)
                elif sig_paren == 0 and sig_bracket == 0 and sig_brace == 0:
                    if tk_val == "<":
                        sig_angle += 1
                    elif tk_val == ">" and not _is_arrow_gt(tokens, idx):
                        sig_angle = max(0, sig_angle - 1)
                    elif tk_val == ";" and sig_angle == 0:
                        body_open = None
                        break
            idx += 1
        if body_open is None:
            continue

        body_close = _match_delim(tokens, body_open, "{", "}")
        span_start = tokens[first_tok][2]
        while span_start > 0 and text[span_start - 1] in (" ", "\t"):
            span_start -= 1
        span_end = tokens[body_close][3]
        matches.append((text[span_start:span_end], item_cfg or in_cfg_scope, in_macro_scope))

    return matches


def _merge_spans(spans):
    valid = sorted((s, e) for s, e in spans if s < e)
    merged = []
    for s, e in valid:
        if merged and s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    return merged


def _offset_in_spans(offset, merged, starts):
    idx = bisect_right(starts, offset) - 1
    return idx >= 0 and offset < merged[idx][1]


def source_span(text, contract):
    """Fingerprint reviewed executable Rust regions using syntax-aware lexing."""
    if "function" in contract:
        matches = _extract_fn_spans(text, contract["function"])
        if len(matches) != 1:
            raise ValueError(f"Expected one function for {contract['id']}")
        span, cfg_gated, in_macro = matches[0]
        if cfg_gated or in_macro:
            raise ValueError(
                f"Function {contract['id']} must not be conditionally compiled or macro-gated"
            )
        return span

    tokens, comment_spans, literal_spans = _lex_rust(text)
    _meta, excluded_spans = _analyze_scopes(tokens)
    merged = _merge_spans(comment_spans + literal_spans + excluded_spans)
    starts_idx = [s for s, _e in merged]

    start_needle = contract["start"]
    end_needle = contract["end"]
    # Require one textual occurrence and verify that it starts in executable code.
    start = text.find(start_needle)
    if start < 0 or text.find(start_needle, start + 1) >= 0:
        raise ValueError(f"Ambiguous source start for {contract['id']}")
    anchor_offset = start + len(start_needle) - len(start_needle.lstrip())
    if _offset_in_spans(anchor_offset, merged, starts_idx):
        raise ValueError(f"Excluded source start for {contract['id']}")

    search_pos = start + len(start_needle)
    end = -1
    while True:
        found = text.find(end_needle, search_pos)
        if found < 0:
            break
        anchor_offset = found
        while anchor_offset < found + len(end_needle) and text[anchor_offset].isspace():
            anchor_offset += 1
        if not _offset_in_spans(anchor_offset, merged, starts_idx):
            end = found
            break
        search_pos = found + 1
    if end < 0:
        raise ValueError(f"Missing source end for {contract['id']}")
    return text[start:end]


def check_source_contracts():
    checked = []
    for contract in json.loads(CONTRACTS.read_text())["regions"]:
        source = (ROOT / contract["path"]).resolve()
        source.relative_to(ROOT.resolve())
        if source.suffix != ".rs":
            raise ValueError("Source contracts must name Rust sources within the repository")
        text = source.read_text()
        digest = sha256(source_span(text, contract).encode())
        if digest != contract["sha256"]:
            raise ValueError(f"Source/model review required: {contract['id']} changed ({digest})")
        checked.append({"id": contract["id"], "path": contract["path"], "sha256": digest})
    if not checked:
        raise ValueError("Source contract set must not be empty")
    return checked


def replace_exact(text, old, new, count=1):
    if text.count(old) != count:
        raise ValueError(f"Negative-control anchor changed: {old!r}")
    return text.replace(old, new)


def variants(model):
    yield "baseline", model
    yield "binding_erased", replace_exact(
        model, "binding(client_request, server_response)", "identity_label", 2
    )
    identity_start = "identity_message(identity_label, e, transcript, server_static_pin,"
    yield "transcript_erased", replace_exact(
        model, identity_start,
        "identity_message(identity_label, e, identity_label, server_static_pin,", 2,
    )
    yield "epoch_erased", replace_exact(
        model, identity_start,
        "identity_message(identity_label, next_epoch(initial_epoch), transcript, server_static_pin,", 2,
    )
    suite_variant = replace_exact(
        model, "fun identity_message(",
        "fun response_core(group, kem_ciphertext): bitstring [data].\n"
        "reduc forall dh: group, ct: kem_ciphertext, s: suite;\n"
        "  response_without_suite(response(dh, ct, s)) = response_core(dh, ct).\n"
        "fun identity_message(",
    )
    yield "suite_unbound", replace_exact(
        suite_variant, "binding(client_request, server_response)",
        "binding(client_request, response_without_suite(server_response))", 2,
    )
    yield "identity_message_check_removed", replace_exact(
        model, "if verified_message = expected_message then", "if true then"
    )


def query_section(text):
    return text[text.index("event server_signed("):text.index("let client(")]


def query_property(query):
    exact = {
        "not attacker(application_secret[])": "application_secrecy",
        "not event(acceptance_reached)": "acceptance_unreachable",
    }
    if query in exact:
        return exact[query]
    context = ("identity", "pin", "transcript", "req", "resp", "e")
    for client, server, fields, key in (
        ("client_accepted", "server_signed", context, "pinned_server_full_tuple"),
        ("client_derived", "server_derived", context + ("key",), "derived_key_agreement"),
    ):
        # ProVerif preserves query-variable stems and may append numeric suffixes.
        # Match every field and require its exact renamed variable on both sides.
        left = r"\s*,\s*".join(rf"(?P<{field}>{field}(?:_[0-9]+)?)" for field in fields)
        right = r"\s*,\s*".join(rf"(?P={field})" for field in fields)
        pattern = rf"inj-event\({client}\({left}\)\)\s*==>\s*inj-event\({server}\({right}\)\)"
        if re.fullmatch(pattern, query):
            return key
    raise ValueError(f"Unexpected query shape: {query}")


def parse_results(output):
    expected = {
        "pinned_server_full_tuple", "derived_key_agreement",
        "application_secrecy", "acceptance_unreachable",
    }
    results = {}
    if output.count("Verification summary:") != 1:
        raise ValueError("Missing or ambiguous verification summary")
    summary = output.split("Verification summary:", 1)[1]
    lines = [line for line in summary.splitlines() if line.startswith("Query ")]
    if len(lines) != len(expected):
        raise ValueError(f"Expected exactly {len(expected)} results, found {len(lines)}")
    for line in lines:
        match = re.fullmatch(r"Query (.+) is (true|false)\.", line)
        if match is None:
            raise ValueError(f"Unknown or unproved result: {line}")
        key = query_property(match.group(1))
        if key in results:
            raise ValueError(f"Unexpected/duplicate result: {line}")
        results[key] = match.group(2) == "true"
    if set(results) != expected:
        raise ValueError("Missing required query result")
    return results


def require_results(case, results):
    # Reachable acceptance means FALSE for 'not event(acceptance_reached)'.
    if results["acceptance_unreachable"]:
        raise ValueError(f"{case}: unreachable acceptance makes security proofs vacuous")
    if case == "baseline":
        for key in ("pinned_server_full_tuple", "derived_key_agreement", "application_secrecy"):
            if not results[key]:
                raise ValueError(f"Baseline property failed: {key}")
    elif results["pinned_server_full_tuple"]:
        raise ValueError(f"{case}: removed binding/check escaped the authentication detector")
    if case in ("binding_erased", "identity_message_check_removed") and results["application_secrecy"]:
        raise ValueError(f"{case}: expected a concrete secrecy attack")


def verify_case(executable, name, model, output_directory):
    model_path = output_directory / f"{name}.pv"
    model_path.write_text(model)
    result = subprocess.run([executable, str(model_path)], capture_output=True, text=True, timeout=180)
    (output_directory / f"{name}.log").write_text(result.stdout + result.stderr)
    if result.returncode:
        raise ValueError(f"{name}: verifier exited {result.returncode}; see saved log")
    properties = parse_results(result.stdout)
    require_results(name, properties)
    return {"case": name, "model_sha256": sha256(model.encode()), "properties": properties}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proverif", default="proverif", help="ProVerif 2.05 executable")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "target/proverif")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output_directory = Path(tempfile.mkdtemp(prefix="run-", dir=args.output_dir))
    report = {"status": "running", "started_at_utc": datetime.now(timezone.utc).isoformat()}
    print(f"ProVerif artifacts: {output_directory}", flush=True)
    try:
        report["expected_verifier_source"] = json.loads(CONTRACTS.read_text())["verifier_source"]
        report["source_regions"] = check_source_contracts()
        resolved = shutil.which(args.proverif)
        if resolved is None:
            raise ValueError("Verifier executable cannot be located")
        executable = Path(resolved)
        version = subprocess.run(
            [str(executable), "-help"], capture_output=True, text=True, check=True, timeout=30
        ).stdout.splitlines()[0]
        if not version.startswith(f"Proverif {TOOL_VERSION}."):
            raise ValueError(f"Unexpected verifier version: {version}")
        report["verifier"] = {"version": version, "binary_sha256": sha256(executable.read_bytes())}
        model = MODEL.read_text()
        report["model_sha256"] = sha256(model.encode())
        report["cases"] = []
        for name, case_model in variants(model):
            if query_section(case_model) != query_section(model):
                raise ValueError(f"{name}: negative control modified the property declarations")
            checked = verify_case(str(executable), name, case_model, output_directory)
            report["cases"].append(checked)
            print(json.dumps(checked, sort_keys=True), flush=True)
        report["status"] = "passed"
    except Exception as error:
        report["status"] = "failed"
        report["error"] = str(error)
        raise
    finally:
        (output_directory / "verification.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
