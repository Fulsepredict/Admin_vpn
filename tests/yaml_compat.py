"""
Адаптер парсинга YAML для автотестов Admin_vpn.

В CI (GitHub Actions) использует штатный PyYAML (`yaml.safe_load`).
В изолированных оффлайн-средах без установленного пакета PyYAML предоставляет
строгий детерминированный парсер блочного YAML (словари, списки словарей и скаляров).
"""

from __future__ import annotations

from typing import Any, List, Tuple
import json

try:
    import yaml as _pyyaml  # type: ignore[import-untyped]
except ModuleNotFoundError:
    _pyyaml = None


class YAMLSyntaxError(ValueError):
    """Ошибка синтаксиса в структуре YAML."""


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return None
    if val[0] in ("[", "{") or val.endswith("["):
        raise YAMLSyntaxError(f"Unsupported or broken inline bracket expression: {raw!r}")
    if val.startswith('"') and val.endswith('"'):
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    # Срезаем inline-комментарий, если перед # есть пробел
    for idx, ch in enumerate(val):
        if ch == "#" and idx > 0 and val[idx - 1].isspace():
            val = val[:idx].strip()
            break
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if val.isdigit() or (val.startswith("-") and val[1:].isdigit()):
        return int(val)
    if ": " in val:
        raise YAMLSyntaxError(f"Unexpected nested colon in scalar: {raw!r}")
    return val


def _tokenize_lines(text: str) -> List[Tuple[int, str]]:
    tokens: List[Tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if "\t" in raw_line:
            raise YAMLSyntaxError(f"Line {lineno}: tabs are not allowed in YAML indentation")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        tokens.append((indent, stripped))
    return tokens


def _split_key_val(content: str, lineno_hint: int = 0) -> Tuple[str, str]:
    if content.startswith(":"):
        raise YAMLSyntaxError(f"Empty key at item {lineno_hint}: {content!r}")
    colon_idx = -1
    for idx, ch in enumerate(content):
        if ch == ":" and (idx + 1 == len(content) or content[idx + 1].isspace()):
            colon_idx = idx
            break
    if colon_idx == -1:
        raise YAMLSyntaxError(f"Missing key-value separator ':' in {content!r}")
    key = content[:colon_idx].strip()
    rest = content[colon_idx + 1 :].strip()
    return key, rest


def _parse_block(tokens: List[Tuple[int, str]], pos: int, min_indent: int) -> Tuple[Any, int]:
    if pos >= len(tokens):
        return None, pos
    base_indent, first_text = tokens[pos]
    if base_indent < min_indent:
        return None, pos

    if first_text.startswith("- ") or first_text == "-":
        items: List[Any] = []
        while pos < len(tokens):
            indent, text = tokens[pos]
            if indent < base_indent:
                break
            if indent != base_indent or not (text.startswith("- ") or text == "-"):
                raise YAMLSyntaxError(f"Invalid list indentation at {text!r}")
            item_body = text[2:].strip() if text.startswith("- ") else ""
            pos += 1
            # Проверяем, является ли элемент словарём ("- name: warp_proxy")
            is_dict_item = False
            if item_body:
                for idx, ch in enumerate(item_body):
                    if ch == ":" and (idx + 1 == len(item_body) or item_body[idx + 1].isspace()):
                        is_dict_item = True
                        break
            if not item_body:
                nested, pos = _parse_block(tokens, pos, base_indent + 1)
                items.append(nested)
            elif is_dict_item:
                key, rest = _split_key_val(item_body)
                entry: dict[str, Any] = {}
                item_child_indent = base_indent + 2
                if rest:
                    entry[key] = _parse_scalar(rest)
                else:
                    nested_val, pos = _parse_block(tokens, pos, item_child_indent + 1)
                    entry[key] = nested_val
                if pos < len(tokens) and tokens[pos][0] >= item_child_indent:
                    extra_map, pos = _parse_block(tokens, pos, item_child_indent)
                    if not isinstance(extra_map, dict):
                        raise YAMLSyntaxError(f"Expected mapping continuation inside list item: {extra_map!r}")
                    entry.update(extra_map)
                items.append(entry)
            else:
                items.append(_parse_scalar(item_body))
        return items, pos

    mapping: dict[str, Any] = {}
    while pos < len(tokens):
        indent, text = tokens[pos]
        if indent < base_indent:
            break
        if indent != base_indent:
            raise YAMLSyntaxError(f"Unexpected mapping indentation ({indent} != {base_indent}) at {text!r}")
        if text.startswith("- "):
            raise YAMLSyntaxError(f"Unexpected list item inside mapping at same indent: {text!r}")
        key, rest = _split_key_val(text)
        pos += 1
        if rest:
            mapping[key] = _parse_scalar(rest)
        else:
            child, pos = _parse_block(tokens, pos, base_indent + 1)
            mapping[key] = child
    return mapping, pos


def safe_load_fallback(text: str) -> Any:
    """Строгий оффлайн-разбор блочного YAML."""
    tokens = _tokenize_lines(text)
    if not tokens:
        return None
    result, pos = _parse_block(tokens, 0, 0)
    if pos != len(tokens):
        raise YAMLSyntaxError(f"Trailing unparsed content at {tokens[pos]!r}")
    return result


def safe_load(text: str) -> Any:
    """Использует PyYAML при наличии, иначе строгий встроенный парсер."""
    if _pyyaml is not None:
        return _pyyaml.safe_load(text)
    return safe_load_fallback(text)
