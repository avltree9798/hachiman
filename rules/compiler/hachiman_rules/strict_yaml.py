"""Strict, safe YAML subset loader for rule sources (REQ-DET-001).

Accepted subset: one document; mappings with unique string keys; sequences;
plain or quoted scalars. A plain scalar resolves to:
  * int    -> ``-?(0|[1-9][0-9]*)`` within signed 64-bit range
  * bool   -> ``true`` / ``false`` (lowercase only)
  * null   -> ``null`` (lowercase only)
  * str    -> anything else, except YAML-1.1/1.2 forms that a reader could take
              as another type (yes/no/on/off, floats, hex/octal, timestamps,
              ``~``, empty values, capitalised booleans/null). Those are rejected
              so the author has to quote them.
Anchors, aliases, merge keys and any explicit tag are rejected. Nothing is ever
constructed as an arbitrary Python object: we walk the composed node graph
ourselves instead of using a constructor.
"""

from __future__ import annotations

import re
from typing import Any

import yaml
from yaml.events import AliasEvent, CollectionStartEvent, DocumentStartEvent, ScalarEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

MAX_DOCUMENT_BYTES = 256 * 1024
MAX_DEPTH = 32
INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1

_INT_RE = re.compile(r"-?(0|[1-9][0-9]*)\Z")
_AMBIGUOUS_RE = re.compile(
    r"""(
        y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF|
        True|TRUE|False|FALSE|Null|NULL|~|
        [-+]?(\.[0-9]+|[0-9][0-9_]*(\.[0-9_]*)?)([eE][-+]?[0-9]+)?|
        [-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)|
        [-+]?0[xX][0-9a-fA-F_]+|[-+]?0[oO]?[0-7_]+|[-+]?0[bB][01_]+|
        [-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?|
        [0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt ].*)?
    )\Z""",
    re.VERBOSE,
)


class StrictYAMLError(ValueError):
    """Raised for any input outside the accepted safe subset."""


class _Loader(yaml.SafeLoader):
    """SafeLoader with no implicit resolvers: every plain scalar is tagged str,
    and we do the typing ourselves."""


_Loader.yaml_implicit_resolvers = {}


def load_strict(source: str | bytes) -> dict[str, Any]:
    if isinstance(source, bytes):
        if len(source) > MAX_DOCUMENT_BYTES:
            raise StrictYAMLError("document exceeds size limit")
        try:
            source = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictYAMLError("document is not valid UTF-8") from exc
    if not isinstance(source, str):
        raise StrictYAMLError("document must be str or bytes")
    if len(source.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise StrictYAMLError("document exceeds size limit")

    try:
        _check_events(source)
        nodes = list(yaml.compose_all(source, Loader=_Loader))
    except StrictYAMLError:
        raise
    except yaml.YAMLError as exc:
        raise StrictYAMLError(f"invalid YAML: {exc}") from None
    if len(nodes) != 1 or nodes[0] is None:
        raise StrictYAMLError("exactly one YAML document is required")
    root = _convert(nodes[0], 0)
    if not isinstance(root, dict):
        raise StrictYAMLError("document root must be a mapping")
    return root


def _check_events(source: str) -> None:
    documents = 0
    for event in yaml.parse(source, Loader=_Loader):
        if isinstance(event, DocumentStartEvent):
            documents += 1
            if documents > 1:
                raise StrictYAMLError("multiple documents are not allowed")
        if isinstance(event, AliasEvent):
            raise StrictYAMLError("aliases are not allowed")
        if isinstance(event, (ScalarEvent, CollectionStartEvent)):
            if event.anchor is not None:
                raise StrictYAMLError("anchors are not allowed")
            if event.tag is not None:
                # A quoted scalar or plain collection has tag None; anything
                # explicit (including '!' and '!!str') is rejected.
                raise StrictYAMLError("explicit tags are not allowed")


def _convert(node: Any, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise StrictYAMLError("document nesting too deep")
    if isinstance(node, ScalarNode):
        return _scalar(node)
    if isinstance(node, SequenceNode):
        return [_convert(item, depth + 1) for item in node.value]
    if isinstance(node, MappingNode):
        out: dict[str, Any] = {}
        for key_node, value_node in node.value:
            if not isinstance(key_node, ScalarNode):
                raise StrictYAMLError("mapping keys must be scalars")
            key = _scalar(key_node)
            if not isinstance(key, str):
                raise StrictYAMLError("mapping keys must be strings")
            if key == "<<":
                raise StrictYAMLError("merge keys are not allowed")
            if key in out:
                raise StrictYAMLError(f"duplicate key: {key!r}")
            out[key] = _convert(value_node, depth + 1)
        return out
    raise StrictYAMLError("unsupported YAML node")


def _scalar(node: ScalarNode) -> Any:
    value: str = node.value
    if node.style is not None:  # quoted / literal / folded => always a string
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    if value == "null":
        return None
    if _INT_RE.match(value):
        number = int(value)
        if not INT64_MIN <= number <= INT64_MAX:
            raise StrictYAMLError("integer outside signed 64-bit range")
        return number
    if value == "" or _AMBIGUOUS_RE.match(value):
        raise StrictYAMLError(f"ambiguous plain scalar {value!r}; quote it")
    return value
