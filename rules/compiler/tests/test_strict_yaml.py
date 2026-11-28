import pytest

from hachiman_rules.strict_yaml import StrictYAMLError, load_strict


def test_loads_plain_mapping_with_typed_scalars():
    doc = load_strict("a: 1\nb: true\nc: hello\nd: null\ne: '1'\nf: -42\n")
    assert doc == {"a": 1, "b": True, "c": "hello", "d": None, "e": "1", "f": -42}
    assert type(doc["a"]) is int and type(doc["b"]) is bool


@pytest.mark.parametrize(
    "text",
    [
        "a: 1\na: 2\n",  # duplicate keys
        "a: &x 1\nb: *x\n",  # anchor + alias
        "a: &x 1\n",  # anchor only
        "a: !!python/object:os.system x\n",  # custom tag
        "a: !custom x\n",
        "a: !!str x\n",  # explicit standard tag also rejected (no tags at all)
        "<<: {a: 1}\n",  # merge key
        "a: yes\n",  # YAML 1.1 ambiguous bool
        "a: off\n",
        "a: 1.5\n",  # float
        "a: 0x1F\n",  # hex
        "a: 0o17\n",
        "a: 017\n",  # leading zero octal-looking
        "a: 1_000\n",
        "a: 2026-11-27\n",  # timestamp
        "a: ~\n",
        "a:\n",  # implicit empty null
        "a: .inf\n",
        "a: True\n",  # only lowercase true/false
        "a: NULL\n",
        "--- \na: 1\n--- \nb: 2\n",  # multiple documents
        "a: 99999999999999999999\n",  # outside int64
        "{1: a}\n",  # non-string key
    ],
)
def test_rejects_unsafe_or_ambiguous_yaml(text):
    with pytest.raises(StrictYAMLError):
        load_strict(text)


def test_rejects_oversized_document():
    with pytest.raises(StrictYAMLError):
        load_strict("a: '" + "x" * (256 * 1024) + "'\n")


def test_rejects_non_mapping_root():
    with pytest.raises(StrictYAMLError):
        load_strict("- 1\n- 2\n")


def test_rejects_invalid_yaml_syntax_as_strict_error():
    with pytest.raises(StrictYAMLError):
        load_strict("a: [1, 2\n")


def test_quoted_values_remain_strings():
    assert load_strict('a: "yes"\nb: "1.5"\nc: "null"\n') == {"a": "yes", "b": "1.5", "c": "null"}


def test_bytes_input_must_be_utf8():
    with pytest.raises(StrictYAMLError):
        load_strict(b"a: \xff\n")
