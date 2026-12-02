"""Small abstract values for static source, guard and call evidence."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import PureWindowsPath
import re
from typing import Any

from ..models import TraceStep

_SHELL_WORD = re.compile(r"[A-Za-z0-9_.:\-]+")
ORDERED_SEQUENCE_REFS = frozenset({"list", "tuple", "sequence"})
_ITERABLE_REFS = ORDERED_SEQUENCE_REFS | {"set"}

@dataclass
class Value:
    constant: Any = None
    is_none: bool = False
    ref: str = ""
    marks: dict[str, tuple[TraceStep, ...]] = field(default_factory=dict)
    suffix_marks: dict[str, tuple[TraceStep, ...]] = field(default_factory=dict)
    temporary_path: bool = False
    self_created: bool = False
    string_options: tuple[str, ...] = ()
    text_kind: str = ""
    shell_word: bool = False
    shell_parts: tuple[str | Value, ...] = ()
    unresolved_callable: bool = False
    bound_to: Value | None = None
    super_after: str = ""
    choices: tuple[Value, ...] = ()
    items: tuple[Value, ...] = ()
    prefix_items: tuple[Value, ...] = ()
    unknown_length: bool = False
    min_length: int = 0
    max_length: int | None = None
    possible_lengths: tuple[int, ...] = ()
    tail_constants: tuple[str, ...] = ()
    fields: dict[str, Value] = field(default_factory=dict)

    def mark(self, name: str, step: TraceStep) -> Value:
        return replace(self, marks={**self.marks, name: (step,)})

    def through(self, step: TraceStep) -> Value:
        suffix = (
            {k: (v + (step,))[:24] for k, v in self.suffix_marks.items()}
            if self.suffix_marks
            else {}
        )
        return replace(self, marks={k: (v + (step,))[:24] for k, v in self.marks.items()}, suffix_marks=suffix)

    def guarded(self, name: str, step: TraceStep) -> Value:
        marks = dict(self.marks)
        if "input" in marks:
            marks[name] = (marks.pop("input") + (step,))[:24]
        return replace(self, marks=marks, shell_word=self.shell_word or name == "shell_safe_arg")

    def is_shell_word(self) -> bool:
        if isinstance(self.constant, str):
            return bool(_SHELL_WORD.fullmatch(self.constant))
        return self.text_kind == "str" and self.shell_word

    def text_type(self) -> str:
        return type(self.constant).__name__ if isinstance(self.constant, (str, bytes)) else self.text_kind

    def without_shell_guard(self) -> Value:
        if not self.shell_word and "shell_safe_arg" not in self.marks:
            return self
        marks = dict(self.marks)
        guarded = marks.pop("shell_safe_arg", None)
        if guarded is not None:
            marks.setdefault("input", guarded)
        return replace(self, marks=marks, shell_word=False)


ABSENT_VALUE = Value()


def combine(*values: Value) -> Value:
    marks = {}
    for value in values:
        for kind, steps in value.marks.items():
            marks.setdefault(kind, steps)
    return Value(marks=marks)


def within_temporary_path(base: Value, components: Iterable[Value]) -> bool:
    if not base.temporary_path:
        return False
    for component in components:
        if not isinstance(component.constant, str):
            return False
        # Windows path parsing recognizes drive and UNC roots as well as both separators.
        path = PureWindowsPath(component.constant)
        if path.anchor or ".." in path.parts:
            return False
    return True


def _tail_marks(value: Value, common: int) -> dict[str, tuple[TraceStep, ...]]:
    if not value.unknown_length:
        if value.items:
            return combine(*value.items[common:]).marks
        return value.marks if common == 0 else {}
    parts = [Value(marks=value.suffix_marks)]
    if value.prefix_items:
        parts.extend(value.prefix_items[common:])
    elif common == 0 and value.marks:
        parts.append(Value(marks=value.marks))
    return combine(*parts).marks


def _constant_set_cardinality(items: tuple[Value, ...]) -> int | None:
    if not all(item.constant is not None for item in items):
        return None
    try:
        return len({item.constant for item in items})
    except TypeError:
        return None


def length_bounds(value: Value) -> tuple[int, int | None]:
    if not value.unknown_length:
        if value.ref in ORDERED_SEQUENCE_REFS:
            return len(value.items), len(value.items)
        if value.ref == "set":
            if len(value.items) <= 1:
                return len(value.items), len(value.items)
            card = _constant_set_cardinality(value.items)
            if card is not None:
                return card, card
            return 1, len(value.items)
        return 0, None
    return max(value.min_length, len(value.prefix_items)), value.max_length


def sequence_lengths(value: Value) -> tuple[int, ...]:
    if not value.unknown_length:
        if value.ref in ORDERED_SEQUENCE_REFS:
            return (len(value.items),)
        if value.ref == "set":
            lmin, lmax = length_bounds(value)
            if lmax is not None and lmax - lmin <= 3:
                return tuple(range(lmin, lmax + 1))
        return ()
    return value.possible_lengths


def _tail_literals(value: Value, common: int) -> tuple[str, ...]:
    if not value.unknown_length:
        return tuple(item.constant for item in value.items[common:] if isinstance(item.constant, str))[:16]
    vals = [item.constant for item in value.prefix_items[common:] if isinstance(item.constant, str)]
    vals.extend(value.tail_constants)
    return tuple(dict.fromkeys(vals))[:16]


def joined(
    left: Value,
    right: Value,
    _seen: dict[tuple[int, int], Value] | None = None,
    _reuse: dict[tuple[int, int], Value] | None = None,
    _seen_fields: dict[tuple[int, int], dict[str, Value]] | None = None,
    _reuse_fields: dict[tuple[int, int], dict[str, Value]] | None = None,
) -> Value:
    pair = (id(left), id(right))
    if left is right and (not _reuse or pair not in _reuse) and (
        not _reuse_fields or (id(left.fields), id(right.fields)) not in _reuse_fields
    ):
        return left
    if _seen is None:
        _seen = {}
    if _seen_fields is None:
        _seen_fields = {}
    if pair in _seen:
        return _seen[pair]
    target = _reuse.get(pair) if _reuse else None
    result = target if target is not None else combine(left, right)
    _seen[pair] = result

    marks = combine(left, right).marks if target is not None else result.marks
    temporary_path = left.temporary_path and right.temporary_path
    self_created = left.self_created and right.self_created
    unresolved_callable = left.unresolved_callable or right.unresolved_callable
    shell_word = (left.shell_word or left.is_shell_word()) and (right.shell_word or right.is_shell_word())
    text_kind = left.text_type() if left.text_type() == right.text_type() else ""
    ref = ""
    if left.ref == right.ref:
        ref = left.ref
    elif left.ref in ORDERED_SEQUENCE_REFS and right.ref in ORDERED_SEQUENCE_REFS:
        ref = "sequence"
    constant = left.constant if left.constant == right.constant else None
    is_none = left.is_none and right.is_none
    string_options: tuple[str, ...] = ()
    if constant is None:
        options_left = (left.constant,) if isinstance(left.constant, str) else left.string_options
        options_right = (right.constant,) if isinstance(right.constant, str) else right.string_options
        if options_left and options_right:
            alternatives = tuple(dict.fromkeys((*options_left, *options_right)))
            if len(alternatives) <= 8 and all(len(option) <= 4096 for option in alternatives):
                string_options = alternatives

    shell_parts: tuple[str | Value, ...] = ()
    if left.shell_parts and len(left.shell_parts) == len(right.shell_parts):
        merged_parts: list[str | Value] = []
        compatible_parts = True
        for lp, rp in zip(left.shell_parts, right.shell_parts):
            if isinstance(lp, str) and isinstance(rp, str) and lp == rp:
                merged_parts.append(lp)
            elif isinstance(lp, Value) and isinstance(rp, Value):
                merged_parts.append(joined(lp, rp, _seen, _reuse, _seen_fields, _reuse_fields))
            else:
                compatible_parts = False
                break
        if compatible_parts:
            shell_parts = tuple(merged_parts)

    bound_to = (
        joined(left.bound_to, right.bound_to, _seen, _reuse, _seen_fields, _reuse_fields)
        if left.bound_to is not None and right.bound_to is not None
        else None
    )
    super_after = left.super_after if left.super_after == right.super_after else ""
    choices = (
        tuple(joined(a, b, _seen, _reuse, _seen_fields, _reuse_fields) for a, b in zip(left.choices, right.choices))
        if left.choices and right.choices and len(left.choices) == len(right.choices)
        else ()
    )

    items: tuple[Value, ...] = ()
    prefix_items: tuple[Value, ...] = ()
    suffix_marks: dict[str, tuple[TraceStep, ...]] = {}
    unknown_length = False
    min_length = 0
    max_length: int | None = None
    possible_lengths: tuple[int, ...] = ()
    tail_constants: tuple[str, ...] = ()
    if left.ref in _ITERABLE_REFS and right.ref in _ITERABLE_REFS:
        same_exact = not left.unknown_length and not right.unknown_length and len(left.items) == len(right.items)
        compatible_exact = (
            left.ref == right.ref
            or (left.ref in ORDERED_SEQUENCE_REFS and right.ref in ORDERED_SEQUENCE_REFS)
            or len(left.items) <= 1
        )
        lmin, lmax = length_bounds(left)
        rmin, rmax = length_bounds(right)
        llen = sequence_lengths(left)
        rlen = sequence_lengths(right)
        if same_exact and compatible_exact:
            merged_items = tuple(
                joined(a, b, _seen, _reuse, _seen_fields, _reuse_fields) for a, b in zip(left.items, right.items)
            )
            if ref == "set" and len(merged_items) > 1 and _constant_set_cardinality(merged_items) is None:
                unknown_length = True
                min_length = min(lmin, rmin)
                max_length = max(lmax, rmax) if (lmax is not None and rmax is not None) else None
                if llen and rlen:
                    merged_lens = tuple(sorted(set(llen) | set(rlen)))
                    if len(merged_lens) <= 4:
                        possible_lengths = merged_lens
                suffix_marks = combine(
                    Value(marks=_tail_marks(left, 0)),
                    Value(marks=_tail_marks(right, 0)),
                ).marks
                left_lits = _tail_literals(left, 0)
                right_lits = set(_tail_literals(right, 0))
                tail_constants = tuple(lit for lit in left_lits if lit in right_lits)[:16]
            else:
                if not ref:
                    ref = "sequence"
                items = merged_items
        else:
            unknown_length = True
            min_length = min(lmin, rmin)
            max_length = max(lmax, rmax) if (lmax is not None and rmax is not None) else None
            if llen and rlen:
                merged_lens = tuple(sorted(set(llen) | set(rlen)))
                if len(merged_lens) <= 4:
                    possible_lengths = merged_lens
            common = 0
            if ref in ORDERED_SEQUENCE_REFS:
                left_p = left.prefix_items if left.unknown_length else left.items
                right_p = right.prefix_items if right.unknown_length else right.items
                if left_p and right_p:
                    common = min(len(left_p), len(right_p))
                    prefix_items = tuple(
                        joined(a, b, _seen, _reuse, _seen_fields, _reuse_fields)
                        for a, b in zip(left_p[:common], right_p[:common])
                    )
            suffix_marks = combine(
                Value(marks=_tail_marks(left, common)),
                Value(marks=_tail_marks(right, common)),
            ).marks
            left_lits = _tail_literals(left, common)
            right_lits = set(_tail_literals(right, common))
            tail_constants = tuple(lit for lit in left_lits if lit in right_lits)[:16]
            min_length = max(min_length, len(prefix_items))

    fpair = (id(left.fields), id(right.fields))
    if fpair in _seen_fields:
        fields = _seen_fields[fpair]
    elif left.fields or right.fields or (_reuse_fields and fpair in _reuse_fields):
        target_fields = _reuse_fields.get(fpair) if _reuse_fields else None
        fields = target_fields if target_fields is not None else {}
        _seen_fields[fpair] = fields
        merged_entries = {
            k: joined(
                left.fields.get(k, ABSENT_VALUE),
                right.fields.get(k, ABSENT_VALUE),
                _seen,
                _reuse,
                _seen_fields,
                _reuse_fields,
            )
            for k in left.fields.keys() | right.fields.keys()
        }
        if target_fields is not None:
            target_fields.clear()
            target_fields.update(merged_entries)
        else:
            fields.update(merged_entries)
    else:
        fields = {}

    result.constant = constant
    result.is_none = is_none
    result.ref = ref
    result.marks = marks
    result.suffix_marks = suffix_marks
    result.temporary_path = temporary_path
    result.self_created = self_created
    result.string_options = string_options
    result.text_kind = text_kind
    result.shell_word = shell_word
    result.shell_parts = shell_parts
    result.unresolved_callable = unresolved_callable
    result.bound_to = bound_to
    result.super_after = super_after
    result.choices = choices
    result.items = items
    result.prefix_items = prefix_items
    result.unknown_length = unknown_length
    result.min_length = min_length
    result.max_length = max_length
    result.possible_lengths = possible_lengths
    result.tail_constants = tail_constants
    result.fields = fields
    return result
