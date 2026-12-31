"""Edit a document through a model that cannot hold all of it.

cyclonedx-python-lib and spdx-tools read a document into typed objects and write
those objects out again. What the types have no field for is dropped on the way,
and what they have a default for is filled in, so a document came back with less
than its author wrote and with claims its author never made.

So the typed output is not what gets written. It is made twice, once straight
after parsing and once after the edits, and the difference between the two is
what the action did. That difference is applied to the document as it arrived.
Whatever the model cannot hold is in neither output, so it is never touched, and
what the model makes up is in both, so it is never added.
"""

import json
from collections import Counter
from collections.abc import Collection, Iterator
from typing import Any

from .logging_config import logger

#: The properties that name an item among its siblings, in CycloneDX, SPDX 2 and SPDX 3.
_IDENTIFIERS = ("bom-ref", "ref", "SPDXID", "spdxId", "@id", "licenseId", "externalDocumentId")

#: What tells two items apart when they have no identifier.
_DESCRIPTORS = ("type", "group", "vendor", "name", "version")

_ABSENT: Any = object()


def carry_over(original: Any, before: Any, after: Any) -> Any:
    """Apply to *original* what changed between *before* and *after*.

    Args:
        original: the document as it arrived
        before: what the model writes for it when nothing has been edited
        after: what the model writes for it now

    Returns:
        *original* itself when nothing changed, otherwise a new value. The
        arguments are not modified, but the result shares parts with them.
    """
    if before == after:
        return original
    if isinstance(original, dict) and isinstance(after, dict) and (before is _ABSENT or isinstance(before, dict)):
        return _carry_dict(original, {} if before is _ABSENT else before, after)
    if isinstance(original, list) and isinstance(after, list) and (before is _ABSENT or isinstance(before, list)):
        return _carry_list(original, [] if before is _ABSENT else before, after)
    return after


def _carry_dict(original: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in original.items():
        if key in after:
            result[key] = carry_over(value, before.get(key, _ABSENT), after[key])
        elif key not in before:
            result[key] = value
    for key, value in after.items():
        if key in original:
            continue
        if key not in before:
            result[key] = value
        elif before[key] != value:
            # The model filled this one in, and the action edited what it filled in.
            result[key] = carry_over(type(value)(), before[key], value)

    # A JSON signature covers the object it sits in. The model does not know the
    # property, so it would survive an edit it no longer matches.
    if "signature" in original and "signature" in result and result != original:
        del result["signature"]
        name = original.get("name") or original.get("bom-ref") or original.get("serialNumber") or "the document"
        logger.warning(f"Removed the signature of {name}: its content has changed, so the signature no longer matches")
    return result


def _carry_list(original: list[Any], before: list[Any], after: list[Any]) -> list[Any]:
    keys = [_key(item) for item in original]
    ours = _grouped(original, keys)
    was = _grouped(before, [_key(item, ours) for item in before])
    now = _grouped(after, [_key(item, ours) for item in after])

    # One group at a time, so that items nothing tells apart stay a problem of their own.
    carried: dict[Any, Iterator[Any]] = {}
    added: list[Any] = []
    for key in dict.fromkeys([*ours, *now]):
        carry = _carry_unnamed if key is None else _carry_named
        items, new = carry(ours.get(key, []), was.get(key, []), now.get(key, []))
        carried[key] = iter(items)
        added += new
    return [item for key in keys if (item := next(carried[key])) is not _ABSENT] + added


def _carry_named(original: list[Any], before: list[Any], after: list[Any]) -> tuple[list[Any], list[Any]]:
    """What became of the items of *original*, and what is new.

    All of them have the same name. That is one item nearly always, but nothing
    keeps a document from using a name twice.
    """
    edits: dict[int, Any] = {}
    added = []
    for item, index in zip(after, _matched(after, before, once=True)):
        if index is None:
            added.append(item)
        else:
            edits[index] = item

    items: list[Any] = []
    sources = _matched(original, before)
    for item, index in zip(original, sources):
        if index is not None:
            items.append(carry_over(item, before[index], edits[index]) if index in edits else _ABSENT)
        elif added:
            # The model could not hold it, and the action added one of that name.
            items.append(carry_over(item, _ABSENT, added.pop(0)))
        else:
            items.append(item)
    # What the model made up is not in the original. It counts once it was edited.
    made_up = [item for index, item in edits.items() if index not in sources and item != before[index]]
    return items, made_up + added


def _carry_unnamed(original: list[Any], before: list[Any], after: list[Any]) -> tuple[list[Any], list[Any]]:
    """The same for items without a name.

    There is no way to tell which item became which, so an edited item counts as
    one removed and one added.
    """
    was, now = Counter(map(_frozen, before)), Counter(map(_frozen, after))
    removed, added = was - now, now - was
    items = original
    if removed and original:
        # ponytail: compares every item with every other when the model rewrote
        # them all. These lists are short; index them if one is not.
        written_as = [_written_as(item, before) for item in original]
        gone = sum(written in removed for written in written_as)
        # An item the model spells differently can only be told apart from the
        # removed ones by counting: every other item has to be accounted for.
        counted = len(original) == len(before) and gone == removed.total()
        if (None in written_as and not counted) or not removed.keys() <= set(written_as) - now.keys():
            # It may be the item that was removed. Leaving out something the
            # model cannot hold is better than bringing that one back.
            logger.warning(
                f"Cannot tell which of {len(original)} unnamed entries were changed, "
                "so what the library does not know about them is left out"
            )
            return [_ABSENT] * len(original), after
        items = [_ABSENT if written in removed else item for item, written in zip(original, written_as)]
    extra = []
    for item in after:
        if added[_frozen(item)] > 0:
            added[_frozen(item)] -= 1
            extra.append(item)
    return items, extra


def _matched(items: list[Any], before: list[Any], once: bool = False) -> list[int | None]:
    """Which of *before* each of *items* is, all of them having the same name.

    The equal one, or else the one it has most in common with.

    Args:
        items: the original items or the edited ones
        before: the items as the model wrote them
        once: whether two items cannot be the same one. The model may have
            merged two of the original, but none becomes two by an edit.
    """
    if len(items) == 1 and len(before) < 2:
        return [0 if before else None]
    free = dict.fromkeys(range(len(before)))
    matched: list[int | None] = [None] * len(items)
    equal: dict[str, list[int]] = {}
    for index in free:
        equal.setdefault(_frozen(before[index]), []).append(index)
    for position, item in enumerate(items):
        if same := equal.get(_frozen(item)):
            matched[position] = index = same.pop(0)
            del free[index]
    # ponytail: compares each item left with every other of its name. There is one
    # name per component, so this is short; match on more than the name if it is not.
    for position, item in enumerate(items):
        choices = free if once else range(len(before))
        if matched[position] is None and choices:
            best = max(
                choices, key=lambda index: (_covers(item, before[index]), _shared(item, before[index]), index in free)
            )
            matched[position] = best
            free.pop(best, None)
    return matched


def _shared(item: dict[str, Any], other: dict[str, Any]) -> int:
    return sum(item.get(key, _ABSENT) == value for key, value in other.items())


def _grouped(items: list[Any], keys: list[Any]) -> dict[Any, list[Any]]:
    groups: dict[Any, list[Any]] = {}
    for key, item in zip(keys, items):
        groups.setdefault(key, []).append(item)
    return groups


def _key(item: Any, known: Collection[Any] = ()) -> Any:
    """The name of *item*, or None if it has none.

    Args:
        item: an item of a list
        known: names to prefer. An item that has since been given an identifier
            is still the one that had none.
    """
    keys = _keys(item)
    return next((key for key in keys if key in known), keys[0] if keys else None)


def _keys(item: Any) -> list[Any]:
    if not isinstance(item, dict):
        return []
    keys: list[Any] = [(name, item[name]) for name in _IDENTIFIERS if isinstance(item.get(name), str)][:1]
    if isinstance(item.get("name"), str):
        keys.append(tuple(str(item.get(name)) for name in _DESCRIPTORS))
    return keys


def _written_as(item: Any, before: list[Any]) -> str | None:
    """How the model wrote *item*, or None if none of *before* can be it."""
    if item in before:
        return _frozen(item)
    return max((_frozen(b) for b in before if _covers(item, b)), key=len, default=None)


def _covers(item: Any, written: Any) -> bool:
    """Whether *written* is *item* with nothing changed and possibly something missing."""
    if isinstance(item, dict) and isinstance(written, dict):
        return all(key in item and _covers(item[key], value) for key, value in written.items())
    if isinstance(item, list) and isinstance(written, list):
        return all(any(_covers(i, w) for i in item) for w in written)
    return bool(item == written)


def _frozen(item: Any) -> str:
    return json.dumps(item, sort_keys=True)
