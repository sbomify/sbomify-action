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
from collections.abc import Collection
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
    by_key = _keyed(original)
    if by_key is not None:
        before_by_key, after_by_key = _keyed(before, by_key), _keyed(after, by_key)
        if before_by_key is not None and after_by_key is not None:
            return _carry_keyed(by_key, before_by_key, after_by_key)

    # No way to tell which item became which, so an edited item counts as one
    # removed and one added.
    was, now = Counter(map(_frozen, before)), Counter(map(_frozen, after))
    removed, added = was - now, now - was
    result = original
    if removed:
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
            return after
        result = [item for item, written in zip(original, written_as) if written not in removed]
    extra = []
    for item in after:
        if added[_frozen(item)] > 0:
            added[_frozen(item)] -= 1
            extra.append(item)
    return result + extra


def _carry_keyed(original: dict[Any, Any], before: dict[Any, Any], after: dict[Any, Any]) -> list[Any]:
    result = []
    for key, item in original.items():
        if key in after:
            result.append(carry_over(item, before.get(key, _ABSENT), after[key]))
        elif key not in before:
            result.append(item)
    result.extend(
        item for key, item in after.items() if key not in original and (key not in before or before[key] != item)
    )
    return result


def _keyed(items: list[Any], known: Collection[Any] = ()) -> dict[Any, Any] | None:
    """*items* by what identifies each of them, or None if that does not tell them all apart.

    Args:
        items: the items to key
        known: keys to prefer. An item that has since been given an identifier
            is still the one that had none.
    """
    keyed: dict[Any, Any] = {}
    for item in items:
        keys = _keys(item)
        key = next((k for k in keys if k in known), keys[0] if keys else None)
        if key is None or key in keyed:
            return None
        keyed[key] = item
    return keyed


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
