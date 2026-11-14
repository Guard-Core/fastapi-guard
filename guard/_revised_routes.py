from collections.abc import Iterable
from functools import wraps
from itertools import count
from typing import Protocol, TypeVar

_T = TypeVar("_T")
_numbers = count(1)

_MUTATORS = (
    "__setitem__",
    "__delitem__",
    "__iadd__",
    "__imul__",
    "append",
    "insert",
    "extend",
    "pop",
    "remove",
    "clear",
    "sort",
    "reverse",
)


class _RouteMutations:
    """One integer for the whole process. Every mutation of a swapped route list
    writes a number never used before, so a reader that kept the number it saw sees a
    different one after any later mutation, whichever thread wrote last."""

    value = 0

    def bump(self) -> None:
        self.value = next(_numbers)


ROUTE_MUTATIONS = _RouteMutations()


class _Method(Protocol):
    def __call__(self, *args: object, **kwargs: object) -> object: ...


def _noting(method: _Method) -> _Method:
    @wraps(method)
    def noted(*args: object, **kwargs: object) -> object:
        # The number changes after the change landed, so a reader that sees the new
        # number also sees the change; a mutation that raised half way still counts.
        try:
            return method(*args, **kwargs)
        finally:
            ROUTE_MUTATIONS.bump()

    return noted


class RevisedRoutes(list[_T]):
    """A route list that notes each in-place change in ROUTE_MUTATIONS. It is a list
    (``isinstance(routes, list)`` holds); only the mutators are wrapped."""

    def __init__(self, routes: Iterable[_T] = ()) -> None:
        super().__init__(routes)


for _name in _MUTATORS:
    setattr(RevisedRoutes, _name, _noting(getattr(list, _name)))
