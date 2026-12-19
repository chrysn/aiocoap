# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

import asyncio
from collections import OrderedDict
from typing import Generic, TypeVar

from .. import Sentinel

K = TypeVar("K")
V = TypeVar("V")

_TIME_MARKER = Sentinel("used since last clock tick")


class TimeoutDict(Generic[K, V]):
    """A size-limited (LRU) dict-ish type whose entries live on a timeout; adding and accessing an
    item each refreshes the timeout and marks them as recently used.

    The timeout is a lower bound; items may live up to twice as long.

    The limit is a hard limit on the number of entries; excessive old entries
    are removed silently just like timed out values.

    The container is implemented incompletely, with additions made on demand.

    This is not thread safe.
    """

    def __init__(self, timeout: float, limit: int):
        self.timeout = timeout
        """Timeout set on any access

        This can be changed at runtime, but changes only take effect after the
        next timeout."""

        self._items: OrderedDict[K | Sentinel, V] = OrderedDict()
        """The actual dictionary"""
        self._timeout = None
        """Canceler for the timeout function.

        This is set iff _TIME_MARKER is in _items."""
        # Note: Without a __del__ implementation that even cancels, the object
        # will be kept alive by the main loop for a timeout

        self.limit = limit
        """The number of items that can be in the dictionary

        This can be changed at runtime, but changes only take effect at a later
        point."""

    def __getitem__(self, key):
        # Not checking for whether key is _TIME_MARKER: Whoever gets an item
        # that is that marker knows what they are doing.
        result = self._items[key]
        self._items.move_to_end(key)
        return result

    def __setitem__(self, key, value):
        # More of an `if` (but the `while` doesn't hurt, and helps when the
        # limit is changed)
        while len(self._items) >= self.limit:
            self._items.popitem(last=False)
        self._items[key] = value
        self._items.move_to_end(key)
        if self._timeout is None:
            self._start_over()

    def _start_over(self):
        """Start the timeout, place marker at the end.

        This assumes that the marker is not in the dictionary."""
        self._timeout = asyncio.get_running_loop().call_later(self.timeout, self._tick)
        self._items[_TIME_MARKER] = [_TIME_MARKER]

    def _tick(self):
        while True:
            (key, _) = self._items.popitem(last=False)
            if key is _TIME_MARKER:
                break
        if self._items:
            self._start_over()
        else:
            self._timeout = None
