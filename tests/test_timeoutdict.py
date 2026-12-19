# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

import asyncio
import unittest

from aiocoap.util.asyncio.timeoutdict import TimeoutDict


class TestTimeoutDict(unittest.IsolatedAsyncioTestCase):
    async def test_presence_and_absence(self):
        timeout = 0.2
        d = TimeoutDict(timeout, 10)
        d["k"] = "v"
        await asyncio.sleep(timeout / 2)

        assert d["k"] == "v"

        await asyncio.sleep(timeout * 2.5)
        self.assertRaises(KeyError, lambda: d["k"])

        d["old"] = -1
        for i in range(10):
            d[f"new-{i}"] = i

        self.assertRaises(KeyError, lambda: d["old"])
        _ = d["new-0"]

        for i in range(9):
            d[f"newer-{i}"] = i

        assert d["new-0"] == 0, "was recently accessed"
        self.assertRaises(KeyError, lambda: d["new-9"])
