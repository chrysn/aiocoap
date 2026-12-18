# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

import doctest
import importlib
import unittest
import aiocoap.defaults
import os
import sys
from pathlib import Path


def _load_tests():
    """This is an adapted load_test of the old unittest mechanism, adapted
    crudely to work with pytest. It can most probably be done better, eg. by
    producing a list of doctest-able files for use with doctest-glob (which
    would allow getting actual breakpoints where things fail, or other pytest
    niceties), but as it is, it at least covers the cases again."""
    i = 0
    base = Path(aiocoap.__file__).parent
    # FIXME: Once Python 3.11 support is dropped, revert the commit that added
    # this line and check whether any module dependencies can be removed.
    for root, dn, fn in os.walk(base):
        for f in fn:
            if not f.endswith(".py"):
                continue
            parts = list(Path(root).relative_to(base.parent).parts)
            if f != "__init__.py":
                parts.append(Path(f).stem)
            p = ".".join(parts)

            skip_reasons = []

            if "oscore" in p or "edhoc" in p:
                skip_reasons.extend(aiocoap.defaults.oscore_missing_modules())
            if "cryptography_additions" in p:
                skip_reasons.extend(aiocoap.defaults.oscore_missing_modules())
            if p.endswith(".ws"):
                skip_reasons.extend(aiocoap.defaults.ws_missing_modules())
            if p in ("aiocoap.util.prettyprint", "aiocoap.util.linkformat_pygments"):
                skip_reasons.extend(aiocoap.defaults.prettyprint_missing_modules())
            if (
                p in ("aiocoap.util.pyodide_websockets",)
                and not aiocoap.defaults.is_pyodide
            ):
                skip_reasons.append("running in pyodide")
            if p in ("aiocoap.transports.slipmux",):
                skip_reasons.extend(aiocoap.defaults.slipmux_missing_modules())

            @unittest.skipIf(
                skip_reasons, f"Missing preconditions: {', '.join(skip_reasons)}"
            )
            def test(p=p):
                module = importlib.import_module(p)
                result = doctest.testmod(module)

                if result.failed != 0:
                    raise RuntimeError("doctests failed, see error in stdout")

            globals()[f"test_{p}"] = test


_load_tests()
