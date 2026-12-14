#!/usr/bin/env python3

# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

"""Common options of aiocoap command line utilities

Unlike those in :mod:`aiocoap.util.cli`, these are particular to aiocoap
functionality.

Typical use is like this::

>>> p = argparse.ArgumentParser()
>>> p.add_argument('--foo')                         # doctest: +ELLIPSIS
_...
>>> add_server_arguments(p)
>>> add_verbosity_arguments(p)
>>> opts = p.parse_args(['--bind', '[::1]:56830', '--foo=bar', '-vv'])

You can then either pass opts directly to
:func:`server_context_from_arguments`, or split up the arguments
(the logging arguments don't have a dedicated splitting function)::

>>> server_opts = extract_server_arguments(opts)
>>> set_up_logging(opts)
>>> opts
Namespace(foo='bar')

Then, server_opts can be passed to `server_context_from_arguments`.
"""

import argparse
import logging
import sys
from pathlib import Path

from ..config import Config
from ..credentials import CredentialsMap
from ..protocol import Context
from ..util import hostportsplit


class _HelpBind(argparse.Action):
    def __init__(self, *args, **kwargs):
        kwargs["nargs"] = 0
        super().__init__(*args, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print(
            "The --bind option can take either of the following formats:"
            "\n    :port -- bind to a given port on all available interfaces"
            "\n    host -- bind to default ports on a given host name (can also be an IP address; IPv6 addresses need to be in square brackets)"
            "\n    host:port -- bind only to a specific port on a given host"
            "\n\nBy default, the server will bind to all available addresses and protocols on the respective default ports."
            "\nIf a port is specified, and (D)TLS support is available, those protocols will be bound to one port higher (as are the default ports, 5683 for CoAP and 5684 for CoAP over (D)TLS)."
            "\n",
            file=sys.stderr,
        )
        parser.exit()


def add_server_arguments(parser):
    """Add the --bind and similar options to an argparse parser"""

    def hostportsplit_helper(arg):
        """Wrapper around hostportsplit that gives better error messages than
        'invalid hostportsplit value'"""

        if arg.isnumeric():
            raise parser.error(
                f"Invalid argument to --bind. Did you mean --bind :{arg}?"
            )

        try:
            return hostportsplit(arg)
        except ValueError:
            raise parser.error(
                f"Invalid argument to --bind. Did you mean --bind '[{arg}]'?"
                if arg.count(":") >= 2 and "[" not in arg
                else " See --help-bind for details."
            )

    parser.add_argument(
        "--server-config",
        help="Configuration file to load",
        type=Path,
    )

    parser.add_argument(
        "--bind",
        help="Host and/or port to bind to (see --help-bind for details)",
        type=hostportsplit_helper,
        default=None,
    )

    parser.add_argument(
        "--credentials",
        help="JSON file pointing to credentials for the server's identity/ies.",
        type=Path,
    )

    # These are to be eventually migrated into credentials
    parser.add_argument(
        "--tls-server-certificate",
        help="TLS certificate (chain) to present to connecting clients (in PEM format)",
        metavar="CRT",
    )
    parser.add_argument(
        "--tls-server-key",
        help="TLS key to load that supports the server certificate",
        metavar="KEY",
    )

    parser.add_argument("--help-bind", help=argparse.SUPPRESS, action=_HelpBind)


def extract_server_arguments(namespace):
    """Given the output of .parse() on a ArgumentParser that had
    add_server_arguments called with it, remove the resulting option in-place
    from namespace and return them in a separate namespace."""

    server_arguments = type(namespace)()
    server_arguments.server_config = namespace.server_config
    server_arguments.bind = namespace.bind
    server_arguments.tls_server_certificate = namespace.tls_server_certificate
    server_arguments.tls_server_key = namespace.tls_server_key
    server_arguments.credentials = namespace.credentials

    del namespace.server_config
    del namespace.bind
    del namespace.tls_server_certificate
    del namespace.tls_server_key
    del namespace.credentials
    del namespace.help_bind

    return server_arguments


async def server_context_from_arguments(site, namespace, **kwargs):
    """Create a bound context like
    :meth:`.aiocoap.Context.create_server_context`, but take the bind and TLS
    settings from a namespace returned from an argparse parser that has had
    :func:`add_server_arguments` run on it.
    """

    if namespace.server_config:
        try:
            config = Config.load_from_file(namespace.server_config)
        except ValueError as e:
            # FIXME: We should pass the argument parser in so that we can err out through that.
            print(
                f"Error loading file {namespace.server_config!r}: {e}", file=sys.stderr
            )
            sys.exit(1)
    else:
        config = Config()

    if namespace.tls_server_certificate:
        import ssl

        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.load_cert_chain(
            certfile=namespace.tls_server_certificate, keyfile=namespace.tls_server_key
        )
        ssl_context.set_alpn_protocols(["coap"])
        ssl_context.sni_callback = lambda obj, name, context: setattr(
            obj, "indicated_server_name", name
        )
    else:
        ssl_context = None

    if namespace.credentials:
        server_credentials = CredentialsMap()
        try:
            import cbor2
            import cbor_diag

            server_credentials.load_from_dict(
                cbor2.loads(cbor_diag.diag2cbor(namespace.credentials.open().read()))
            )
        except ImportError:
            import json

            server_credentials.load_from_dict(
                json.load(namespace.credentials.open("rb"))
            )

        # FIXME: could be non-OSCORE as well -- can we build oscore_sitewrapper
        # in such a way it only depends on the OSCORE dependencies if there are
        # actual identities present?
        from aiocoap.oscore_sitewrapper import OscoreSiteWrapper

        site = OscoreSiteWrapper(site, server_credentials)
    else:
        server_credentials = None

    return await Context.create_server_context(
        site,
        namespace.bind,
        _ssl_context=ssl_context,
        server_credentials=server_credentials,
        transports=config.transport,
        **kwargs,
    )


def add_verbosity_arguments(parser):
    """Add the --verbose and --quiet options to an argparse parser"""

    parser.add_argument(
        "-v",
        "--verbose",
        help="Increase the debug output (repeat for increased verbosity)",
        action="count",
        default=0,
    )
    parser.add_argument(
        "-q",
        "--quiet",
        help="Decrease the debug output",
        action="count",
        default=0,
    )


def _verbosity_to_level(verbosity):
    if verbosity < -2:
        return logging.CRITICAL + 1
    elif verbosity == -2:
        return logging.CRITICAL
    elif verbosity == -1:
        return logging.ERROR
    elif verbosity == 0:
        return logging.WARNING
    elif verbosity == 1:
        return logging.INFO
    elif verbosity == 2:
        return logging.DEBUG
    elif verbosity >= 3:
        # avoiding 0 because that is NOTSET and means "inherit"
        return 1


def set_up_logging(
    namespace, hero_loggers: list[logging.Logger] | None = None, color=None
):
    """Applies the ``--verbose`` / ``--quiet`` arguments from a namespace and
    removes them.

    If any hero loggers are given, then those loggers' verbosity is increased
    at the first ``-v``, whereas aiocoap loggers ignore the first ``-v``.
    Loggers outside aiocoap see even fewer ``-v``.

    Color logging is set up when available unless ``color=False`` is given.
    """

    if color is not False:
        try:
            import colorlog
        except ImportError:
            color = False
        else:
            colorlog.basicConfig()
    if not color:
        logging.basicConfig()

    given_verbosity = namespace.verbose - namespace.quiet
    clamp1 = max(namespace.verbose - 1, 0) - namespace.quiet
    clamp2 = max(namespace.verbose - 2, 0) - namespace.quiet
    if hero_loggers:
        hero_verbosity = _verbosity_to_level(given_verbosity)
        regular_verbosity = _verbosity_to_level(clamp1)
        root_verbosity = _verbosity_to_level(clamp2)
    else:
        regular_verbosity = _verbosity_to_level(given_verbosity)
        root_verbosity = _verbosity_to_level(clamp1)

    logging.root.setLevel(root_verbosity)

    # different names are in use depending on how the context is constructed
    for logname in ("coap", "coap-server", "coap-client", "coap-rd-registerer"):
        logging.getLogger(logname).setLevel(regular_verbosity)

    if hero_loggers:
        for logger in hero_loggers:
            logger.setLevel(hero_verbosity)

    del namespace.verbose
    del namespace.quiet
