# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

"""This tests advanced cases of blockwise transfer; simple sequential transfers
are covered in test_server.TestServer.test_replacing_resource."""

import asyncio

import unittest
import aiocoap
import aiocoap.defaults
from aiocoap import optiontypes
from aiocoap.transports import tcp

from .common import tcp_disabled

from .test_server import (
    WithTestServer,
    WithClient,
    no_warnings,
    slow_empty_ack,
    BigResource,
    BasicTestingSite,
)


class BigChunkyResource(BigResource):
    async def render_get(self, request):
        request.remote.maximum_block_size_exp = 3
        return await super().render_get(request)


class ChunkyTestingSite(BasicTestingSite):
    def __init__(self):
        super().__init__()

        self.add_resource(["big", "chunky"], BigChunkyResource())


class WithChunkyTestServer(WithTestServer):
    TestingSite = ChunkyTestingSite


class TestBlockwise(WithChunkyTestServer, WithClient):
    # tracked as https://github.com/chrysn/aiocoap/issues/58; behavior can be successful more or less by chance
    @unittest.skip
    @no_warnings
    async def test_sequential(self):
        """Test whether the client serializes simultaneous block requests"""

        pattern1 = b"01234 first pattern" + b"01" * 1024
        pattern2 = b"01234 second pattern" + b"02" * 1024

        request1 = aiocoap.Message(
            uri="coap://" + self.servernetloc + "/replacing/one",
            code=aiocoap.POST,
            payload=pattern1,
        )
        request2 = aiocoap.Message(
            uri="coap://" + self.servernetloc + "/replacing/one",
            code=aiocoap.POST,
            payload=pattern2,
        )

        responses = []
        for response in asyncio.as_completed(
            [self.client.request(r).response for r in [request1, request2]]
        ):
            response = await response
            self.assertTrue(
                response.code.is_successful(),
                "Simultaneous blockwise requests caused error.",
            )
            responses.append(response.payload)

        self.assertSetEqual(
            set(responses), set(x.replace(b"0", b"O") for x in (pattern1, pattern2))
        )

    @no_warnings
    # because we're counting responses, and on slow loaded systems a response
    # might all of a sudden take 0.2s -- it's unlikely, but we're counting 80
    # of them.
    @slow_empty_ack()
    async def test_client_hints(self):
        """Test whether a handle_blockwise=True request takes a block2 option
        set in it as a hint to start requesting with a low size right away

        That way of hinting at size requests is not documented, but understood
        and occasionally used; the test primarily serves to identify problems
        the server has with initially low block sizes."""

        resp = await self.client.request(
            aiocoap.Message(
                uri="coap://" + self.servernetloc + "/big",
                block2=(0, 0, 3),
                code=aiocoap.GET,
            )
        ).response

        self.assertEqual(resp.code, aiocoap.CONTENT, "Request was unsuccessful")
        self.assertEqual(
            self._count_received_messages(),
            (len(resp.payload) + 127) // 128,
            "Response not chunked into 128 bytes",
        )

    @no_warnings
    async def test_server_hints(self):
        """Test whether the needs_blockwise server mechanism considers size
        exponent limits of the remote.

        Mutating the remote as it is done in the BigChunkyResource is not
        documented, but helps verify that the information in
        maximum_block_size_exp is generally used."""

        resp = await self.client.request(
            aiocoap.Message(
                uri="coap://" + self.servernetloc + "/big/chunky",
                code=aiocoap.GET,
            )
        ).response

        self.assertEqual(resp.code, aiocoap.CONTENT, "Request was unsuccessful")
        self.assertEqual(
            self._count_received_messages(),
            (len(resp.payload) + 127) // 128,
            "Response not chunked into 128 bytes",
        )

    @no_warnings
    async def test_client_hints_block1(self):
        """Test whether a client can successfully indicate per-remote sizes
        even for the block1 phase."""

        # same as BigResource's content
        payload = b"0123456789----------" * 512
        reqmsg = aiocoap.Message(
            uri="coap://" + self.servernetloc + "/replacing/one",
            code=aiocoap.PUT,
            payload=payload,
        )
        reqmsg.remote.maximum_block_size_exp = 3
        resp = await self.client.request(reqmsg).response

        self.assertEqual(resp.code, aiocoap.CHANGED, "Request was unsuccessful")
        self.assertEqual(
            self._count_received_messages(),
            (len(payload) + 127) // 128,
            "Response not chunked into 128 bytes",
        )

    _received_logmsg = "Incoming message <aiocoap.Message"

    def _count_received_messages(self):
        # only client-side received empty-acks are counted
        return sum(
            self._received_logmsg in x.msg
            for x in self.handler
            if x.name != "coap-server"
        )


@unittest.skipIf(tcp_disabled, "TCP disabled in environment")
class TestBlock1ServerSizeTCP(WithClient):
    """Tests that a Block1 transfer that starts with a BERT block (SZX 7, which
    a TCP client sends before it has seen the server's CSM) continues at the
    right offset when the server answers with a smaller block size.

    The server is a minimal mock that acknowledges each Block1 request with a
    fixed SZX, and answers 4.08 Request Entity Incomplete to any block that
    does not start right where the previous one ended."""

    # 3 BERT-sized blocks and a short one
    payload = bytes(range(256)) * 14 + b"x" * 200

    async def asyncSetUp(self):
        await super().asyncSetUp()

        self.mock_blocks = []
        self.mock_body = b""
        self.mock_szx = None
        self.mock_writers = []
        self.mock_server = await asyncio.start_server(
            self._mock_handler, "127.0.0.1", 0
        )
        self.mock_port = self.mock_server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        await super().asyncTearDown()
        self.mock_server.close()
        for writer in self.mock_writers:
            writer.close()
        await self.mock_server.wait_closed()

    async def _mock_handler(self, reader, writer):
        self.mock_writers.append(writer)
        spool = b""
        sent_csm = False
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    return
                spool += data
                while True:
                    size = tcp._extract_message_size(spool)
                    if size is None or sum(size) > len(spool):
                        break
                    msg = tcp._decode_message(spool[: sum(size)])
                    spool = spool[sum(size) :]
                    if msg.code.is_signalling():
                        continue

                    # Only announcing capabilities after the first request
                    # makes sure the client sends its first block as BERT.
                    if not sent_csm:
                        csm = aiocoap.Message(code=aiocoap.CSM)
                        if self.mock_szx == 7:
                            csm.opt.add_option(optiontypes.UintOption(2, 2048))
                            csm.opt.add_option(optiontypes.UintOption(4, 0))
                        writer.write(tcp._serialize(csm))
                        sent_csm = True

                    block1 = msg.opt.block1
                    self.mock_blocks.append((block1.block_number, block1.size_exponent))
                    if block1.start == len(self.mock_body):
                        self.mock_body += msg.payload
                        response = aiocoap.Message(
                            code=aiocoap.CONTINUE if block1.more else aiocoap.CHANGED,
                            _token=msg.token,
                            block1=(block1.block_number, block1.more, self.mock_szx),
                        )
                    else:
                        response = aiocoap.Message(
                            code=aiocoap.REQUEST_ENTITY_INCOMPLETE, _token=msg.token
                        )
                    writer.write(tcp._serialize(response))
        finally:
            writer.close()

    async def _upload(self, szx):
        self.mock_szx = szx
        request = aiocoap.Message(
            code=aiocoap.POST,
            uri="coap+tcp://127.0.0.1:%d/upload" % self.mock_port,
            payload=self.payload,
        )
        return await self.client.request(request).response

    async def test_bert_answered_with_szx6(self):
        """The first BERT block is acknowledged with SZX 6: both count in
        units of 1024 bytes, so the next block is number 1."""
        response = await self._upload(6)
        self.assertEqual(response.code, aiocoap.CHANGED)
        self.assertEqual(self.mock_body, self.payload)
        self.assertEqual(self.mock_blocks, [(0, 7), (1, 6), (2, 6), (3, 6)])

    async def test_bert_answered_with_szx5(self):
        """The first BERT block is acknowledged with SZX 5: the offset of
        1024 bytes is 2 blocks of 512 bytes."""
        response = await self._upload(5)
        self.assertEqual(response.code, aiocoap.CHANGED)
        self.assertEqual(self.mock_body, self.payload)
        self.assertEqual(self.mock_blocks, [(0, 7)] + [(n, 5) for n in range(2, 8)])

    async def test_bert_answered_with_bert(self):
        """Continuing in BERT when the server agrees to it"""
        response = await self._upload(7)
        self.assertEqual(response.code, aiocoap.CHANGED)
        self.assertEqual(self.mock_body, self.payload)
        self.assertEqual(self.mock_blocks, [(0, 7), (1, 7), (2, 7), (3, 7)])
