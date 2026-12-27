"""普通 HTTP 回显必须核对每个连接的响应内容和长度。"""

import asyncio
import os
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock

from bench_http_forward import CLIENT_IP, LOOPBACK, Origin, close, measure, verify


def incoming(data):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


class ForwardTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(sys.platform == "linux", "Linux loopback and smaps_rollup")
    async def test_client_source_and_failed_request(self):
        peers = []

        async def reject(reader, writer):
            peers.append(writer.get_extra_info("peername")[0])
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await close(writer)

        async with await asyncio.start_server(reject, LOOPBACK, 0) as proxy:
            port = proxy.sockets[0].getsockname()[1]
            args = SimpleNamespace(count=1, bytes=256, single_post=False)
            with self.assertRaisesRegex(ValueError, "GET /before/0 .*502 Bad Gateway") as error:
                await measure(port, os.getpid(), args)
        self.assertNotEqual(CLIENT_IP, LOOPBACK)
        self.assertEqual(peers, [CLIENT_IP])
        self.assertIn("origin connections=0, pending=0, requests=0", error.exception.__notes__)

    async def test_status_failure_identifies_request_without_logging_body(self):
        reply = incoming(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        with self.assertRaisesRegex(ValueError, r"POST /data/17 .*502 Bad Gateway") as error:
            await verify(reply, b"payload", request_name="POST /data/17")
        self.assertNotIn("payload", str(error.exception))

    async def test_replies_on_one_connection(self):
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
        reader = incoming(response + b"test" + response + b"\x00\x00\x00\x02")
        self.assertFalse(await verify(reader, b"test"))
        self.assertFalse(await verify(reader, b"\x00\x00\x00\x02"))
        self.assertTrue(reader.at_eof())

    async def test_close_token_does_not_waive_body_verification(self):
        for header in (
            b"cOnNeCtIoN: Close",
            b"Connection: keep-alive, close",
            b"Connection: close\r\nConnection: keep-alive",
        ):
            response = b"HTTP/1.1 200 OK\r\n" + header + b"\r\nContent-Length: 4\r\n\r\n"
            with self.subTest(header=header):
                self.assertTrue(await verify(incoming(response + b"test"), b"test"))
                with self.assertRaises(ValueError):
                    await verify(incoming(response + b"fail"), b"test")

    async def test_bad_status_wrong_connection_and_incomplete_body(self):
        for response in (
            b"HTTP/1.1 502 Failed\r\nContent-Length: 4\r\n\r\ntest",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntes0",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntes",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntest",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
        ):
            with self.subTest(response=response), self.assertRaises((ValueError, asyncio.IncompleteReadError)):
                await verify(incoming(response), b"test")

    async def test_pending_body_is_counted_until_complete(self):
        origin = Origin()
        reader = asyncio.StreamReader()
        writer = Mock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        reader.feed_data(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\ntes")
        task = asyncio.create_task(origin.serve(reader, writer))
        await asyncio.sleep(0)
        self.assertEqual((origin.active, origin.pending, origin.requests), (1, 1, 0))
        reader.feed_data(b"t")
        reader.feed_eof()
        await task
        self.assertEqual((origin.active, origin.pending, origin.requests), (0, 0, 1))
        writer.write.assert_called_with(b"test")


if __name__ == "__main__":
    unittest.main()
