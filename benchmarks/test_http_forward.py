"""普通 HTTP 回显必须核对每个连接的响应内容和长度。"""

import asyncio
import unittest
from unittest.mock import AsyncMock, Mock

from bench_http_forward import Origin, verify


def incoming(data):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


class ForwardTests(unittest.IsolatedAsyncioTestCase):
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
