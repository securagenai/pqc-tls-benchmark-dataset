import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab/reusable"))
import localhost_access as access


class LocalhostAccess(unittest.IsolatedAsyncioTestCase):
    async def test_only_loopback_listeners(self):
        bindings = []

        @asynccontextmanager
        async def server():
            yield

        async def bind(callback, host, port):
            bindings.append((host, port))
            return server()

        waiter = AsyncMock()
        waiter.returncode = 0
        with patch.object(asyncio, "start_server", side_effect=bind), \
             patch.object(asyncio, "create_subprocess_exec", return_value=waiter) as docker:
            await access.serve([{"host": "kx01.lab.test"}, {"host": "cal01.lab.test"}],
                               "container-id", [18443, 18444])
        self.assertEqual(bindings, [("127.0.0.1", 18443), ("127.0.0.1", 18444)])
        self.assertEqual(docker.call_args.args, ("docker", "wait", "container-id"))

    async def test_binary_stdio_round_trip(self):
        reader = asyncio.StreamReader()
        data = bytes(range(256)) * 600
        reader.feed_data(data)
        reader.feed_eof()

        class Sink:
            def __init__(self):
                self.data = bytearray()

            def write(self, block):
                self.data.extend(block)

            async def drain(self):
                pass

            def close(self):
                pass

        sink = Sink()
        spawn = asyncio.create_subprocess_exec

        async def echo(*args, **kwargs):
            self.assertEqual(args, ("docker", "exec", "-i", "container-id", "python3",
                                    "/forward.py", "kx01.lab.test"))
            return await spawn(sys.executable, "-c",
                               "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())", **kwargs)

        with patch.object(asyncio, "create_subprocess_exec", side_effect=echo):
            await asyncio.wait_for(access.connection(reader, sink, "container-id", "kx01.lab.test"), 5)
        self.assertEqual(sink.data, data)
