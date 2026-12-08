"""Serve loopback-only ports while the Compose localhost profile is running."""
import asyncio
from contextlib import AsyncExitStack, suppress


async def copy_stream(source, destination):
    try:
        while data := await source.read(65536):
            destination.write(data)
            await destination.drain()
    finally:
        destination.close()


async def connection(reader, writer, container, host):
    proc = None
    tasks = []
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", container, "python3", "/forward.py", host,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        upstream = asyncio.create_task(copy_stream(reader, proc.stdin))
        downstream = asyncio.create_task(copy_stream(proc.stdout, writer))
        tasks = [upstream, downstream]
        completed, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if upstream in completed:
            await downstream
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        if proc is not None and proc.returncode is None:
            with suppress(ProcessLookupError):
                proc.terminate()
            await proc.wait()


async def serve(rows, container, ports):
    async with AsyncExitStack() as stack:
        for row, port in zip(rows, ports, strict=True):
            def accept(reader, writer, host=row["host"]):
                return connection(reader, writer, container, host)

            server = await asyncio.start_server(accept, "127.0.0.1", port)
            await stack.enter_async_context(server)
        print("Loopback bindings active. Press Ctrl+C to close host access.", flush=True)
        waiter = await asyncio.create_subprocess_exec("docker", "wait", container, stdout=asyncio.subprocess.DEVNULL)
        try:
            await waiter.wait()
        finally:
            if waiter.returncode is None:
                with suppress(ProcessLookupError):
                    waiter.terminate()
                await waiter.wait()
