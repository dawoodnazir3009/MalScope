import asyncio

from fastapi import WebSocket, WebSocketDisconnect


session_lock = asyncio.Lock()


async def relay_console(socket: WebSocket, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    async def browser_to_console():
        while True:
            data = await socket.receive_bytes()
            if len(data) > 1024 * 1024:
                await socket.close(code=1009)
                return
            writer.write(data)
            await writer.drain()

    async def console_to_browser():
        while data := await reader.read(65536):
            await socket.send_bytes(data)

    tasks = [asyncio.create_task(browser_to_console()), asyncio.create_task(console_to_browser())]
    try:
        done, _ = await asyncio.wait(tasks, timeout=1800, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except (WebSocketDisconnect, OSError, RuntimeError, KeyError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
