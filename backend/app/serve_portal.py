import argparse
import asyncio
import logging
import socket
from contextlib import ExitStack
from ipaddress import IPv4Interface
from pathlib import Path

import uvicorn

from .core import settings


def private_lan(lan):
    return lan and lan.ip.is_private and not (
        lan.ip.is_loopback or lan.ip.is_unspecified or lan.ip.is_multicast or lan.ip.is_link_local
    )


class MobileListener:
    """Move the LAN socket while the same application continues serving localhost."""

    def __init__(self, state_file, server):
        self.state_file = state_file
        self.server = server
        self.listener = None
        self.log = logging.getLogger("uvicorn.error")

    async def refresh(self):
        try:
            value = self.state_file.read_text(encoding="ascii").strip()
            desired = IPv4Interface(value) if value else None
        except (OSError, ValueError):
            desired = None
        if not private_lan(desired):
            desired = None
        old = settings.portal_lan_interface
        if old == desired:
            return
        if self.listener:
            self.listener.close()
            self.server.servers.remove(self.listener)
            for conn in list(self.server.server_state.connections):
                transport = getattr(conn, "transport", None)
                local = transport.get_extra_info("sockname") if transport else None
                if local and local[:2] == (str(old.ip), 5173):
                    transport.close()
            self.listener = None
            settings.portal_lan_interface = None
        if desired is None:
            return

        config = self.server.config
        loop = asyncio.get_running_loop()
        def protocol():
            return config.http_protocol_class(config=config, server_state=self.server.server_state,
                                              app_state=self.server.lifespan.state, _loop=loop)
        try:
            self.listener = await loop.create_server(protocol, str(desired.ip), 5173, family=socket.AF_INET)
        except OSError as exc:
            self.log.warning("Mobile portal could not bind %s:5173; retrying: %s", desired.ip, exc)
            return
        settings.portal_lan_interface = desired
        self.server.servers.append(self.listener)
        self.log.info("Mobile portal listening at http://%s:5173 (%s)", desired.ip, desired.network)


def main():
    parser = argparse.ArgumentParser(description="Serve MalScope on loopback and the selected LAN IPv4 address.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--lan-state", type=Path, help="Launcher-managed IPv4/prefix file in the logs directory")
    args = parser.parse_args()
    lan = settings.portal_lan_interface
    if not args.lan_state and not private_lan(lan):
        parser.error("Configure PORTAL_LAN_INTERFACE with a private LAN IPv4 address and prefix.")

    with ExitStack() as resources:
        local_socket = resources.enter_context(socket.create_server(("127.0.0.1", args.port)))
        sockets = [local_socket]
        config = uvicorn.Config("app.main:app", proxy_headers=False, timeout_notify=2)
        server = uvicorn.Server(config)
        if args.lan_state:
            settings.portal_lan_interface = None
            state = Path(__file__).resolve().parents[2] / "logs" / args.lan_state.name
            config.callback_notify = MobileListener(state, server).refresh
        else:
            sockets.append(resources.enter_context(socket.create_server((str(lan.ip), 5173))))
        server.run(sockets=sockets)


if __name__ == "__main__":
    main()
