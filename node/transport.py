"""
WebSocket transport layer.

- Server: accepts incoming connections from other nodes / cells
- Client: initiates outgoing connections to other nodes
- Each connection: mutual auth (auth.py) → then message exchange
- After auth: connection registered in ConnectionRegistry
"""

import asyncio
import hashlib
import logging
import os
import ssl
import tempfile
from typing import Optional, Callable, Dict, Awaitable

import websockets
from websockets.exceptions import ConnectionClosed

from .protocol import Packet, pack, unpack, sign_packet, verify_packet, T
from .auth import do_schnorr_auth

log = logging.getLogger(__name__)


def _build_server_ssl_ctx(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    """Build SSLContext for WSS server from PEM bytes."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as td:
        cert_path = os.path.join(td, "cert.pem")
        key_path  = os.path.join(td, "key.pem")
        with open(cert_path, "wb") as f:
            f.write(cert_pem)
        with open(key_path, "wb") as f:
            f.write(key_pem)
        ctx.load_cert_chain(cert_path, key_path)
    return ctx


def _build_client_ssl_ctx() -> ssl.SSLContext:
    """Build SSLContext for WSS client — no CA check, fingerprint verified manually."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _tls_fingerprint(ws) -> str:
    """Extract SHA-256 fingerprint of peer TLS cert from a connected websocket."""
    try:
        ssl_obj = ws.transport.get_extra_info("ssl_object")
        if ssl_obj is None:
            return ""
        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            return ""
        return hashlib.sha256(cert_der).hexdigest()
    except Exception:
        return ""

# Type alias: handler called after auth succeeds
PacketHandler = Callable[[Packet, "PeerConnection"], Awaitable[None]]


class PeerConnection:
    """Authenticated connection to a remote node."""

    def __init__(self, ws, peer_node_id: str, peer_signing_pubkey: bytes,
                 peer_enc_pubkey: bytes, local_node_id: str):
        self.ws = ws
        self.peer_node_id = peer_node_id
        self.peer_signing_pubkey = peer_signing_pubkey
        self.peer_enc_pubkey = peer_enc_pubkey
        self.local_node_id = local_node_id

    async def send(self, packet: Packet):
        try:
            await self.ws.send(pack(packet))
        except ConnectionClosed:
            log.debug("send failed: connection to %s closed", self.peer_node_id[:8])
            raise

    async def recv(self) -> Packet:
        data = await self.ws.recv()
        return unpack(data)

    async def close(self):
        await self.ws.close()


class ConnectionRegistry:
    """Thread-safe registry of authenticated peer connections."""

    def __init__(self):
        self._conns: Dict[str, PeerConnection] = {}
        self._lock = asyncio.Lock()

    async def add(self, conn: PeerConnection):
        async with self._lock:
            self._conns[conn.peer_node_id] = conn

    async def remove(self, node_id: str):
        async with self._lock:
            self._conns.pop(node_id, None)

    async def get(self, node_id: str) -> Optional[PeerConnection]:
        async with self._lock:
            return self._conns.get(node_id)

    async def all(self) -> list:
        async with self._lock:
            return list(self._conns.values())


class Transport:
    """
    WebSocket transport for a Nevod node.

    Usage:
        t = Transport(identity, on_packet=handler)
        await t.start("0.0.0.0", 8765)
        conn = await t.connect("192.168.1.1:8765")
        await t.stop()
    """

    def __init__(self, identity, on_packet: PacketHandler):
        self.identity = identity
        self.on_packet = on_packet
        self.connections = ConnectionRegistry()
        self._server = None
        self.on_disconnect = None   # Optional[Callable[[str], Awaitable[None]]]

    @property
    def node_id(self) -> str:
        return self.identity.node_id

    async def start(self, host: str = "0.0.0.0", port: int = 8765):
        ssl_ctx = None
        if self.identity.tls_cert_pem:
            ssl_ctx = _build_server_ssl_ctx(
                self.identity.tls_cert_pem, self.identity.tls_key_pem
            )
        self._server = await websockets.serve(
            self._handle_incoming,
            host,
            port,
            ssl=ssl_ctx,
            ping_interval=20,
            ping_timeout=20,
            max_size=10 * 1024 * 1024,  # 10 MB — for image/file transfers
        )
        proto = "wss" if ssl_ctx else "ws"
        log.info("node %s listening on %s://%s:%d", self.node_id[:8], proto, host, port)

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        for conn in await self.connections.all():
            await conn.close()

    async def connect(self, address: str,
                      expected_fingerprint: Optional[str] = None) -> PeerConnection:
        """Open outgoing WSS connection to address "host:port", perform mutual auth."""
        if ":" not in address:
            raise ValueError(f"invalid address: {address}")
        ssl_ctx = _build_client_ssl_ctx()
        ws = await websockets.connect(f"wss://{address}", ssl=ssl_ctx)
        if expected_fingerprint:
            actual = _tls_fingerprint(ws)
            if actual != expected_fingerprint:
                await ws.close()
                raise ValueError(
                    f"TLS fingerprint mismatch for {address}: "
                    f"expected {expected_fingerprint[:16]}… got {actual[:16]}…"
                )
        conn = await self._do_auth(ws, expected_node_id=None, initiator=True)
        await self.connections.add(conn)
        asyncio.create_task(self._recv_loop(conn))
        return conn

    async def connect_to_node(self, node_id: str, address: str,
                               expected_fingerprint: Optional[str] = None) -> PeerConnection:
        """Connect and verify the remote node is who we expect."""
        ssl_ctx = _build_client_ssl_ctx()
        ws = await websockets.connect(f"wss://{address}", ssl=ssl_ctx)
        if expected_fingerprint:
            actual = _tls_fingerprint(ws)
            if actual != expected_fingerprint:
                await ws.close()
                raise ValueError(
                    f"TLS fingerprint mismatch for {node_id[:8]}: "
                    f"expected {expected_fingerprint[:16]}… got {actual[:16]}…"
                )
        conn = await self._do_auth(ws, expected_node_id=node_id, initiator=True)
        await self.connections.add(conn)
        asyncio.create_task(self._recv_loop(conn))
        return conn

    def sign(self, packet: Packet) -> Packet:
        """Sign packet with this node's signing key."""
        return sign_packet(packet, self.identity.signing)

    async def send_via(self, conn: PeerConnection, packet: Packet):
        """Sign and send via a specific connection."""
        await conn.send(self.sign(packet))

    async def send_to(self, node_id: str, packet: Packet) -> bool:
        """Sign and send packet to a connected peer. Returns False if not connected."""
        conn = await self.connections.get(node_id)
        if not conn:
            return False
        try:
            await self.send_via(conn, packet)
            return True
        except ConnectionClosed:
            await self.connections.remove(node_id)
            return False

    # --- internal ---

    async def _handle_incoming(self, ws, path: str = "/"):
        try:
            conn = await self._do_auth(ws, expected_node_id=None, initiator=False)
        except Exception as e:
            # Expected background noise on any internet-facing port — port
            # scanners, health checks, a peer's connection dropping mid-handshake.
            # Not actionable, so DEBUG (not WARNING): in production, with nodes
            # constantly exchanging address lists and gossip-pinging each other,
            # this would otherwise drown out genuinely useful log signal.
            log.debug("auth failed from %s: %s", ws.remote_address, e)
            await ws.close()
            return

        await self.connections.add(conn)
        log.info("peer connected: %s", conn.peer_node_id[:8])
        try:
            await self._recv_loop(conn)
        finally:
            await self.connections.remove(conn.peer_node_id)
            log.info("peer disconnected: %s", conn.peer_node_id[:8])
            if self.on_disconnect:
                try:
                    await self.on_disconnect(conn.peer_node_id)
                except Exception as e:
                    log.debug("on_disconnect error: %s", e)

    async def _do_auth(self, ws, expected_node_id: Optional[str],
                       initiator: bool) -> PeerConnection:
        """Schnorr ZKP mutual auth (Fiat-Shamir). initiator flag is unused — protocol is symmetric."""
        result = await do_schnorr_auth(ws, self.identity, expected_peer_id=expected_node_id)
        return PeerConnection(
            ws=ws,
            peer_node_id=result.node_id,
            peer_signing_pubkey=result.signing_pubkey,
            peer_enc_pubkey=result.enc_pubkey,
            local_node_id=self.node_id,
        )

    async def _recv_loop(self, conn: PeerConnection):
        try:
            async for raw in conn.ws:
                pkt = unpack(raw)
                if not verify_packet(pkt, conn.peer_signing_pubkey):
                    log.warning(
                        "dropped packet type=%s from %s: invalid signature",
                        pkt.type, conn.peer_node_id[:8],
                    )
                    continue
                try:
                    await self.on_packet(pkt, conn)
                except Exception as e:
                    log.error("packet handler error from %s: %s", conn.peer_node_id[:8], e)
        except ConnectionClosed:
            pass
        finally:
            await self.connections.remove(conn.peer_node_id)
