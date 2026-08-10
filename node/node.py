"""
Nevod Node — main orchestrator.

Lifecycle:
  node = await Node.create(identity_path, db_path)
  await node.start()
  ...
  await node.stop()

Genesis mode (first node in the network):
  node = await Node.create_genesis(address, identity_path, db_path)
"""

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import random
import time
import uuid
from typing import Optional, Callable, Awaitable

from .identity import NodeIdentity
from .storage import Storage, NodeEntry, CARD_TTL_SECS
from .transport import Transport, PeerConnection
from .gossip import GossipEngine
from .router import Router
from .protocol import (Packet, T, pack, unpack, encode_payload, decode_payload,
                        make_turn_relay_request, make_turn_relay_response,
                        make_group_members_response, sign_packet,
                        make_node_register, make_node_cert, make_push_relay_request,
                        make_node_list_response, make_reachability_probe,
                        make_reachability_result)
from . import push as _push

log = logging.getLogger(__name__)

MessageCallback = Callable[[Packet], Awaitable[None]]


class Node:
    def __init__(
        self,
        identity: NodeIdentity,
        storage: Storage,
        on_message: Optional[MessageCallback] = None,
    ):
        self.identity = identity
        self.storage = storage
        self.on_message = on_message

        self.transport = Transport(identity, on_packet=self._dispatch)
        self.gossip = GossipEngine(self)
        self.router = Router(self)
        self.transport.on_disconnect = self.router.on_connection_lost
        self.apns: _push.APNsSender | None = _push.from_env()
        # Platforms this node can relay push for on behalf of a node with no
        # credentials of its own — see storage.NodeEntry.push_relay_platforms
        # and _handle_push_relay_request. Only "apns" exists today; a future
        # FCM-capable node (once an Android client exists) would add "fcm" here.
        self.push_relay_platforms: list[str] = ["apns"] if self.apns is not None else []
        # Cached once at startup (not re-read per call) so the capability we
        # advertise (turn_relay) can never drift from what _generate_turn_creds
        # actually has available — presumes a coturn process is really
        # listening on it, not verified here. See storage.NodeEntry.turn_relay
        # / _request_turn_relay.
        self._turn_secret: str = os.environ.get("TURN_SECRET", "")
        self.turn_relay: bool = bool(self._turn_secret)
        # keyed by peer node_id — one in-flight join() per Node instance is all
        # that's ever needed, so no separate request-id correlation is required
        self._pending_node_cert: dict[str, asyncio.Future] = {}
        # push-relay abuse guard: (requesting node_id) → monotonic time of last
        # relay we performed for them. Mirrors router.py's own push rate-limit.
        self._relay_times: dict[str, float] = {}
        # same idea for TURN relay requests we serve for other nodes
        self._turn_relay_times: dict[str, float] = {}
        # request_id → Future, for our own outstanding TURN_RELAY_REQUESTs
        self._pending_turn_futures: dict[str, asyncio.Future] = {}
        # peer_node_id → Future, for our own outstanding REACHABILITY_PROBEs — one
        # in-flight probe per peer is all self-diagnostics ever needs at once
        self._pending_reachability: dict[str, asyncio.Future] = {}

    @classmethod
    async def create(cls, identity_path: str, db_path: str,
                     on_message: Optional[MessageCallback] = None) -> "Node":
        identity = NodeIdentity.load(identity_path)
        storage = Storage(db_path)
        await storage.open()
        return cls(identity, storage, on_message)

    @classmethod
    async def create_genesis(cls, address: str, identity_path: str, db_path: str,
                              access: str = "open",
                              node_type: str = "permanent",
                              parent_node_id: str = "",
                              name: str = "",
                              on_message: Optional[MessageCallback] = None) -> "Node":
        """Create and persist the first node in the network."""
        identity = NodeIdentity.generate(
            address, node_type=node_type, access=access,
            parent_node_id=parent_node_id, name=name,
        )
        identity.save(identity_path)

        storage = Storage(db_path)
        await storage.open()

        node = cls(identity, storage, on_message)

        # register self in node_table
        await storage.upsert_node(NodeEntry(
            node_id=identity.node_id,
            address=address,
            type=node_type,
            access=access,
            tls_fingerprint=identity.tls_fingerprint,
            name=identity.name,
            push_relay_platforms=",".join(node.push_relay_platforms),
            turn_relay=node.turn_relay,
            last_seen=int(time.time()),
            status="online",
            added_at=int(time.time()),
        ))

        log.info("genesis node created: %s at %s", identity.node_id[:16], address)
        return node

    async def start(self):
        import os
        host, port = _split_address(self.identity.address)
        bind_host = os.environ.get("NEVOD_BIND", host)
        await self.transport.start(bind_host, port)
        self.gossip.start()
        # Refresh our own node_table row every start — a genesis node inserts
        # itself once at creation and otherwise never updates that row again, so
        # capability flags (push_relay_platforms) or a changed address would
        # otherwise go stale until someone re-joins. Cheap no-op elsewhere.
        existing = await self.storage.get_node(self.identity.node_id)
        await self.storage.upsert_node(NodeEntry(
            node_id=self.identity.node_id,
            address=self.identity.address,
            type=existing.type if existing else "permanent",
            access=self.identity.access,
            tls_fingerprint=self.identity.tls_fingerprint,
            name=self.identity.name,
            push_relay_platforms=",".join(self.push_relay_platforms),
            turn_relay=self.turn_relay,
            last_seen=int(time.time()),
            status="online",
            added_at=existing.added_at if existing else int(time.time()),
        ))
        # upsert_node above never actually updates access/type for an existing row (see
        # Storage.refresh_own_node_flags' own doc comment for why that's deliberate) — this
        # is what actually picks up a changed self.identity.access (e.g. via
        # `nevod.py set-access`) on restart. Only ever touches our own row.
        await self.storage.refresh_own_node_flags(
            self.identity.node_id, self.identity.access,
            existing.type if existing else "permanent",
        )
        log.info("node %s started on %s:%d", self.identity.node_id[:16], bind_host, port)

    async def stop(self):
        self.gossip.stop()
        await self.transport.stop()
        await self.storage.close()
        log.info("node %s stopped", self.identity.node_id[:16])

    async def join(self, bootstrap_address: str,
                   expected_fingerprint: Optional[str] = None,
                   invite_code: Optional[str] = None):
        """
        Connect to an existing node.

        Without invite_code: unchanged simplified v1 behavior — the bootstrap node
        acts as recommender with no approval round-trip, just registered directly.

        With invite_code: sends NODE_REGISTER and waits for the bootstrap to admit
        us (NODE_CERT). On approval, the full node_table snapshot the bootstrap
        sends back is pulled in — existing gossip.py then propagates us to the
        rest of the network over subsequent rounds.
        """
        conn = await self.transport.connect(bootstrap_address,
                                            expected_fingerprint=expected_fingerprint)
        log.info("joined via %s (peer: %s)", bootstrap_address, conn.peer_node_id[:8])

        if invite_code:
            loop = asyncio.get_event_loop()
            fut: asyncio.Future = loop.create_future()
            self._pending_node_cert[conn.peer_node_id] = fut
            pkt = make_node_register(
                self.identity.node_id, conn.peer_node_id, invite_code,
                self.identity.address, self.identity.tls_fingerprint,
                self.identity.name, ",".join(self.push_relay_platforms),
                self.turn_relay,
            )
            await self.transport.send_via(conn, pkt)
            try:
                result = await asyncio.wait_for(fut, timeout=15)
            except asyncio.TimeoutError:
                self._pending_node_cert.pop(conn.peer_node_id, None)
                raise TimeoutError("no response from recommender node (timed out)")
            if not result.get("ok"):
                raise ValueError(f"join rejected: {result.get('reason', 'unknown')}")
            for n in result.get("node_table", []):
                node_id = n.get("node_id", "")
                address = n.get("address", "")
                if not node_id or not address or node_id == self.identity.node_id:
                    continue
                await self.storage.upsert_node(NodeEntry(
                    node_id=node_id,
                    address=address,
                    type=n.get("type", "permanent"),
                    access=n.get("access", "closed"),
                    tls_fingerprint=n.get("tls_fingerprint", ""),
                    name=n.get("name", ""),
                    push_relay_platforms=n.get("push_relay_platforms", ""),
                    turn_relay=bool(n.get("turn_relay", False)),
                    last_seen=int(time.time()),
                    status="online",
                    added_at=int(time.time()),
                ))
            log.info("admitted via invite — pulled %d node_table entries",
                     len(result.get("node_table", [])))
            return result.get("reachable")

        # register bootstrap peer in our node_table
        await self.storage.upsert_node(NodeEntry(
            node_id=conn.peer_node_id,
            address=bootstrap_address,
            type="permanent",
            access="open",
            tls_fingerprint=expected_fingerprint or "",
            last_seen=int(time.time()),
            status="online",
            added_at=int(time.time()),
        ))

    async def send_message(self, to_cell_at_node: str, plaintext: bytes,
                           from_cell_id: Optional[str] = None):
        """
        Send an E2E encrypted message.
        to_cell_at_node: "cell_id@node_id"
        plaintext: raw message bytes
        """
        from .crypto import encrypt
        from .protocol import Packet

        cell_id, _ = to_cell_at_node.split("@", 1)
        cell = await self.storage.get_cell(cell_id)
        if cell is None:
            raise ValueError(f"unknown cell {cell_id[:8]} — no enc_pubkey")

        encrypted = encrypt(plaintext, cell.enc_pubkey)
        payload = encode_payload({
            "ephemeral_pubkey": encrypted["ephemeral_pubkey"],
            "nonce":            encrypted["nonce"],
            "ciphertext":       encrypted["ciphertext"],
        })

        from_addr = (
            f"{from_cell_id}@{self.identity.node_id}"
            if from_cell_id
            else self.identity.node_id
        )
        pkt = Packet(
            type=T.MSG,
            payload=payload,
            from_addr=from_addr,
            to_addr=to_cell_at_node,
        )
        await self.router.route(pkt)

    # --- packet dispatcher ---

    async def _dispatch(self, pkt: Packet, conn: PeerConnection):
        t = pkt.type

        if t == T.PING:
            await self.gossip.handle_ping(pkt, conn)

        elif t == T.PONG:
            await self.gossip.handle_pong(pkt)

        elif t == T.GOSSIP:
            await self.gossip.handle_gossip(pkt)

        elif t == T.MSG or t == T.MSG_CHUNK:
            await self.router.route(pkt)

        elif t == T.VCALL_OFFER:
            await self.router.route(pkt)

        elif t == T.VCALL_SIGNAL:
            await self.router.route(pkt)

        elif t == T.ACK:
            # Confirm delivery — remove from inflight tracking
            d = decode_payload(pkt.payload)
            msg_id = d.get('message_id', '')
            from_cell = pkt.from_addr.split('@')[0] if '@' in pkt.from_addr else None
            if from_cell and msg_id:
                self.router.on_ack_received(from_cell, msg_id)
            await self.router.route(pkt)

        elif t == T.CHILD_PRESENCE_UPDATE:
            await self._handle_child_presence_update(pkt)

        elif t == T.GROUP_MEMBERS_REQUEST:
            await self._handle_group_members_request(pkt, conn)

        elif t == T.NODE_REMOVE:
            await self._handle_node_remove(pkt)

        elif t == T.NODE_LEAVING:
            await self._handle_node_leaving(pkt)

        elif t == T.NODE_REGISTER:
            await self._handle_node_register(pkt, conn)

        elif t == T.NODE_CERT:
            await self._handle_node_cert(pkt, conn)

        elif t == T.PRESENCE_QUERY:
            await self._handle_presence_query(pkt, conn)

        elif t == T.PRESENCE_RESPONSE:
            pass  # handled by callers that await specific replies

        elif t == T.CELL_REGISTER:
            await self._handle_cell_register(pkt, conn)

        elif t == T.INVITE_CREATE:
            await self._handle_invite_create(pkt, conn)

        elif t == T.CARD_CREATE:
            await self._handle_card_create(pkt, conn)

        elif t == T.PUSH_REGISTER:
            await self._handle_push_register(pkt, conn)

        elif t == T.CHAT_PREFS:
            await self._handle_chat_prefs(pkt, conn)

        elif t == T.NODE_LIST_REQUEST:
            await self._handle_node_list_request(pkt, conn)

        elif t == T.CELL_DEREGISTER:
            cell_id = conn.peer_node_id
            await self.storage.delete_cell(cell_id)
            log.info("cell self-deregistered: %s", cell_id[:8])

        elif t == T.PUSH_RELAY_REQUEST:
            await self._handle_push_relay_request(pkt, conn)

        elif t == T.TURN_RELAY_REQUEST:
            await self._handle_turn_relay_request(pkt, conn)

        elif t == T.TURN_RELAY_RESPONSE:
            await self._handle_turn_relay_response(pkt)

        elif t == T.REACHABILITY_PROBE:
            await self._handle_reachability_probe(pkt, conn)

        elif t == T.REACHABILITY_RESULT:
            await self._handle_reachability_result(pkt)

        else:
            log.debug("unhandled packet type: %s from %s", t, pkt.from_addr[:16])

    async def _handle_node_remove(self, pkt: Packet):
        try:
            data = decode_payload(pkt.payload)
            node_id = data["node_id"]
        except Exception:
            return
        await self.storage.remove_node(node_id)
        log.info("removed node %s (network broadcast)", node_id[:8])

    async def _handle_node_leaving(self, pkt: Packet):
        node_id = pkt.from_addr
        await self.storage.remove_node(node_id)
        await self.transport.connections.remove(node_id)
        log.info("node %s left gracefully", node_id[:8])

    async def _handle_node_register(self, pkt: Packet, conn: PeerConnection):
        try:
            data = decode_payload(pkt.payload)
            invite_code     = str(data.get("invite_code", ""))
            address         = str(data.get("address", ""))
            tls_fingerprint = str(data.get("tls_fingerprint", ""))
            name            = str(data.get("name", "")).strip()[:64]
            push_relay      = str(data.get("push_relay_platforms", ""))
            turn_relay      = bool(data.get("turn_relay", False))
        except Exception:
            return

        # Trust only the identity Schnorr auth already proved for this connection —
        # never a self-claimed node_id in the payload (mirrors _handle_cell_register).
        node_id = conn.peer_node_id

        if not invite_code:
            log.info("NODE_REGISTER nack (invite required): %s", node_id[:8])
            await self._send_node_cert(conn, ok=False, reason="invite_required")
            return

        ok = await self.storage.use_node_invite(invite_code.strip().upper(), node_id)
        if not ok:
            log.warning("NODE_REGISTER nack (bad invite): %s code=%s", node_id[:8], invite_code)
            await self._send_node_cert(conn, ok=False, reason="invite_invalid")
            return

        await self.storage.upsert_node(NodeEntry(
            node_id=node_id,
            address=address,
            type="permanent",
            access="open",
            tls_fingerprint=tls_fingerprint,
            name=name,
            push_relay_platforms=push_relay,
            turn_relay=turn_relay,
            last_seen=int(time.time()),
            status="online",
            added_at=int(time.time()),
        ))
        log.info("node admitted via invite: %s (%s)", node_id[:8], name or "no name")

        reachable = await self._test_reachability(node_id, address, tls_fingerprint)

        all_nodes = await self.storage.get_all_nodes()
        await self._send_node_cert(conn, ok=True, node_table=[n.to_dict() for n in all_nodes],
                                   reachable=reachable)

    async def _test_reachability(self, node_id: str, address: str,
                                 tls_fingerprint: str, timeout: float = 8.0) -> bool:
        """Dials the address the joining node just registered, from here —
        the same path any other peer would use to reach it later. Cheaper
        and more honest than trusting the address at face value: catches
        the exact class of problem this was built for (NAT/port-forward not
        set up, or a VPN silently rerouting the node's own outbound
        traffic) at registration time instead of leaving the operator to
        discover it only when someone else's connection attempt fails."""
        try:
            conn = await asyncio.wait_for(
                self.transport.connect_to_node(node_id, address,
                                               expected_fingerprint=tls_fingerprint or None),
                timeout=timeout,
            )
            await conn.close()
            return True
        except Exception as e:
            log.info("reachability test failed for %s at %s: %s", node_id[:8], address, e)
            return False

    async def probe_reachability_via(self, peer_node_id: str, timeout: float = 10.0) -> Optional[bool]:
        """Self-diagnostics entry point: ask an already-known peer to dial OUR OWN
        advertised address and report whether it worked. Returns None (not False) if
        the peer itself couldn't be reached or never answered — that's "inconclusive",
        distinct from "peer answered: no, your address doesn't work"."""
        conn = await self.transport.connections.get(peer_node_id)
        if not conn:
            entry = await self.storage.get_node(peer_node_id)
            if not entry:
                return None
            try:
                conn = await asyncio.wait_for(
                    self.transport.connect_to_node(
                        peer_node_id, entry.address,
                        expected_fingerprint=entry.tls_fingerprint or None,
                    ),
                    timeout=timeout,
                )
            except Exception:
                return None
        loop = asyncio.get_event_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending_reachability[peer_node_id] = fut
        try:
            await self.transport.send_via(
                conn, make_reachability_probe(self.identity.node_id, peer_node_id, self.identity.address)
            )
            return await asyncio.wait_for(fut, timeout=timeout)
        except Exception:
            return None
        finally:
            self._pending_reachability.pop(peer_node_id, None)

    async def _handle_reachability_probe(self, pkt: Packet, conn: PeerConnection):
        """A peer is asking "can you reach me at my advertised address" — reuses the
        same dial-back check NODE_REGISTER admission uses (_test_reachability), just
        on-demand for self-diagnostics instead of only at join time.

        Prefers the address already on file for this peer (locally-verified data over
        a self-report); falls back to the address in the payload if we don't have them
        yet (e.g. right after a fresh join, before the first gossip round). Either way
        this can't be turned into an open relay for probing arbitrary third parties:
        the node_id being tested is always conn.peer_node_id (authenticated by the
        connection itself, never taken from the payload), and _test_reachability only
        reports "reachable" if whoever answers at that address proves that exact
        identity — an attacker can make us dial anywhere, but the result reveals
        nothing beyond "does a Nevod node with this specific pubkey run there"."""
        entry = await self.storage.get_node(conn.peer_node_id)
        address = entry.address if entry else ""
        tls_fingerprint = entry.tls_fingerprint if entry else ""
        if not address:
            try:
                data = decode_payload(pkt.payload)
                address = str(data.get("address", ""))
            except Exception:
                address = ""
        if not address:
            return
        reachable = await self._test_reachability(conn.peer_node_id, address, tls_fingerprint)
        resp = make_reachability_result(self.identity.node_id, pkt.from_addr, reachable)
        await self.transport.send_via(conn, resp)

    async def _handle_reachability_result(self, pkt: Packet):
        fut = self._pending_reachability.get(pkt.from_addr)
        if not fut or fut.done():
            return
        try:
            data = decode_payload(pkt.payload)
            fut.set_result(bool(data.get("reachable", False)))
        except Exception:
            fut.set_result(False)

    async def _send_node_cert(self, conn: PeerConnection, ok: bool,
                              node_table: list = None, reason: str = "",
                              reachable: bool = None):
        pkt = make_node_cert(self.identity.node_id, conn.peer_node_id, ok, node_table, reason,
                             reachable)
        sign_packet(pkt, self.identity.signing)
        await self.transport.send_via(conn, pkt)

    async def _handle_node_cert(self, pkt: Packet, conn: PeerConnection):
        """Resolves the future join() is awaiting. Unsolicited NODE_CERT (no
        pending join for this peer) is silently ignored."""
        fut = self._pending_node_cert.pop(conn.peer_node_id, None)
        if not fut or fut.done():
            return
        try:
            fut.set_result(decode_payload(pkt.payload))
        except Exception as e:
            fut.set_exception(e)

    async def _handle_presence_query(self, pkt: Packet, conn: PeerConnection):
        try:
            data = decode_payload(pkt.payload)
            cell_id = data["cell_id"]
        except Exception:
            return
        presence = await self.storage.get_presence(cell_id)
        response_payload = encode_payload({
            "cell_id": cell_id,
            "home_node_id": presence.home_node_id if presence else None,
            "visiting_node_id": presence.visiting_node_id if presence else None,
        })
        response = Packet(
            type=T.PRESENCE_RESPONSE,
            payload=response_payload,
            from_addr=self.identity.node_id,
            to_addr=pkt.from_addr,
        )
        await self.transport.send_via(conn, response)

    async def _handle_cell_register(self, pkt: Packet, conn: PeerConnection):
        try:
            data = decode_payload(pkt.payload)
            cell_id      = data["cell_id"]
            signing_pub  = bytes(data["signing_pubkey"])
            enc_pub      = bytes(data["enc_pubkey"])
            is_home      = bool(data.get("is_home", True))
            invite_code  = data.get("invite_code", "")
            display_name = str(data.get("display_name", "")).strip()[:64]
        except Exception:
            return

        # Claimed identity must match the key proven during auth handshake
        if signing_pub != conn.peer_signing_pubkey:
            log.warning("CELL_REGISTER rejected: signing_pubkey mismatch from %s",
                        conn.peer_node_id[:8])
            return
        if cell_id != conn.peer_node_id:
            log.warning("CELL_REGISTER rejected: cell_id/peer_node_id mismatch")
            return

        # Invite-mode access control
        mode = self.identity.invite_mode
        if mode != "open":
            already_allowed = await self.storage.is_cell_allowed(cell_id)
            if not already_allowed:
                if not invite_code:
                    log.info("CELL_REGISTER nack (invite required): %s", cell_id[:8])
                    await self._send_nack(conn, "invite_required")
                    return
                ok = await self.storage.use_invite(invite_code.strip().upper(), cell_id)
                if not ok:
                    log.warning("CELL_REGISTER nack (bad invite): %s code=%s",
                                cell_id[:8], invite_code)
                    await self._send_nack(conn, "invite_invalid")
                    return
                log.info("invite used: code=%s cell=%s", invite_code, cell_id[:8])

        if display_name:
            existing_name_cell = await self.storage.get_cell_by_name(display_name)
            if existing_name_cell and existing_name_cell != cell_id:
                log.info("CELL_REGISTER nack (name taken): %s name=%s", cell_id[:8], display_name)
                await self._send_nack(conn, "name_taken")
                return

        await self.storage.register_cell(cell_id, signing_pub, enc_pub, is_home, display_name)
        await self.storage.update_presence(
            cell_id,
            home_node_id=self.identity.node_id,
            visiting_node_id=None,
        )
        log.info("cell registered: %s (home=%s)", cell_id[:8], is_home)

        # Child node: tell parent that this cell is now visiting here
        if (self.identity.node_type == "temporary"
                and self.identity.parent_node_id):
            await self._notify_parent_presence(cell_id)

        # Send TURN credentials so the client can make calls through this node
        await self._send_turn_creds(cell_id, conn)

        # Deliver any buffered messages that arrived while cell was offline
        await self.router.flush_buffer(cell_id)

    def _generate_turn_creds(self, cell_id: str) -> Optional[dict]:
        """Time-limited HMAC credential (coturn use-auth-secret format) for our
        own coturn. None if we have no TURN_SECRET — the caller decides what
        to do (fall back to relay, or refuse a relay request)."""
        if not self._turn_secret:
            return None
        expiry = int(time.time()) + 3600  # valid 1 hour
        username = f"{expiry}:{cell_id}"
        password = base64.b64encode(
            hmac.new(self._turn_secret.encode(), username.encode(), hashlib.sha1).digest()
        ).decode()
        host = self.identity.address.split(":")[0]
        return {"url": f"turn:{host}:3478", "username": username, "credential": password}

    async def _send_turn_creds(self, cell_id: str, conn: PeerConnection):
        creds = self._generate_turn_creds(cell_id)
        if creds is None:
            # No coturn of our own — ask a peer node that has one instead of
            # leaving the cell with no TURN at all (relay-only calls need it).
            await self._request_turn_relay(cell_id, conn)
            return
        pkt = Packet(
            type=T.TURN_CREDS,
            payload=encode_payload(creds),
            from_addr=self.identity.node_id,
            to_addr=cell_id,
        )
        sign_packet(pkt, self.identity.signing)
        await self.transport.send_via(conn, pkt)
        log.debug("turn_creds sent to %s", cell_id[:8])

    async def _request_turn_relay(self, cell_id: str, conn: PeerConnection):
        """We have no TURN_SECRET — ask a randomly chosen known node that
        advertised turn_relay to generate credentials for this cell. TURN
        relay carries real call media (unlike push relay's cheap API call),
        so spreading requests across all capable nodes instead of always the
        same one matters here."""
        candidates = [n for n in await self.storage.get_turn_relay_nodes()
                     if n.node_id != self.identity.node_id]
        if not candidates:
            log.info("turn-relay: no turn-relay node known, cell %s gets no TURN", cell_id[:8])
            return
        relay = random.choice(candidates)
        request_id = uuid.uuid4().hex
        loop = asyncio.get_event_loop()
        fut: asyncio.Future = loop.create_future()
        self._pending_turn_futures[request_id] = fut
        req = make_turn_relay_request(self.identity.node_id, relay.node_id, request_id, cell_id)
        sign_packet(req, self.identity.signing)
        sent = await self.router._send_to_node(relay.node_id, req)
        if not sent:
            self._pending_turn_futures.pop(request_id, None)
            log.info("turn-relay: could not reach relay node %s", relay.node_id[:8])
            return
        try:
            creds = await asyncio.wait_for(fut, timeout=5.0)
        except asyncio.TimeoutError:
            self._pending_turn_futures.pop(request_id, None)
            log.info("turn-relay: relay node %s did not respond in time", relay.node_id[:8])
            return
        if creds is None:
            log.info("turn-relay: relay node %s declined", relay.node_id[:8])
            return
        pkt = Packet(
            type=T.TURN_CREDS,
            payload=encode_payload(creds),
            from_addr=self.identity.node_id,
            to_addr=cell_id,
        )
        sign_packet(pkt, self.identity.signing)
        await self.transport.send_via(conn, pkt)
        log.info("turn-relay: relayed TURN creds for cell %s via %s", cell_id[:8], relay.node_id[:8])

    async def _handle_turn_relay_request(self, pkt: Packet, conn: PeerConnection):
        """Another node has no TURN_SECRET of its own and is asking us to
        generate credentials for one of its cells. Same trust/abuse-guard
        shape as _handle_push_relay_request."""
        requester_id = conn.peer_node_id
        request_id = ""
        try:
            d = decode_payload(pkt.payload)
            request_id = str(d.get("request_id", ""))
            cell_id = str(d.get("cell_id", ""))
        except Exception:
            return
        if not request_id:
            return

        async def reply(creds: Optional[dict]):
            resp = make_turn_relay_response(self.identity.node_id, requester_id, request_id, creds)
            sign_packet(resp, self.identity.signing)
            await self.router._send_to_node(requester_id, resp)

        known = await self.storage.get_node(requester_id)
        if known is None:
            log.info("turn-relay: refusing request from unknown node %s", requester_id[:8])
            await reply(None)
            return
        now = time.time()
        last = self._turn_relay_times.get(requester_id, 0.0)
        if now - last < 10.0:
            log.info("turn-relay: rate-limited request from %s (%.1fs since last)",
                     requester_id[:8], now - last)
            await reply(None)
            return
        self._turn_relay_times[requester_id] = now
        creds = self._generate_turn_creds(cell_id)
        if creds is None:
            log.info("turn-relay: asked for TURN by %s but we have none ourselves",
                     requester_id[:8])
        await reply(creds)

    async def _handle_turn_relay_response(self, pkt: Packet):
        try:
            d = decode_payload(pkt.payload)
            request_id = str(d.get("request_id", ""))
            ok = bool(d.get("ok", False))
        except Exception:
            return
        fut = self._pending_turn_futures.pop(request_id, None)
        if fut is None or fut.done():
            return
        if not ok:
            fut.set_result(None)
            return
        fut.set_result({"url": d.get("url", ""), "username": d.get("username", ""),
                        "credential": d.get("credential", "")})

    async def _send_nack(self, conn: PeerConnection, reason: str):
        nack = Packet(
            type=T.CELL_REGISTER_NACK,
            payload=encode_payload({"reason": reason}),
            from_addr=self.identity.node_id,
        )
        sign_packet(nack, self.identity.signing)
        await self.transport.send_via(conn, nack)

    def _public_client_endpoint(self) -> tuple[str, str]:
        """Address + TLS fingerprint to hand to a *cell* (app user) in an invite
        token — not necessarily the same as identity.address, which is what
        other NODES dial for P2P join/gossip and must stay the node's own
        self-signed raw port. A deployment fronted by a reverse proxy with a
        real CA cert (e.g. prod's nginx) can set NEVOD_PUBLIC_CLIENT_ADDR to
        that friendlier address; clients then need no TLS pinning at all, so
        the fingerprint is left empty (the iOS/PWA clients treat an empty
        fingerprint as "use normal system trust", not "no address given").
        Falls back to identity.address + identity.tls_fingerprint (self-signed
        pinning) when unset — the original behavior, for home nodes with no
        reverse proxy in front of them.
        """
        public_addr = os.environ.get("NEVOD_PUBLIC_CLIENT_ADDR", "").strip()
        if public_addr:
            return public_addr, ""
        return self.identity.address, self.identity.tls_fingerprint

    async def _handle_invite_create(self, pkt: Packet, conn: PeerConnection):
        """Cell asks to create an invite code (for delegated mode)."""
        cell_id = conn.peer_node_id
        mode = self.identity.invite_mode
        allowed = False
        if mode == "open":
            allowed = True
        elif mode == "delegated":
            allowed = await self.storage.can_cell_invite(cell_id)
        # mode == "admin": only admin panel can create codes — always deny here

        resp_payload: dict
        if allowed:
            code = await self.storage.create_invite(created_by=cell_id)
            address, fingerprint = self._public_client_endpoint()
            resp_payload = {
                "ok": True,
                "code": code,
                "address": address,
                "tls_fingerprint": fingerprint,
            }
            log.info("invite created by cell %s: %s", cell_id[:8], code)
        else:
            resp_payload = {"ok": False, "reason": "not_allowed"}

        resp = Packet(
            type=T.INVITE_RESPONSE,
            payload=encode_payload(resp_payload),
            from_addr=self.identity.node_id,
            to_addr=cell_id,
        )
        sign_packet(resp, self.identity.signing)
        await self.transport.send_via(conn, resp)

    async def _handle_push_register(self, pkt: Packet, conn: PeerConnection):
        """Cell registers its APNs device token — regular alert token or, separately,
        its VoIP token (a cell needs both at once, so these are never the same slot)."""
        try:
            d = decode_payload(pkt.payload)
            token    = str(d.get("token", "")).strip()
            platform = str(d.get("platform", "apns"))
        except Exception:
            return
        if not token:
            return
        cell_id = conn.peer_node_id
        if platform == "voip":
            await self.storage.save_voip_push_token(cell_id, token)
            log.info("voip push token registered for cell %s", cell_id[:8])
        else:
            await self.storage.save_push_token(cell_id, token, platform)
            log.info("push token registered for cell %s (%s)", cell_id[:8], platform)

    async def _handle_node_list_request(self, pkt: Packet, conn):
        """Public directory — any connected cell can ask for the list of "open" (publicly
        joinable) nodes this node knows about via gossip. Unlike _handle_group_members_request,
        deliberately NOT gated behind admission: "open" access is the whole point of these
        nodes advertising themselves, so there's nothing to protect by hiding the list."""
        all_nodes = await self.storage.get_all_nodes()
        nodes = [
            {"node_id": n.node_id, "name": n.name, "address": n.address}
            for n in all_nodes if n.access == "open"
        ]
        resp = make_node_list_response(
            from_node=self.identity.node_id,
            to_addr=pkt.from_addr,
            nodes=nodes,
        )
        await self.transport.send_via(conn, resp)

    async def _handle_chat_prefs(self, pkt: Packet, conn: PeerConnection):
        """Owner sets a per-sender push preference (currently just sound on/off) — owner
        comes from the authenticated connection (conn.peer_node_id), never trusted from the
        payload, same as _handle_push_register above."""
        try:
            d = decode_payload(pkt.payload)
            peer_cell_id  = str(d.get("peer_cell_id", "")).strip()
            sound_enabled = bool(d.get("sound_enabled", True))
        except Exception:
            return
        if not peer_cell_id:
            return
        owner_cell_id = conn.peer_node_id
        await self.storage.set_sound_enabled(owner_cell_id, peer_cell_id, sound_enabled)
        log.info("chat prefs: owner=%s peer=%s sound_enabled=%s",
                  owner_cell_id[:8], peer_cell_id[:8], sound_enabled)

    async def _handle_push_relay_request(self, pkt: Packet, conn: PeerConnection):
        """Another node has no push credentials for this platform and is asking
        us to send on its behalf — see router.py's _send_push / _relay_voip_push.
        We only help nodes we already know (admitted to the network at some
        point, either directly or via gossip), and rate-limit per requester so
        one node can't burn through our push quota. VoIP (kind="voip") is
        exempt from the rate limit — same reasoning as the direct-send path in
        router.py: a call offer is a one-off event, not part of a flood, and
        delaying it means a missed call."""
        requester_id = conn.peer_node_id
        if self.apns is None:
            return
        known = await self.storage.get_node(requester_id)
        if known is None:
            log.info("push-relay: refusing request from unknown node %s", requester_id[:8])
            return
        try:
            d = decode_payload(pkt.payload)
            platform  = str(d.get("platform", ""))
            token     = str(d.get("push_token", "")).strip()
            title     = str(d.get("title", "Nevod"))[:64]
            body      = str(d.get("body", "New message"))[:120]
            kind      = str(d.get("kind", "alert"))
            caller_id = str(d.get("caller_id", ""))
        except Exception:
            return
        if not token or platform != "apns":
            log.info("push-relay: unsupported platform=%r from %s", platform, requester_id[:8])
            return

        if kind == "voip":
            ok = await self.apns.send_voip(token, caller_id=caller_id, caller_name=title)
            log.info("push-relay: relayed VOIP push for node %s to %s… result=%s",
                     requester_id[:8], token[:8], ok)
            return

        now = time.time()
        last = self._relay_times.get(requester_id, 0.0)
        if now - last < 60.0:
            log.info("push-relay: rate-limited request from %s (%.1fs since last)",
                     requester_id[:8], now - last)
            return
        self._relay_times[requester_id] = now
        ok = await self.apns.send(token, title=title, body=body)
        log.info("push-relay: relayed push for node %s to %s… result=%s",
                 requester_id[:8], token[:8], ok)

    async def _handle_card_create(self, pkt: Packet, conn: PeerConnection):
        """Cell asks to generate a short contact card code (7-day TTL)."""
        cell_id = conn.peer_node_id
        cell = await self.storage.get_cell(cell_id)
        if not cell:
            return
        code = await self.storage.create_contact_card(cell_id, cell.enc_pubkey.hex())
        expires_at = int(time.time()) + CARD_TTL_SECS
        resp = Packet(
            type=T.CARD_RESPONSE,
            payload=encode_payload({"ok": True, "code": code, "expires_at": expires_at}),
            from_addr=self.identity.node_id,
            to_addr=cell_id,
        )
        sign_packet(resp, self.identity.signing)
        await self.transport.send_via(conn, resp)
        log.info("contact card created for cell %s: %s", cell_id[:8], code)

    async def _notify_parent_presence(self, cell_id: str):
        """Child node → send CHILD_PRESENCE_UPDATE to parent."""
        from .protocol import make_child_presence_update
        parent_id = self.identity.parent_node_id
        parent_entry = await self.storage.get_node(parent_id)
        if not parent_entry:
            log.debug("child: parent %s not in node_table, can't notify", parent_id[:8])
            return
        try:
            conn = await self.transport.connections.get(parent_id)
            if not conn:
                conn = await self.transport.connect_to_node(
                    parent_id, parent_entry.address,
                    expected_fingerprint=parent_entry.tls_fingerprint or None,
                )
            pkt = make_child_presence_update(
                from_node=self.identity.node_id,
                to_node=parent_id,
                cell_id=cell_id,
                child_node_id=self.identity.node_id,
                child_address=self.identity.address,
                child_tls_fingerprint=self.identity.tls_fingerprint,
            )
            await self.transport.send_via(conn, pkt)
            log.info("child: notified parent %s of cell %s", parent_id[:8], cell_id[:8])
        except Exception as e:
            log.debug("child: failed to notify parent %s: %s", parent_id[:8], e)

    async def _handle_child_presence_update(self, pkt: Packet):
        """Parent receives CHILD_PRESENCE_UPDATE — cell is visiting a child node."""
        try:
            data = decode_payload(pkt.payload)
            cell_id               = data["cell_id"]
            child_node_id         = data["child_node_id"]
            child_address         = data["child_address"]
            child_tls_fingerprint = data.get("child_tls_fingerprint", "")
        except Exception:
            return

        # Register child node so router can connect to it
        await self.storage.upsert_node(NodeEntry(
            node_id=child_node_id,
            address=child_address,
            type="temporary",
            access="closed",
            tls_fingerprint=child_tls_fingerprint,
            last_seen=int(time.time()),
            status="online",
            added_at=int(time.time()),
        ))

        # Update presence: this cell is now visiting the child node
        existing = await self.storage.get_presence(cell_id)
        home = existing.home_node_id if existing else self.identity.node_id
        await self.storage.update_presence(
            cell_id,
            home_node_id=home,
            visiting_node_id=child_node_id,
        )
        log.info("parent: cell %s now visiting child %s", cell_id[:8], child_node_id[:8])

        # Flush buffered messages — the cell is now reachable via child_node
        await self.router.flush_buffer(cell_id)

    async def _handle_group_members_request(self, pkt: Packet, conn):
        """Return all home-cells registered on this node (group member list)."""
        if self.identity.invite_mode != "open":
            if not await self.storage.is_cell_allowed(conn.peer_node_id):
                return  # not admitted — don't reveal members
        cells = await self.storage.list_cells(home_only=True)
        members = [
            {"cell_id": c.cell_id, "enc_pubkey": c.enc_pubkey, "display_name": c.display_name}
            for c in cells
        ]
        resp = make_group_members_response(
            from_node=self.identity.node_id,
            to_addr=pkt.from_addr,
            members=members,
        )
        await self.transport.send_via(conn, resp)

    async def destroy(self, identity_path: Optional[str] = None):
        """
        Destroy this node: notify peers, stop, wipe all stored data.
        Used for group deletion (nevod temp destroy).
        """
        leaving = Packet(type=T.NODE_LEAVING, payload=b"",
                         from_addr=self.identity.node_id)
        for conn in await self.transport.connections.all():
            try:
                await self.transport.send_via(conn, leaving)
            except Exception:
                pass

        await self.storage.wipe_all()
        await self.stop()

        if identity_path:
            import os
            try:
                os.remove(identity_path)
            except FileNotFoundError:
                pass

        log.info("node %s destroyed", self.identity.node_id[:16])

    # --- convenience ---

    async def register_cell_locally(self, cell_id: str,
                                     signing_pubkey: bytes, enc_pubkey: bytes):
        """Register a local cell on this node."""
        await self.storage.register_cell(cell_id, signing_pubkey, enc_pubkey, is_home=True)
        await self.storage.update_presence(
            cell_id,
            home_node_id=self.identity.node_id,
        )


def _split_address(address: str):
    host, port = address.rsplit(":", 1)
    return host, int(port)
