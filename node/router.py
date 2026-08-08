"""
Message routing.

Algorithm:
  1. Look up to_cell in presence_table → get visiting_node and home_node
  2. Try visiting_node first (where cell is currently online)
  3. Fallback to home_node
  4. If both unreachable → buffer the message (72h TTL)

Addressing: "cell_id@node_id" or just "node_id" for node-to-node messages.
"""

import logging
import random
from typing import TYPE_CHECKING, Optional, Dict

from .protocol import (Packet, T, encode_payload, decode_payload, make_ping,
                       make_push_relay_request, sign_packet)

if TYPE_CHECKING:
    from .node import Node

log = logging.getLogger(__name__)

# Safety net against pathological rapid-resend bugs/loops — not meant to throttle
# routine conversation. See _send_push for why this dropped from 60s.
PUSH_RATE_LIMIT_SECS = 3.0


def parse_addr(addr: str):
    """Split "cell_id@node_id" → (cell_id, node_id). Or (None, addr) for node-only."""
    if "@" in addr:
        cell_id, node_id = addr.split("@", 1)
        return cell_id, node_id
    return None, addr


class Router:
    def __init__(self, node: "Node"):
        self.node = node
        # cell_id → {msg_id → Packet} — sent but not yet ACKed
        self._inflight: Dict[str, Dict[str, Packet]] = {}
        # (recipient_cell_id, sender_cell_id) → monotonic time of last push sent
        self._push_times: Dict[tuple, float] = {}

    async def route(self, pkt: Packet):
        """Route a MSG packet to its destination."""
        ack_tag = None
        if pkt.type == T.ACK:
            # ACK volume is low — log at info so this shows up without DEBUG enabled,
            # useful while chasing why a delivered/read ack didn't arrive.
            try:
                d = decode_payload(pkt.payload)
                ack_tag = "message_id=%s status=%s" % (d.get("message_id", "?")[:8], d.get("status", "?"))
            except Exception:
                ack_tag = "(undecodable payload)"
            log.info("router: routing ACK id=%s from=%s to=%s %s",
                     pkt.id[:8], pkt.from_addr[:24], pkt.to_addr[:24], ack_tag)

        cell_id, to_node_id = parse_addr(pkt.to_addr)

        if cell_id is None:
            # node-to-node message: deliver to connected peer directly
            await self._send_to_node(to_node_id, pkt)
            return

        # cell message: resolve presence
        presence = await self.node.storage.get_presence(cell_id)
        if pkt.type == T.MSG:
            log.info("router: routing MSG id=%s from=%s to=%s presence=%s",
                     pkt.id[:8], pkt.from_addr[:24], pkt.to_addr[:24],
                     "none" if presence is None else "visiting=%s home=%s" % (
                         presence.visiting_node_id, presence.home_node_id))

        if presence is None:
            if ack_tag:
                log.info("router: ACK %s — no presence for %s", ack_tag, cell_id[:8])
            cell = await self.node.storage.get_cell(cell_id)
            if cell:
                sent = await self._deliver_local(pkt)
                if ack_tag:
                    log.info("router: ACK %s — deliver_local(no presence)=%s", ack_tag, sent)
                if not sent:
                    # Cell registered here but offline and has no presence — buffer
                    # (ACKs too: a "read" receipt sent while the original sender happens
                    # to be disconnected must not just vanish — it should show up once
                    # they reconnect, same as any other message would).
                    log.info("router: buffering %s %s for offline cell %s (no presence)",
                             pkt.type, pkt.id[:8], cell_id[:8])
                    await self.node.storage.buffer_message(
                        pkt.id, cell_id, self.node.identity.node_id, _serialize_packet(pkt)
                    )
                    if pkt.type == T.MSG:
                        await self._send_push(cell_id, pkt)
                        await self._notify_offline(pkt)
                    elif pkt.type == T.VCALL_OFFER:
                        await self._send_voip_push(cell_id, pkt)
                    # VCALL_SIGNAL (ring/answer/ice/reject/hangup/busy): buffered above like
                    # anything else, but deliberately no push of either kind — only the
                    # initial offer should ever wake a killed app.
            elif to_node_id and to_node_id != self.node.identity.node_id:
                await self._send_to_node(to_node_id, pkt)
            else:
                log.info("router: unknown cell %s, dropping", cell_id[:8])
                if ack_tag:
                    log.info("router: ACK %s — unknown cell %s, DROPPED", ack_tag, cell_id[:8])
            return

        # try visiting node first
        if presence.visiting_node_id:
            sent = await self._send_to_node(presence.visiting_node_id, pkt)
            if ack_tag:
                log.info("router: ACK %s — visiting_node send=%s", ack_tag, sent)
            if sent:
                return

        # try home node
        sent = await self._send_to_node(presence.home_node_id, pkt)
        if ack_tag:
            log.info("router: ACK %s — home_node send=%s", ack_tag, sent)
        if sent:
            return

        # Buffer regardless of type — a "read"/"delivered" ack sent while the recipient
        # (the original message's sender) is disconnected must survive until they
        # reconnect, same as any other message. Only MSG gets a push + "queued" notice;
        # nobody needs to be paged just because their own delivery receipt is pending.
        log.info("router: buffering %s %s for %s", pkt.type, pkt.id[:8], cell_id[:8])
        if ack_tag:
            log.info("router: ACK %s — buffering for %s", ack_tag, cell_id[:8])
        await self.node.storage.buffer_message(
            pkt.id, cell_id, presence.home_node_id, _serialize_packet(pkt)
        )
        if pkt.type == T.MSG:
            await self._send_push(cell_id, pkt)
            await self._notify_offline(pkt)
        elif pkt.type == T.VCALL_OFFER:
            await self._send_voip_push(cell_id, pkt)
        # VCALL_SIGNAL: buffered above, no push — see the other buffering branch's comment.

    async def _notify_offline(self, pkt: Packet):
        """Tell the original sender their message is queued, not delivered yet. Fires
        whenever we have to buffer — including when a push was also sent, since APNs
        gives no delivery confirmation: a push token existing doesn't mean the device is
        actually reachable right now (e.g. airplane mode), so "queued" is the only claim
        we can honestly make. flush_buffer() delivers (and a normal "delivered" ack
        follows) once the recipient actually reconnects."""
        if pkt.type != T.MSG:
            return
        notice = Packet(
            type=T.ACK,
            payload=encode_payload({"message_id": pkt.id, "status": "offline"}),
            from_addr=pkt.to_addr,
            to_addr=pkt.from_addr,
        )
        await self.route(notice)

    async def _send_to_node(self, node_id: str, pkt: Packet) -> bool:
        my_id = self.node.identity.node_id
        if node_id == my_id:
            return await self._deliver_local(pkt)

        # check existing connection
        sent = await self.node.transport.send_to(node_id, pkt)
        if sent:
            return True

        # try to connect
        entry = await self.node.storage.get_node(node_id)
        if not entry or entry.status != "online":
            return False

        try:
            conn = await self.node.transport.connect_to_node(
                node_id, entry.address,
                expected_fingerprint=entry.tls_fingerprint or None,
            )
            await self.node.transport.send_via(conn, pkt)
            return True
        except Exception as e:
            log.debug("router: failed to connect to %s: %s", node_id[:8], e)
            return False

    async def _deliver_local(self, pkt: Packet) -> bool:
        """Deliver to a cell connected on this node. Returns True if delivered."""
        cell_id, _ = parse_addr(pkt.to_addr)
        if cell_id:
            sent = await self.node.transport.send_to(cell_id, pkt)
            if sent:
                # Track until we get an ACK — so we can buffer if connection dies
                if pkt.type == T.MSG:
                    self._inflight.setdefault(cell_id, {})[pkt.id] = pkt
                return True
        if self.node.on_message:
            await self.node.on_message(pkt)
            return True
        log.debug("router: cell %s not connected, no handler", pkt.to_addr[:16])
        return False

    def on_ack_received(self, cell_id: str, msg_id: str):
        """Called when cell_id sends ACK for msg_id — confirms delivery, removes from inflight."""
        cell_inflight = self._inflight.get(cell_id)
        if cell_inflight:
            cell_inflight.pop(msg_id, None)
            if not cell_inflight:
                del self._inflight[cell_id]

    async def on_connection_lost(self, cell_id: str):
        """Called when connection to cell_id drops — buffer any unACKed messages."""
        pending = self._inflight.pop(cell_id, {})
        if not pending:
            return
        log.info("router: %d unACKed msg(s) for %s after disconnect — buffering",
                 len(pending), cell_id[:8])
        presence = await self.node.storage.get_presence(cell_id)
        if not presence:
            return
        for msg_id, pkt in pending.items():
            await self.node.storage.buffer_message(
                msg_id, cell_id, presence.home_node_id, _serialize_packet(pkt)
            )
            await self._send_push(cell_id, pkt)
            await self._notify_offline(pkt)

    async def _send_push(self, cell_id: str, pkt: Packet):
        """Send push if this node has credentials for the recipient's platform,
        or relay through a peer node that does (see _relay_push, node.py's
        _handle_push_relay_request) — most nodes will never hold real Apple/
        Firebase credentials themselves, only the node(s) the app publisher
        actually operates do."""
        apns = getattr(self.node, "apns", None)
        result = await self.node.storage.get_push_token(cell_id)
        if not result:
            log.info("router: _send_push %s — no push token for cell %s, skipping",
                     pkt.id[:8], cell_id[:8])
            return
        token, platform = result
        if platform != "apns":
            log.info("router: _send_push %s — platform=%s (not apns) for cell %s, skipping",
                     pkt.id[:8], platform, cell_id[:8])
            return

        # Rate-limit: 1 push per (recipient, sender) per PUSH_RATE_LIMIT_SECS. Used to
        # be 60s specifically to survive a 45-chunk file transfer (<5s) without firing
        # 45 separate pushes — but that's now handled structurally: individual chunks
        # travel as MSG_CHUNK (never push-eligible, see route()), only the final chunk
        # of a transfer is plain MSG. A 60s window on top of that only hurt real
        # back-to-back human messages (confirmed live: two ordinary messages 20s apart
        # had their wake-up push silently dropped). What's left here is just a safety
        # net against pathological rapid-resend bugs/loops, not routine conversation.
        import time
        sender = pkt.from_addr.split("@")[0] if "@" in pkt.from_addr else pkt.from_addr
        key = (cell_id, sender)
        now = time.monotonic()
        last = self._push_times.get(key, 0.0)
        if now - last < PUSH_RATE_LIMIT_SECS:
            log.info("router: push rate-limited for %s from %s (%.1fs since last)",
                     cell_id[:8], sender[:8], now - last)
            return
        self._push_times[key] = now

        sender_cell_obj = await self.node.storage.get_cell(sender)
        sender_name = sender_cell_obj.display_name if sender_cell_obj and sender_cell_obj.display_name else "Nevod"

        if apns is not None:
            sound_enabled = await self.node.storage.get_sound_enabled(cell_id, sender)
            ok = await apns.send(token, title=sender_name, body="New message",
                                  sound=sound_enabled, sender_cell_id=sender)
            log.info("router: _send_push %s to %s… result=%s", pkt.id[:8], token[:8], ok)
            return

        # NOTE: sound preference isn't threaded through the relay path (a peer node with
        # its own APNs credentials sending on our behalf) — out of scope for now, see
        # plan notes; relay always sends with default sound.
        await self._relay_push(pkt.id, platform, token, sender_name, "New message")

    async def _relay_push(self, pkt_id: str, platform: str, token: str, title: str, body: str):
        """We have no credentials for `platform` ourselves — ask a known peer
        node that advertised relay capability for it to send instead."""
        candidates = [n for n in await self.node.storage.get_push_relay_nodes(platform)
                     if n.node_id != self.node.identity.node_id]
        if not candidates:
            log.info("router: _send_push %s — no push-relay node known for platform=%s, dropping",
                     pkt_id[:8], platform)
            return
        # Random pick, not always the same node — a relay node does real work on
        # our behalf (API call for push, or a lot more for TURN's media relay),
        # so spread requests across all capable nodes instead of overloading one.
        relay = random.choice(candidates)
        req = make_push_relay_request(self.node.identity.node_id, relay.node_id,
                                      platform, token, title, body)
        sign_packet(req, self.node.identity.signing)
        ok = await self._send_to_node(relay.node_id, req)
        log.info("router: _send_push %s relayed via %s result=%s", pkt_id[:8], relay.node_id[:8], ok)

    async def _send_voip_push(self, cell_id: str, pkt: Packet):
        """VoIP push for a call offer — this is what actually wakes a killed/backgrounded
        app to show the CallKit incoming-call UI; a regular alert push physically cannot
        do that. No rate-limiting (unlike _send_push): a call offer is a one-off event,
        not part of a chunk-flood, and delaying it would mean a missed call."""
        token = await self.node.storage.get_voip_push_token(cell_id)
        if not token:
            log.debug("router: no voip token for %s, call offer %s not pushed",
                      cell_id[:8], pkt.id[:8])
            return
        sender = pkt.from_addr.split("@")[0] if "@" in pkt.from_addr else pkt.from_addr
        # Prefer the caller's own cleartext caller_name (works for any caller, any node —
        # see Packet.caller_name) over a local cells lookup, which only ever succeeds for
        # a caller registered on THIS node — cross-node calls would silently fall through
        # to "Nevod" otherwise, which is exactly the anonymous-caller bug this replaces.
        if pkt.caller_name:
            sender_name = pkt.caller_name
        else:
            sender_cell_obj = await self.node.storage.get_cell(sender)
            sender_name = sender_cell_obj.display_name if sender_cell_obj and sender_cell_obj.display_name else "Nevod"

        apns = getattr(self.node, "apns", None)
        if apns is not None:
            await apns.send_voip(token, caller_id=sender, caller_name=sender_name)
            return
        await self._relay_voip_push(pkt.id, token, sender, sender_name)

    async def _relay_voip_push(self, pkt_id: str, token: str, caller_id: str, caller_name: str):
        """We have no APNs credentials ourselves — ask a known peer node that advertised
        relay capability for "apns" to send the VoIP wakeup on our behalf. Same idea as
        _relay_push, just carrying the extra fields send_voip needs (see
        make_push_relay_request's kind="voip")."""
        candidates = [n for n in await self.node.storage.get_push_relay_nodes("apns")
                     if n.node_id != self.node.identity.node_id]
        if not candidates:
            log.info("router: _send_voip_push %s — no push-relay node known, dropping", pkt_id[:8])
            return
        relay = random.choice(candidates)
        req = make_push_relay_request(self.node.identity.node_id, relay.node_id,
                                      "apns", token, caller_name, "",
                                      kind="voip", caller_id=caller_id)
        sign_packet(req, self.node.identity.signing)
        ok = await self._send_to_node(relay.node_id, req)
        log.info("router: _send_voip_push %s relayed via %s result=%s", pkt_id[:8], relay.node_id[:8], ok)

    async def flush_buffer(self, cell_id: str):
        """Attempt to deliver all buffered messages for a cell that came online."""
        messages = await self.node.storage.get_buffered(cell_id)
        if messages:
            log.info("router: flushing %d buffered packet(s) for %s", len(messages), cell_id[:8])
        for msg in messages:
            pkt = _deserialize_packet(msg.payload)
            if pkt:
                # Delete BEFORE route(), not after: if the cell disconnects again
                # mid-flush, route() re-buffers via buffer_message() (INSERT OR IGNORE
                # on the same message_id). Deleting afterwards would then wipe out that
                # fresh re-buffer — the row it "IGNORE"s into existing is the one we're
                # about to delete — silently losing the message forever instead of
                # retrying on the next reconnect.
                await self.node.storage.delete_buffered(msg.message_id)
                await self.route(pkt)


def _serialize_packet(pkt: Packet) -> bytes:
    import msgpack
    return msgpack.packb({
        "type": pkt.type, "id": pkt.id,
        "from": pkt.from_addr, "to": pkt.to_addr,
        "payload": pkt.payload, "sig": pkt.sig, "ts": pkt.ts,
        "caller_name": pkt.caller_name,
    }, use_bin_type=True)


def _deserialize_packet(data: bytes) -> Optional[Packet]:
    try:
        from .protocol import unpack
        return unpack(data)
    except Exception:
        return None
