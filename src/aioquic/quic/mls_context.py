import hashlib
import os
from types import SimpleNamespace
from typing import Callable, Dict, List, Optional, Tuple

import pure_mls.keyschedule as ks
from pure_mls.group import MLSGroup, Welcome
from pure_mls.keys import KemKey, SignatureKey
from pure_mls.tree import KeyPackage
from pure_mls.hkdf import expand_with_label

from aioquic import tls
from aioquic.buffer import Buffer


def pack_frame(payload: bytes) -> bytes:
    """Put a 4-byte size tag in front of payload so fragmented UDP packets reassemble cleanly."""
    return len(payload).to_bytes(4, "big") + payload

def try_pop_frame(buf: bytearray) -> Optional[bytes]:
    """Check if a complete framed message has arrived in buf; if so, remove and return it."""
    if len(buf) < 4:
        return None
    msg_len = int.from_bytes(buf[:4], "big")
    if len(buf) < 4 + msg_len:
        return None
    payload = bytes(buf[4 : 4 + msg_len])
    del buf[: 4 + msg_len]
    return payload

def pack_extensions_and_alpn(extensions: List[Tuple[int, bytes]], alpn_list: List[str]) -> bytes:
    """Flatten aioquic's [(ext_type, ext_bytes), ...] list and ALPN strings into raw bytes."""
    out = bytearray()

    # 1. Pack ALPN strings separated by commas (e.g., "h3,hq-interop" -> bytes)
    alpn_raw = ",".join(alpn_list).encode("utf-8")
    out.extend(len(alpn_raw).to_bytes(2, "big"))
    out.extend(alpn_raw)

    # 2. Pack how many extensions follow, then each (type_number, length, raw_bytes)
    out.extend(len(extensions).to_bytes(2, "big"))
    for ext_type, ext_bytes in extensions:
        out.extend(ext_type.to_bytes(2, "big"))
        out.extend(len(ext_bytes).to_bytes(4, "big"))
        out.extend(ext_bytes)

    return bytes(out)

def unpack_extensions_and_alpn(data: bytes) -> Tuple[List[Tuple[int, bytes]], List[str]]:
    """Rebuild the [(ext_type, ext_bytes), ...] list and ALPN list from raw bytes."""
    pos = 0

    # 1. Read ALPN strings
    alpn_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    alpn_str = data[pos : pos + alpn_len].decode("utf-8")
    pos += alpn_len
    alpn_list = [p for p in alpn_str.split(",") if p]

    # 2. Read each (ext_type, ext_bytes) pair back into a list
    ext_count = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    extensions: List[Tuple[int, bytes]] = []
    for _ in range(ext_count):
        ext_type = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
        ext_len = int.from_bytes(data[pos : pos + 4], "big")
        pos += 4
        ext_bytes = data[pos : pos + ext_len]
        pos += ext_len
        extensions.append((ext_type, ext_bytes))

    return extensions, alpn_list

class MlsContext:
    def __init__(
        self,
        is_client: bool,
        alpn_protocols: Optional[List[str]] = None,
    ) -> None:
        self.is_client = is_client
        self.alpn_protocols: List[str] = alpn_protocols or []
        self.alpn_negotiated: Optional[str] = None

        # aioquic fills handshake_extensions BEFORE calling handle_message()
        self.handshake_extensions: List[Tuple[int, bytes]] = []
        # We fill received_extensions when the peer's packet arrives
        self.received_extensions: Optional[List[Tuple[int, bytes]]] = None

        # Compatibility attributes read by aioquic's connection.py
        self.session_resumed: bool = False
        self.early_data_accepted: bool = False
        self._peer_certificate = None
        self._peer_certificate_chain: list = []
        self.key_schedule = SimpleNamespace(
            cipher_suite=tls.CipherSuite.AES_128_GCM_SHA256
        )

        # More compatibility to defeat TLS checks (redundant but harmless)
        self.legacy_session_id: bytes = b""
        self.session_ticket = None
        self.session_resumed: bool = False
        self.early_data_accepted: bool = False
        self._peer_certificate = None
        self._peer_certificate_chain: list = []
        self.peer_certificate = None
        self.peer_certificate_chain: list = []

        # Ensure that aioquic eventlogger sees the same cipher suite
        self.cipher_suite = tls.CipherSuite.AES_128_GCM_SHA256

        # Callbacks that aioquic attaches during _initialize()
        self.alpn_cb: Optional[Callable[[str], None]] = None
        self.get_session_ticket_cb = None
        self.new_session_ticket_cb = None
        self.update_traffic_key_cb: Callable[
            [tls.Direction, tls.Epoch, tls.CipherSuite, bytes], None
        ] = lambda d, e, c, s: None

        # Starting state matches aioquic's TLS state machine
        self.state = (
            tls.State.CLIENT_HANDSHAKE_START
            if is_client
            else tls.State.SERVER_EXPECT_CLIENT_HELLO
        )

        # Separate byte buffers for INITIAL packets vs HANDSHAKE packets
        self._recv_buf: Dict[tls.Epoch, bytearray] = {
            tls.Epoch.INITIAL: bytearray(),
            tls.Epoch.HANDSHAKE: bytearray(),
        }

        # Dictionary storing your pure-mls keys and group (just like test_mls_poc.py!)
        self.wallet: dict = {
            "name": b"quic-client" if is_client else b"quic-server",
            "sig_key": SignatureKey(),
            "leaf_key": KemKey(),
            "group": None,
        }
        if is_client:
            self.wallet["init_key"] = KemKey()

    def _create_client_kp_bytes(self) -> bytes:
        """Build the Client's KeyPackage from self.wallet and return raw bytes."""
        client_kp = KeyPackage.create(
            self.wallet["leaf_key"].public_bytes(),
            self.wallet["leaf_key"].public_bytes(),
            self.wallet["sig_key"].public_bytes(),
            self.wallet["name"],
            self.wallet["sig_key"].sign   
        )
        return client_kp.to_bytes()

    def _server_welcome_from_kp(self, kp_bytes: bytes) -> bytes:
        """Rebuild Client KeyPackage, start Server group, add Client, and return Welcome bytes."""
        received_kp = KeyPackage.from_bytes(kp_bytes)
        group_id = os.urandom(16)

        server_group = MLSGroup.create(group_id, self.wallet["sig_key"], self.wallet["leaf_key"])
        server_group, welcome_msg, group_update = server_group.add_member(received_kp)
        self.wallet["group"] = server_group
        return welcome_msg.to_bytes()

    def _client_join_from_welcome(self, welcome_bytes: bytes) -> None:
        """Join the MLS group on the Client using Welcome bytes and delete single-use init_key."""
        received_welcome = Welcome.from_bytes(welcome_bytes)

        # TODO: MLSGroup.join(...) line from poc/test_mls_poc.py here,
        # using self.wallet["init_key"], self.wallet["leaf_key"], and self.wallet["sig_key"].
        client_group = MLSGroup.join(received_welcome, self.wallet["sig_key"], self.wallet["leaf_key"])
        self.wallet["group"] = client_group
        del self.wallet["init_key"]

    def _export_secret(self, label: str) -> bytes:
        """Derive a 32-byte QUIC secret from the MLS group's current EpochState."""
        group = self.wallet["group"]
        # TODO: .state exporter secret path and ks function
        epoch_secret = group.state.key_schedule.exporter_secret
        empty_hash = hashlib.sha256(b"").digest()
        return expand_with_label(epoch_secret, label, empty_hash, 32)

    def _install_handshake_keys(self) -> None:
        c_hs = self._export_secret("quic client hs")
        s_hs = self._export_secret("quic server hs")
        suite = tls.CipherSuite.AES_128_GCM_SHA256
        if self.is_client:
            self.update_traffic_key_cb(tls.Direction.ENCRYPT, tls.Epoch.HANDSHAKE, suite, c_hs)
            self.update_traffic_key_cb(tls.Direction.DECRYPT, tls.Epoch.HANDSHAKE, suite, s_hs)
        else:
            self.update_traffic_key_cb(tls.Direction.DECRYPT, tls.Epoch.HANDSHAKE, suite, c_hs)
            self.update_traffic_key_cb(tls.Direction.ENCRYPT, tls.Epoch.HANDSHAKE, suite, s_hs)

    def _install_1rtt_keys(self) -> None:
        c_1rtt = self._export_secret("quic client 1rtt")
        s_1rtt = self._export_secret("quic server 1rtt")
        suite = tls.CipherSuite.AES_128_GCM_SHA256
        if self.is_client:
            self.update_traffic_key_cb(tls.Direction.ENCRYPT, tls.Epoch.ONE_RTT, suite, c_1rtt)
            self.update_traffic_key_cb(tls.Direction.DECRYPT, tls.Epoch.ONE_RTT, suite, s_1rtt)
        else:
            self.update_traffic_key_cb(tls.Direction.DECRYPT, tls.Epoch.ONE_RTT, suite, c_1rtt)
            self.update_traffic_key_cb(tls.Direction.ENCRYPT, tls.Epoch.ONE_RTT, suite, s_1rtt)

    def handle_message(
        self, input_data: bytes, output_buf: Dict[tls.Epoch, Buffer]
    ) -> None:
        # --- FLIGHT 1 (Client Kickoff): Send Extensions + KeyPackage in INITIAL ---
        if self.is_client and self.state == tls.State.CLIENT_HANDSHAKE_START:
            ext_bytes = pack_extensions_and_alpn(self.handshake_extensions, self.alpn_protocols)
            kp_bytes = self._create_client_kp_bytes()
            combined = len(ext_bytes).to_bytes(4, "big") + ext_bytes + kp_bytes
            output_buf[tls.Epoch.INITIAL].push_bytes(pack_frame(combined))
            self.state = tls.State.CLIENT_EXPECT_SERVER_HELLO
            return

        # Pick which receive buffer matches our current handshake step
        active_epoch = (
            tls.Epoch.INITIAL
            if self.state in (tls.State.SERVER_EXPECT_CLIENT_HELLO, tls.State.CLIENT_EXPECT_SERVER_HELLO)
            else tls.Epoch.HANDSHAKE
        )
        self._recv_buf[active_epoch].extend(input_data)

        # Process every complete framed message currently sitting in the buffer
        while True:
            msg = try_pop_frame(self._recv_buf[active_epoch])
            if msg is None:
                break

            # --- FLIGHT 2 (Server): Read Client KP -> Send Welcome (INITIAL) + Extensions (HANDSHAKE) ---
            if not self.is_client and self.state == tls.State.SERVER_EXPECT_CLIENT_HELLO:
                ext_len = int.from_bytes(msg[:4], "big")
                client_ext_raw = msg[4 : 4 + ext_len]
                kp_bytes = msg[4 + ext_len :]

                self.received_extensions, client_alpns = unpack_extensions_and_alpn(client_ext_raw)
                for proto in client_alpns:
                    if proto in self.alpn_protocols:
                        self.alpn_negotiated = proto
                        if self.alpn_cb is not None:
                            self.alpn_cb(proto)
                        break

                welcome_bytes = self._server_welcome_from_kp(kp_bytes)
                output_buf[tls.Epoch.INITIAL].push_bytes(pack_frame(welcome_bytes))

                self._install_handshake_keys()

                chosen_alpn = [self.alpn_negotiated] if self.alpn_negotiated else []
                srv_ext_bytes = pack_extensions_and_alpn(self.handshake_extensions, chosen_alpn)
                output_buf[tls.Epoch.HANDSHAKE].push_bytes(pack_frame(srv_ext_bytes))

                self.state = tls.State.SERVER_EXPECT_FINISHED
                active_epoch = tls.Epoch.HANDSHAKE

            # --- FLIGHT 2a (Client): Read Welcome in INITIAL -> Join MLS Group ---
            elif self.is_client and self.state == tls.State.CLIENT_EXPECT_SERVER_HELLO:
                self._client_join_from_welcome(msg)
                self._install_handshake_keys()
                self.state = tls.State.CLIENT_EXPECT_ENCRYPTED_EXTENSIONS
                active_epoch = tls.Epoch.HANDSHAKE

            # --- FLIGHT 2b & 3 (Client): Read Server Extensions in HANDSHAKE -> Send Finished ---
            elif self.is_client and self.state == tls.State.CLIENT_EXPECT_ENCRYPTED_EXTENSIONS:
                self.received_extensions, srv_alpns = unpack_extensions_and_alpn(msg)
                if srv_alpns:
                    self.alpn_negotiated = srv_alpns[0]
                    if self.alpn_cb is not None:
                        self.alpn_cb(self.alpn_negotiated)

                fin_tag = self._export_secret("quic mls client finished")
                output_buf[tls.Epoch.HANDSHAKE].push_bytes(pack_frame(fin_tag))
                self._install_1rtt_keys()
                self.state = tls.State.CLIENT_POST_HANDSHAKE

            # --- FLIGHT 3 (Server): Verify Client Finished in HANDSHAKE -> Complete Handshake ---
            elif not self.is_client and self.state == tls.State.SERVER_EXPECT_FINISHED:
                expected_tag = self._export_secret("quic mls client finished")
                if msg != expected_tag:
                    raise tls.AlertDecryptError("MLS Client Finished tag mismatch")
                self._install_1rtt_keys()
                self.state = tls.State.SERVER_POST_HANDSHAKE


if __name__ == "__main__":
    def make_bufs() -> Dict[tls.Epoch, Buffer]:
        return {
            tls.Epoch.INITIAL: Buffer(capacity=8192),
            tls.Epoch.HANDSHAKE: Buffer(capacity=8192),
            tls.Epoch.ONE_RTT: Buffer(capacity=8192),
        }

    client_ctx = MlsContext(is_client=True, alpn_protocols=["h3"])
    server_ctx = MlsContext(is_client=False, alpn_protocols=["h3"])

    client_ctx.handshake_extensions = [(57, b"client-transport-params-123")]
    server_ctx.handshake_extensions = [(57, b"server-transport-params-456")]

    c_keys, s_keys = {}, {}
    client_ctx.update_traffic_key_cb = lambda d, e, c, s: c_keys.update({(d, e): s})
    server_ctx.update_traffic_key_cb = lambda d, e, c, s: s_keys.update({(d, e): s})

    # Flight 1: Client -> Server (INITIAL)
    c_out = make_bufs()
    client_ctx.handle_message(b"", c_out)

    # Flight 2: Server processes INITIAL, writes Welcome (INITIAL) + Extensions (HANDSHAKE)
    s_out = make_bufs()
    server_ctx.handle_message(c_out[tls.Epoch.INITIAL].data, s_out)

    # Flight 3: Client processes Server INITIAL, then Server HANDSHAKE, writes Finished
    c_out2 = make_bufs()
    client_ctx.handle_message(s_out[tls.Epoch.INITIAL].data, c_out2)
    client_ctx.handle_message(s_out[tls.Epoch.HANDSHAKE].data, c_out2)

    # Server processes Client Finished (HANDSHAKE)
    s_out2 = make_bufs()
    server_ctx.handle_message(c_out2[tls.Epoch.HANDSHAKE].data, s_out2)

    assert client_ctx.state == tls.State.CLIENT_POST_HANDSHAKE
    assert server_ctx.state == tls.State.SERVER_POST_HANDSHAKE
    assert server_ctx.received_extensions == [(57, b"client-transport-params-123")]
    assert client_ctx.received_extensions == [(57, b"server-transport-params-456")]
    assert client_ctx.alpn_negotiated == server_ctx.alpn_negotiated == "h3"
    assert c_keys[(tls.Direction.ENCRYPT, tls.Epoch.ONE_RTT)] == s_keys[(tls.Direction.DECRYPT, tls.Epoch.ONE_RTT)]
    print("MlsContext self-test passed! Extensions, ALPN, states, and 1-RTT keys all match.")