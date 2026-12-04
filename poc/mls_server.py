import argparse
import asyncio
import logging

from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration

# Runs automatically whenever a client opens a QUIC stream
def handle_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    async def _echo() -> None:
        # 1. Wait until the client sends its message and marks write_eof()
        data = await reader.read()
        text = data.decode("utf-8", errors="replace")
        print(f"[MLS-Server] Decrypted 1-RTT stream payload: {text!r}")

        # 2. Build a reply string, convert text -> bytes, and send it back
        reply = f"QUIC-MLS Server ACK ({len(data)} bytes): {text}".encode("utf-8")
        writer.write(reply)
        writer.write_eof()
        print("[MLS-Server] Sent encrypted 1-RTT reply.")

    asyncio.create_task(_echo())


# Configure QUIC-MLS mode and open the UDP port
async def main(host: str, port: int) -> None:
    config = QuicConfiguration(
        is_client=False,
        alpn_protocols=["quic-mls-poc"],
        use_mls=True,
    )
    print(f"[MLS-Server] Listening on UDP {host}:{port} (MLS enabled, zero TLS certs)...")
    await serve(
        host=host,
        port=port,
        configuration=config,
        stream_handler=handle_stream,
    )
    await asyncio.Future()  # Keep server running until Ctrl+C


# Read command-line flags (--host, --port, --verbose)
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QUIC-MLS Proof of Concept Server")
    parser.add_argument("--host", default="127.0.0.1", help="IP address to listen on")
    parser.add_argument("--port", type=int, default=4433, help="UDP port to listen on")
    parser.add_argument("--verbose", action="store_true", help="Show QUIC packet logs")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    try:
        asyncio.run(main(args.host, args.port))
    except KeyboardInterrupt:
        print("\n[MLS-Server] Stopped.")