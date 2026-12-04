import argparse
import asyncio
import logging

from aioquic.asyncio.client import connect
from aioquic.quic.configuration import QuicConfiguration


async def main(host: str, port: int, message: str) -> None:
    # 1. Configure Client for QUIC-MLS mode (no CA certificates needed)
    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=["quic-mls-poc"],
        use_mls=True,
    )
    print(f"[MLS-Client] Connecting to UDP {host}:{port} using QUIC-MLS...")

    # 2. Run the MLS handshake, open a stream, send message, and read reply
    async with connect(host, port, configuration=config) as client:
        print("[MLS-Client] MLS handshake complete! Sending 1-RTT stream data...")
        reader, writer = await client.create_stream()

        writer.write(message.encode("utf-8"))
        writer.write_eof()

        response = await reader.read()
        print(f"[MLS-Client] Received reply: {response.decode('utf-8')!r}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QUIC-MLS Proof of Concept Client")
    parser.add_argument("--host", default="127.0.0.1", help="Server IP address")
    parser.add_argument("--port", type=int, default=4433, help="Server UDP port")
    parser.add_argument(
        "--message",
        default="Hello from pure-mls over QUIC!",
        help="Text payload to send over 1-RTT QUIC stream",
    )
    parser.add_argument("--verbose", action="store_true", help="Show QUIC packet logs")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    asyncio.run(main(args.host, args.port, args.message))