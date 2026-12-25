"""Serve a 4-bit model for the application, on http://127.0.0.1:8001/v1

    python scripts/models/serve.py --model qwen                 # base model
    python scripts/models/serve.py --model qwen --fine-tuned    # with our adapter

Then set in .env: MODEL_BACKEND=real, MODEL_BASE_URL=http://127.0.0.1:8001/v1, and MODEL_NAME as printed at the start.
It uses the same Transformers library and NF4 format as experiments M1 to M4, so the results also hold for the server.
"""
from __future__ import annotations

import argparse
import logging

from cybersoc.models.local import ADAPTERS, NAMES, LocalModel
from cybersoc.models.server import create_server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", choices=("qwen", "phi"), default="qwen")
    parser.add_argument("--fine-tuned", action="store_true")
    parser.add_argument("--host", default="127.0.0.1", help="there is no password: keep the default")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--context", type=int, default=8192)
    args = parser.parse_args()
    if args.context < 8192:
        parser.error("The final prompts hold retrieved documents: the context must be at least 8192")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    name = f"cybersoc-{args.model}{'-ft' if args.fine_tuned else ''}"
    engine = LocalModel(NAMES[args.model], "int4", adapter=ADAPTERS / args.model if args.fine_tuned else None)
    server = create_server(engine, name, host=args.host, port=args.port, context=args.context)
    print(f"Ready: MODEL_BASE_URL=http://{args.host}:{args.port}/v1 MODEL_NAME={name}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
