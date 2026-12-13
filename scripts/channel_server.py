#!/usr/bin/env python3
import argparse
import http.server
import pathlib

parser = argparse.ArgumentParser()
parser.add_argument("--root", required=True)
args = parser.parse_args()
root = pathlib.Path(args.root)


class Handler(http.server.SimpleHTTPRequestHandler):
  def __init__(self, *handler_args, **kwargs):
    super().__init__(*handler_args, directory=str(root), **kwargs)

  def do_POST(self):
    length = int(self.headers.get("Content-Length", "0"))
    body = self.rfile.read(length)
    if self.path == "/token/":
      (root / "captured-token.txt").write_bytes(body + b"\n")
      self.send_response(200)
      self.end_headers()
      self.wfile.write(b"captured\n")
      return
    self.send_error(404)


http.server.ThreadingHTTPServer(("127.0.0.1", 18082), Handler).serve_forever()
