"""The badges of the program of the repository in the current directory, as
shields.io endpoints, written to the directory given.

A network says "verified" only if the bytes on chain are the ones OtterSec
built from this repository. An audit or a formal verification counts for the
commit it was made of: once the code differs, its badge says so.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

NETWORKS = {
    "mainnet": ("https://api.mainnet-beta.solana.com", "https://verify.osec.io"),
    "devnet": ("https://api.devnet.solana.com", "https://verify-devnet.osec.io"),
}
# The loader's header of a program's data, before the program itself.
PROGRAM_DATA_HEADER = 45
# The addresses were reserved with programs of this size, which do nothing.
PLACEHOLDER_LEN = 128


def get(url, body=None):
    headers = {"Content-Type": "application/json", "User-Agent": "generic-client"}
    request = urllib.request.Request(url, body and json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def account(rpc, address):
    params = [address, {"encoding": "jsonParsed"}]
    body = {"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": params}
    return get(rpc, body)["result"]["value"]


def network(rpc, osec, address, repository):
    program = account(rpc, address)
    if not program or not program["executable"]:
        return "not deployed", "lightgrey"
    data = account(rpc, program["data"]["parsed"]["info"]["programData"])
    elf = base64.b64decode(data["data"]["parsed"]["info"]["data"][0])
    if len(elf) <= PLACEHOLDER_LEN:
        return "not deployed", "lightgrey"
    # As `solana-verify` hashes a program: without the zeros after it.
    on_chain = hashlib.sha256(elf.rstrip(b"\0")).hexdigest()
    build = get(f"{osec}/status/{address}")
    if (
        build["is_verified"]
        and build["executable_hash"] == on_chain
        and build["repo_url"].removesuffix(".git").rstrip("/").split("/tree/")[0] == repository
    ):
        return "verified", "brightgreen"
    return "unverified", "red"


def review(status):
    """`status` is a word, or the commit and the report of one that is done."""
    if status == "in progress":
        return status, "yellow"
    if isinstance(status, str):
        return status, "lightgrey"
    # All the Rust a program is built from, and the versions it is built with.
    code = [":(glob)**/src/**/*.rs", "Cargo.lock", ":(exclude)crates/testing"]
    diff = subprocess.run(["git", "diff", "--quiet", status["commit"], "HEAD", "--", *code])
    return {0: ("passed", "brightgreen"), 1: ("outdated", "orange")}[diff.returncode]


def main(out):
    address = json.loads(Path("idl.json").read_text())["program"]["publicKey"]
    reviews = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["metadata"]["reviews"]
    repository = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}"

    badges = {name: review(status) for name, status in reviews.items()}
    for name, (rpc, osec) in NETWORKS.items():
        try:
            badges[name] = network(rpc, osec, address, repository)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
            print(f"::warning::{name}: {error!r}")
            badges[name] = "unknown", "lightgrey"

    for name, (message, color) in badges.items():
        print(f"{name}: {message}")
        label = name.replace("-", " ")
        badge = {"schemaVersion": 1, "label": label, "message": message, "color": color}
        Path(out, f"{name}.json").write_text(json.dumps(badge))


if __name__ == "__main__":
    main(sys.argv[1])
