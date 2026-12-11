"""Anchor liveness reader — TwinSealAnchor on Avalanche C-Chain.

ULTIMATE LOCK change (new module, Dec 11 2026). The earlier break audit's
weakest link: verify_stamp checked merkle_root only for format and never
read the chain — ACTIVE proved the signatures, not the anchoring. A signed
artifact carrying a root that was never anchored still verified ACTIVE.
The lock makes ACTIVE require the root to be LIVE on-chain.

Read-only: eth_call only, no transactions, no private keys, no signing.
Stdlib only (urllib). Function selectors are constants computed once from
the contract ABI (ethers id()): isRootActive(bytes32) = 0x8fb3d1bd,
rootCount() = 0x21111bb4. The chain id is verified against 43114 before
any root read — a read from the wrong chain is an error, not a result.

Any failure (RPC unreachable, bad response, chain mismatch, timeout)
raises AnchorError. Callers MUST fail closed on AnchorError.
"""
import json
import time
import urllib.request

ANCHOR_CONTRACT = "0x5a9cd9C7c6decc411ED3629e8a3de37b875Dcd37"
ANCHOR_CHAIN_ID = 43114
AVAX_RPC = "https://api.avax.network/ext/bc/C/rpc"
# Selectors from TwinSealAnchor ABI (ethers id()): keccak(fn sig)[:4].
SEL_IS_ROOT_ACTIVE = bytes.fromhex("8fb3d1bd")   # isRootActive(bytes32)
SEL_ROOT_COUNT = bytes.fromhex("21111bb4")       # rootCount()


class AnchorError(Exception):
    """Anchor unreadable — caller must fail closed."""


class AvalancheAnchorReader:
    """Live anchor reader. is_root_active(root_hex) -> bool.

    root_hex: 64 lowercase hex chars, with or without 0x prefix.
    Returns True only if the contract reports the root active.
    Raises AnchorError on any RPC/parse/chain problem.
    """

    def __init__(self, rpc_url=AVAX_RPC, contract=ANCHOR_CONTRACT,
                 chain_id=ANCHOR_CHAIN_ID, timeout=15):
        self.rpc_url = rpc_url
        self.contract = contract
        self.chain_id = chain_id
        self.timeout = timeout

    def _call(self, data_hex, method="eth_call"):
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method,
            "params": [{"to": self.contract, "data": data_hex}, "latest"],
        }).encode("utf-8")
        last_exc = None
        # Read-only call: safe to retry. The public RPC drops connections
        # transiently (seen live Dec 11); one dropped read must not fail
        # the whole verification closed. 3 attempts, then AnchorError.
        for attempt in range(3):
            req = urllib.request.Request(
                self.rpc_url, data=payload,
                headers={"Content-Type": "application/json",
                         "User-Agent": "twin-seal-anchor-lock/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    out = json.load(resp)
                break
            except Exception as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(1)
        else:
            raise AnchorError(
                f"anchor RPC unreachable {self.rpc_url} after 3 attempts: {last_exc}")
        if "error" in out:
            raise AnchorError(f"anchor RPC error: {out['error']}")
        if "result" not in out:
            raise AnchorError("anchor RPC response missing result")
        return out["result"]

    def check_chain(self):
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "eth_chainId",
            "params": [],
        }).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url, data=payload,
            headers={"Content-Type": "application/json",
                     "User-Agent": "twin-seal-anchor-lock/1.0"})
        last_exc = None
        for attempt in range(3):  # read-only: safe to retry, see _call
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    out = json.load(resp)
                break
            except Exception as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(1)
        else:
            raise AnchorError(
                f"anchor RPC unreachable {self.rpc_url} after 3 attempts: {last_exc}")
        try:
            got = int(out["result"], 16)
        except Exception:
            raise AnchorError(f"anchor RPC bad chainId: {out.get('result')}")
        if got != self.chain_id:
            raise AnchorError(
                f"anchor RPC is chain {got}, expected {self.chain_id}")
        return True

    def is_root_active(self, root_hex):
        root = str(root_hex).lower().removeprefix("0x")
        if len(root) != 64 or any(c not in "0123456789abcdef" for c in root):
            raise AnchorError(f"malformed root for anchor read: {root_hex!r}")
        self.check_chain()
        data = "0x" + SEL_IS_ROOT_ACTIVE.hex() + root
        result = self._call(data)
        try:
            raw = bytes.fromhex(str(result).removeprefix("0x"))
            if len(raw) != 32:
                raise ValueError("short return")
            return raw[-1] == 1 and raw[:-1] == b"\x00" * 31
        except AnchorError:
            raise
        except Exception as exc:
            raise AnchorError(f"anchor RPC bad isRootActive return: {exc}")

    def root_count(self):
        self.check_chain()
        result = self._call("0x" + SEL_ROOT_COUNT.hex())
        try:
            return int(str(result), 16)
        except Exception as exc:
            raise AnchorError(f"anchor RPC bad rootCount return: {exc}")


class StubAnchorReader:
    """Test double: active_roots is a set of lowercase 64-hex roots.
    raise_on_read=True simulates an unreadable anchor (fail closed)."""

    def __init__(self, active_roots=(), raise_on_read=False):
        self.active_roots = {str(r).lower().removeprefix("0x")
                             for r in active_roots}
        self.raise_on_read = raise_on_read

    def is_root_active(self, root_hex):
        if self.raise_on_read:
            raise AnchorError("stub anchor unreadable (simulated)")
        return str(root_hex).lower().removeprefix("0x") in self.active_roots

    def root_count(self):
        if self.raise_on_read:
            raise AnchorError("stub anchor unreadable (simulated)")
        return len(self.active_roots)
