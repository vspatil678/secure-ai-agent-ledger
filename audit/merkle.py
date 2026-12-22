import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(event_hash_hex: str) -> bytes:
    return _h(LEAF_PREFIX + bytes.fromhex(event_hash_hex))


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(NODE_PREFIX + left + right)


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return _h(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[dict]:
    """Audit path from the leaf up to the root. Each step names the sibling's side."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(leaves[:k], index) + [
            {"side": "R", "hash": merkle_root(leaves[k:]).hex()}
        ]
    return inclusion_proof(leaves[k:], index - k) + [
        {"side": "L", "hash": merkle_root(leaves[:k]).hex()}
    ]


def verify_inclusion(leaf: bytes, proof: list[dict], root: bytes) -> bool:
    try:
        current = leaf
        for step in proof:
            sibling = bytes.fromhex(step["hash"])
            if step["side"] == "R":
                current = node_hash(current, sibling)
            elif step["side"] == "L":
                current = node_hash(sibling, current)
            else:
                return False
        return current == root
    except (KeyError, ValueError, TypeError):
        return False