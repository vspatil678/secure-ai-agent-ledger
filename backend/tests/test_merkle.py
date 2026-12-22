from audit.merkle import inclusion_proof, leaf_hash, merkle_root, verify_inclusion
from authorization.crypto import sha256_hex


def leaves(n):
    return [leaf_hash(sha256_hex(str(i).encode())) for i in range(n)]


def test_single_leaf_root_is_the_leaf():
    ls = leaves(1)
    assert merkle_root(ls) == ls[0]


def test_empty_tree_root_is_defined():
    assert merkle_root([]) == bytes.fromhex(sha256_hex(b""))


def test_every_leaf_has_a_valid_proof_for_many_sizes():
    for n in range(1, 18):
        ls = leaves(n)
        root = merkle_root(ls)
        for i in range(n):
            assert verify_inclusion(ls[i], inclusion_proof(ls, i), root), (n, i)


def test_proof_fails_for_wrong_leaf():
    ls = leaves(5)
    root = merkle_root(ls)
    assert verify_inclusion(ls[1], inclusion_proof(ls, 0), root) is False


def test_proof_fails_against_different_root():
    ls = leaves(5)
    other_root = merkle_root(leaves(6))
    assert verify_inclusion(ls[0], inclusion_proof(ls, 0), other_root) is False


def test_tampered_proof_sibling_fails():
    ls = leaves(5)
    root = merkle_root(ls)
    proof = inclusion_proof(ls, 0)
    proof[0]["hash"] = "00" * 32
    assert verify_inclusion(ls[0], proof, root) is False


def test_odd_nodes_are_not_duplicated():
    a, b, c = leaves(3)
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])