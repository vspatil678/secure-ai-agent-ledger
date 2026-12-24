// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// Append-only registry of Merkle-root commitments for audit-log batches.
contract AuditAnchor {
    struct Anchor {
        bytes32 merkleRoot;
        bytes32 lastEventHash;
        uint64 firstSeq;
        uint64 lastSeq;
        uint64 anchoredAt;
    }

    address public immutable anchorer;
    mapping(bytes32 => Anchor[]) private anchors;

    event BatchAnchored(
        bytes32 indexed workflowKey,
        uint32 indexed batchNo,
        bytes32 merkleRoot,
        uint64 firstSeq,
        uint64 lastSeq
    );

    error NotAnchorer();
    error ZeroRoot();
    error InvalidRange();
    error WrongBatchNumber(uint256 expected, uint256 supplied);
    error NonContiguousRange();
    error PreviousRootMismatch();
    error UnknownBatch();

    constructor() {
        anchorer = msg.sender;
    }

    function anchorBatch(
        bytes32 workflowKey,
        uint32 batchNo,
        bytes32 merkleRoot,
        bytes32 previousRoot,
        bytes32 lastEventHash,
        uint64 firstSeq,
        uint64 lastSeq
    ) external {
        if (msg.sender != anchorer) revert NotAnchorer();
        if (merkleRoot == bytes32(0)) revert ZeroRoot();
        if (firstSeq == 0 || lastSeq < firstSeq) revert InvalidRange();

        Anchor[] storage list = anchors[workflowKey];
        if (uint256(batchNo) != list.length + 1) {
            revert WrongBatchNumber(list.length + 1, batchNo);
        }

        if (list.length == 0) {
            if (firstSeq != 1) revert NonContiguousRange();
            if (previousRoot != bytes32(0)) revert PreviousRootMismatch();
        } else {
            Anchor storage prev = list[list.length - 1];
            if (firstSeq != prev.lastSeq + 1) revert NonContiguousRange();
            if (previousRoot != prev.merkleRoot) revert PreviousRootMismatch();
        }

        Anchor storage a = list.push();
        a.merkleRoot = merkleRoot;
        a.lastEventHash = lastEventHash;
        a.firstSeq = firstSeq;
        a.lastSeq = lastSeq;
        a.anchoredAt = uint64(block.timestamp);

        emit BatchAnchored(workflowKey, batchNo, merkleRoot, firstSeq, lastSeq);
    }

    function anchorCount(bytes32 workflowKey) external view returns (uint256) {
        return anchors[workflowKey].length;
    }

    function getAnchor(bytes32 workflowKey, uint32 batchNo)
        external
        view
        returns (
            bytes32 merkleRoot,
            bytes32 lastEventHash,
            uint64 firstSeq,
            uint64 lastSeq,
            uint64 anchoredAt
        )
    {
        Anchor[] storage list = anchors[workflowKey];
        if (batchNo == 0 || batchNo > list.length) revert UnknownBatch();
        Anchor storage a = list[batchNo - 1];
        return (a.merkleRoot, a.lastEventHash, a.firstSeq, a.lastSeq, a.anchoredAt);
    }
}