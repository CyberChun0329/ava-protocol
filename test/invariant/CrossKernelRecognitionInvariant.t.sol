// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVACrossKernelAnchor} from "../../src/extensions/crosskernel/AVACrossKernelAnchor.sol";
import {AVACrossKernelEvidencePolicy} from "../../src/extensions/crosskernel/AVACrossKernelEvidencePolicy.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestInvariantHandler, SingleHandlerInvariantTest} from "../helpers/InvariantHarness.sol";

/// @notice Exercises cross-kernel anchors, revocations and proof renewal across random call sequences.
/// @dev The handler tracks source configuration and proof history for comparison with contract state.
contract CrossKernelRecognitionHandler is RequestInvariantHandler {

    bytes32 private constant APP = keccak256("crosskernel.invariant.app.v1");
    bytes32 private constant FINALITY_RULE = keccak256("crosskernel.invariant.finality.v1");
    uint256 private constant SOURCE_SIGNER_PK = 0x7A01;
    uint256 private constant SOURCE_COUNT = 3;
    uint256 private constant ANCHORER_COUNT = 4;
    uint256 private constant LEAVES_PER_SOURCE = 2;
    uint256 private constant MAX_ANCHORS = 24;

    AVACrossKernelAnchor public anchor;
    AVACrossKernelEvidencePolicy public policy;
    bytes32 private foreignEvidenceType;
    address private sourceSigner;

    struct GhostSource {
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 finalityRuleHash;
        bool configured;
        bool enabled;
        uint64 maxFreshness;
        bool requireSync;
        uint64 syncWindow;
        uint16 quorum;
        uint64 lastSourceBlock;
        uint64 lastAnchorSequence;
        uint64 lastSourceTimestamp;
        uint16 activeAnchorerCount;
        uint256 resetEpoch;
        uint256 ruleNonce;
    }

    struct GhostAnchor {
        uint256 anchorId;
        uint8 sourceIdx;
        uint64 sourceBlockNumber;
        uint64 anchorSequence;
        uint64 sourceTimestamp;
        bytes32 digest;
        bytes32 sourceBlockHash;
        bytes32 stateRoot;
        bytes32 finalityRuleHash;
        uint256 resetEpoch;
        bool active;
    }

    struct GhostProof {
        uint8 sourceIdx;
        uint8 leafIdx;
        bytes32 finalityRuleHash;
        bytes32 commitment;
        uint256 evidenceId;
        uint256 anchorId;
        uint64 expiresAt;
        bool registered;
    }

    GhostSource[SOURCE_COUNT] private ghostSources;
    address[ANCHORER_COUNT] private anchorers;
    uint256[ANCHORER_COUNT] private anchorerPks;
    mapping(uint8 => mapping(uint8 => bool)) private ghostAnchorerAllowed;

    AVACrossKernelAnchor.ForeignRecognitionLeaf[LEAVES_PER_SOURCE][SOURCE_COUNT] private sourceLeaves;
    bytes32[SOURCE_COUNT] private sourceRoots;
    bytes32[LEAVES_PER_SOURCE][SOURCE_COUNT] private leafNodes;
    mapping(uint8 => mapping(uint8 => GhostProof)) private ghostProofs;
    mapping(uint8 => mapping(uint256 => mapping(uint256 => bool))) private ghostRevoked;
    mapping(uint8 => mapping(bytes32 => bool)) private ghostRetiredRules;
    bytes32[][SOURCE_COUNT] private ghostRetiredRuleList;
    mapping(uint8 => mapping(bytes32 => bool)) private ghostSeenRules;
    bytes32[][SOURCE_COUNT] private ghostCurrentEpochRules;

    GhostAnchor[] private ghostAnchors;
    uint256 private ghostActiveSourceCount;
    uint256 private nonceCounter;
    bool public invalidSuccess;
    bool public liveExpiryDowngraded;

    constructor() {
        PermissiveApplicationModule mod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, mod, keccak256("crosskernel.invariant.obj"));

        sourceSigner = requestVm.addr(SOURCE_SIGNER_PK);
        identityRegistry.assignSubject(
            sourceSigner, APP, ROLE_SOURCE, keccak256("crosskernel.invariant.signer"), "inv:ck-signer"
        );

        anchor = new AVACrossKernelAnchor(kernel);
        policy = new AVACrossKernelEvidencePolicy(anchor, bytes32(0), false, address(0), address(0), address(0));
        foreignEvidenceType = policy.FOREIGN_EVIDENCE_TYPE();

        // Bind the updated package to the foreign evidence policy so signed registration uses the same policy as later reads.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(mod);
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(policy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "inv:ck-v2"
            ),
            requestPackageId,
            bindings
        );

        for (uint256 i; i < ANCHORER_COUNT; ++i) {
            uint256 pk = 0x8100 + i + 1;
            anchorerPks[i] = pk;
            anchorers[i] = requestVm.addr(pk);
        }

        for (uint8 s; s < SOURCE_COUNT; ++s) {
            uint256 chainId_ = 400_001 + uint256(s);
            address kernelAddr = address(uint160(0x90001 + uint256(s)));
            ghostSources[s].sourceChainId = chainId_;
            ghostSources[s].sourceKernel = kernelAddr;
            ghostSources[s].finalityRuleHash = _ruleFor(s, 0, 0);
            for (uint8 l; l < LEAVES_PER_SOURCE; ++l) {
                sourceLeaves[s][l] = AVACrossKernelAnchor.ForeignRecognitionLeaf({
                    sourceChainId: chainId_,
                    sourceKernel: kernelAddr,
                    sourceAppId: keccak256(abi.encode("src.app", s)),
                    sourceRecognisedStateId: uint256(s) * 10 + uint256(l) + 1,
                    sourceTransitionId: uint256(s) * 100 + uint256(l) + 11,
                    sourceObjectId: uint256(s) * 1000 + uint256(l) + 1,
                    sourceStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                    sourceStateCommitment: keccak256(abi.encode("src.commit", s, l)),
                    sourceRulePackageHash: keccak256(abi.encode("src.pkg", s))
                });
            }
            bytes32 n0 = anchor.computeMerkleLeafNode(sourceLeaves[s][0]);
            bytes32 n1 = anchor.computeMerkleLeafNode(sourceLeaves[s][1]);
            leafNodes[s][0] = n0;
            leafNodes[s][1] = n1;
            sourceRoots[s] = n0 <= n1
                ? keccak256(abi.encodePacked(uint8(0x02), n0, n1))
                : keccak256(abi.encodePacked(uint8(0x02), n1, n0));
        }

        // Seed source zero with two active anchorers and one accepted anchor.
        configureSource(0, 1_800, false, 0, 2, false);
        setAnchorer(0, 0, true);
        setAnchorer(0, 1, true);
        setAnchorer(0, 2, true);
        submitAnchor(0, 10, 1, 0);
    }

    function configureSource(
        uint256 srcSeed,
        uint64 maxFreshRaw,
        bool reqSync,
        uint64 syncWinRaw,
        uint16 quorumRaw,
        bool rotateRule
    ) public {
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        uint64 maxFresh = uint64(_bound(maxFreshRaw, 60, 3_600));
        uint64 syncWin = reqSync ? uint64(_bound(syncWinRaw, 30, maxFresh)) : 0;
        uint16 quorum = uint16(_bound(quorumRaw, 1, 3));
        bytes32 targetRule = gs.finalityRuleHash;
        if (gs.configured && rotateRule) {
            if (ghostCurrentEpochRules[s].length > 1 && ((srcSeed / SOURCE_COUNT) & 1) == 1) {
                targetRule = ghostCurrentEpochRules[s][0];
            } else {
                gs.ruleNonce += 1;
                targetRule = _ruleFor(s, gs.resetEpoch, gs.ruleNonce);
            }
        }

        anchor.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP,
                sourceChainId: gs.sourceChainId,
                sourceKernel: gs.sourceKernel,
                finalityRuleHash: targetRule,
                maxFreshnessWindowSeconds: maxFresh,
                requireSyncConfirmation: reqSync,
                syncConfirmationWindowSeconds: syncWin,
                anchorQuorum: quorum
            })
        );

        if (!gs.configured) {
            gs.configured = true;
            gs.enabled = true;
            ghostActiveSourceCount += 1;
        }
        gs.finalityRuleHash = targetRule;
        if (!ghostSeenRules[s][targetRule]) {
            ghostSeenRules[s][targetRule] = true;
            ghostCurrentEpochRules[s].push(targetRule);
        }
        gs.maxFreshness = maxFresh;
        gs.requireSync = reqSync;
        gs.syncWindow = syncWin;
        gs.quorum = quorum;
    }

    function toggleSource(uint256 srcSeed, bool enabled) public {
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        if (!gs.configured) return;

        anchor.setSourceEnabled(APP, gs.sourceChainId, gs.sourceKernel, enabled);
        if (gs.enabled != enabled) {
            gs.enabled = enabled;
            if (enabled) ghostActiveSourceCount += 1;
            else ghostActiveSourceCount -= 1;
        }
    }

    function setAnchorer(uint256 srcSeed, uint256 anchSeed, bool allowed) public {
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        if (!gs.configured) return;
        uint8 a = uint8(anchSeed % ANCHORER_COUNT);

        anchor.setAnchorer(APP, gs.sourceChainId, gs.sourceKernel, anchorers[a], allowed);
        if (ghostAnchorerAllowed[s][a] != allowed) {
            ghostAnchorerAllowed[s][a] = allowed;
            if (allowed) gs.activeAnchorerCount += 1;
            else gs.activeAnchorerCount -= 1;
        }
    }

    function submitAnchor(uint256 srcSeed, uint64 blockDeltaRaw, uint64 seqDeltaRaw, uint64 tsBackoffRaw) public {
        if (ghostAnchors.length >= MAX_ANCHORS) return;

        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        if (!gs.configured || !gs.enabled || gs.activeAnchorerCount < gs.quorum) return;

        uint64 nextBlock = gs.lastSourceBlock + uint64(_bound(blockDeltaRaw, 1, 20));
        uint64 nextSeq = gs.lastAnchorSequence + uint64(_bound(seqDeltaRaw, 1, 5));
        uint64 minTs = gs.lastSourceTimestamp == 0 ? 1 : gs.lastSourceTimestamp;
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs < minTs) return;
        uint64 backoff = uint64(_bound(tsBackoffRaw, 0, nowTs - minTs > 30 ? 30 : nowTs - minTs));
        uint64 srcTs = nowTs - backoff;
        if (srcTs < minTs) srcTs = minTs;

        AVACrossKernelAnchor.AnchorInput memory input = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP,
            sourceChainId: gs.sourceChainId,
            sourceKernel: gs.sourceKernel,
            sourceBlockNumber: nextBlock,
            sourceBlockHash: keccak256(abi.encode("ck.inv.blk", s, nextBlock, ++nonceCounter)),
            stateRoot: sourceRoots[s],
            finalityRuleHash: gs.finalityRuleHash,
            sourceTimestamp: srcTs,
            anchorSequence: nextSeq
        });
        bytes32 digest = anchor.anchorDigest(input);
        (address[] memory signers, bytes[] memory sigs) = _signWithQuorum(s, gs.quorum, digest);
        uint256 anchorId = anchor.submitAnchor(input, signers, sigs);

        gs.lastSourceBlock = nextBlock;
        gs.lastAnchorSequence = nextSeq;
        gs.lastSourceTimestamp = srcTs;
        GhostAnchor storage ga = ghostAnchors.push();
        ga.anchorId = anchorId;
        ga.sourceIdx = s;
        ga.sourceBlockNumber = nextBlock;
        ga.anchorSequence = nextSeq;
        ga.sourceTimestamp = srcTs;
        ga.digest = digest;
        ga.sourceBlockHash = input.sourceBlockHash;
        ga.stateRoot = input.stateRoot;
        ga.finalityRuleHash = gs.finalityRuleHash;
        ga.resetEpoch = gs.resetEpoch;
        ga.active = true;
    }

    function resetCheckpoint(uint256 srcSeed, uint64 blockRollRaw, uint64 seqRollRaw, uint64 tsRollRaw) public {
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        if (!gs.configured) return;

        bytes32 nextRule = _ruleFor(s, gs.resetEpoch + 1, 0);
        {
            AVACrossKernelAnchor.SourceConfig memory cfg =
                anchor.getSourceConfig(APP, gs.sourceChainId, gs.sourceKernel);
            if (cfg.latestAnchorId == 0 || anchor.getAnchor(cfg.latestAnchorId).active) {
                _assertResetBlocked(s, nextRule);
                return;
            }
        }

        if (gs.lastSourceBlock == 0 && gs.lastAnchorSequence == 0 && gs.lastSourceTimestamp == 0) return;

        uint64 newBlk = gs.lastSourceBlock == 0 ? 0 : uint64(_bound(blockRollRaw, 0, gs.lastSourceBlock));
        uint64 newSeq = gs.lastAnchorSequence == 0 ? 0 : uint64(_bound(seqRollRaw, 0, gs.lastAnchorSequence));
        uint64 newTs = gs.lastSourceTimestamp == 0 ? 0 : uint64(_bound(tsRollRaw, 0, gs.lastSourceTimestamp));
        if (newBlk == gs.lastSourceBlock && newSeq == gs.lastAnchorSequence && newTs == gs.lastSourceTimestamp) {
            if (newBlk > 0) newBlk -= 1;
            else if (newSeq > 0) newSeq -= 1;
            else newTs -= 1;
        }

        bytes32 retiredRule = gs.finalityRuleHash;
        bytes32 otherEpochRule = retiredRule;
        // Changing the current rule must leave every other rule used in this epoch ineligible for reset.
        if (ghostCurrentEpochRules[s].length > 1) {
            otherEpochRule = ghostCurrentEpochRules[s][0] == retiredRule
                ? ghostCurrentEpochRules[s][1]
                : ghostCurrentEpochRules[s][0];
            _assertResetToSeenRuleBlocked(s, newBlk, newSeq, newTs, otherEpochRule);
        }

        anchor.resetSourceCheckpoint(
            AVACrossKernelAnchor.CheckpointResetInput({
                localAppId: APP,
                sourceChainId: gs.sourceChainId,
                sourceKernel: gs.sourceKernel,
                newLatestSourceBlockNumber: newBlk,
                newLatestAnchorSequence: newSeq,
                newLatestSourceTimestamp: newTs,
                newFinalityRuleHash: nextRule,
                reasonHash: keccak256(abi.encode("ck.inv.reset", s, ++nonceCounter))
            })
        );
        _retireEpochRules(s, nextRule);
        gs.finalityRuleHash = nextRule;
        gs.lastSourceBlock = newBlk;
        gs.lastAnchorSequence = newSeq;
        gs.lastSourceTimestamp = newTs;
        gs.resetEpoch += 1;
        gs.ruleNonce = 0;

        _assertRetiredRuleResurrectionBlocked(s, retiredRule);
        if (otherEpochRule != retiredRule) {
            _assertRetiredRuleResurrectionBlocked(s, otherEpochRule);
        }
        _assertPriorEpochAnchorReplayBlocked(s);
    }

    function _retireEpochRules(uint8 s, bytes32 nextRule) private {
        uint256 len = ghostCurrentEpochRules[s].length;
        for (uint256 i; i < len; ++i) {
            bytes32 rule = ghostCurrentEpochRules[s][i];
            if (!ghostRetiredRules[s][rule]) {
                ghostRetiredRules[s][rule] = true;
                ghostRetiredRuleList[s].push(rule);
            }
        }
        delete ghostCurrentEpochRules[s];
        ghostSeenRules[s][nextRule] = true;
        ghostCurrentEpochRules[s].push(nextRule);
    }

    function _assertResetToSeenRuleBlocked(uint8 s, uint64 newBlk, uint64 newSeq, uint64 newTs, bytes32 seenRule)
        private
    {
        GhostSource storage gs = ghostSources[s];
        (bool ok, bytes memory ret) = address(anchor).call(
            abi.encodeCall(
                AVACrossKernelAnchor.resetSourceCheckpoint,
                (
                    AVACrossKernelAnchor.CheckpointResetInput({
                        localAppId: APP,
                        sourceChainId: gs.sourceChainId,
                        sourceKernel: gs.sourceKernel,
                        newLatestSourceBlockNumber: newBlk,
                        newLatestAnchorSequence: newSeq,
                        newLatestSourceTimestamp: newTs,
                        newFinalityRuleHash: seenRule,
                        reasonHash: keccak256(abi.encode("ck.inv.reset.bounce", ++nonceCounter))
                    })
                )
            )
        );
        if (ok) invalidSuccess = true;
        else {
            require(
                ret.length >= 4 && bytes4(ret) == AVACrossKernelAnchor.FinalityRuleRetired.selector,
                "unexpected bounce reset revert selector"
            );
        }
    }

    function _assertResetBlocked(uint8 s, bytes32 nextRule) private {
        GhostSource storage gs = ghostSources[s];
        (bool ok, bytes memory ret) = address(anchor).call(
            abi.encodeCall(
                AVACrossKernelAnchor.resetSourceCheckpoint,
                (
                    AVACrossKernelAnchor.CheckpointResetInput({
                        localAppId: APP,
                        sourceChainId: gs.sourceChainId,
                        sourceKernel: gs.sourceKernel,
                        newLatestSourceBlockNumber: gs.lastSourceBlock > 0 ? gs.lastSourceBlock - 1 : 0,
                        newLatestAnchorSequence: gs.lastAnchorSequence,
                        newLatestSourceTimestamp: gs.lastSourceTimestamp,
                        newFinalityRuleHash: nextRule,
                        reasonHash: keccak256(abi.encode("ck.inv.reset.blocked", ++nonceCounter))
                    })
                )
            )
        );
        if (ok) invalidSuccess = true;
        else {
            require(
                ret.length >= 4 && bytes4(ret) == AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector,
                "unexpected reset revert selector"
            );
        }
    }

    function _assertRetiredRuleResurrectionBlocked(uint8 s, bytes32 retiredRule) private {
        GhostSource storage gs = ghostSources[s];
        (bool resurrectOk, bytes memory resurrectRet) = address(anchor).call(
            abi.encodeCall(
                AVACrossKernelAnchor.configureSource,
                (
                    AVACrossKernelAnchor.SourceConfigInput({
                        localAppId: APP,
                        sourceChainId: gs.sourceChainId,
                        sourceKernel: gs.sourceKernel,
                        finalityRuleHash: retiredRule,
                        maxFreshnessWindowSeconds: gs.maxFreshness,
                        requireSyncConfirmation: gs.requireSync,
                        syncConfirmationWindowSeconds: gs.syncWindow,
                        anchorQuorum: gs.quorum
                    })
                )
            )
        );
        if (resurrectOk) invalidSuccess = true;
        else {
            require(
                resurrectRet.length >= 4 && bytes4(resurrectRet) == AVACrossKernelAnchor.FinalityRuleRetired.selector,
                "unexpected retired rule resurrect revert selector"
            );
        }
    }

    function _assertPriorEpochAnchorReplayBlocked(uint8 s) private {
        GhostSource storage gs = ghostSources[s];
        if (!gs.enabled || gs.activeAnchorerCount < gs.quorum) return;
        for (uint256 i = ghostAnchors.length; i > 0; --i) {
            GhostAnchor storage ga = ghostAnchors[i - 1];
            if (
                ga.sourceIdx == s && ga.sourceBlockNumber > gs.lastSourceBlock
                    && ga.anchorSequence > gs.lastAnchorSequence && ga.sourceTimestamp >= gs.lastSourceTimestamp
                    && ga.sourceTimestamp <= block.timestamp
            ) {
                AVACrossKernelAnchor.AnchorInput memory replayIn = AVACrossKernelAnchor.AnchorInput({
                    localAppId: APP,
                    sourceChainId: gs.sourceChainId,
                    sourceKernel: gs.sourceKernel,
                    sourceBlockNumber: ga.sourceBlockNumber,
                    sourceBlockHash: ga.sourceBlockHash,
                    stateRoot: ga.stateRoot,
                    finalityRuleHash: ga.finalityRuleHash,
                    sourceTimestamp: ga.sourceTimestamp,
                    anchorSequence: ga.anchorSequence
                });
                (address[] memory signers, bytes[] memory sigs) = _signWithQuorum(s, gs.quorum, ga.digest);
                (bool ok, bytes memory ret) = address(anchor).call(
                    abi.encodeCall(AVACrossKernelAnchor.submitAnchor, (replayIn, signers, sigs))
                );
                if (ok) invalidSuccess = true;
                else {
                    require(
                        ret.length >= 4 && bytes4(ret) == AVACrossKernelAnchor.FinalityRuleMismatch.selector,
                        "unexpected anchor replay revert selector"
                    );
                }
                break;
            }
        }
    }

    function deactivateAnchor(uint256 anchorSeed) public {
        if (ghostAnchors.length == 0) return;
        uint256 idx = anchorSeed % ghostAnchors.length;
        GhostAnchor storage ga = ghostAnchors[idx];
        if (!ga.active) return;

        anchor.deactivateAnchor(ga.anchorId, keccak256(abi.encode("ck.inv.deact", ga.anchorId, ++nonceCounter)));
        ga.active = false;
    }

    function registerProof(uint256 anchorSeed, uint256 leafSeed, uint64 freshRaw, bool withSignedEvidence) public {
        if (ghostAnchors.length == 0) return;
        GhostAnchor storage ga = ghostAnchors[anchorSeed % ghostAnchors.length];
        if (!ga.active) return;

        uint8 s = ga.sourceIdx;
        uint8 l = uint8(leafSeed % LEAVES_PER_SOURCE);
        GhostSource storage gs = ghostSources[s];
        GhostProof storage gp = ghostProofs[s][l];
        if (!gs.enabled || gp.registered) return;

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf = sourceLeaves[s][l];
        if (anchor.isForeignRecognitionRevoked(APP, gs.sourceChainId, gs.sourceKernel, leaf.sourceRecognisedStateId, leaf.sourceTransitionId)) {
            return;
        }

        uint64 freshWin = uint64(_bound(freshRaw, 2, gs.maxFreshness));
        uint64 expectedExpiry = ga.sourceTimestamp + freshWin;
        (bool live,,,) = anchor.evaluateForeignProof(
            APP, ga.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, expectedExpiry
        );
        if (!live) return;

        bytes32[] memory proof = _merkleProof(s, l);

        bytes32 commitment;
        uint256 evidenceId;
        if (withSignedEvidence) {
            commitment = policy.computeForeignEvidenceCommitment(APP, leaf, ga.finalityRuleHash);
            (evidenceId, commitment) =
                _registerSignedEvidence(commitment, ga.anchorId, leaf, proof, freshWin, "inv:ck-signed-ev");
        } else {
            commitment = policy.registerForeignEvidenceProof(APP, ga.anchorId, leaf, proof, freshWin);
        }

        gp.sourceIdx = s;
        gp.leafIdx = l;
        gp.finalityRuleHash = ga.finalityRuleHash;
        gp.commitment = commitment;
        gp.evidenceId = evidenceId;
        gp.anchorId = ga.anchorId;
        gp.expiresAt = expectedExpiry;
        gp.registered = true;
    }

    function refreshProof(uint256 srcSeed, uint256 leafSeed, uint256 anchorSeed, uint64 freshRaw) public {
        if (ghostAnchors.length == 0) return;
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        uint8 l = uint8(leafSeed % LEAVES_PER_SOURCE);
        GhostProof storage gp = ghostProofs[s][l];
        if (!gp.registered) return;

        GhostSource storage gs = ghostSources[s];
        if (!gs.enabled) return;

        uint256 start = anchorSeed % ghostAnchors.length;
        uint256 chosenIdx = type(uint256).max;
        for (uint256 i; i < ghostAnchors.length; ++i) {
            uint256 idx = (start + i) % ghostAnchors.length;
            if (
                ghostAnchors[idx].sourceIdx == s && ghostAnchors[idx].active
                    && ghostAnchors[idx].finalityRuleHash == gp.finalityRuleHash
                    && ghostAnchors[idx].anchorId >= gp.anchorId
            ) {
                chosenIdx = idx;
                break;
            }
        }
        if (chosenIdx == type(uint256).max) return;
        GhostAnchor storage ga = ghostAnchors[chosenIdx];

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf = sourceLeaves[s][l];
        uint64 freshWin = uint64(_bound(freshRaw, 2, gs.maxFreshness));
        uint64 candExpiry = ga.sourceTimestamp + freshWin;

        (bool candLive,,,) = anchor.evaluateForeignProof(
            APP, ga.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, candExpiry
        );
        if (!candLive) return;

        (bool currentlyLive,,,) = anchor.evaluateForeignProof(
            APP, gp.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, gp.expiresAt
        );
        bytes32[] memory proof = _merkleProof(s, l);

        bool isDowngradeBlocked = (candExpiry <= gp.expiresAt)
            && ((ga.anchorId == gp.anchorId && candExpiry == gp.expiresAt) || currentlyLive);

        if (isDowngradeBlocked) {
            // An eligible candidate still cannot shorten a live proof or repeat the same anchor and expiry.
            (bool ok, bytes memory ret) = address(policy).call(
                abi.encodeCall(
                    AVACrossKernelEvidencePolicy.refreshForeignEvidenceProof, (APP, ga.anchorId, leaf, proof, freshWin)
                )
            );
            if (ok) {
                invalidSuccess = true;
                liveExpiryDowngraded = true;
            } else {
                require(
                    ret.length >= 4 && bytes4(ret) == AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector,
                    "unexpected refresh revert selector"
                );
            }
        } else {
            uint64 prevExpiry = gp.expiresAt;
            (, uint64 newExpiry) = policy.refreshForeignEvidenceProof(APP, ga.anchorId, leaf, proof, freshWin);
            if (currentlyLive && newExpiry <= prevExpiry) {
                liveExpiryDowngraded = true;
            }
            gp.anchorId = ga.anchorId;
            gp.expiresAt = newExpiry;
        }
    }

    function signedReRegisterProof(uint256 srcSeed, uint256 leafSeed, uint256 anchorSeed, uint64 freshRaw) public {
        if (ghostAnchors.length == 0) return;
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        uint8 l = uint8(leafSeed % LEAVES_PER_SOURCE);
        GhostProof storage gp = ghostProofs[s][l];
        GhostSource storage gs = ghostSources[s];
        if (!gp.registered || !gs.enabled) return;

        GhostAnchor storage ga = ghostAnchors[anchorSeed % ghostAnchors.length];
        if (ga.sourceIdx != s || !ga.active || ga.finalityRuleHash != gp.finalityRuleHash) return;

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf = sourceLeaves[s][l];
        uint64 freshWin = uint64(_bound(freshRaw, 2, gs.maxFreshness));
        uint64 candExpiry = ga.sourceTimestamp + freshWin;

        (bool candLive,,,) = anchor.evaluateForeignProof(
            APP, ga.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, candExpiry
        );
        if (!candLive) return;

        (bool currentlyLive,,,) = anchor.evaluateForeignProof(
            APP, gp.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, gp.expiresAt
        );
        uint256 prevAnchorId = gp.anchorId;
        uint64 prevExpiry = gp.expiresAt;
        bytes32[] memory proof = _merkleProof(s, l);

        if (ga.anchorId < prevAnchorId && !currentlyLive) {
            (
                AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn,
                uint64 dl,
                bytes32 evNonce,
                bytes memory sig
            ) = _prepareSignedEvidence(gp.commitment, "inv:ck-signed-rereg-blocked");
            (bool ok, bytes memory ret) = address(policy).call(
                abi.encodeCall(
                    AVACrossKernelEvidencePolicy.registerSignedForeignEvidence,
                    (evIn, sourceSigner, dl, evNonce, sig, ga.anchorId, leaf, proof, freshWin)
                )
            );
            if (ok) {
                invalidSuccess = true;
            } else {
                require(
                    ret.length >= 4 && bytes4(ret) == AVACrossKernelEvidencePolicy.RefreshAnchorNotNewer.selector,
                    "unexpected signed reregister revert selector"
                );
            }
            return;
        }

        (uint256 newEvidenceId,) =
            _registerSignedEvidence(gp.commitment, ga.anchorId, leaf, proof, freshWin, "inv:ck-signed-rereg");
        gp.evidenceId = newEvidenceId;

        bool shouldRefresh = ga.anchorId >= prevAnchorId && (candExpiry > prevExpiry || !currentlyLive);
        if (shouldRefresh) {
            if (currentlyLive && candExpiry <= prevExpiry) {
                liveExpiryDowngraded = true;
            }
            gp.anchorId = ga.anchorId;
            gp.expiresAt = candExpiry;
        }
    }

    function recordRevocation(uint256 srcSeed, uint256 leafSeed, bool wildcardTransition, uint64 seqRaw) public {
        uint8 s = uint8(srcSeed % SOURCE_COUNT);
        GhostSource storage gs = ghostSources[s];
        if (!gs.configured || gs.activeAnchorerCount < gs.quorum) return;

        uint8 l = uint8(leafSeed % LEAVES_PER_SOURCE);
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf = sourceLeaves[s][l];
        uint256 transId = wildcardTransition ? 0 : leaf.sourceTransitionId;
        // Choose sequences independently so a lower unseen sequence can follow a higher one.
        uint64 revSeq = uint64(_bound(seqRaw, 1, 1_000));

        AVACrossKernelAnchor.RevocationInput memory input = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP,
            sourceChainId: gs.sourceChainId,
            sourceKernel: gs.sourceKernel,
            sourceRecognisedStateId: leaf.sourceRecognisedStateId,
            sourceTransitionId: transId,
            revokedAtSourceBlock: gs.lastSourceBlock + 1,
            revocationReasonHash: keccak256(abi.encode("ck.inv.rev", s, l, transId, ++nonceCounter)),
            revocationSequence: revSeq
        });
        bytes32 digest = anchor.revocationDigest(input);
        (address[] memory signers, bytes[] memory sigs) = _signWithQuorum(s, gs.quorum, digest);

        if (ghostRevoked[s][leaf.sourceRecognisedStateId][transId]) {
            (bool ok, bytes memory ret) = address(anchor).call(
                abi.encodeCall(AVACrossKernelAnchor.recordUpstreamRevocation, (input, signers, sigs))
            );
            if (ok) invalidSuccess = true;
            else {
                require(
                    ret.length >= 4 && bytes4(ret) == AVACrossKernelAnchor.RevocationAlreadyRecorded.selector,
                    "unexpected duplicate revocation revert"
                );
            }
        } else {
            anchor.recordUpstreamRevocation(input, signers, sigs);
            ghostRevoked[s][leaf.sourceRecognisedStateId][transId] = true;
        }
    }

    function warpTime(uint256 deltaRaw, bool snapToProofBoundary, uint256 proofSeed) public {
        if (snapToProofBoundary) {
            uint8 s = uint8(proofSeed % SOURCE_COUNT);
            uint8 l = uint8((proofSeed / SOURCE_COUNT) % LEAVES_PER_SOURCE);
            GhostProof storage gp = ghostProofs[s][l];
            if (gp.registered && gp.expiresAt > block.timestamp) {
                requestVm.warp(gp.expiresAt);
                return;
            }
        }
        requestVm.warp(block.timestamp + _bound(deltaRaw, 1, 600));
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden cross-kernel transition succeeded");
        require(!liveExpiryDowngraded, "live proof expiry downgraded on refresh");

        require(anchor.activeSourceCountByApp(APP) == ghostActiveSourceCount, "activeSourceCountByApp diverged");

        _assertAnchorMonotonicityAndRetiredRules();

        _assertSourceAndProofInvariants();
    }

    function _assertAnchorMonotonicityAndRetiredRules() private view {
        uint64[SOURCE_COUNT] memory prevSeq;
        uint64[SOURCE_COUNT] memory prevBlk;
        uint64[SOURCE_COUNT] memory prevTs;
        uint256[SOURCE_COUNT] memory prevEpoch;
        for (uint8 s; s < SOURCE_COUNT; ++s) {
            prevEpoch[s] = type(uint256).max;
        }
        uint256 anchorLen = ghostAnchors.length;
        for (uint256 i; i < anchorLen; ++i) {
            GhostAnchor storage ga = ghostAnchors[i];
            uint8 s = ga.sourceIdx;
            require(anchor.usedAnchorDigests(ga.digest), "usedAnchorDigests cleared");
            AVACrossKernelAnchor.AnchorRecord memory rec = anchor.getAnchor(ga.anchorId);
            if (ga.resetEpoch != prevEpoch[s]) {
                prevEpoch[s] = ga.resetEpoch;
                prevSeq[s] = 0;
                prevBlk[s] = 0;
                prevTs[s] = 0;
            }
            require(rec.anchorSequence > prevSeq[s], "anchorSequence not strictly increasing");
            require(rec.sourceBlockNumber > prevBlk[s], "sourceBlockNumber not strictly increasing");
            require(rec.sourceTimestamp >= prevTs[s], "sourceTimestamp regressed");
            prevSeq[s] = rec.anchorSequence;
            prevBlk[s] = rec.sourceBlockNumber;
            prevTs[s] = rec.sourceTimestamp;

            if (ghostRetiredRules[s][ga.finalityRuleHash]) {
                _assertRetiredAnchorNotLive(s, ga);
            }
        }
    }

    function _assertRetiredAnchorNotLive(uint8 s, GhostAnchor storage ga) private view {
        GhostSource storage gs = ghostSources[s];
        bytes32 anchorSourceKey = anchor.computeSourceKey(APP, gs.sourceChainId, gs.sourceKernel);
        require(anchor.retiredFinalityRuleHashes(anchorSourceKey, ga.finalityRuleHash), "retired finalityRuleHash cleared");
        uint64 probeExpiry = ga.sourceTimestamp + gs.maxFreshness;
        for (uint8 l; l < LEAVES_PER_SOURCE; ++l) {
            AVACrossKernelAnchor.ForeignRecognitionLeaf storage leaf = sourceLeaves[s][l];
            (bool liveRetired, AVACrossKernelAnchor.ProofFailureReason reasonRetired,,) = anchor.evaluateForeignProof(
                APP, ga.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, probeExpiry
            );
            require(!liveRetired, "anchor with retired finalityRuleHash evaluated live");
            if (ga.active && gs.enabled) {
                require(
                    reasonRetired == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                    "active anchor with retired rule must fail FinalityRuleChanged"
                );
            }
        }
    }

    function _assertSourceAndProofInvariants() private view {
        for (uint8 s; s < SOURCE_COUNT; ++s) {
            GhostSource storage gs = ghostSources[s];
            if (!gs.configured) continue;
            AVACrossKernelAnchor.SourceConfig memory cfg =
                anchor.getSourceConfig(APP, gs.sourceChainId, gs.sourceKernel);
            require(cfg.configured && cfg.enabled == gs.enabled, "source enabled parity mismatch");
            require(cfg.finalityRuleHash == gs.finalityRuleHash, "finalityRuleHash diverged");
            require(cfg.activeAnchorerCount == gs.activeAnchorerCount, "activeAnchorerCount diverged");
            require(cfg.latestAnchorSequence == gs.lastAnchorSequence, "latestAnchorSequence diverged");
            require(cfg.latestSourceBlockNumber == gs.lastSourceBlock, "latestSourceBlock diverged");
            require(cfg.latestSourceTimestamp == gs.lastSourceTimestamp, "latestSourceTimestamp diverged");

            bytes32 sourceKey = anchor.computeSourceKey(APP, gs.sourceChainId, gs.sourceKernel);
            require(!anchor.retiredFinalityRuleHashes(sourceKey, cfg.finalityRuleHash), "active rule marked retired");
            uint256 retiredLen = ghostRetiredRuleList[s].length;
            for (uint256 r; r < retiredLen; ++r) {
                require(
                    anchor.retiredFinalityRuleHashes(sourceKey, ghostRetiredRuleList[s][r]),
                    "retired rule missing on-chain"
                );
            }
            for (uint8 a; a < ANCHORER_COUNT; ++a) {
                require(anchor.isAnchorer(sourceKey, anchorers[a]) == ghostAnchorerAllowed[s][a], "anchorer parity");
            }

            _assertSourceProofs(s, cfg);
        }
    }

    function _assertSourceProofs(uint8 s, AVACrossKernelAnchor.SourceConfig memory cfg) private view {
        GhostSource storage gs = ghostSources[s];
        for (uint8 l; l < LEAVES_PER_SOURCE; ++l) {
            AVACrossKernelAnchor.ForeignRecognitionLeaf storage leaf = sourceLeaves[s][l];
            bool revokedExact = ghostRevoked[s][leaf.sourceRecognisedStateId][leaf.sourceTransitionId];
            bool revokedWildcard = ghostRevoked[s][leaf.sourceRecognisedStateId][0];
            if (revokedExact || revokedWildcard) {
                require(
                    anchor.isForeignRecognitionRevoked(
                        APP, gs.sourceChainId, gs.sourceKernel, leaf.sourceRecognisedStateId, leaf.sourceTransitionId
                    ),
                    "out-of-order revocation regressed"
                );
            }

            GhostProof storage gp = ghostProofs[s][l];
            if (!gp.registered) continue;

            AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory stored =
                policy.getForeignEvidenceProof(APP, gp.commitment);
            require(stored.anchorId == gp.anchorId && stored.expiresAt == gp.expiresAt, "proof ghost diverged");

            (bool live,,,) = anchor.evaluateForeignProof(
                APP, stored.anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, stored.expiresAt
            );

            if (ghostRetiredRules[s][gp.finalityRuleHash]) {
                require(!live, "proof with retired finalityRuleHash reported live");
            }
            if (block.timestamp >= stored.expiresAt) {
                require(!live, "expired or exact-cutoff proof reported live");
            }
            if (revokedExact || revokedWildcard) {
                require(!live, "revoked proof reported live");
            }
            // When recent source confirmation is required, the source timestamp gives a separate strict cutoff.
            if (cfg.requireSyncConfirmation) {
                if (
                    cfg.latestSyncConfirmedAt == 0
                        || block.timestamp
                            >= uint256(cfg.latestSyncConfirmedAt) + uint256(cfg.syncConfirmationWindowSeconds)
                ) {
                    require(!live, "sync-expired proof reported live");
                }
            }
            if (gp.evidenceId != 0) {
                (bool evLive,) = policy.isForeignEvidenceLive(gp.evidenceId);
                require(evLive == live, "policy.isForeignEvidenceLive diverged from anchor");
            }
        }
    }

    function _prepareSignedEvidence(bytes32 commitment, string memory uri)
        private
        returns (
            AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn,
            uint64 dl,
            bytes32 evNonce,
            bytes memory sig
        )
    {
        bytes32 signerSubject = keccak256("crosskernel.invariant.signer");
        evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: signerSubject,
            commitment: commitment,
            evidenceTypeHash: foreignEvidenceType,
            disclosurePolicyId: requestPolicyId,
            authorityId: signerSubject,
            uri: uri
        });
        dl = uint64(block.timestamp + 1 hours);
        evNonce = keccak256(abi.encode("ck.inv.ev.nonce", ++nonceCounter));
        bytes32 evDigest = evidenceRegistry.signedEvidenceDigest(evIn, sourceSigner, dl, evNonce);
        sig = _sign(SOURCE_SIGNER_PK, evDigest);
    }

    function _registerSignedEvidence(
        bytes32 commitment,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf,
        bytes32[] memory proof,
        uint64 freshWin,
        string memory uri
    ) private returns (uint256 evidenceId, bytes32 outCommitment) {
        (
            AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn,
            uint64 dl,
            bytes32 evNonce,
            bytes memory sig
        ) = _prepareSignedEvidence(commitment, uri);
        return policy.registerSignedForeignEvidence(
            evIn, sourceSigner, dl, evNonce, sig, anchorId, leaf, proof, freshWin
        );
    }

    function _ruleFor(uint8 s, uint256 epoch, uint256 ruleNonce) private pure returns (bytes32) {
        return keccak256(abi.encode(FINALITY_RULE, s, epoch, ruleNonce));
    }

    function _merkleProof(uint8 s, uint8 l) private view returns (bytes32[] memory proof) {
        proof = new bytes32[](1);
        proof[0] = leafNodes[s][l == 0 ? 1 : 0];
    }

    function _signWithQuorum(uint8 s, uint16 quorum, bytes32 digest)
        private
        returns (address[] memory signers, bytes[] memory sigs)
    {
        signers = new address[](quorum);
        sigs = new bytes[](quorum);
        uint256 filled;
        for (uint8 a; a < ANCHORER_COUNT && filled < quorum; ++a) {
            if (ghostAnchorerAllowed[s][a]) {
                signers[filled] = anchorers[a];
                sigs[filled] = _sign(anchorerPks[a], digest);
                ++filled;
            }
        }
    }
}

contract CrossKernelRecognitionInvariantTest is SingleHandlerInvariantTest {
    CrossKernelRecognitionHandler private handler;

    function setUp() public {
        invVm.warp(1_700_000_000);
        handler = new CrossKernelRecognitionHandler();
        _setHandler(address(handler));
    }

    function _handlerSelectors() internal pure override returns (bytes4[] memory selectors) {
        selectors = new bytes4[](11);
        selectors[0] = CrossKernelRecognitionHandler.configureSource.selector;
        selectors[1] = CrossKernelRecognitionHandler.toggleSource.selector;
        selectors[2] = CrossKernelRecognitionHandler.setAnchorer.selector;
        selectors[3] = CrossKernelRecognitionHandler.submitAnchor.selector;
        selectors[4] = CrossKernelRecognitionHandler.deactivateAnchor.selector;
        selectors[5] = CrossKernelRecognitionHandler.resetCheckpoint.selector;
        selectors[6] = CrossKernelRecognitionHandler.registerProof.selector;
        selectors[7] = CrossKernelRecognitionHandler.refreshProof.selector;
        selectors[8] = CrossKernelRecognitionHandler.signedReRegisterProof.selector;
        selectors[9] = CrossKernelRecognitionHandler.recordRevocation.selector;
        selectors[10] = CrossKernelRecognitionHandler.warpTime.selector;
    }

    function invariantCrossKernelMonotonicityRevocationRefreshAndCutoffs() public view {
        handler.assertInvariants();
    }
}
