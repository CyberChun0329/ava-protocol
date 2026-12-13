// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAHierarchicalDelegatedAccount} from "../../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "../../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {IERC1271} from "../../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestInvariantHandler, SingleHandlerInvariantTest} from "../helpers/InvariantHarness.sol";

/// @notice Exercises delegation transitions and checks chain structure, inherited caps,
///          subtree quotas, persistent invalidation and replay protection.
contract HierarchicalDelegationHandler is RequestInvariantHandler {

    bytes32 private constant APP = keccak256("hierarchical.invariant.app.v1");
    bytes32 private constant EVIDENCE_TYPE_A = keccak256("hierarchical.invariant.ev.a.v1");
    bytes32 private constant PRINCIPAL_SUBJECT = keccak256("hierarchical.invariant.principal.subject.v1");

    uint256 private constant ROOT_OWNER_PK = 0x5A01;
    address private constant RELAYER = address(0x5B01);
    uint256 private constant MAX_MANDATES = 32;
    uint256 private constant MAX_USED_NONCES = 24;

    AVAHierarchicalDelegation public hierarchical;
    AVAHierarchicalDelegatedAccount public principalAccount;
    address private rootOwner;

    address[10] private delegates;
    mapping(address => uint256) private delegatePk;

    struct UsedNonceRecord {
        uint256 mandateId;
        address delegate;
        bytes32 nonce;
        bytes callData;
    }

    uint256[] private mandateIds;
    UsedNonceRecord[] private usedNonces;

    mapping(uint256 => uint256) public directUses;
    mapping(uint256 => bool) public everRevoked;
    mapping(uint256 => bool) public everFrozen;

    uint256 private nonceCounter;
    bool public invalidSuccess;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("hierarchical.invariant.obj"));

        hierarchical = new AVAHierarchicalDelegation(kernel, address(0), address(0));
        rootOwner = requestVm.addr(ROOT_OWNER_PK);
        principalAccount = new AVAHierarchicalDelegatedAccount(rootOwner, hierarchical);

        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, PRINCIPAL_SUBJECT, "inv:hier-principal"
        );

        for (uint256 i; i < 10; ++i) {
            uint256 pk = 0x6100 + i + 1;
            address addr_ = requestVm.addr(pk);
            delegates[i] = addr_;
            delegatePk[addr_] = pk;
        }

        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 12,
                maxDepthCap: 4,
                enabled: true
            })
        );
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerSignedEvidence.selector,
                allowL1: true,
                allowL2: false,
                maxDuration: 8 hours,
                maxUsesCap: 0,
                maxDepthCap: 4,
                enabled: true
            })
        );

        // Seed both mandate modes with the maximum permitted sub-delegation depth.
        grantRoot(0, false, 4, 12, false, false, 4 hours);
        grantRoot(1, true, 4, 0, false, false, 4 hours);
    }

    function grantRoot(
        uint256 delegateSeed,
        bool isL1,
        uint8 maxSubDepthRaw,
        uint32 maxUsesRaw,
        bool narrowWorkflow,
        bool narrowScope,
        uint64 durRaw
    ) public {
        if (mandateIds.length >= MAX_MANDATES) return;

        uint8 maxSubDepth = uint8(_bound(maxSubDepthRaw, 0, 4));
        bool allowSub = maxSubDepth > 0;
        uint32 maxUses = isL1 ? 0 : uint32(_bound(maxUsesRaw, 1, 12));
        uint64 validAfter = uint64(block.timestamp);
        uint64 dur = uint64(_bound(durRaw, 300, 6 hours));
        uint64 validUntil = validAfter + dur;

        AVAHierarchicalDelegation.MandateInput memory input = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: narrowWorkflow ? REQUEST_WORKFLOW : bytes32(0),
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: PRINCIPAL_SUBJECT,
            delegate: delegates[delegateSeed % 10],
            target: address(evidenceRegistry),
            selector: isL1
                ? AVAEvidenceRegistry.registerSignedEvidence.selector
                : AVAEvidenceRegistry.registerEvidence.selector,
            scopeHash: narrowScope ? EVIDENCE_TYPE_A : bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: validAfter,
            validUntil: validUntil,
            maxUses: maxUses,
            allowOffchainReceipts: isL1,
            allowSubDelegation: allowSub,
            maxSubDelegationDepth: maxSubDepth
        });

        requestVm.prank(rootOwner);
        uint256 id = principalAccount.grantRootMandate(input);
        mandateIds.push(id);
    }

    function grantSub(
        uint256 parentSeed,
        uint256 delegateSeed,
        uint8 subDepthRaw,
        uint32 maxUsesRaw,
        bool narrowWorkflow,
        bool narrowScope,
        uint64 trimStartRaw,
        uint64 trimEndRaw
    ) public {
        if (mandateIds.length >= MAX_MANDATES || mandateIds.length == 0) return;

        uint256 count = mandateIds.length;
        uint256 start = parentSeed % count;
        uint256 chosenParentId;
        AVAHierarchicalDelegation.Mandate memory parent;

        for (uint256 i; i < count; ++i) {
            uint256 candId = mandateIds[(start + i) % count];
            AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(candId);
            if (
                hierarchical.isMandateActive(candId) && m.allowSubDelegation && m.maxSubDelegationDepth > 0
                    && m.depth < 4 && m.validUntil > block.timestamp + 2
                    && (m.allowOffchainReceipts || m.usedCount < m.maxUses)
            ) {
                chosenParentId = candId;
                parent = m;
                break;
            }
        }
        if (chosenParentId == 0) return;

        address childDelegate = _pickUnusedChainDelegate(chosenParentId, delegateSeed);
        if (childDelegate == address(0)) return;

        uint8 childMaxSub = uint8(_bound(subDepthRaw, 0, parent.maxSubDelegationDepth - 1));
        bool childAllowSub = childMaxSub > 0;

        uint64 minAfter = parent.validAfter;
        uint64 maxUntil = parent.validUntil;
        uint64 nowTs = uint64(block.timestamp);
        uint64 maxAfter = nowTs > minAfter ? nowTs : minAfter;
        if (maxAfter + 1 >= maxUntil) maxAfter = minAfter;
        uint64 childAfter = uint64(_bound(trimStartRaw, minAfter, maxAfter));
        uint64 minUntil = nowTs + 1 > childAfter + 1 ? nowTs + 1 : childAfter + 1;
        if (minUntil > maxUntil) {
            childAfter = minAfter;
            minUntil = maxUntil;
        }
        uint64 childUntil = uint64(_bound(trimEndRaw, minUntil, maxUntil));

        uint32 childMaxUses =
            parent.allowOffchainReceipts ? 0 : uint32(_bound(maxUsesRaw, 1, parent.maxUses - parent.usedCount));

        AVAHierarchicalDelegation.MandateInput memory input = AVAHierarchicalDelegation.MandateInput({
            appId: parent.appId,
            workflowKey: parent.workflowKey != bytes32(0)
                ? parent.workflowKey
                : (narrowWorkflow ? REQUEST_WORKFLOW : bytes32(0)),
            roleKey: parent.roleKey,
            actionKey: parent.actionKey,
            principalSubjectId: parent.principalSubjectId,
            delegate: childDelegate,
            target: parent.target,
            selector: parent.selector,
            scopeHash: parent.scopeHash != bytes32(0)
                ? parent.scopeHash
                : (narrowScope ? EVIDENCE_TYPE_A : bytes32(0)),
            exactCallHash: parent.exactCallHash,
            policyModule: address(0),
            validAfter: childAfter,
            validUntil: childUntil,
            maxUses: childMaxUses,
            allowOffchainReceipts: parent.allowOffchainReceipts,
            allowSubDelegation: childAllowSub,
            maxSubDelegationDepth: childMaxSub
        });

        requestVm.prank(parent.delegate);
        uint256 childId = hierarchical.grantSubMandate(chosenParentId, input);
        mandateIds.push(childId);
    }

    function executeL2(uint256 seed, bool relayed) public {
        if (mandateIds.length == 0) return;

        uint256 count = mandateIds.length;
        uint256 start = seed % count;
        uint256 targetId;
        AVAHierarchicalDelegation.Mandate memory m;
        for (uint256 i; i < count; ++i) {
            uint256 candId = mandateIds[(start + i) % count];
            AVAHierarchicalDelegation.Mandate memory cand = hierarchical.getMandate(candId);
            if (!cand.allowOffchainReceipts) {
                targetId = candId;
                m = cand;
                break;
            }
        }
        if (targetId == 0) return;

        bytes memory callData = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (
                AVAEvidenceRegistry.EvidenceRegistrationInput({
                    appId: APP,
                    workflowKey: m.workflowKey != bytes32(0) ? m.workflowKey : REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_SOURCE,
                    subjectId: PRINCIPAL_SUBJECT,
                    commitment: keccak256(abi.encode("hier.inv.l2", ++nonceCounter)),
                    evidenceTypeHash: m.scopeHash != bytes32(0) ? m.scopeHash : EVIDENCE_TYPE_A,
                    disclosurePolicyId: requestPolicyId,
                    authorityId: PRINCIPAL_SUBJECT,
                    uri: "inv:hier-l2"
                })
            )
        );

        bool active = hierarchical.isMandateActive(targetId);
        if (active) {
            if (!relayed) {
                requestVm.prank(m.delegate);
                principalAccount.executeDelegated(targetId, address(evidenceRegistry), callData);
            } else {
                bytes32 execNonce = keccak256(abi.encode("hier.inv.exec.nonce", ++nonceCounter));
                uint64 dl = uint64(block.timestamp + 1 hours);
                bytes32 digest = hierarchical.hierarchicalExecutionDigest(
                    address(principalAccount), targetId, m.depth, address(evidenceRegistry), keccak256(callData), dl, execNonce
                );
                bytes memory sig = _sign(delegatePk[m.delegate], digest);
                requestVm.prank(RELAYER);
                principalAccount.executeDelegatedWithSignature(
                    targetId, address(evidenceRegistry), callData, dl, execNonce, sig
                );
                if (usedNonces.length < MAX_USED_NONCES) {
                    usedNonces.push(UsedNonceRecord(targetId, m.delegate, execNonce, callData));
                }
            }
            directUses[targetId] += 1;
        } else {
            // Execution must reject a mandate whose chain is inactive.
            requestVm.prank(m.delegate);
            (bool ok,) = address(principalAccount).call(
                abi.encodeCall(
                    AVAHierarchicalDelegatedAccount.executeDelegated, (targetId, address(evidenceRegistry), callData)
                )
            );
            if (ok) invalidSuccess = true;
        }
    }

    function verifyL1(uint256 seed) public {
        if (mandateIds.length == 0) return;

        uint256 count = mandateIds.length;
        uint256 start = seed % count;
        uint256 targetId;
        AVAHierarchicalDelegation.Mandate memory m;
        for (uint256 i; i < count; ++i) {
            uint256 candId = mandateIds[(start + i) % count];
            AVAHierarchicalDelegation.Mandate memory cand = hierarchical.getMandate(candId);
            if (cand.allowOffchainReceipts) {
                targetId = candId;
                m = cand;
                break;
            }
        }
        if (targetId == 0) return;

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: m.workflowKey != bytes32(0) ? m.workflowKey : REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: PRINCIPAL_SUBJECT,
            commitment: keccak256(abi.encode("hier.inv.l1", ++nonceCounter)),
            evidenceTypeHash: m.scopeHash != bytes32(0) ? m.scopeHash : EVIDENCE_TYPE_A,
            disclosurePolicyId: requestPolicyId,
            authorityId: PRINCIPAL_SUBJECT,
            uri: "inv:hier-l1"
        });
        uint64 dl = (block.timestamp >= m.validAfter && block.timestamp < m.validUntil)
            ? uint64(block.timestamp)
            : m.validAfter;
        bytes32 evNonce = keccak256(abi.encode("hier.inv.l1.nonce", nonceCounter));
        bytes32 evDigest = evidenceRegistry.signedEvidenceDigest(evIn, address(principalAccount), dl, evNonce);
        bytes32 hDigest = hierarchical.hierarchicalL1Digest(address(principalAccount), targetId, m.depth, evDigest);
        bytes memory payload = abi.encode(
            targetId,
            address(evidenceRegistry),
            AVAHierarchicalDelegation.L1PreimageKind.SignedEvidenceRegistration,
            abi.encode(evIn, address(principalAccount), dl, evNonce),
            _sign(delegatePk[m.delegate], hDigest)
        );
        bytes memory erc1271Sig = abi.encodePacked(hierarchical.DELEGATED_SIG_MAGIC(), payload);

        bytes4 res = principalAccount.isValidSignature(evDigest, erc1271Sig);
        bool active = hierarchical.isMandateActive(targetId);
        if (active) {
            if (res != IERC1271.isValidSignature.selector) invalidSuccess = true;
        } else {
            if (res == IERC1271.isValidSignature.selector) invalidSuccess = true;
        }
    }

    function attemptNonceReplay(uint256 seed) public {
        if (usedNonces.length == 0) return;
        UsedNonceRecord storage u = usedNonces[seed % usedNonces.length];
        AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(u.mandateId);
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 digest = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount),
            u.mandateId,
            m.depth,
            address(evidenceRegistry),
            keccak256(u.callData),
            dl,
            u.nonce
        );
        bytes memory sig = _sign(delegatePk[u.delegate], digest);
        requestVm.prank(RELAYER);
        (bool ok,) = address(principalAccount).call(
            abi.encodeCall(
                AVAHierarchicalDelegatedAccount.executeDelegatedWithSignature,
                (u.mandateId, address(evidenceRegistry), u.callData, dl, u.nonce, sig)
            )
        );
        if (ok) invalidSuccess = true;
    }

    function revokeOrRenounce(uint256 seed, bool isRenounce, bool byRoot) public {
        if (mandateIds.length == 0) return;
        uint256 count = mandateIds.length;
        uint256 start = seed % count;
        for (uint256 i; i < count; ++i) {
            uint256 candId = mandateIds[(start + i) % count];
            AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(candId);
            if (!m.revoked) {
                bytes32 reason = keccak256(abi.encode("hier.inv.revoke", candId, ++nonceCounter));
                if (isRenounce) {
                    requestVm.prank(m.delegate);
                    hierarchical.renounceMandate(candId, reason);
                } else if (byRoot) {
                    requestVm.prank(rootOwner);
                    principalAccount.revokeMandate(candId, reason);
                } else {
                    requestVm.prank(m.granter);
                    hierarchical.revokeMandate(candId, reason);
                }
                everRevoked[candId] = true;
                return;
            }
        }
    }

    function freeze(uint256 seed) public {
        if (mandateIds.length == 0) return;
        uint256 count = mandateIds.length;
        uint256 start = seed % count;
        for (uint256 i; i < count; ++i) {
            uint256 candId = mandateIds[(start + i) % count];
            AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(candId);
            if (!m.frozen) {
                hierarchical.freezeMandate(candId, keccak256(abi.encode("hier.inv.freeze", candId, ++nonceCounter)));
                everFrozen[candId] = true;
                return;
            }
        }
    }

    function bumpEpoch() public {
        requestVm.prank(rootOwner);
        principalAccount.bumpPrincipalEpoch();
    }

    function warpTime(uint256 deltaRaw) public {
        requestVm.warp(block.timestamp + _bound(deltaRaw, 1, 20 minutes));
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden hierarchical delegation transition or verification succeeded");

        uint256 len = mandateIds.length;
        uint64 liveEpoch = hierarchical.principalEpoch(address(principalAccount));
        uint8 maxDepth = hierarchical.MAX_DELEGATION_DEPTH();
        uint256[] memory subtreeUses = new uint256[](hierarchical.nextMandateId());
        uint32[] memory usedCounts = new uint32[](len);

        for (uint256 i; i < len; ++i) {
            uint256 id = mandateIds[i];
            AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(id);
            usedCounts[i] = m.usedCount;

            // The full chain must end at the root within the depth bound and contain no cycles.
            require(m.depth <= maxDepth, "depth exceeds MAX_DELEGATION_DEPTH");
            uint256[] memory chain = hierarchical.getMandateChain(id);
            uint256 chainLen = chain.length;
            require(chainLen == uint256(m.depth) + 1, "chain length mismatch");
            require(chain[0] == id && chain[chainLen - 1] == m.rootMandateId, "chain endpoints mismatch");

            AVAHierarchicalDelegation.Mandate[] memory nodes = new AVAHierarchicalDelegation.Mandate[](chainLen);
            nodes[0] = m;
            for (uint256 a = 1; a < chainLen; ++a) {
                nodes[a] = hierarchical.getMandate(chain[a]);
            }

            uint256 ownUses = directUses[id];
            bool anyAncestorKilled = m.principalEpoch != liveEpoch;
            for (uint256 a; a < chainLen; ++a) {
                if (ownUses != 0) subtreeUses[chain[a]] += ownUses;
                AVAHierarchicalDelegation.Mandate memory anc = nodes[a];
                require(anc.depth == m.depth - a, "chain depth not strictly decreasing");
                require(anc.delegate != m.rootPrincipalAccount, "delegate equals rootPrincipalAccount");
                if (anc.revoked || anc.frozen) anyAncestorKilled = true;
                for (uint256 b = a + 1; b < chainLen; ++b) {
                    require(chain[a] != chain[b], "cycle in mandate IDs");
                    require(anc.delegate != nodes[b].delegate, "cycle in chain delegates");
                }
            }

            // The child keeps inherited bounds and strictly reduces the remaining sub-delegation depth.
            if (m.parentMandateId != 0) {
                require(chainLen > 1 && chain[1] == m.parentMandateId, "chain parent mismatch");
                AVAHierarchicalDelegation.Mandate memory p = nodes[1];
                require(m.depth == p.depth + 1, "child depth mismatch");
                require(m.rootMandateId == p.rootMandateId, "rootMandateId diverged");
                require(p.allowSubDelegation, "parent did not allow sub-delegation");
                require(m.maxSubDelegationDepth < p.maxSubDelegationDepth, "maxSubDelegationDepth did not narrow");
                require(m.validAfter >= p.validAfter, "validAfter widened");
                require(m.validUntil <= p.validUntil, "validUntil widened");
                require(p.workflowKey == bytes32(0) || m.workflowKey == p.workflowKey, "workflowKey widened");
                require(p.scopeHash == bytes32(0) || m.scopeHash == p.scopeHash, "scopeHash widened");
                require(!m.allowOffchainReceipts || p.allowOffchainReceipts, "allowOffchainReceipts widened");
                if (!m.allowOffchainReceipts) {
                    require(m.maxUses <= p.maxUses, "child maxUses exceeded parent maxUses");
                }
            } else {
                require(m.depth == 0 && m.rootMandateId == id, "root invariants broken");
            }

            if (m.maxUses > 0) {
                require(m.usedCount <= m.maxUses, "usedCount exceeded maxUses");
            } else {
                require(m.allowOffchainReceipts && m.usedCount == 0, "L1 mandate mutated usedCount");
            }

            // An ancestor’s persistent revocation or freeze, or a stale principal epoch, keeps the chain inactive.
            if (everRevoked[id]) require(m.revoked, "revocation regressed");
            if (everFrozen[id]) require(m.frozen, "freeze regressed");
            if (anyAncestorKilled) {
                require(!hierarchical.isMandateActive(id), "killed mandate reported active");
            }
        }

        // Each mandate’s used count equals the total direct uses of that mandate and its descendants.
        for (uint256 i; i < len; ++i) {
            require(usedCounts[i] == subtreeUses[mandateIds[i]], "quota conservation violated");
        }

        // A used execution nonce stays recorded for its delegate.
        for (uint256 i; i < usedNonces.length; ++i) {
            require(
                hierarchical.usedExecutionNonces(usedNonces[i].delegate, usedNonces[i].nonce),
                "used execution nonce regressed"
            );
        }
    }

    function _pickUnusedChainDelegate(uint256 parentId, uint256 seed) private view returns (address) {
        uint256[] memory chain = hierarchical.getMandateChain(parentId);
        uint256 chainLen = chain.length;
        AVAHierarchicalDelegation.Mandate[] memory nodes = new AVAHierarchicalDelegation.Mandate[](chainLen);
        for (uint256 j; j < chainLen; ++j) {
            nodes[j] = hierarchical.getMandate(chain[j]);
        }

        uint256 start = seed % 10;
        for (uint256 i; i < 10; ++i) {
            address cand = delegates[(start + i) % 10];
            if (cand == address(principalAccount)) continue;
            bool clash;
            for (uint256 j; j < chainLen; ++j) {
                if (cand == nodes[j].delegate || cand == nodes[j].granter) {
                    clash = true;
                    break;
                }
            }
            if (!clash) return cand;
        }
        return address(0);
    }
}

contract HierarchicalDelegationInvariantTest is SingleHandlerInvariantTest {
    HierarchicalDelegationHandler private handler;

    function setUp() public {
        invVm.warp(1_700_000_000);
        handler = new HierarchicalDelegationHandler();
        _setHandler(address(handler));
    }

    function _handlerSelectors() internal pure override returns (bytes4[] memory selectors) {
        selectors = new bytes4[](9);
        selectors[0] = HierarchicalDelegationHandler.grantRoot.selector;
        selectors[1] = HierarchicalDelegationHandler.grantSub.selector;
        selectors[2] = HierarchicalDelegationHandler.executeL2.selector;
        selectors[3] = HierarchicalDelegationHandler.verifyL1.selector;
        selectors[4] = HierarchicalDelegationHandler.attemptNonceReplay.selector;
        selectors[5] = HierarchicalDelegationHandler.revokeOrRenounce.selector;
        selectors[6] = HierarchicalDelegationHandler.freeze.selector;
        selectors[7] = HierarchicalDelegationHandler.bumpEpoch.selector;
        selectors[8] = HierarchicalDelegationHandler.warpTime.selector;
    }

    function invariantHierarchicalDelegationConservationNarrowingAndKillSwitch() public view {
        handler.assertInvariants();
    }
}
