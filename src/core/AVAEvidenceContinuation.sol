// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";

/// @notice Resolves continued use of an ordinary Registry receipt already admitted by the caller.
library AVAEvidenceContinuation {
    uint256 internal constant MAX_CONTINUATION_HOPS = 64;

    enum TerminalPolicy {
        Availability,
        RequireUsable
    }

    struct Scope {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 evidenceTypeHash;
        bytes32 subjectId;
        uint256 disclosurePolicyId;
        bytes32 commitment;
    }

    /// @dev The two identity checks compare each receipt with the stored values on the original.
    struct Options {
        bool requireSameAuthority;
        bool requireSameRegistrar;
        TerminalPolicy terminalPolicy;
    }

    struct Resolution {
        AVAEvidenceRegistry.EvidenceReference original;
        AVAEvidenceRegistry.EvidenceReference current;
    }

    /// @notice Returns the retained reference and the usable ordinary receipt for its admitted scope.
    /// @dev A zero current.id means the chain failed continuity or the selected availability check.
    /// Unknown references and Registry policy reverts propagate. The caller verifies the required
    /// scope and purpose, original sender, adoption time and other event timing.
    /// @param registry The application's installed Core Evidence Registry.
    function resolve(AVAEvidenceRegistry registry, uint256 originalId, Scope memory expected, Options memory options)
        internal
        view
        returns (Resolution memory result)
    {
        result.original = registry.getEvidenceReference(originalId);
        AVAEvidenceRegistry.EvidenceReference memory candidate = result.original;
        address originalRegistrar;
        uint256 hops;
        while (true) {
            if (
                !_matchesScope(candidate, expected)
                    || (options.requireSameAuthority && candidate.authorityId != result.original.authorityId)
                    || registry.isCorrectionEvidence(candidate.id)
            ) return result;

            bool isActive = candidate.status == AVACoreTypes.EvidenceStatus.Active;
            if (
                !isActive
                    && (candidate.status != AVACoreTypes.EvidenceStatus.Superseded
                        || candidate.replacementEvidenceId == 0 || candidate.replacementEvidenceId == candidate.id
                        || hops >= MAX_CONTINUATION_HOPS)
            ) {
                return result;
            }

            if (options.requireSameRegistrar && candidate.id != originalId) {
                if (originalRegistrar == address(0)) originalRegistrar = registry.getEvidence(originalId).registeredBy;
                if (registry.getEvidence(candidate.id).registeredBy != originalRegistrar) return result;
            }

            if (isActive) {
                if (options.terminalPolicy == TerminalPolicy.RequireUsable) {
                    registry.requireUsableEvidenceReferenceForPackage(candidate.id, expected.packageId);
                } else if (!registry.isEvidenceAvailableForPackage(candidate.id, expected.packageId)) {
                    return result;
                }
                result.current = candidate;
                return result;
            }
            ++hops;
            candidate = registry.getEvidenceReference(candidate.replacementEvidenceId);
        }
    }

    function _matchesScope(AVAEvidenceRegistry.EvidenceReference memory candidate, Scope memory expected)
        private
        pure
        returns (bool)
    {
        return candidate.appId == expected.appId && candidate.workflowKey == expected.workflowKey
            && candidate.packageId == expected.packageId && candidate.evidenceTypeHash == expected.evidenceTypeHash
            && candidate.subjectId == expected.subjectId && candidate.disclosurePolicyId == expected.disclosurePolicyId
            && candidate.commitment == expected.commitment;
    }
}
