// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../src/AVAApplicationRegistry.sol";
import {AVAIdentityRegistry} from "../src/core/AVAIdentityRegistry.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVADisclosurePolicyRegistry} from "../src/core/AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {AVAChallengeExtension} from "../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {DefaultAVACorePolicyBundle} from "../src/core/modules/DefaultAVACoreRuleModules.sol";
import {DefaultAVAExtensionPolicyModule} from "../src/extensions/shared/DefaultAVAExtensionPolicyModule.sol";

interface AVACoreScriptVm {
    function envAddress(string calldata name) external view returns (address);
    function startBroadcast() external;
    function startBroadcast(address sender) external;
    function stopBroadcast() external;
}

/// @notice Deploys AVA Core and standard extensions.
/// @dev Matching CREATE2 addresses across chains requires the same deployer, build, linked-library addresses,
///      salt and constructor inputs, including the bootstrap administrator.
contract DeployAVACore {
    AVACoreScriptVm private constant vm = AVACoreScriptVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Deployment {
        AVAApplicationRegistry applications;
        AVAIdentityRegistry identities;
        AVAAuthorityMatrix authority;
        AVACoreRulePackageRegistry packages;
        AVADisclosurePolicyRegistry disclosure;
        AVAEvidenceRegistry evidence;
        AVAWorkflowPolicyRouter router;
        AVAGovernanceKernel kernel;
        AVARequestAllocation requests;
        AVAChallengeExtension challenges;
    }

    struct DeterministicDeployment {
        Deployment core;
        AVAOffchainAnchorExtension offchainAnchor;
        DefaultAVACorePolicyBundle defaultCorePolicy;
        DefaultAVAExtensionPolicyModule defaultExtensionPolicy;
    }

    function run() external returns (Deployment memory) {
        return _runLocal(vm.envAddress("AVA_ROOT_ADMIN"));
    }

    function run(address admin) external returns (Deployment memory) {
        return _runLocal(admin);
    }

    /// @notice Deploys the Core stack on the specified chain and assigns its root administrator.
    /// @dev Forge sends transactions using the configured signing account.
    function runOnChain(address admin, uint256 expectedChainId) external returns (Deployment memory d) {
        require(expectedChainId != 0 && block.chainid == expectedChainId, "Unexpected chain ID");
        require(admin != address(0), "Zero root administrator");
        vm.startBroadcast();
        d = _deployCore(admin);
        vm.stopBroadcast();
    }

    /// @notice Deploys Core, standard extensions, default policies and the off-chain anchor with CREATE2.
    /// @dev For a different nonzero target administrator, configure Forge to sign as the bootstrap
    ///      administrator. The script proposes the transfer and the target must call acceptAdmin separately.
    ///      Without a transfer, the script uses Forge's configured broadcaster.
    function runDeterministic(address bootstrapAdmin, address targetAdmin, bytes32 salt, uint256 expectedChainId)
        external
        returns (DeterministicDeployment memory out)
    {
        require(expectedChainId != 0 && block.chainid == expectedChainId, "Unexpected chain ID");
        require(bootstrapAdmin != address(0), "Zero bootstrap administrator");
        require(salt != bytes32(0), "Zero deployment salt");
        bool handover = targetAdmin != address(0) && targetAdmin != bootstrapAdmin;
        if (handover) {
            vm.startBroadcast(bootstrapAdmin);
        } else {
            vm.startBroadcast();
        }
        out = _deployDeterministic(bootstrapAdmin, targetAdmin, salt, handover);
        vm.stopBroadcast();
    }

    function _runLocal(address admin) private returns (Deployment memory d) {
        require(block.chainid == 31337, "Local chain 31337 only");
        require(admin != address(0), "Zero root administrator");
        vm.startBroadcast(admin);
        d = _deployCore(admin);
        vm.stopBroadcast();
    }

    function _deployCore(address admin) private returns (Deployment memory d) {
        // Separate deployments preserve the normal per-contract EVM size limits.
        d.applications = new AVAApplicationRegistry(admin);
        d.identities = new AVAIdentityRegistry(d.applications);
        d.authority = new AVAAuthorityMatrix(d.applications, d.identities);
        d.packages = new AVACoreRulePackageRegistry(d.applications, d.authority);
        d.disclosure = new AVADisclosurePolicyRegistry(d.applications, d.authority);
        d.evidence = new AVAEvidenceRegistry(d.authority, d.identities, d.packages, d.disclosure);
        d.router = new AVAWorkflowPolicyRouter(d.packages, d.evidence, d.disclosure);
        d.kernel = new AVAGovernanceKernel(d.authority, d.identities, d.packages, d.evidence, d.disclosure, d.router);
        d.requests = new AVARequestAllocation(d.kernel);
        d.challenges = new AVAChallengeExtension(d.kernel, d.authority, d.identities, d.packages, d.evidence);
    }

    function _deployDeterministic(address bootstrapAdmin, address targetAdmin, bytes32 salt, bool handover)
        private
        returns (DeterministicDeployment memory out)
    {
        Deployment memory d;
        d.applications = new AVAApplicationRegistry{salt: _salt(salt, "applications")}(bootstrapAdmin);
        d.identities = new AVAIdentityRegistry{salt: _salt(salt, "identities")}(d.applications);
        d.authority = new AVAAuthorityMatrix{salt: _salt(salt, "authority")}(d.applications, d.identities);
        d.packages = new AVACoreRulePackageRegistry{salt: _salt(salt, "packages")}(d.applications, d.authority);
        d.disclosure = new AVADisclosurePolicyRegistry{salt: _salt(salt, "disclosure")}(d.applications, d.authority);
        d.evidence = new AVAEvidenceRegistry{salt: _salt(salt, "evidence")}(
            d.authority, d.identities, d.packages, d.disclosure
        );
        d.router = new AVAWorkflowPolicyRouter{salt: _salt(salt, "router")}(d.packages, d.evidence, d.disclosure);
        d.kernel = new AVAGovernanceKernel{salt: _salt(salt, "kernel")}(
            d.authority, d.identities, d.packages, d.evidence, d.disclosure, d.router
        );
        d.requests = new AVARequestAllocation{salt: _salt(salt, "requests")}(d.kernel);
        d.challenges = new AVAChallengeExtension{salt: _salt(salt, "challenges")}(
            d.kernel, d.authority, d.identities, d.packages, d.evidence
        );
        out.core = d;
        out.offchainAnchor = new AVAOffchainAnchorExtension{salt: _salt(salt, "offchainAnchor")}(d.kernel);
        out.defaultCorePolicy = new DefaultAVACorePolicyBundle{salt: _salt(salt, "defaultCorePolicy")}();
        out.defaultExtensionPolicy = new DefaultAVAExtensionPolicyModule{salt: _salt(salt, "defaultExtensionPolicy")}();
        if (handover) {
            d.applications.proposeAdmin(targetAdmin);
        }
    }

    function _salt(bytes32 base, string memory label) private pure returns (bytes32) {
        return keccak256(abi.encode(base, label));
    }
}
