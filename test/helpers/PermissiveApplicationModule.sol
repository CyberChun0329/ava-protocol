// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";

contract PermissiveApplicationModule is IAVAApplicationModule, RuleModuleIdentity {
    bytes32 public immutable APP_ID;

    constructor(bytes32 appId) {
        if (appId == bytes32(0)) revert AVACoreTypes.EmptyValue();
        APP_ID = appId;
    }

    function applicationId() external view returns (bytes32) {
        return APP_ID;
    }

    function validateGovernedObject(GovernedObjectContext calldata context) external view {
        _requireApp(context.appId, context.packageId);
    }

    function validateRecognisedStateFormation(RecognisedStateFormationContext calldata context) external view {
        _requireApp(context.appId, context.packageId);
    }

    function validateRecognisedStateTransition(RecognisedStateTransitionContext calldata context) external view {
        _requireApp(context.appId, context.packageId);
    }

    function validateEvidence(EvidenceContext calldata context) external view {
        _requireApp(context.appId, context.packageId);
    }

    function validateDownstreamRecord(DownstreamRecordContext calldata context) external view {
        _requireApp(context.appId, context.packageId);
    }

    function _requireApp(bytes32 appId, uint256 packageId) private view {
        if (appId != APP_ID) revert AVACoreTypes.InvalidState(packageId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return APP_ID;
    }
}
