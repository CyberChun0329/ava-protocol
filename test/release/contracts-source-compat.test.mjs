import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

const COMPAT_CONSUMER_SOL = `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "@ava-protocol/contracts/src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "@ava-protocol/contracts/src/core/AVACapabilityKeys.sol";
import {IAVATransitionGuardWrapper} from "@ava-protocol/contracts/src/extensions/challenge/AVAChallengePolicyValidation.sol";

contract ExternalSourceCompatConsumer {
    function actionConstants() external pure returns (bytes32[35] memory out) {
        out[0] = AVACoreTypes.ACTION_ATTEST_STANDING_SOURCE_SET;
        out[1] = AVACoreTypes.ACTION_INVALIDATE_STANDING_COMPUTATION_STATEMENT;
        out[2] = AVACoreTypes.ACTION_ISSUE_STANDING_CREDENTIAL;
        out[3] = AVACoreTypes.ACTION_ISSUE_STANDING_ZK_CREDENTIAL;
        out[4] = AVACoreTypes.ACTION_RECORD_ADMINISTRATIVE_PRIORITY;
        out[5] = AVACoreTypes.ACTION_RECORD_APPROVAL_RECEIPT;
        out[6] = AVACoreTypes.ACTION_RECORD_AUDIT_RECEIPT;
        out[7] = AVACoreTypes.ACTION_RECORD_DISCLOSURE_LIFECYCLE_READINESS;
        out[8] = AVACoreTypes.ACTION_RECORD_DISCLOSURE_RECEIPT;
        out[9] = AVACoreTypes.ACTION_RECORD_ELIGIBILITY_RESTRICTION;
        out[10] = AVACoreTypes.ACTION_RECORD_EXTERNAL_OPERATION;
        out[11] = AVACoreTypes.ACTION_RECORD_EXTERNAL_OPERATION_OUTCOME;
        out[12] = AVACoreTypes.ACTION_RECORD_OBJECT_MIGRATION_READINESS;
        out[13] = AVACoreTypes.ACTION_RECORD_PACKAGE_LIFECYCLE;
        out[14] = AVACoreTypes.ACTION_RECORD_PENALTY;
        out[15] = AVACoreTypes.ACTION_RECORD_PRIVACY_PROOF;
        out[16] = AVACoreTypes.ACTION_RECORD_RECOVERY_OUTCOME;
        out[17] = AVACoreTypes.ACTION_RECORD_REPAYMENT_OBLIGATION;
        out[18] = AVACoreTypes.ACTION_RECORD_RESTORATION;
        out[19] = AVACoreTypes.ACTION_RECORD_REWARD;
        out[20] = AVACoreTypes.ACTION_RECORD_REWARD_LIFECYCLE;
        out[21] = AVACoreTypes.ACTION_RECORD_SETTLEMENT_RECEIPT;
        out[22] = AVACoreTypes.ACTION_RECORD_STANDING_COMPUTATION;
        out[23] = AVACoreTypes.ACTION_RECORD_STANDING_COMPUTATION_STATEMENT;
        out[24] = AVACoreTypes.ACTION_RECORD_STANDING_PENALTY_INPUT;
        out[25] = AVACoreTypes.ACTION_RECORD_STANDING_ZK_PROOF;
        out[26] = AVACoreTypes.ACTION_RECORD_VALUE_SETTLEMENT;
        out[27] = AVACoreTypes.ACTION_REGISTER_STANDING_FORMULA;
        out[28] = AVACoreTypes.ACTION_REGISTER_STANDING_SOURCE_SET;
        out[29] = AVACoreTypes.ACTION_REVOKE_STANDING_CREDENTIAL;
        out[30] = AVACoreTypes.ACTION_REVOKE_STANDING_ZK_CREDENTIAL;
        out[31] = AVACoreTypes.ACTION_SUPERSEDE_STANDING_COMPUTATION_STATEMENT;
        out[32] = AVACoreTypes.ACTION_SUPERSEDE_STANDING_CREDENTIAL;
        out[33] = AVACoreTypes.ACTION_SUPERSEDE_STANDING_ZK_CREDENTIAL;
        out[34] = AVACoreTypes.ACTION_USE_STANDING_ZK_CREDENTIAL;
    }

    function capabilityConstants() external pure returns (bytes32[10] memory out) {
        out[0] = AVACapabilityKeys.AUDIT_RECEIPT;
        out[1] = AVACapabilityKeys.AUTHORITY_APPROVAL;
        out[2] = AVACapabilityKeys.DISCLOSURE_RECEIPT;
        out[3] = AVACapabilityKeys.EXTERNAL_OPERATION;
        out[4] = AVACapabilityKeys.PACKAGE_LIFECYCLE;
        out[5] = AVACapabilityKeys.PRIVACY_PROOF;
        out[6] = AVACapabilityKeys.SETTLEMENT_RECEIPT;
        out[7] = AVACapabilityKeys.STANDING_PROVENANCE;
        out[8] = AVACapabilityKeys.STANDING_ZK_CREDENTIAL;
        out[9] = AVACapabilityKeys.STANDING_ZK_PROOF;
    }

    function guardWrapper(IAVATransitionGuardWrapper wrapper) external view returns (address, bytes32) {
        return (wrapper.INNER_TRANSITION_GUARD(), wrapper.INNER_TRANSITION_GUARD_IDENTITY());
    }

    function testPriorConstantValuesMatch() external pure {
        require(AVACoreTypes.ACTION_RECORD_REWARD == keccak256("ava.extension.reward.record.v1"), "reward action");
        require(
            AVACoreTypes.ACTION_ATTEST_STANDING_SOURCE_SET
                == keccak256("ava.extension.standing.attest-source-set.v1"),
            "standing attest"
        );
        require(
            AVACoreTypes.ACTION_RECORD_OBJECT_MIGRATION_READINESS
                == keccak256("ava.extension.package-lifecycle.object-migration-readiness.v1"),
            "migration readiness"
        );
        require(AVACapabilityKeys.PRIVACY_PROOF == keccak256("ava.capability.privacy-proof.v1"), "privacy proof");
        require(AVACapabilityKeys.AUDIT_RECEIPT == keccak256("ava.capability.audit-receipt.v1"), "audit receipt");
        require(AVACapabilityKeys.PACKAGE_LIFECYCLE == keccak256("ava.capability.package-lifecycle.v1"), "lifecycle");
    }
}
`;

const COMPAT_FOUNDRY_TOML = `[profile.default]
src = "src"
test = "src"
out = "out"
libs = ["node_modules"]
remappings = ["@ava-protocol/contracts/=node_modules/@ava-protocol/contracts/"]
solc_version = "0.8.26"
optimizer = true
optimizer_runs = 200
via_ir = true
evm_version = "cancun"
bytecode_hash = "none"
`;

test('external Solidity source consumer compiles against AVACoreTypes, AVACapabilityKeys, and IAVATransitionGuardWrapper', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-contracts-src-compat-'));
  try {
    const pkgDir = resolve(dir, 'node_modules/@ava-protocol/contracts');
    await mkdir(resolve(dir, 'src'), { recursive: true });
    await mkdir(pkgDir, { recursive: true });

    // Test all 45 restored constants and IAVATransitionGuardWrapper against current sources here
    // (or the packed tarball when AVA_COMPAT_USE_TARBALL=1); scripts/check_contract_app.mjs also
    // compiles a minimal probe against the unpacked @ava-protocol/contracts tarball after pack:sdk.
    if (process.env.AVA_COMPAT_USE_TARBALL === '1') {
      const pkgMeta = JSON.parse(await readFile(resolve(REPO_ROOT, 'packages/ava-contracts/package.json'), 'utf8'));
      const tarballPath = resolve(REPO_ROOT, '.local/sdk-artifacts', `ava-protocol-contracts-${pkgMeta.version}.tgz`);
      assert.equal(existsSync(tarballPath), true, `Missing contracts archive: ${tarballPath}`);
      await execFileAsync('tar', ['-xzf', tarballPath, '--strip-components=1', '-C', pkgDir]);
    } else {
      await symlink(resolve(REPO_ROOT, 'src'), resolve(pkgDir, 'src'));
    }

    await writeFile(resolve(dir, 'foundry.toml'), COMPAT_FOUNDRY_TOML);
    await writeFile(resolve(dir, 'src/ExternalSourceCompatConsumer.sol'), COMPAT_CONSUMER_SOL);

    await execFileAsync('forge', ['test', '--offline', '--match-contract', 'ExternalSourceCompatConsumer'], { cwd: dir });
    const artifact = JSON.parse(
      await readFile(resolve(dir, 'out/ExternalSourceCompatConsumer.sol/ExternalSourceCompatConsumer.json'), 'utf8'),
    );
    assert.ok(artifact.deployedBytecode?.object && artifact.deployedBytecode.object.length > 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
