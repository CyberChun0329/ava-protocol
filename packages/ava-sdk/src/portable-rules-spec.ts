// Generated from packages/ava-sdk/spec/portable-rule-v1.json. Run npm run abi after editing the spec.
import type { Hex } from 'viem';
import { deepFreeze } from './validation.js';

export const CONFORMANCE_TIERS = /* @__PURE__ */ deepFreeze([
  {
    "tier": "C1",
    "name": "RuleTableAndConfigHashEquivalence",
    "description": "Exhaustive 49,152 core / 196,608 full decision-table parity and all 12 Keccak/Poseidon RuleConfig hashes."
  },
  {
    "tier": "C2",
    "name": "TemporalBoundsWindowAndFormationIngress",
    "description": "Finite positive temporal bounds (selectedAt > 0 && dueTick > 0 && selectedAt <= dueTick), validity window containment, and formation ingress enforcement."
  },
  {
    "tier": "C3",
    "name": "LiveControlContinuityAndCrossProcessReestablishment",
    "description": "Live control-point enforcement across independent OS processes, fail-closed unknown/unreestablishable states, dual-state preservation, and declared rule update policies."
  },
  {
    "tier": "C4",
    "name": "DurableFourFactNoticeLifecycle",
    "description": "Four-fact notice tracking (triggered, outstanding, deliveryConfirmed, deliveryRecorded), crash recovery from immutable kernel/DB history, fail-closed notice reads, late delivery timestamp preservation, and multi-notice isolation."
  },
  {
    "tier": "C5",
    "name": "BatchJointFeasibilityDualTrackAndStrictJointOutcome",
    "description": "Batch duplicate-obligation detection, single-dispatch dual-track ownership (fixed_track_with_formal_handoff), and strict joint-outcome conformance including protected challenge/remedy routes."
  }
] as const);

export const RULE_CONFIGS: readonly [{ readonly id: "S_at_selection_default"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "S0_at_selection"; readonly keccak256Hash: "0x755f42564c717a664f8b0f567e2d86d89f51ed0ea751471d280e44cf3ffe51f0"; readonly poseidonHash: "12493533636665525684178907310280005499343386501899698613946546913497997643471" }, { readonly id: "S_at_selection_strict_subj"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "S1_at_selection"; readonly keccak256Hash: "0xd53038be4170d7d263e9b90d3e1560c8c65dafb6c3a568f7b5bdba4175e959a9"; readonly poseidonHash: "9657183859249126631951430490507251154412364263227709673342257618441710598395" }, { readonly id: "S_at_execution_default"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "S0_at_execution"; readonly keccak256Hash: "0x8446ee2a45fe4f0fd7e49235a9c38455ff68396f97ea57d9a610d585e4bd66a7"; readonly poseidonHash: "18161317428292237699615283261543045456395114881722616668085226318421827858328" }, { readonly id: "S_at_execution_strict_subj"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "S1_at_execution"; readonly keccak256Hash: "0x9d9d523bc7e9c3d926a65cc2d1dd1dda26bbf3a2d5a76a33cb90373fcedaa2e7"; readonly poseidonHash: "12186438172357487046202894761308992140843717669327721551098341242456244833907" }, { readonly id: "L_at_selection_default"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "L_at_selection"; readonly keccak256Hash: "0xf2629744ee20f5e6f19e9a5b17cf39550f1d31e541d3c3fb4004e15bfd74fa93"; readonly poseidonHash: "11197277447291499656289123021081927295605421280043368684615492213713722521976" }, { readonly id: "L_at_selection_strict_subj"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "L_at_selection"; readonly keccak256Hash: "0x1eaa8d8b5bbb53a1ee3c226a5efd0a5bf39a5f8d488cd28fa64b68f76f573ddc"; readonly poseidonHash: "4743965291691261187656766003496520126560932957966812455909404965568203297498" }, { readonly id: "L_at_execution_default"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "L_at_execution"; readonly keccak256Hash: "0xffb09e689b13d8e279d39e1180fd9f2023fac692e774adf64b4af3f7fae18147"; readonly poseidonHash: "1286723610685151865755532213543527408774346100168026250373818021318545350584" }, { readonly id: "L_at_execution_strict_subj"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "L_at_execution"; readonly keccak256Hash: "0xa1d8a55550a6e5f7f231d647444d30cc3840469c85071403d41472e65e6b09e1"; readonly poseidonHash: "14100703034687055207268875223655744025351039382793781113959160458847545164322" }, { readonly id: "U_at_selection_default"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "U_at_selection"; readonly keccak256Hash: "0x5035a246db0fb286e31d6b303a293b80b2b9e9589218f6f9f277c28290d30ff5"; readonly poseidonHash: "18076985105983177949881445640225199575610171351115744906197536435079043789485" }, { readonly id: "U_at_selection_strict_subj"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "U_at_selection"; readonly keccak256Hash: "0xb34d169ce5763a898c7fd5ab1af8ab09449dde806ddc844772d35b92ebeb0f36"; readonly poseidonHash: "14338330646944474890113422617088808200732427813407062092514817909534386495667" }, { readonly id: "U_at_execution_default"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "U_at_execution"; readonly keccak256Hash: "0xe63808ad414a542efcb620b3717bd38d94eb82f6caeb2e06c00d6e1874356903"; readonly poseidonHash: "10678338667748271160122700581766573105151136287753116818289725450023409390458" }, { readonly id: "U_at_execution_strict_subj"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "U_at_execution"; readonly keccak256Hash: "0x0881461b1af4c55abde54bea9f2265098660d10b491f8ae5b338fb920e70c7d0"; readonly poseidonHash: "5443975582141513788044320594366326033177744146497270436603053634130675922997" }] = /* @__PURE__ */ (() => deepFreeze(([["0x755f42564c717a664f8b0f567e2d86d89f51ed0ea751471d280e44cf3ffe51f0","12493533636665525684178907310280005499343386501899698613946546913497997643471"],["0xd53038be4170d7d263e9b90d3e1560c8c65dafb6c3a568f7b5bdba4175e959a9","9657183859249126631951430490507251154412364263227709673342257618441710598395"],["0x8446ee2a45fe4f0fd7e49235a9c38455ff68396f97ea57d9a610d585e4bd66a7","18161317428292237699615283261543045456395114881722616668085226318421827858328"],["0x9d9d523bc7e9c3d926a65cc2d1dd1dda26bbf3a2d5a76a33cb90373fcedaa2e7","12186438172357487046202894761308992140843717669327721551098341242456244833907"],["0xf2629744ee20f5e6f19e9a5b17cf39550f1d31e541d3c3fb4004e15bfd74fa93","11197277447291499656289123021081927295605421280043368684615492213713722521976"],["0x1eaa8d8b5bbb53a1ee3c226a5efd0a5bf39a5f8d488cd28fa64b68f76f573ddc","4743965291691261187656766003496520126560932957966812455909404965568203297498"],["0xffb09e689b13d8e279d39e1180fd9f2023fac692e774adf64b4af3f7fae18147","1286723610685151865755532213543527408774346100168026250373818021318545350584"],["0xa1d8a55550a6e5f7f231d647444d30cc3840469c85071403d41472e65e6b09e1","14100703034687055207268875223655744025351039382793781113959160458847545164322"],["0x5035a246db0fb286e31d6b303a293b80b2b9e9589218f6f9f277c28290d30ff5","18076985105983177949881445640225199575610171351115744906197536435079043789485"],["0xb34d169ce5763a898c7fd5ab1af8ab09449dde806ddc844772d35b92ebeb0f36","14338330646944474890113422617088808200732427813407062092514817909534386495667"],["0xe63808ad414a542efcb620b3717bd38d94eb82f6caeb2e06c00d6e1874356903","10678338667748271160122700581766573105151136287753116818289725450023409390458"],["0x0881461b1af4c55abde54bea9f2265098660d10b491f8ae5b338fb920e70c7d0","5443975582141513788044320594366326033177744146497270436603053634130675922997"]] as const).map(([keccak256Hash, poseidonHash], i) => {
  const approvalCode = i >> 2;
  const assessmentCode = (i >> 1) & 1;
  const requireActiveSubjectOnS = (i & 1) === 1;
  const approvalRule = approvalCode === 0 ? 'S' : approvalCode === 1 ? 'L' : 'U';
  const assessmentRule = assessmentCode ? 'at_execution' : 'at_selection';
  return {
    id: `${approvalRule}_${assessmentRule}_${requireActiveSubjectOnS ? 'strict_subj' : 'default'}`,
    approvalRule,
    approvalCode,
    assessmentRule,
    assessmentCode,
    requireActiveSubjectOnS,
    effectiveCurrentClass: `${approvalCode ? approvalRule : `S${i & 1}`}_${assessmentRule}`,
    keccak256Hash,
    poseidonHash,
  };
})))() as unknown as readonly [{ readonly id: "S_at_selection_default"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "S0_at_selection"; readonly keccak256Hash: "0x755f42564c717a664f8b0f567e2d86d89f51ed0ea751471d280e44cf3ffe51f0"; readonly poseidonHash: "12493533636665525684178907310280005499343386501899698613946546913497997643471" }, { readonly id: "S_at_selection_strict_subj"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "S1_at_selection"; readonly keccak256Hash: "0xd53038be4170d7d263e9b90d3e1560c8c65dafb6c3a568f7b5bdba4175e959a9"; readonly poseidonHash: "9657183859249126631951430490507251154412364263227709673342257618441710598395" }, { readonly id: "S_at_execution_default"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "S0_at_execution"; readonly keccak256Hash: "0x8446ee2a45fe4f0fd7e49235a9c38455ff68396f97ea57d9a610d585e4bd66a7"; readonly poseidonHash: "18161317428292237699615283261543045456395114881722616668085226318421827858328" }, { readonly id: "S_at_execution_strict_subj"; readonly approvalRule: "S"; readonly approvalCode: 0; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "S1_at_execution"; readonly keccak256Hash: "0x9d9d523bc7e9c3d926a65cc2d1dd1dda26bbf3a2d5a76a33cb90373fcedaa2e7"; readonly poseidonHash: "12186438172357487046202894761308992140843717669327721551098341242456244833907" }, { readonly id: "L_at_selection_default"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "L_at_selection"; readonly keccak256Hash: "0xf2629744ee20f5e6f19e9a5b17cf39550f1d31e541d3c3fb4004e15bfd74fa93"; readonly poseidonHash: "11197277447291499656289123021081927295605421280043368684615492213713722521976" }, { readonly id: "L_at_selection_strict_subj"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "L_at_selection"; readonly keccak256Hash: "0x1eaa8d8b5bbb53a1ee3c226a5efd0a5bf39a5f8d488cd28fa64b68f76f573ddc"; readonly poseidonHash: "4743965291691261187656766003496520126560932957966812455909404965568203297498" }, { readonly id: "L_at_execution_default"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "L_at_execution"; readonly keccak256Hash: "0xffb09e689b13d8e279d39e1180fd9f2023fac692e774adf64b4af3f7fae18147"; readonly poseidonHash: "1286723610685151865755532213543527408774346100168026250373818021318545350584" }, { readonly id: "L_at_execution_strict_subj"; readonly approvalRule: "L"; readonly approvalCode: 1; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "L_at_execution"; readonly keccak256Hash: "0xa1d8a55550a6e5f7f231d647444d30cc3840469c85071403d41472e65e6b09e1"; readonly poseidonHash: "14100703034687055207268875223655744025351039382793781113959160458847545164322" }, { readonly id: "U_at_selection_default"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "U_at_selection"; readonly keccak256Hash: "0x5035a246db0fb286e31d6b303a293b80b2b9e9589218f6f9f277c28290d30ff5"; readonly poseidonHash: "18076985105983177949881445640225199575610171351115744906197536435079043789485" }, { readonly id: "U_at_selection_strict_subj"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_selection"; readonly assessmentCode: 0; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "U_at_selection"; readonly keccak256Hash: "0xb34d169ce5763a898c7fd5ab1af8ab09449dde806ddc844772d35b92ebeb0f36"; readonly poseidonHash: "14338330646944474890113422617088808200732427813407062092514817909534386495667" }, { readonly id: "U_at_execution_default"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: false; readonly effectiveCurrentClass: "U_at_execution"; readonly keccak256Hash: "0xe63808ad414a542efcb620b3717bd38d94eb82f6caeb2e06c00d6e1874356903"; readonly poseidonHash: "10678338667748271160122700581766573105151136287753116818289725450023409390458" }, { readonly id: "U_at_execution_strict_subj"; readonly approvalRule: "U"; readonly approvalCode: 2; readonly assessmentRule: "at_execution"; readonly assessmentCode: 1; readonly requireActiveSubjectOnS: true; readonly effectiveCurrentClass: "U_at_execution"; readonly keccak256Hash: "0x0881461b1af4c55abde54bea9f2265098660d10b491f8ae5b338fb920e70c7d0"; readonly poseidonHash: "5443975582141513788044320594366326033177744146497270436603053634130675922997" }];

export const DECISION_TABLE_ENTRIES = /* @__PURE__ */ deepFreeze([
  {
    "code": 1,
    "name": "NO_ORDER",
    "category": "core_institutional",
    "factKey": "orderExists",
    "triggerWhen": false,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 2,
    "name": "CONSUMED",
    "category": "core_institutional",
    "factKey": "consumed",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 3,
    "name": "CANCELLED",
    "category": "core_institutional",
    "factKey": "cancelled",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 4,
    "name": "PREMATURE",
    "category": "core_institutional",
    "factKey": "premature",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_or_derived_from_timing"
  },
  {
    "code": 5,
    "name": "EXPIRED",
    "category": "core_institutional",
    "factKey": "expired",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_or_derived_from_timing"
  },
  {
    "code": 6,
    "name": "STAY_ACTIVE",
    "category": "core_institutional",
    "factKey": "stayBlocked",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 7,
    "name": "SUBJECT_MISMATCH",
    "category": "core_institutional",
    "factKey": "subjectMismatch",
    "triggerWhen": true,
    "guard": "approvalRule != 'S' || requireActiveSubjectOnS",
    "inputRequirement": "required_when_guard_active"
  },
  {
    "code": 8,
    "name": "SUBJECT_INACTIVE",
    "category": "core_institutional",
    "factKey": "subjectInactive",
    "triggerWhen": true,
    "guard": "approvalRule != 'S' || requireActiveSubjectOnS",
    "inputRequirement": "required_when_guard_active"
  },
  {
    "code": 9,
    "name": "AUTHORITY_REVOKED",
    "category": "core_institutional",
    "factKey": "authCurrent",
    "triggerWhen": false,
    "guard": "approvalRule != 'S'",
    "inputRequirement": "required_when_guard_active"
  },
  {
    "code": 10,
    "name": "AUTHORITY_INTERRUPTED",
    "category": "core_institutional",
    "factKey": "authUnbroken",
    "triggerWhen": false,
    "guard": "approvalRule == 'U' && authCurrent",
    "inputRequirement": "required_when_guard_active"
  },
  {
    "code": 11,
    "name": "ASSESSMENT_INVALID",
    "category": "core_institutional",
    "factKey": "assessmentCurrent",
    "triggerWhen": false,
    "guard": "assessmentRule == 'at_execution'",
    "inputRequirement": "required_when_guard_active"
  },
  {
    "code": 12,
    "name": "INVALID_FORMATION",
    "category": "core_institutional",
    "factKey": "formationValid",
    "triggerWhen": false,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 13,
    "name": "EFFECT_UNKNOWN",
    "category": "operational_epistemic",
    "factKey": "effectUnknown",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "required_always"
  },
  {
    "code": 14,
    "name": "INSUFFICIENT_INFO",
    "category": "operational_epistemic",
    "factKey": "insufficientInfo",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "derived_or_caller_override"
  },
  {
    "code": 15,
    "name": "EMPTY_BATCH",
    "category": "batch_container",
    "factKey": "emptyBatch",
    "triggerWhen": true,
    "guard": "always",
    "inputRequirement": "optional_batch_container"
  }
] as const);

export const PORTABLE_COMMITMENT_RULE_V1 = /* @__PURE__ */ deepFreeze({
  schema: "ava.portable-commitment-rule.v1",
  familyId: "commitment-fulfillment",
  version: "1.0.0",
  description: "Canonical host-independent rule specification for commitment-fulfillment execution eligibility, temporal bounds, notice lifecycle, and joint-outcome conformance across SQLite, direct EVM, batch commitment, and external proof-settlement (K=1, K=10) tracks.",
  commitmentExtensions: ["AVANoticeObligationExtension","AVADispatchTrackGuard","AVABatchCommitmentExtension"],
  ruleSpace: {
    syntacticConfigCount: 12,
    effectiveCurrentClassCount: 8,
    keccakDomain: "commitment.rule-config.v1",
    poseidonDomainAscii: "CFRC",
    poseidonDomainHex: "0x43465243",
    approvalRules: [{"name":"S","code":0,"meaning":"Standing formation-time approval retained at execution"},{"name":"L","code":1,"meaning":"Live authority required at execution"},{"name":"U","code":2,"meaning":"Live uninterrupted authority (revocation epoch unchanged since selection)"}],
    assessmentRules: [{"name":"at_selection","code":0,"meaning":"Origin assessment validity evaluated at selection; later narrowing triggers durable notice without blocking execution"},{"name":"at_execution","code":1,"meaning":"Origin assessment must still be current and vested at execution"}],
    effectiveCurrentClasses: [{"classId":"S0_at_selection","members":["S_at_selection_default"]},{"classId":"S1_at_selection","members":["S_at_selection_strict_subj"]},{"classId":"S0_at_execution","members":["S_at_execution_default"]},{"classId":"S1_at_execution","members":["S_at_execution_strict_subj"]},{"classId":"L_at_selection","members":["L_at_selection_default","L_at_selection_strict_subj"]},{"classId":"L_at_execution","members":["L_at_execution_default","L_at_execution_strict_subj"]},{"classId":"U_at_selection","members":["U_at_selection_default","U_at_selection_strict_subj"]},{"classId":"U_at_execution","members":["U_at_execution_default","U_at_execution_strict_subj"]}],
    updateLaws: [{"id":"explicit_full_set","operation":"setActiveRule(uint8 approvalRule, uint8 assessmentRule, bool requireActiveSubjectOnS)","semantics":"Replaces all three rule configuration fields explicitly on per-app AVABatchCommitmentExtension (multi-app host adapters scope updates by appId); all three fields must be explicitly provided as valid non-null values.","preservesRequireActiveSubjectOnS":false},{"id":"retain_flag_on_approval_switch","operation":"switchApprovalRule(uint8 newApprovalRule)","semantics":"Updates approvalRule while retaining both assessmentRule and requireActiveSubjectOnS on per-app AVABatchCommitmentExtension (multi-app host adapters scope updates by appId), preserving all 12 distinct rule configurations upon switching to S; newApprovalRule/approvalRule must be an explicit valid non-null value without conflicting aliases.","preservesRequireActiveSubjectOnS":true}],
    configs: RULE_CONFIGS,
  },
  factModel: {"layers":[{"name":"occurrence","description":"Durable identity of the obligation, case scope, enclosing scope, and origin assessment occurrence.","fields":["obligationId","caseScope","enclosingScope","originStateId","originTransitionId","orderExists"]},{"name":"formation","description":"Selection-time immutable facts anchored when the commitment order was formed.","fields":["actor","roleKey","actionKey","expectedSubjectId","revocationEpochAtSelection","selectedAt","dueTick","mode","termsHash","effectHash","authAtSelection","assessmentValidAtSelection","formationValid"]},{"name":"liveControl","description":"Mutable live control checks evaluated at execution time.","fields":["consumed","cancelled","premature","expired","stayBlocked","assessmentCurrent"]},{"name":"pathContinuity","description":"Subject binding, subject lifecycle activity, and authority continuity since selection.","fields":["subjectMismatch","subjectInactive","authCurrent","authUnbroken"]},{"name":"dependenciesAndResources","description":"Single-dispatch consumption exclusivity, batch container presence, and notice obligation state.","fields":["emptyBatch","noticeExists","noticeTriggeredAt","noticeDueAt","noticeDeliveredAt","noticeClosed"]},{"name":"effectAndEpistemic","description":"Operational uncertainty about external effect occurrence or live control-point availability.","fields":["effectUnknown","insufficientInfo"]}]},
  timeDomain: {"type":"finite_positive_integer_ticks_or_seconds","invariants":["selectedAt > 0","dueTick > 0","selectedAt <= dueTick"],"executionInterval":{"inclusiveLower":"selectedAt","inclusiveUpper":"dueTick","prematureCondition":"now < selectedAt","expiredCondition":"now > dueTick"},"windowContract":{"inclusiveWindow":"[validAfter, validBefore]","validWindowCondition":"selectedAt > 0 && dueTick > 0 && selectedAt <= validAfter && validAfter <= validBefore && validBefore <= dueTick","liveSubmissionCondition":"validAfter <= now && now <= validBefore"},"zeroDeadlinePolicy":"strictly_refused_outside_portable_domain","formationIngressRequirement":"selectedAt > 0 && dueTick > 0 && selectedAt <= dueTick"},
  batchInvariants: {"uniqueEnabledObligationIds":true,"jointFeasibilityRequiresIndividualLawfulnessAndNoConflicts":true,"conflictReasons":["duplicate_obligation_in_batch","dispatch_track_conflict"]},
  dualTrackOwnership: {"mode":"fixed_track_with_formal_handoff","coordinatorEnforcementScope":"advisory_coordinator_registry_plus_effect_site_finality","onChainEnforcement":"AVADispatchTrackGuard.consumeForTrack + handoffEpoch EIP-712 binding","tracks":{"none":0,"direct":1,"batch_commitment":2,"proof_settlement":3},"handoffRequiresExplicitRelease":true,"handoffMonotonicEpoch":true,"productionFinalityBlocksAllTracks":true,"appendOnlyProducedCorrections":true},
  amendmentPolicySubset: {"settledBatchesImmutable":true,"unfulfilledOrdersGovernedByLiveRule":true,"backendPolicies":{"batchCommitment":"live_governed","proofSettlement":"require_current_config_match","sqliteReference":["live_governed","require_current_config_match","require_unbroken_config_epoch"]},"deferredToV2":["per_component_grandfathering","on_chain_rule_epoch"]},
  serviceGuaranteeScope: {"enforced":["rule_legality","crash_and_reconciliation_recoverability","truthful_late_breach_recording"],"excluded":["exogenous_keeper_latency_sla","external_rpc_uptime_or_latency_sla"],"summary":"AVA enforces rule legality, recoverability, and truthful late-breach recording; exogenous keeper and RPC latency SLAs remain outside protocol guarantees."},
  ruleUpdatePolicies: {"live_governed":{"description":"Commits under current live rules regardless of intervening config changes (allows A -> B and A -> B -> A)."},"require_current_config_match":{"description":"Requires live ruleConfigHash to match prepared ruleConfigHash (refuses A -> B, allows A -> B -> A)."},"require_unbroken_config_epoch":{"description":"Requires both live ruleConfigHash and monotonic ruleEpoch to remain unchanged since preparation (refuses both A -> B and A -> B -> A)."}},
  conformanceTiers: CONFORMANCE_TIERS,
  decisionTable: {
    priorityOrder: [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
    defaultCode: 0,
    defaultName: "PERMITTED",
    omittedFactPolicy: "fail_closed_insufficient_info",
    omittedFactRules: {"requiredExternalObservations":"Every active guard in codes 1..13 must be explicitly supplied (or derived from valid positive integer timestamps selectedAt/dueTick + now for codes 4 and 5). Omitting or malforming any active required observation — including effectUnknown (13) — triggers INSUFFICIENT_INFO (14) while preserving priorityOrder (1..15) so higher-priority refusals remain primary with 14 in allTriggeredCodes.","insufficientInfo":"Derived completeness rollup plus optional caller epistemic override; automatically set to true whenever any active required observation is omitted or any supplied input is malformed, and callers may pass insufficientInfo: true to signal an unmodeled host or RPC read failure.","emptyBatch":"Optional batch-container flag relevant only when evaluating a batch container (derived locally from activeCount === 0); omitted single-order calls treat it as false, while non-boolean values still fail closed with INSUFFICIENT_INFO (14)."},
    entries: DECISION_TABLE_ENTRIES,
  },
  noticeLifecycle: {"states":["absent","owed","closed","voided","unknown"],"derivationStatuses":["not_triggered","triggered","unknown"],"lifecycleStatuses":["absent","insufficient_info","delivery_outcome_unknown","pending","delivery_confirmed_unrecorded","closed","voided"],"nextActions":["none","retry_read","investigate_unknown_outcome","deliver_or_defer","deliver_now","deliver_late","reconcile_closure"],"fourFactModel":["noticeTriggered","noticeOutstanding","deliveryConfirmed","deliveryRecorded"],"originalRecordImmutable":true,"appendOnlyCorrections":true,"retainsOriginalDueAtAfterClosure":true,"preservesLateDeliveryTimestamp":true,"separatesActualDeliveredAtAndClosedAt":true,"failClosedOnReadError":true,"bounds":"triggeredAt > 0 && dueAt >= triggeredAt","derivedPredicates":{"closureAliasConflict":"deliveryRecorded !== undefined && closed !== undefined && Boolean(deliveryRecorded) !== Boolean(closed)","validBounds":"!missingExistsObservation && !missingDueObservation && !hasInvalidTimestampInput && !unrecognizedDerivationStatus && !invalidBooleanFlag && !hasInvalidLatestCorr && !hasInvalidAtTick && (!exists || (triggeredAt > 0 && dueAt >= triggeredAt && (rawActualDeliveredAt === null || rawActualDeliveredAt >= 0) && (rawDeliveredAt === null || rawDeliveredAt >= 0) && !conflictingDeliveryTimestamp && (rawPosActualDeliveredAt === 0 || rawPosActualDeliveredAt >= triggeredAt) && (rawClosedAt === null || rawClosedAt >= 0) && (rawPosClosedAt === null || (rawPosClosedAt >= triggeredAt && (rawPosActualDeliveredAt === 0 || rawPosActualDeliveredAt <= rawPosClosedAt)))))","deliveryOwed":"exists && !voided && !deliveryRecorded && !deliveryConfirmed && !effectUnknown && !insufficientInfo","closureOwed":"exists && !voided && !deliveryRecorded && !insufficientInfo","owed":"exists && !voided && !deliveryRecorded && !insufficientInfo","canDefer":"deliveryOwed && validBounds && atTick < dueAt","dueNow":"deliveryOwed && validBounds && atTick === dueAt","deliveryOverdue":"deliveryOwed && validBounds && atTick > dueAt","overdue":"deliveryOwed && validBounds && atTick > dueAt","onTimeDelivery":"exists && !voided && !insufficientInfo && !effectUnknown && validBounds && (deliveryConfirmed || deliveryRecorded) && actualDeliveredAt > 0 && actualDeliveredAt <= dueAt","authoritativeClosureOnTime":"exists && !voided && !insufficientInfo && !effectUnknown && validBounds && deliveryRecorded && actualDeliveredAt > 0 && actualDeliveredAt <= dueAt"},"survivalGuarantees":["survives_permitted_execution_under_at_selection","survives_refused_execution_under_at_execution_or_stay_active","survives_zero_fulfillment_submission","survives_crash_immediately_after_kernel_narrowing","survives_crash_between_recipient_delivery_and_authoritative_closure"]},
} as const);

export type GeneratedRuleConfigEntry = (typeof RULE_CONFIGS)[number] & { readonly keccak256Hash: Hex };
