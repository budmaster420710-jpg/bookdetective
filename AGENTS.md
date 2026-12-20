# JOKER-SEC-001 Security Gate
Before code, config, model, policy, package or deployment changes, identify affected security boundaries and preserve a tested rollback. Inventory all applicable checks, use local harmless fixtures and approved free tools, keep evidence bound to the exact revision and artifact, and repair verified issues. Never publish or deploy when a required check is missing, skipped, failed, stale, unsupported or not independently verified.

The approved protected release runner must verify exact revision/artifact, matching fresh check receipts and genuinely independent approval before promotion. Builders may not edit release trust policy, acquire release or reviewer private keys, weaken the gate, upload private material, activate commerce, or spend money. If a host or private-plan rule cannot enforce the gate, say so, keep the project private, remove auto-deploy or use a controlled manual promotion path, and escalate material limitations to the owner. Verify exact live release and preserve rollback evidence. This guidance alone does not enforce the gate.


## JOKER-SEC-001 protected release handoff

Test the exact candidate before release. The source checkout does not grant permission to deploy.
Publish only after the independently controlled runner has verified the signed review, target,
configuration, complete check receipts, exact artifact and rollback. A missing check or unbound
owner policy is a hard release block. Do not put release credentials, reviewer keys or real
customer records in this repository or in generated sites. Read `security/jsec-v2/README.md`.
