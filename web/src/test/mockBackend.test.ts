import { describe, expect, it } from 'vitest';
import { MockGrimselBackend } from '../mock/mockBackend';
import { syntheticKeyPrefix } from './testHelpers';
import { INITIAL_AUDIT_RECORDS, INITIAL_POLICY_DOCUMENTS } from '../mock/mockData';
import { DOGWOOD_COMPLETION_ITEMS } from '../lib/monacoDogwood';
import { aggregateEnvOutcomesVerdict, resolveWitnessOldNewVerdicts } from '../lib/format';
import {
  POLICY_LAYER_META,
  assemblePolicyDocuments,
  classifyRegistryTag,
  getStarterPolicyTemplate,
  isValidPolicyDocumentId,
  isValidRegistryMatcherShorthand,
  isValidRoleId,
  mapBundleSpanUsingDocumentSpan,
  parseAssembledBundle,
  sortPolicyDocuments,
} from '../lib/policyAssembly';
import { GrimselApiError, type ComparisonReport, type ValidateReport } from '../types/api';

describe('MockGrimselBackend stateful behavior & wire parity', () => {
  it('supports structured AgentRestriction controls (risk reset, manual unquarantine, task close), Agent Keys, CAS 409 conflict, and rollback', () => {
    const backend = new MockGrimselBackend();

    const groups = backend.listGroups();
    expect(groups[0].egress_budget_max_bytes).toBeGreaterThan(0);
    expect(groups.some((g) => g.egress_budget_max_bytes === null)).toBe(true);

    // Structured restrictions on research-crawler-07: admin + task_ttl(task-crawl-74) + delegation_risk
    const crawlerBefore = backend.listAgents().find((a) => a.agent_id === 'research-crawler-07');
    expect(crawlerBefore?.quarantined).toBe(true);
    expect(crawlerBefore?.restrictions.map((r) => r.source).sort()).toEqual([
      'admin',
      'delegation_risk',
      'task_ttl',
    ]);

    // 1. resetAgentRisk clears ONLY delegation_risk & risk=0 while preserving admin + task_ttl
    const resetRes = backend.resetAgentRisk('research-crawler-07');
    expect(resetRes.agent_id).toBe('research-crawler-07');
    expect(resetRes.previous_risk).toBeGreaterThan(0);
    expect(resetRes.risk).toBe(0);
    expect(resetRes.quarantined).toBe(true);
    const crawlerAfterRiskReset = backend
      .listAgents()
      .find((a) => a.agent_id === 'research-crawler-07');
    expect(crawlerAfterRiskReset?.restrictions.map((r) => r.source).sort()).toEqual([
      'admin',
      'task_ttl',
    ]);

    // 2. unquarantineAgent clears ONLY manual admin quarantine while preserving task_ttl
    const unqRes = backend.unquarantineAgent('research-crawler-07');
    expect(unqRes.quarantined).toBe(true);
    const crawlerAfterUnq = backend.listAgents().find((a) => a.agent_id === 'research-crawler-07');
    expect(crawlerAfterUnq?.restrictions.map((r) => r.source)).toEqual(['task_ttl']);

    // 3. closeTask clears task_ttl for task-crawl-74, releasing final restriction
    const closeRes = backend.closeTask('task-crawl-74');
    expect(closeRes).toEqual({ task_id: 'task-crawl-74', closed: true });
    const crawlerReleased = backend.listAgents().find((a) => a.agent_id === 'research-crawler-07');
    expect(crawlerReleased?.quarantined).toBe(false);
    expect(crawlerReleased?.restrictions).toEqual([]);

    // Re-quarantine works cleanly
    const q = backend.quarantineAgent('oh-agent-alpha-01', 'exfil detected');
    expect(q.quarantined).toBe(true);

    // Agent Key lifecycle with require_delegation and 3 statuses
    const existingKeys = backend.listKeys();
    expect(existingKeys.some((k) => k.status === 'expired')).toBe(true);
    expect(existingKeys.some((k) => k.expires_at_ns === null)).toBe(true);

    const created = backend.createKey({
      agent_id: 'svc-test',
      workspace_id: 'prod-release',
      require_delegation: true,
      ttl_secs: null,
      note: 'unit-test',
    });
    expect(created.key.startsWith(syntheticKeyPrefix('agt'))).toBe(true);
    expect(created.require_delegation).toBe(true);
    expect(created.expires_at_ns).toBeNull();
    backend.revokeKey(created.key_id);
    const listed = backend.listKeys().find((k) => k.key_id === created.key_id);
    expect(listed?.status).toBe('revoked');

    // Policy CAS conflict & publish & rollback
    const cur = backend.getPolicies();
    expect(() =>
      backend.putPolicies({ source: cur.source, expected_generation: cur.generation - 1 }),
    ).toThrow(/Expected generation/);

    const updated = backend.putPolicies({
      source: cur.source + '\n// audit update\n',
      expected_generation: cur.generation,
      author: 'tester',
      comment: 'bump gen',
    });
    expect(updated.generation).toBe(cur.generation + 1);

    const rolled = backend.rollbackPolicies({
      target_generation: cur.generation,
      expected_generation: updated.generation,
      author: 'rollback-admin',
    });
    expect(rolled.restored_from).toBe(cur.generation);
    expect(rolled.generation).toBe(updated.generation + 1);

    // Rollback preserves runtime state: quarantine & revoked key remain intact
    const alphaAfterRollback = backend.listAgents().find((a) => a.agent_id === 'oh-agent-alpha-01');
    expect(alphaAfterRollback?.quarantined).toBe(true);
    expect(backend.listKeys().find((k) => k.key_id === created.key_id)?.status).toBe('revoked');
  });

  it('contains zero flow_ok references in mock policies, audit records, and Monaco autocomplete while exposing new DboxCtx/DboxTransition fields', () => {
    const backend = new MockGrimselBackend();
    const bundle = backend.getVerificationBundle();

    expect(bundle.assembled_source).not.toContain('flow_ok');
    for (const doc of INITIAL_POLICY_DOCUMENTS) {
      expect(doc.source).not.toContain('flow_ok');
    }
    for (const rec of INITIAL_AUDIT_RECORDS) {
      expect(JSON.stringify(rec)).not.toContain('flow_ok');
      expect(rec.model_hash).toBeTruthy();
    }

    const labels = DOGWOOD_COMPLETION_ITEMS.map((item) => item.label);
    expect(labels.some((l) => l.includes('flow_ok'))).toBe(false);
    expect(labels).toContain('context.dbox.direct_roles');
    expect(labels).toContain('context.dbox.conf_classes');
    expect(labels).toContain('context.dbox.payload_conf_classes');
    expect(labels).toContain('context.dbox.payload_integ_classes');
    expect(labels).toContain('context.dbox.transition.object_version');
    expect(labels).toContain('context.dbox.transition.from_conf_classes');
    expect(labels).toContain('context.dbox.transition.provenance_clean');
    expect(labels).toContain('context.dbox.transition.approval_verified');
    expect(labels).toContain('context.dbox.risk');
  });

  it('provides unified Security Model Bundle, server document_spans, and PolicyBindings metadata drift warnings', () => {
    const backend = new MockGrimselBackend();
    const bundle = backend.getVerificationBundle();

    expect(bundle.model_hash).toMatch(/^sha256:/);
    expect(bundle.registry_hash).toMatch(/^sha256:/);
    expect(bundle.policy_hash).toMatch(/^sha256:/);
    expect(bundle.schema_hash).toMatch(/^sha256:/);
    expect(bundle.schema_cedar).toContain('namespace Box');
    expect(bundle.document_spans.length).toBeGreaterThanOrEqual(5);
    expect(bundle.runtime_controls.risk_threshold).toBeGreaterThan(0);

    // Server document_span accurately maps bundle lines back to local document lines
    const coderSpan = bundle.document_spans.find((s) => s.id === 'role-coder');
    expect(coderSpan).toBeDefined();
    const mapped = mapBundleSpanUsingDocumentSpan(
      {
        start_byte: 0,
        end_byte: 10,
        start_line: coderSpan!.start_line + 2,
        start_col: 1,
        end_line: coderSpan!.start_line + 3,
        end_col: 20,
      },
      coderSpan!,
      bundle.assembled_source,
    );
    expect(mapped?.start_line).toBe(2);
    expect(mapped?.end_line).toBe(3);

    // Metadata drift warning when bindings declare role "reviewer" not referenced in .dw source
    const driftRes = backend.validatePolicyDocument({
      document_id: 'role-drift-test',
      layer: 'role',
      source:
        '@id("drift_rule") permit (principal in Box::Role::"coder", action == Box::Action::"fs:read", resource);',
      bindings: { roles: ['reviewer'], workspaces: ['nonexistent-ws'], resource_tags: ['res:missing'] },
      replay_diff: false,
    });
    expect(driftRes.valid).toBe(true);
    expect(driftRes.warnings.some((w) => w.includes('reviewer'))).toBe(true);
    expect(driftRes.warnings.some((w) => w.includes('nonexistent-ws'))).toBe(true);
    expect(driftRes.warnings.some((w) => w.includes('res:missing'))).toBe(true);
  });

  it('supports unified two-block Registry CRUD (multi-workspace agents, namespaced resources, acyclic roles) and rollback', () => {
    const backend = new MockGrimselBackend();
    const reg0 = backend.getRegistry();

    // Multi-workspace agent seeded in registry
    const alphaEntry = reg0.registry.agents.find((a) => a.id === 'oh-agent-alpha-01');
    expect(alphaEntry?.workspaces).toEqual({
      'team-dev': ['coder'],
      'prod-release': ['reviewer'],
    });

    // Tag namespace & matcher shorthand validators
    expect(classifyRegistryTag('secret:cred')).toBe('secret');
    expect(classifyRegistryTag('meta:private')).toBe('meta');
    expect(classifyRegistryTag('untrusted:web')).toBe('untrusted');
    expect(classifyRegistryTag('res:migrations')).toBe('res');
    expect(classifyRegistryTag('raw-tag')).toBe('unknown');
    expect(isValidRegistryMatcherShorthand('fs:/workspace/**')).toBe(true);
    expect(isValidRegistryMatcherShorthand('channel:status')).toBe(true);
    expect(isValidRegistryMatcherShorthand('invalid-pattern')).toBe(false);

    // Upsert multi-workspace agent with endpoint & require_delegation
    const agentRes = backend.upsertRegistryAgent('deploy-bot-02', {
      id: 'deploy-bot-02',
      description: 'Multi-workspace deploy bot',
      workspaces: { 'team-dev': ['coder'], 'prod-release': ['reviewer'] },
      endpoint: 'http://deploy-bot.internal:9000',
      require_delegation: true,
      expected_generation: reg0.generation,
    });
    expect(agentRes.generation).toBe(reg0.generation + 1);
    expect(agentRes.registry.agents.some((a) => a.id === 'deploy-bot-02')).toBe(true);

    // Reject resource with non-namespaced tag or invalid matcher shorthand
    expect(() =>
      backend.upsertRegistryResource('bad-res', {
        id: 'bad-res',
        match: ['fs:/tmp/*'],
        tags: ['unprefixed-tag'],
      }),
    ).toThrow(/namespace/i);
    expect(() =>
      backend.upsertRegistryResource('bad-match', {
        id: 'bad-match',
        match: ['plain:/tmp/*'],
        tags: ['res:tmp'],
      }),
    ).toThrow(/matcher/i);

    // Upsert typed channel resource with enum_values & max_bits
    const resUpsert = backend.upsertRegistryResource('release-status', {
      id: 'release-status',
      description: 'Typed release channel',
      match: ['channel:release-status'],
      tags: ['res:channel-status', 'meta:audit'],
      shared: false,
      enum_values: ['pending', 'passed', 'failed'],
      max_bits: 4,
      expected_generation: agentRes.generation,
    });
    expect(resUpsert.registry.resources.some((r) => r.id === 'release-status')).toBe(true);

    // Upsert role & reject cycle
    expect(() =>
      backend.upsertRegistryRole('reviewer', { parent_roles: ['coder'] }),
    ).toThrow(/cycle/i);
    const roleRes = backend.upsertRegistryRole('release-manager', {
      parent_roles: ['reviewer'],
      expected_generation: resUpsert.generation,
    });
    expect(roleRes.role.role_id).toBe('release-manager');

    // Rollback restores original registry generation
    const rb = backend.rollbackRegistry({
      target_generation: reg0.generation,
      expected_generation: roleRes.generation,
    });
    expect(rb.restored_from).toBe(reg0.generation);
    expect(backend.getRegistry().registry.agents.some((a) => a.id === 'deploy-bot-02')).toBe(false);
  });

  it('tracks Outbox File Completions and enforces object_version + content_sha256 binding and anti-replay on Release Approvals', () => {
    const backend = new MockGrimselBackend();
    const list = backend.listCompletions();
    const statuses = new Set(list.completions.map((c) => c.review_status));
    expect(statuses.has('Rejected')).toBe(true);
    expect(statuses.has('Ready')).toBe(true);
    expect(statuses.has('Scanning')).toBe(true);
    expect(statuses.has('Approved')).toBe(true);

    const rejected = list.completions.find((c) => c.review_status === 'Rejected')!;
    expect(rejected.object_version).toBeGreaterThanOrEqual(1);
    expect(rejected.content_sha256).toHaveLength(64);

    // Issue version-bound Release Approval
    const approval = backend.issueReleaseApproval({
      object_id: rejected.object_ref,
      action: 'taint:declassify',
      workspace_id: rejected.workspace_id,
      object_version: rejected.object_version,
      from_label: { conf: rejected.effective_conf, integ: rejected.effective_integ },
      content_sha256: rejected.content_sha256,
      to_label: { conf: [], integ: rejected.effective_integ },
      ttl_secs: 300,
      requester: rejected.producer_id,
    });
    expect(approval.release_approval.startsWith('grp_apr_')).toBe(true);
    expect(approval.object_version).toBe(rejected.object_version);

    // Mismatched object_version must be rejected
    expect(() =>
      backend.declassifyObject({
        object_id: rejected.object_ref,
        workspace_id: rejected.workspace_id,
        object_version: rejected.object_version + 99,
        content_sha256: rejected.content_sha256,
        from_label: { conf: rejected.effective_conf, integ: rejected.effective_integ },
        to_label: { conf: [], integ: rejected.effective_integ },
        requester: rejected.producer_id,
        reason: 'wrong version test',
        release_approval: approval.release_approval,
      }),
    ).toThrow(/version/i);

    // Matching object_version + content_sha256 succeeds and transitions completion to Approved
    const released = backend.declassifyObject({
      object_id: rejected.object_ref,
      workspace_id: rejected.workspace_id,
      object_version: rejected.object_version,
      content_sha256: rejected.content_sha256,
      from_label: { conf: rejected.effective_conf, integ: rejected.effective_integ },
      to_label: { conf: [], integ: rejected.effective_integ },
      requester: rejected.producer_id,
      reason: 'manual release test',
      release_approval: approval.release_approval,
    });
    expect(released.object_version).toBe(rejected.object_version + 1);

    const updated = backend
      .listCompletions()
      .completions.find((c) => c.completion_id === rejected.completion_id);
    expect(updated?.review_status).toBe('Approved');

    // Replaying the same one-time Release Approval must fail
    expect(() =>
      backend.declassifyObject({
        object_id: rejected.object_ref,
        workspace_id: rejected.workspace_id,
        object_version: rejected.object_version,
        content_sha256: rejected.content_sha256,
        from_label: { conf: rejected.effective_conf, integ: rejected.effective_integ },
        to_label: { conf: [], integ: rejected.effective_integ },
        requester: rejected.producer_id,
        reason: 'replay attempt',
        release_approval: approval.release_approval,
      }),
    ).toThrow(/already been consumed|replay/i);
  });

  it('detects unconditional shell:spawn with accurate SourceSpan and real lhs/rhs PascalCase TraceWitness', async () => {
    const backend = new MockGrimselBackend();
    const base = backend.getPolicies().source;
    const unsafe = `${base}\n@id("unsafe_spawn")\npermit (principal, action == Box::Action::"shell:spawn", resource);\n`;

    const valSub = backend.submitAnalyzerJob({ kind: 'validate', policy: unsafe });
    const cmpSub = backend.submitAnalyzerJob({
      kind: 'check_no_new_access',
      policy: unsafe,
      existing_policy: base,
      options: { update_mode: 'live', switch_at: 1 },
    });

    const waitDone = <T,>(jobId: string) =>
      new Promise<T>((resolve, reject) => {
        const ac = new AbortController();
        backend.subscribeJobStream(
          jobId,
          (evt) => {
            if (evt.event === 'done') {
              ac.abort();
              if (evt.data.status === 'succeeded') resolve(evt.data.result as T);
              else reject(new Error(evt.data.status));
            }
          },
          ac.signal,
        );
      });

    const [valReport, cmpReport] = await Promise.all([
      waitDone<ValidateReport>(valSub.job_id),
      waitDone<ComparisonReport>(cmpSub.job_id),
    ]);

    const bypass = valReport.findings.find(
      (f) => f.kind === 'UnconditionalPermitBypassingTemporalGuard',
    );
    expect(bypass).toBeDefined();
    expect(bypass?.severity).toBe('high');
    expect(bypass?.span?.start_line).toBeGreaterThan(100);

    // ComparisonReport omits synthetic top-level verdict; aggregation computes not-verified across all envs
    expect(cmpReport.verdict).toBeUndefined();
    expect(aggregateEnvOutcomesVerdict(cmpReport.env_outcomes, cmpReport.verdict)).toBe(
      'not-verified',
    );
    const ce = cmpReport.env_outcomes.find((e) => e.outcome.status === 'counterexample');
    expect(ce).toBeDefined();
    if (ce?.outcome.status === 'counterexample') {
      const { existingVerdict, candidateVerdict } = resolveWitnessOldNewVerdicts(
        ce.outcome.witness.verdicts,
      );
      expect(existingVerdict?.label).toBe('rhs');
      expect(existingVerdict?.decision).toBe('Deny');
      expect(existingVerdict?.determining_rules).toBeUndefined();
      expect(candidateVerdict?.label).toBe('lhs');
      expect(candidateVerdict?.decision).toBe('Allow');
    }
  });

  it('supports cancelling a running analyzer job and updating finding lifecycle', () => {
    const backend = new MockGrimselBackend();
    const submitted = backend.submitAnalyzerJob({
      kind: 'analyze',
      policy: backend.getPolicies().source,
    });
    const cancelled = backend.cancelAnalyzerJob(submitted.job_id);
    expect(cancelled.status).toBe('cancelled');
    expect(backend.getAnalyzerJob(submitted.job_id).status).toBe('cancelled');

    const active = backend.listFindings({ status: 'active' });
    expect(active.length).toBeGreaterThan(0);
    const firstHash = active[0].finding_hash;
    const patched = backend.patchFinding(firstHash, {
      status: 'suppressed',
      reason: 'mitigated by gateway budget',
      operator: 'alice',
    });
    expect(patched.status).toBe('suppressed');
    expect(
      backend.listFindings({ status: 'suppressed' }).some((f) => f.finding_hash === firstHash),
    ).toBe(true);
  });

  it('supports layered policy documents CRUD, toggle, cross-doc validation, and multi-doc rollback', () => {
    const backend = new MockGrimselBackend();
    const initial = backend.listPolicyDocuments();
    expect(initial.documents.map((d) => d.id)).toEqual([
      'global-guardrails',
      'role-coder',
      'role-reviewer',
      'role-redactor',
      'workspace-pay-service',
      'resource-protected',
    ]);
    expect(backend.getPolicies().documents?.length).toBe(6);

    // Cross-document duplicate @id detection
    const dupVal = backend.validatePolicyDocument({
      document_id: 'role-dup',
      layer: 'role',
      source: '@id("fs_read") permit (principal, action == Box::Action::"fs:read", resource);',
      replay_diff: false,
    });
    expect(dupVal.valid).toBe(false);
    expect(dupVal.errors.some((e) => e.includes('Duplicate @id("fs_read")'))).toBe(true);

    // Create new document
    const created = backend.upsertPolicyDocument('role-analyst', {
      layer: 'role',
      priority: 15,
      description: 'Analyst read policy',
      source:
        '@id("role_analyst_read") permit (principal in Box::Role::"reviewer", action == Box::Action::"fs:read", resource);',
      bindings: { roles: ['reviewer'] },
      expected_generation: initial.generation,
    });
    expect(created.generation).toBe(initial.generation + 1);
    expect(backend.getPolicyDocument('role-analyst').version).toBe(1);

    // Toggle disabled -> removes from assembled bundle
    const toggled = backend.togglePolicyDocument('role-analyst', {
      enabled: false,
      expected_generation: created.generation,
    });
    expect(toggled.document.enabled).toBe(false);
    expect(backend.getPolicies().source).not.toContain('role_analyst_read');

    // Delete document
    const deleted = backend.deletePolicyDocument('role-analyst', {
      expected_generation: toggled.generation,
    });
    expect(deleted.deleted_id).toBe('role-analyst');
    expect(() => backend.getPolicyDocument('role-analyst')).toThrow(/not found/);

    // Rollback to generation with role-analyst restores exact document snapshot
    const rolled = backend.rollbackPolicies({
      target_generation: created.generation,
      expected_generation: deleted.generation,
    });
    expect(rolled.restored_from).toBe(created.generation);
    expect(backend.getPolicyDocument('role-analyst').enabled).toBe(true);
  });

  it('enforces Box::Resource workspace syntax, /** recursive globs, reserved validate & dot IDs, ASCII ordering, Rust-parity assembly, and INVALID_EVENT_PAYLOAD', () => {
    // 1. Workspace starter template & mock workspace policy use Box::Resource (never Box::Group)
    const wsTemplate = getStarterPolicyTemplate('workspace', '25-workspace-test');
    expect(wsTemplate).toContain('Box::Resource::"pay-service"');
    expect(wsTemplate).not.toContain('Box::Group');
    expect(POLICY_LAYER_META.workspace.description).toContain('Box::Resource');
    expect(POLICY_LAYER_META.workspace.description).not.toContain('Box::Group');

    const backend = new MockGrimselBackend();
    const wsDoc = backend.getPolicyDocument('workspace-pay-service');
    expect(wsDoc.source).toContain('Box::Resource::"pay-service"');
    expect(wsDoc.source).not.toContain('Box::Group');

    // 2. Reserved doc_id "validate" (case-insensitive) & dot role_ids rejected with INVALID_EVENT_PAYLOAD
    expect(isValidPolicyDocumentId('validate')).toBe(false);
    expect(isValidPolicyDocumentId('Validate')).toBe(false);
    expect(isValidPolicyDocumentId('.')).toBe(false);
    expect(isValidPolicyDocumentId('..')).toBe(false);
    expect(isValidPolicyDocumentId('role-validate')).toBe(true);

    expect(isValidRoleId('.')).toBe(false);
    expect(isValidRoleId('..')).toBe(false);
    expect(isValidRoleId('team:coder-1')).toBe(true);

    let docErr: unknown;
    try {
      backend.upsertPolicyDocument('validate', {
        layer: 'role',
        source: '@id("r") permit(principal, action, resource);',
      });
    } catch (err) {
      docErr = err;
    }
    expect(docErr).toBeInstanceOf(GrimselApiError);
    expect((docErr as GrimselApiError).status).toBe(400);
    expect((docErr as GrimselApiError).code).toBe('INVALID_EVENT_PAYLOAD');

    let roleErr: unknown;
    try {
      backend.upsertRegistryRole('..', { parent_roles: [] });
    } catch (err) {
      roleErr = err;
    }
    expect(roleErr).toBeInstanceOf(GrimselApiError);
    expect((roleErr as GrimselApiError).code).toBe('REGISTRY_VALIDATION_ERROR');

    // 3. Exact ASCII code-unit sort order matching Rust String::cmp
    const sorted = sortPolicyDocuments([
      { id: 'a_doc', layer: 'role' as const, priority: 0 },
      { id: 'Z-doc', layer: 'role' as const, priority: 0 },
      { id: 'a-doc', layer: 'role' as const, priority: 0 },
    ]);
    expect(sorted.map((d) => d.id)).toEqual(['Z-doc', 'a-doc', 'a_doc']);

    // 4. Rust-parity verbatim bundle assembly & lossless round-trip preserving trailing blank lines
    const docs = [
      { id: 'doc-a', layer: 'global' as const, priority: 0, enabled: true, source: 'line1\n\n' },
      { id: 'doc-b', layer: 'role' as const, priority: 0, enabled: true, source: 'lineB' },
      { id: 'doc-c', layer: 'resource' as const, priority: 0, enabled: true, source: 'lineC\n' },
    ];
    const assembled = assemblePolicyDocuments(docs);
    const expectedExact =
      '// === policy-document: doc-a (layer=global, priority=0) ===\n' +
      'line1\n\n' +
      '\n' +
      '// === policy-document: doc-b (layer=role, priority=0) ===\n' +
      'lineB' +
      '\n\n' +
      '// === policy-document: doc-c (layer=resource, priority=0) ===\n' +
      'lineC\n';
    expect(assembled.source).toBe(expectedExact);
    expect(assembled.documentSpans).toEqual([
      { id: 'doc-a', name: 'doc-a', start_line: 1, end_line: 3 },
      { id: 'doc-b', name: 'doc-b', start_line: 5, end_line: 6 },
      { id: 'doc-c', name: 'doc-c', start_line: 8, end_line: 9 },
    ]);

    const parsed = parseAssembledBundle(assembled.source);
    expect(parsed).not.toBeNull();
    expect(assemblePolicyDocuments(parsed!).source).toBe(expectedExact);
  });

  it('enforces Release Approval bindings & (C, D) monotonicity on endorseObject/declassifyObject and aligns analyzer DTOs', async () => {
    const backend = new MockGrimselBackend();

    // 1. Verification bundle includes schema_version
    const bundle = backend.getVerificationBundle();
    expect(bundle.schema_version).toBe('2.0.0');

    // 2. issueReleaseApproval rejects empty content_sha256
    expect(() =>
      backend.issueReleaseApproval({
        object_id: 'inode:1:1:0',
        content_sha256: '',
        to_label: { conf: [], integ: [] },
        ttl_secs: 300,
      }),
    ).toThrow(/content_sha256/i);

    // 3. declassifyObject rejects integrity stripping (to_integ != from_integ)
    const readyComp = backend.listCompletions().completions.find((c) => c.effective_integ.length > 0);
    if (readyComp) {
      const badApr = backend.issueReleaseApproval({
        object_id: readyComp.object_ref,
        action: 'taint:declassify',
        workspace_id: readyComp.workspace_id,
        object_version: readyComp.object_version,
        content_sha256: readyComp.content_sha256,
        to_label: { conf: [], integ: [] },
        ttl_secs: 300,
      });
      expect(() =>
        backend.declassifyObject({
          object_id: readyComp.object_ref,
          workspace_id: readyComp.workspace_id,
          object_version: readyComp.object_version,
          content_sha256: readyComp.content_sha256,
          from_label: { conf: readyComp.effective_conf, integ: readyComp.effective_integ },
          to_label: { conf: [], integ: [] },
          requester: readyComp.producer_id,
          reason: 'illegal integ strip',
          release_approval: badApr.release_approval,
        }),
      ).toThrow(/to_integ == from_integ/i);

      // 4. endorseObject rejects wrong to_label binding & preserves nonce on failure, then succeeds with valid binding
      const wrongEndorseApr = backend.issueReleaseApproval({
        object_id: readyComp.object_ref,
        action: 'taint:endorse',
        workspace_id: readyComp.workspace_id,
        object_version: readyComp.object_version,
        content_sha256: readyComp.content_sha256,
        to_label: { conf: [], integ: [...readyComp.effective_integ] },
        ttl_secs: 300,
      });
      expect(() =>
        backend.endorseObject({
          object_id: readyComp.object_ref,
          workspace_id: readyComp.workspace_id,
          object_version: readyComp.object_version,
          content_sha256: readyComp.content_sha256,
          remove_defects: [...readyComp.effective_integ],
          requester: readyComp.producer_id,
          reason: 'wrong to_label',
          release_approval: wrongEndorseApr.release_approval,
        }),
      ).toThrow(/to_label does not match/i);

      const validEndorseApr = backend.issueReleaseApproval({
        object_id: readyComp.object_ref,
        action: 'taint:endorse',
        workspace_id: readyComp.workspace_id,
        object_version: readyComp.object_version,
        content_sha256: readyComp.content_sha256,
        to_label: { conf: [...readyComp.effective_conf], integ: [] },
        ttl_secs: 300,
      });
      const endorsed = backend.endorseObject({
        object_id: readyComp.object_ref,
        workspace_id: readyComp.workspace_id,
        object_version: readyComp.object_version,
        content_sha256: readyComp.content_sha256,
        remove_defects: [...readyComp.effective_integ],
        requester: readyComp.producer_id,
        reason: 'valid endorse',
        release_approval: validEndorseApr.release_approval,
      });
      expect(endorsed.label.conf).toEqual(readyComp.effective_conf);
      expect(endorsed.label.integ).toEqual([]);

      // Replaying endorse approval fails
      expect(() =>
        backend.endorseObject({
          object_id: readyComp.object_ref,
          workspace_id: readyComp.workspace_id,
          object_version: readyComp.object_version,
          content_sha256: readyComp.content_sha256,
          remove_defects: [...readyComp.effective_integ],
          requester: readyComp.producer_id,
          reason: 'replay endorse',
          release_approval: validEndorseApr.release_approval,
        }),
      ).toThrow(/already been consumed/i);
    }

    // 5. Perimeter job populates check_id, syncs violations to findingsStore, and populates AnalyzerJobStatus fields
    const sub = backend.submitAnalyzerJob({
      kind: 'perimeter',
      policy: '@id("open") permit (principal, action == Box::Action::"shell:exec", resource);',
      model_hash: 'sha256:test-model',
    });
    const status = await new Promise<ReturnType<MockGrimselBackend['getAnalyzerJob']>>((resolve) => {
      const ac = new AbortController();
      backend.subscribeJobStream(
        sub.job_id,
        (evt) => {
          if (evt.event === 'done') {
            ac.abort();
            resolve(evt.data as ReturnType<MockGrimselBackend['getAnalyzerJob']>);
          }
        },
        ac.signal,
      );
    });
    // Caller-supplied model_hash on a non-live custom policy is discarded with a warning,
    // matching grimsel-analyzer-service verification semantics.
    expect(status.model_hash).toBeNull();
    expect(status.warnings?.some((w) => w.includes('Ignoring caller-supplied model_hash'))).toBe(
      true,
    );
    expect(status.gate_passed).toBe(false);
    expect(status.created_at_ns).toBeGreaterThan(0);
    expect(status.finished_at_ns).toBeGreaterThan(0);

    const perimFindings = backend
      .listFindings()
      .filter((f) => f.source === 'perimeter' && f.kind?.startsWith('PerimeterViolation:'));
    expect(perimFindings.length).toBeGreaterThan(0);
    expect(perimFindings[0].check_id).toBeTruthy();

    // 6. explainPolicy returns span and preamble for temporal policies
    const explained = backend.explainPolicy(backend.getPolicies().source);
    expect(explained.rules.length).toBeGreaterThan(0);
    expect(explained.rules[0].span).toBeDefined();

    // 7. Missing policy/finding/job all return NOT_FOUND
    for (const fn of [
      () => backend.getPolicyHistoryDetail(99999),
      () => backend.patchFinding('nonexistent', { status: 'archived' }),
      () => backend.getAnalyzerJob('job_missing'),
      () => backend.cancelAnalyzerJob('job_missing'),
    ]) {
      try {
        fn();
        expect.unreachable('expected NOT_FOUND');
      } catch (err) {
        expect(err).toBeInstanceOf(GrimselApiError);
        expect((err as GrimselApiError).code).toBe('NOT_FOUND');
      }
    }
  });
});
