import { afterEach, describe, expect, it, vi } from 'vitest';
import { GrimselApiClient } from '../lib/apiClient';
import { validateHttpUrl } from '../lib/urlValidation';
import { MockGrimselBackend } from '../mock/mockBackend';
import { GrimselApiError } from '../types/api';
import { syntheticKey } from './testHelpers';

describe('GrimselApiClient Live Golden Fixtures, Security & Hybrid mode', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('parses real dbox-proto golden fixtures: groups budget, validatePolicies, resetAgentRisk, 503 poisoned health, and 3-state agent keys', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const client = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: syntheticKey('adm', '1'),
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });

    // 1. GET /v1/groups real Rust wire fields (egress_budget_* + null unconfigured group)
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          groups: [
            {
              group_id: 'team-dev',
              active_agents: 2,
              online_agents: 1,
              retained_events: 10,
              max_retained_events: 1000,
              retained_bytes: 512,
              max_retained_bytes: 65536,
              egress_budget_used_bytes: 900,
              egress_budget_reserved_bytes: 50,
              egress_budget_max_bytes: 1000,
            },
            {
              group_id: 'no-quota',
              active_agents: 1,
              online_agents: 0,
              retained_events: 0,
              max_retained_events: 1000,
              retained_bytes: 0,
              max_retained_bytes: 65536,
            },
          ],
        }),
        { status: 200 },
      ),
    );
    const groups = await client.listGroups();
    expect(groups[0].egress_budget_used_bytes).toBe(900);
    expect(groups[0].egress_budget_reserved_bytes).toBe(50);
    expect(groups[0].egress_budget_max_bytes).toBe(1000);
    expect(groups[1].egress_budget_max_bytes).toBeNull();

    // 2. POST /v1/policies/validate real Rust PolicyReplayDiffSample + server assembled_source & document_spans
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          valid: true,
          errors: [],
          warnings: [],
          rule_count: 3,
          stable_ids: true,
          rules: [{ id: 'r1', revision: '1' }],
          model_hash: 'sha256:model77',
          assembled_source: '@id("r1") permit(principal, action, resource);',
          document_spans: [{ id: 'default', name: 'default', start_line: 1, end_line: 1 }],
          replay_diff: {
            evaluated_requests: 12,
            newly_denied: 1,
            newly_allowed: 0,
            samples: [
              {
                offset: 77,
                ts_ns: 1734160000000000000,
                group_id: 'team-dev',
                agent_id: 'agent-a',
                action: 'http:request',
                request_id: 'req-77',
                input: { host: 'evil.com' },
                old_decision: 'allow',
                new_decision: 'deny',
                old_policies: ['http_request'],
                new_policies: ['global_ifc_conf_egress_guard'],
              },
            ],
          },
        }),
        { status: 200 },
      ),
    );
    const valRes = await client.validatePolicies({ source: 'permit(...);', replay_diff: true });
    expect(valRes.model_hash).toBe('sha256:model77');
    expect(valRes.document_spans?.[0].id).toBe('default');
    expect(valRes.replay_diff?.samples[0].offset).toBe(77);
    expect(valRes.replay_diff?.samples[0].old_policies).toEqual(['http_request']);
    expect(valRes.replay_diff?.samples[0].new_policies).toEqual(['global_ifc_conf_egress_guard']);

    // 3. POST /v1/agent/{id}/risk/reset real Rust `{ agent_id, previous_risk, risk, quarantined }`
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          agent_id: 'agent-r',
          previous_risk: 4,
          risk: 0,
          quarantined: true,
        }),
        { status: 200 },
      ),
    );
    const resetRes = await client.resetAgentRisk('agent-r');
    expect(resetRes).toMatchObject({
      agent_id: 'agent-r',
      previous_risk: 4,
      risk: 0,
      quarantined: true,
    });

    // 4. GET /v1/health HTTP 503 with poisoned=true HealthResponse body
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: 'poisoned',
          generation: 12,
          policy_hash: 'sha256:dead',
          model_hash: 'sha256:model-dead',
          retained_events: 5,
          retention_secs: 3600,
          poisoned: true,
        }),
        { status: 503 },
      ),
    );
    const health = await client.getDboxHealth();
    expect(health.poisoned).toBe(true);
    expect(health.status).toBe('poisoned');
    expect(health.model_hash).toBe('sha256:model-dead');

    // 5. GET /v1/keys 3 states (active / expired / revoked) + omitted expires_at_ns
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          keys: [
            {
              key_id: 'key_a',
              agent_id: 'a1',
              workspace_id: 'ws-1',
              group_id: 'ws-1',
              roles: ['coder'],
              require_delegation: true,
              created_at_ns: 1,
              revoked: false,
              status: 'active',
            },
            {
              key_id: 'key_e',
              agent_id: 'a2',
              workspace_id: 'ws-1',
              group_id: 'ws-1',
              roles: ['reviewer'],
              require_delegation: false,
              created_at_ns: 1,
              expires_at_ns: 2,
              revoked: false,
              status: 'expired',
            },
            {
              key_id: 'key_r',
              agent_id: 'a3',
              workspace_id: 'ws-1',
              group_id: 'ws-1',
              roles: [],
              require_delegation: false,
              created_at_ns: 1,
              revoked: true,
              status: 'revoked',
            },
          ],
        }),
        { status: 200 },
      ),
    );
    const keys = await client.listKeys();
    expect(keys.map((k) => k.status)).toEqual(['active', 'expired', 'revoked']);
    expect(keys[0].expires_at_ns).toBeNull();
    expect(keys[0].require_delegation).toBe(true);

    // 6. PUT /v1/policies 409 conflict
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: 'POLICY_GENERATION_CONFLICT',
            message: 'stale generation',
            details: ['current=13'],
          },
        }),
        { status: 409 },
      ),
    );
    await expect(
      client.putPolicies({ source: 'permit(principal, action, resource);', expected_generation: 12 }),
    ).rejects.toMatchObject({
      status: 409,
      code: 'POLICY_GENERATION_CONFLICT',
    } satisfies Partial<GrimselApiError>);
  });

  it('never leaks dbox adminToken to cross-origin analyzer-service and blocks javascript: URLs', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            status: 'ok',
            cvc5_available: true,
            active_jobs: 0,
            queued_jobs: 0,
            max_concurrency: 4,
          }),
          { status: 200 },
        ),
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    // Cross-origin analyzer without dedicated analyzerApiToken must NOT receive dbox adminToken
    const client = new GrimselApiClient({
      dboxBaseUrl: 'https://dbox.internal:8080/v1',
      analyzerBaseUrl: 'https://analyzer.other-domain.example/v1/analyzer',
      adminToken: 'dbox-super-secret',
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });

    await client.getAnalyzerHealth();
    const analyzerHeaders = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    expect(analyzerHeaders.Authorization).toBeUndefined();

    // Dedicated analyzerApiToken IS sent to cross-origin analyzer
    client.updateConfig({ ...client.getConfig(), analyzerApiToken: 'analyzer-scoped-key' });
    await client.getAnalyzerHealth();
    const analyzerHeadersWithKey = fetchMock.mock.calls[1][1].headers as Record<string, string>;
    expect(analyzerHeadersWithKey.Authorization).toBe('Bearer analyzer-scoped-key');

    // Dangerous javascript: / protocol-relative URLs are strictly rejected
    expect(validateHttpUrl('javascript:alert(1)').valid).toBe(false);
    expect(validateHttpUrl('//evil.example/api').valid).toBe(false);
    expect(validateHttpUrl('data:text/html,hi').valid).toBe(false);
    expect(validateHttpUrl('/api/dbox').valid).toBe(true);
    expect(validateHttpUrl('https://grimsel.local:8000/api/dbox').valid).toBe(true);

    client.updateConfig({ ...client.getConfig(), dboxBaseUrl: 'javascript:alert(1)' });
    await expect(client.getDboxHealth()).rejects.toMatchObject({ code: 'INVALID_ENDPOINT_URL' });
  });

  it('supports hybrid mode: dbox-server Live while analyzer-service falls back to Mock', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          status: 'ok',
          generation: 20,
          policy_hash: 'sha256:abc',
          model_hash: 'sha256:m20',
          retained_events: 10,
          retention_secs: 3600,
          poisoned: false,
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: false,
        analyzerFallbackMock: true,
      },
      new MockGrimselBackend(),
    );

    const dboxHealth = await client.getDboxHealth();
    expect(dboxHealth.generation).toBe(20);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const analyzerPresets = await client.getPresets();
    expect(analyzerPresets.some((p) => p.id === 'grimsel-standard')).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('calls unified Registry, Verification Bundle, Completions, Approvals, Keys, and structured Agent Controls with exact Rust wire contracts', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const client = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: syntheticKey('adm', 'test'),
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });

    const jsonResp = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), { status });

    // 1. GET /v1/registry
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        generation: 12,
        registry_hash: 'sha256:reg12',
        model_hash: 'sha256:model12',
        registry: {
          roles: { coder: ['reviewer'], reviewer: [] },
          agents: [
            {
              id: 'oh-agent-alpha-01',
              roles: ['coder'],
              workspaces: { 'team-dev': ['coder'], 'prod-release': ['reviewer'] },
              require_delegation: false,
            },
          ],
          resources: [
            {
              id: 'env-secrets',
              match: ['fs:/workspace/**/.env'],
              tags: ['secret:cred', 'res:secrets'],
              shared: false,
            },
          ],
        },
        effective_roles: { coder: ['coder', 'reviewer'], reviewer: ['reviewer'] },
        effective_resources: [
          {
            id: 'env-secrets',
            tags: ['secret:cred', 'res:secrets'],
            conf_tags: ['secret:cred'],
            integ_tags: [],
            policy_tags: ['res:secrets'],
            shared: false,
            match_count: 1,
          },
        ],
      }),
    );
    const reg = await client.getRegistry();
    expect(reg.registry.resources[0].match).toEqual(['fs:/workspace/**/.env']);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/dbox/registry');

    // 2. PUT /v1/registry/agents/{id}
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        generation: 13,
        registry_hash: 'sha256:reg13',
        model_hash: 'sha256:model13',
        policy_hash: 'sha256:pol13',
        registry: reg.registry,
        warnings: [],
      }),
    );
    const putAgentRes = await client.upsertRegistryAgent('svc-worker', {
      id: 'svc-worker',
      roles: ['reviewer'],
      workspaces: { 'team-dev': ['coder'] },
      require_delegation: true,
      expected_generation: 12,
    });
    expect(putAgentRes.generation).toBe(13);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/dbox/registry/agents/svc-worker');
    expect(fetchMock.mock.calls[1][1].method).toBe('PUT');

    // 3. PUT /v1/registry/resources/{id} sends JSON key `match`
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        generation: 14,
        registry_hash: 'sha256:reg14',
        model_hash: 'sha256:model14',
        policy_hash: 'sha256:pol14',
        registry: reg.registry,
        warnings: [],
      }),
    );
    await client.upsertRegistryResource('shared-kv', {
      id: 'shared-kv',
      match: ['kv:shared/*'],
      tags: ['res:shared-kv'],
      shared: true,
      enum_values: ['ok', 'fail'],
      max_bits: 2,
      expected_generation: 13,
    });
    const sentResourceBody = JSON.parse(fetchMock.mock.calls[2][1].body as string);
    expect(sentResourceBody.match).toEqual(['kv:shared/*']);
    expect(sentResourceBody.shared).toBe(true);
    expect(sentResourceBody.enum_values).toEqual(['ok', 'fail']);
    expect(fetchMock.mock.calls[2][0]).toBe('/api/dbox/registry/resources/shared-kv');

    // 4. PUT /v1/registry/roles/{id} & POST /v1/registry/rollback
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        role: { role_id: 'auditor', description: '', parent_roles: ['reviewer'], assigned_agents: [] },
        generation: 15,
        registry_hash: 'sha256:reg15',
        model_hash: 'sha256:model15',
        policy_hash: 'sha256:pol15',
        registry: reg.registry,
        warnings: [],
      }),
    );
    const putRole = await client.upsertRegistryRole('auditor', {
      parent_roles: ['reviewer'],
      expected_generation: 14,
    });
    expect(putRole.role.role_id).toBe('auditor');
    expect(fetchMock.mock.calls[3][0]).toBe('/api/dbox/registry/roles/auditor');

    fetchMock.mockResolvedValueOnce(
      jsonResp({
        generation: 16,
        restored_from: 12,
        policy_hash: 'sha256:pol12',
        model_hash: 'sha256:model12',
        rule_count: 10,
        replayed_events: 5,
      }),
    );
    const rbRes = await client.rollbackRegistry({ target_generation: 12, expected_generation: 15 });
    expect(rbRes.restored_from).toBe(12);
    expect(fetchMock.mock.calls[4][0]).toBe('/api/dbox/registry/rollback');

    // 5. GET /v1/verification/bundle
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        generation: 16,
        model_hash: 'sha256:model12',
        registry_hash: 'sha256:reg12',
        policy_hash: 'sha256:pol12',
        schema_hash: 'sha256:sch12',
        assembled_source: '// assembled',
        documents: [],
        document_spans: [
          { id: 'global-guardrails', name: 'Global Guardrails', start_line: 1, end_line: 10 },
        ],
        schema_cedar: 'namespace Box {}',
        registry: reg.registry,
        effective_roles: reg.effective_roles,
        effective_resources: reg.effective_resources,
        runtime_controls: {
          max_objects: 10000,
          max_task_ttl_secs: 3600,
          spread_alert_threshold: 0.7,
          risk_threshold: 5,
          risk_window_secs: 300,
          egress_budget_max_bytes: 1048576,
          egress_budget_window_secs: 3600,
          retention_secs: 86400,
        },
      }),
    );
    const bundle = await client.getVerificationBundle();
    expect(bundle.model_hash).toBe('sha256:model12');
    expect(bundle.document_spans[0].id).toBe('global-guardrails');
    expect(bundle.runtime_controls.risk_threshold).toBe(5);
    expect(fetchMock.mock.calls[5][0]).toBe('/api/dbox/verification/bundle');

    // 6. GET /v1/operations/completions & PATCH status & GET /v1/operations/{request_id}
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        completions: [
          {
            completion_id: 7,
            request_id: 'req-out-7',
            workspace_id: 'team-dev',
            producer_id: 'oh-agent-alpha-01',
            object_ref: 'file:/workspace/outbox/report.md',
            object_version: 3,
            path: '/workspace/outbox/report.md',
            content_sha256: 'a'.repeat(64),
            effective_conf: ['secret:cred'],
            effective_integ: ['untrusted:web'],
            effective_conf_classes: ['secret'],
            effective_integ_classes: ['untrusted'],
            review_status: 'Rejected',
            review_reason: 'secret pattern found',
            reviewer_id: 'redactor-01',
            model_hash: 'sha256:model12',
            created_at_ns: 100,
            updated_at_ns: 200,
          },
        ],
        latest_completion_id: 7,
      }),
    );
    const comps = await client.listCompletions({ status: 'Rejected' });
    expect(comps.completions[0].object_version).toBe(3);
    expect(comps.completions[0].review_status).toBe('Rejected');
    expect(fetchMock.mock.calls[6][0]).toBe('/api/dbox/operations/completions?status=Rejected');

    fetchMock.mockResolvedValueOnce(
      jsonResp({
        ...comps.completions[0],
        review_status: 'Scanning',
      }),
    );
    const patchedComp = await client.patchCompletionStatus(7, {
      status: 'Scanning',
      object_version: 3,
    });
    expect(patchedComp.review_status).toBe('Scanning');
    expect(fetchMock.mock.calls[7][0]).toBe('/api/dbox/operations/completions/7/status');
    expect(fetchMock.mock.calls[7][1].method).toBe('PATCH');

    fetchMock.mockResolvedValueOnce(
      jsonResp({
        request_id: 'req-out-7',
        state: 'Settled',
        decisions: [],
        completions: comps.completions,
        releases: [],
        events: [],
      }),
    );
    const opTrace = await client.getOperationTrace('req-out-7');
    expect(opTrace.state).toBe('Settled');
    expect(fetchMock.mock.calls[8][0]).toBe('/api/dbox/operations/req-out-7');

    // 7. POST /v1/approvals & POST /v1/keys & POST /v1/delegate/root
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        release_approval: 'grl_apr_v3_token',
        nonce: 'nonce-v3',
        expires_at_ns: 9999,
        action: 'taint:declassify',
        workspace_id: 'team-dev',
        object_version: 3,
      }),
    );
    const appr = await client.issueReleaseApproval({
      object_id: 'file:/workspace/outbox/report.md',
      action: 'taint:declassify',
      workspace_id: 'team-dev',
      object_version: 3,
      content_sha256: 'a'.repeat(64),
      to_label: { conf: [], integ: ['untrusted:web'] },
      ttl_secs: 300,
    });
    expect(appr.release_approval).toBe('grl_apr_v3_token');
    expect(appr.object_version).toBe(3);
    expect(fetchMock.mock.calls[9][0]).toBe('/api/dbox/approvals');

    const agentSecret = syntheticKey('agt', 'secret');
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        key_id: 'key_new',
        key: agentSecret,
        agent_id: 'a1',
        workspace_id: 'team-dev',
        group_id: 'team-dev',
        roles: ['reviewer'],
        require_delegation: false,
      }),
    );
    const createdKey = await client.createKey({
      agent_id: 'a1',
      workspace_id: 'team-dev',
      roles: ['reviewer'],
      require_delegation: false,
    });
    expect(createdKey.key).toBe(agentSecret);
    expect(fetchMock.mock.calls[10][0]).toBe('/api/dbox/keys');

    // 8. Structured Agent Controls: DELETE /v1/agent/{id}/quarantine & POST /v1/task/{task_id}/close
    fetchMock.mockResolvedValueOnce(
      jsonResp({ agent_id: 'a1', quarantined: false, risk: 0 }),
    );
    await client.unquarantineAgent('a1');
    expect(fetchMock.mock.calls[11][0]).toBe('/api/dbox/agent/a1/quarantine');
    expect(fetchMock.mock.calls[11][1].method).toBe('DELETE');

    fetchMock.mockResolvedValueOnce(
      jsonResp({ task_id: 'task-42', closed: true, affected_agents: ['a1'] }),
    );
    const closedTask = await client.closeTask('task-42');
    expect(closedTask.closed).toBe(true);
    expect(fetchMock.mock.calls[12][0]).toBe('/api/dbox/task/task-42/close');

    // 9. Agents with structured restrictions & Audits without flow_ok
    fetchMock.mockResolvedValueOnce(
      jsonResp({
        agents: [
          {
            agent_id: 'a1',
            workspace_id: 'team-dev',
            group_id: 'team-dev',
            status: 'online',
            last_seen_ns: 10,
            policy_generation: 16,
            risk: 2,
            quarantined: true,
            restrictions: [
              { source: 'admin', reason: 'manual check' },
              { source: 'task_ttl', reason: 'expired', scope: 'task-42' },
            ],
            deny_count: 1,
            roles: ['coder'],
          },
        ],
      }),
    );
    const agents = await client.listAgents();
    expect(agents[0].restrictions).toHaveLength(2);
    expect(agents[0].restrictions[0].source).toBe('admin');
    expect(agents[0].restrictions[1].scope).toBe('task-42');

    fetchMock.mockResolvedValueOnce(
      jsonResp({
        items: [
          {
            audit_id: 99,
            ts_ns: 1000,
            request_id: 'req-99',
            group_id: 'team-dev',
            agent_id: 'a1',
            action: 'http:request',
            input: { host: 'evil.example' },
            decision: 'Deny',
            determining_policies: ['global_ifc_conf_egress_guard'],
            errors: [],
            generation: 16,
            policy_hash: 'sha256:h',
            model_hash: 'sha256:m16',
            roles: ['coder'],
            resource_tags: ['res:internal-net'],
            taints: {
              conf: ['secret:cred'],
              integ: ['untrusted:web'],
              conf_classes: ['secret'],
              integ_classes: ['untrusted'],
              payload_conf_classes: ['secret'],
              payload_integ_classes: ['untrusted'],
              risk: 2,
            },
          },
        ],
      }),
    );
    const audits = await client.queryAuditDecisions({ decision: 'deny' });
    expect(audits.items[0].model_hash).toBe('sha256:m16');
    expect(audits.items[0].taints?.payload_conf_classes).toEqual(['secret']);
    expect('flow_ok' in (audits.items[0].taints || {})).toBe(false);
  });
});
