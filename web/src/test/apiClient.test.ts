import { afterEach, describe, expect, it, vi } from 'vitest';
import { GrimselApiClient } from '../lib/apiClient';
import { validateHttpUrl } from '../lib/urlValidation';
import { MockGrimselBackend } from '../mock/mockBackend';
import { GrimselApiError } from '../types/api';

describe('GrimselApiClient Live Golden Fixtures, Security & Hybrid mode', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('parses real dbox-proto golden fixtures: groups budget, validatePolicies, resetAgentRisk, 503 poisoned health, and 3-state tokens', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const client = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: 'tok-admin-1',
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

    // 2. POST /v1/policies/validate real Rust PolicyReplayDiffSample (offset, old_policies, new_policies)
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          valid: true,
          errors: [],
          warnings: [],
          rule_count: 3,
          stable_ids: true,
          rules: [{ id: 'r1', revision: '1' }],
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
                new_policies: ['ifc_sink_flow_control'],
              },
            ],
          },
        }),
        { status: 200 },
      ),
    );
    const valRes = await client.validatePolicies({ source: 'permit(...);', replay_diff: true });
    expect(valRes.replay_diff?.samples[0].offset).toBe(77);
    expect(valRes.replay_diff?.samples[0].old_policies).toEqual(['http_request']);
    expect(valRes.replay_diff?.samples[0].new_policies).toEqual(['ifc_sink_flow_control']);

    // 3. POST /v1/agent/{id}/risk/reset real Rust `{ agent_id, reset }`
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ agent_id: 'agent-r', reset: true }), { status: 200 }),
    );
    const resetRes = await client.resetAgentRisk('agent-r');
    expect(resetRes).toMatchObject({ agent_id: 'agent-r', reset: true });

    // 4. GET /v1/health HTTP 503 with poisoned=true HealthResponse body
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: 'poisoned',
          generation: 12,
          policy_hash: 'sha256:dead',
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

    // 5. GET /v1/tokens 3 states (active / expired / revoked) + omitted expires_at_ns
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          tokens: [
            {
              token_id: 'tok_a',
              agent_id: 'a1',
              group_id: 'g1',
              ambient: false,
              created_at_ns: 1,
              revoked: false,
              status: 'active',
            },
            {
              token_id: 'tok_e',
              agent_id: 'a2',
              group_id: 'g1',
              ambient: true,
              created_at_ns: 1,
              expires_at_ns: 2,
              revoked: false,
              status: 'expired',
            },
            {
              token_id: 'tok_r',
              agent_id: 'a3',
              group_id: 'g1',
              ambient: true,
              created_at_ns: 1,
              revoked: true,
              status: 'revoked',
            },
          ],
        }),
        { status: 200 },
      ),
    );
    const tokens = await client.listTokens();
    expect(tokens.map((t) => t.status)).toEqual(['active', 'expired', 'revoked']);
    expect(tokens[0].expires_at_ns).toBeNull();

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
});
