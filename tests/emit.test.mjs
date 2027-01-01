import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import {
  buildCanonicalPayload,
  canonicalizeJson,
  computeScopeSealHash,
  detectProviderPrefix,
  extractJiraIssueKey,
  fetchGitLabMrMetadata,
  resolveEffectiveReview,
  sendWithRetry,
  signWebhookBody,
} from '../src/emit.mjs';

test('computeScopeSealHash matches exact RFC 8785 JCS SHA-256 vector', () => {
  const input = { summary: 'TLS 1.3', description: 'Upgrade cipher', rollbackPlan: 'Revert tag' };
  const expectedJson = '{"description":"Upgrade cipher","rollbackPlan":"Revert tag","summary":"TLS 1.3"}';
  assert.equal(canonicalizeJson(input), expectedJson);
  const expectedHash = createHash('sha256').update(expectedJson, 'utf8').digest('hex');
  assert.equal(computeScopeSealHash(input), expectedHash);
});

test('resolveEffectiveReview revokes earlier approvals superseded by CHANGES_REQUESTED or DISMISSED', () => {
  const dismissed = resolveEffectiveReview([
    { state: 'APPROVED', submitted_at: '2026-12-01T10:00:00Z', commit_id: 'aaa', user: { login: 'alice', type: 'User' } },
    { state: 'DISMISSED', submitted_at: '2026-12-01T11:00:00Z', commit_id: 'bbb', user: { login: 'alice', type: 'User' } },
  ]);
  assert.equal(dismissed.reviewState, 'NONE');

  const blocked = resolveEffectiveReview([
    { state: 'APPROVED', submitted_at: '2026-12-01T10:00:00Z', commit_id: 'aaa', user: { login: 'alice', type: 'User' } },
    { state: 'CHANGES_REQUESTED', submitted_at: '2026-12-01T10:30:00Z', commit_id: 'aaa', user: { login: 'bob', type: 'User' } },
  ]);
  assert.equal(blocked.reviewState, 'CHANGES_REQUESTED');

  const reapproved = resolveEffectiveReview([
    { state: 'CHANGES_REQUESTED', submitted_at: '2026-12-01T10:00:00Z', commit_id: 'aaa', user: { login: 'bob', type: 'User' } },
    { state: 'APPROVED', submitted_at: '2026-12-01T11:00:00Z', commit_id: 'bbb', user: { login: 'bob', type: 'User' } },
  ]);
  assert.equal(reapproved.reviewState, 'APPROVED');
  assert.equal(reapproved.reviewerLogin, 'bob');
  assert.equal(reapproved.reviewedHeadSha, 'bbb');
});

test('extractJiraIssueKey resolves priority order cleanly', () => {
  assert.equal(
    extractJiraIssueKey({ explicit: 'SEC-99', prTitle: 'PAY-12 fix', branch: 'feat/OPS-1', commitMessage: 'chore' }),
    'SEC-99'
  );
  assert.equal(
    extractJiraIssueKey({ explicit: '', prTitle: 'PAY-142: TLS 1.3 cipher order', branch: 'main', commitMessage: '' }),
    'PAY-142'
  );
  assert.equal(
    extractJiraIssueKey({ explicit: '', prTitle: 'no key here', branch: 'hotfix/BILL-7-vat', commitMessage: '' }),
    'BILL-7'
  );
  assert.equal(extractJiraIssueKey({ explicit: '', prTitle: '', branch: '', commitMessage: 'fix typo' }), 'UNLINKED-0');
});

test('buildCanonicalPayload emits exact 5-stage schema + ciStatus + RFC 8785 scopeSealHash', () => {
  const payload = buildCanonicalPayload({
    deliveryId: 'gha-123-deadbeef',
    windowId: 'WIN-2026-Q4-PROD',
    environment: 'production',
    changeCategory: 'STANDARD',
    repoFullName: 'acme/payments',
    commitSha: 'a'.repeat(40),
    gitTreeSha: 'b'.repeat(40),
    parentShas: ['c'.repeat(40)],
    jiraIssueKey: 'PAY-142',
    rollbackPlan: 'Revert Helm tag',
    artifactDigest: 'sha256:abc',
    ciStatus: 'PASSED',
    deploymentId: 'gha-123',
    deployerId: 'github-actions',
    deployerName: 'GitHub Actions',
    nowIso: '2026-12-31T18:00:00.000Z',
    prMeta: {
      prNumber: 42,
      prTitle: 'PAY-142: enforce TLS 1.3',
      prHeadShaAtMerge: 'd'.repeat(40),
      prMergeSha: 'a'.repeat(40),
      prMergedAtUtc: '2026-12-31T17:55:00.000Z',
      authorLogin: 'alice',
      authorType: 'User',
      reviewerLogin: 'bob',
      reviewerType: 'User',
      reviewState: 'APPROVED',
      reviewedHeadSha: 'd'.repeat(40),
      reviewedAtUtc: '2026-12-31T17:50:00.000Z',
    },
    commitMessage: '',
    authorLogin: 'alice',
  });

  assert.equal(payload.eventType, 'CHANGE_DEPLOYED');
  assert.equal(payload.payload.jiraSpine.tenantIssueVerified, false);
  assert.equal(payload.payload.ciCdDeploy.hmacVerified, false);
  assert.equal(payload.payload.ciCdDeploy.ciStatus, 'PASSED');
  assert.equal(
    payload.payload.jiraSpine.scopeSealHash,
    computeScopeSealHash({
      summary: payload.payload.jiraSpine.summary,
      description: payload.payload.jiraSpine.description,
      rollbackPlan: payload.payload.jiraSpine.rollbackPlan,
    })
  );
});

test('sendWithRetry signs HMAC-SHA256, retries 503 to 202, and rejects 401', async () => {
  const secret = 'test_webhook_secret_min_16_chars';
  let hits = 0;
  let lastVerified = false;
  let mode = 'retry_then_202';

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const ts = req.headers['x-gitchain-timestamp'];
      const sig = req.headers['x-gitchain-signature'];
      const expected = 'sha256=' + createHmac('sha256', secret).update(`${ts}.${raw}`).digest('hex');
      lastVerified = sig === expected;
      hits++;
      if (mode === 'retry_then_202' && hits === 1) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end('{"error":"ledger_contention_retry"}');
      } else if (mode === 'unauth') {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end('{"error":"invalid_hmac_or_timestamp"}');
      } else {
        res.writeHead(202, { 'content-type': 'application/json' });
        res.end('{"status":"accepted"}');
      }
    });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const url = `http://127.0.0.1:${port}/webhook`;

  try {
    const okRes = await sendWithRetry({
      url,
      secret,
      payload: { hello: 'world' },
      baseDelayMs: 5,
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 202);
    assert.equal(okRes.attempts, 2);
    assert.equal(lastVerified, true);

    mode = 'unauth';
    hits = 0;
    const failRes = await sendWithRetry({
      url,
      secret,
      payload: { hello: 'world' },
      baseDelayMs: 5,
    });
    assert.equal(failRes.ok, false);
    assert.equal(failRes.status, 401);
    assert.equal(failRes.attempts, 1);

    const check = signWebhookBody(secret, 1700000000, '{"a":1}');
    assert.match(check.signature, /^sha256=[a-f0-9]{64}$/);
  } finally {
    server.close();
  }
});

test('detectProviderPrefix handles explicit override and CI env vars', () => {
  assert.equal(detectProviderPrefix({}), 'github');
  assert.equal(detectProviderPrefix({ GITLAB_CI: 'true' }), 'gitlab');
  assert.equal(detectProviderPrefix({ BITBUCKET_BUILD_NUMBER: '12' }), 'bitbucket');
  assert.equal(detectProviderPrefix({ TF_BUILD: 'True' }), 'ado');
  assert.equal(detectProviderPrefix({ GITLAB_CI: 'true', GITCHAIN_PROVIDER: 'GitHub:' }), 'github');
});

test('fetchGitLabMrMetadata resolves MR details and approver cleanly', async () => {
  const calls = [];
  const mockFetch = async (url, opts) => {
    calls.push({ url, headers: opts.headers });
    if (url.endsWith('/merge_requests')) {
      return {
        ok: true,
        json: async () => [
          {
            iid: 88,
            title: 'PAY-88: GitLab MR test',
            sha: '1'.repeat(40),
            merge_commit_sha: '2'.repeat(40),
            merged_at: '2026-12-31T18:00:00Z',
            author: { username: 'gl-alice' },
          },
        ],
      };
    }
    return {
      ok: true,
      json: async () => ({ approved_by: [{ user: { username: 'gl-bob' } }] }),
    };
  };

  const res = await fetchGitLabMrMetadata({
    apiBase: 'https://gitlab.example.com/api/v4/',
    projectId: 'acme/payments',
    commitSha: '2'.repeat(40),
    token: 'gl-secret-token',
    isJobToken: false,
    fetchFn: mockFetch,
  });

  assert.equal(res.prNumber, 88);
  assert.equal(res.authorLogin, 'gl-alice');
  assert.equal(res.reviewerLogin, 'gl-bob');
  assert.equal(res.reviewState, 'APPROVED');
  assert.equal(calls[0].headers['PRIVATE-TOKEN'], 'gl-secret-token');
  assert.match(calls[0].url, /projects\/acme%2Fpayments\/repository\/commits/);
});

test('buildCanonicalPayload applies providerPrefix, actor class overrides, and leaves rollbackPlan empty when unset', () => {
  const p = buildCanonicalPayload({
    deliveryId: 'ci-99-staging-aaaaaaaa',
    windowId: 'WIN-2026-Q4-PROD',
    environment: 'staging',
    changeCategory: 'STANDARD',
    repoFullName: 'acme/core',
    commitSha: 'a'.repeat(40),
    gitTreeSha: 'b'.repeat(40),
    parentShas: [],
    jiraIssueKey: 'PAY-50',
    rollbackPlan: '',
    artifactDigest: 'sha256:xyz',
    ciStatus: 'PASSED',
    deploymentId: 'ci-99-staging-aaaaaaaa',
    deployerId: 'gitlab-ci',
    deployerName: 'GitLab CI',
    nowIso: '2026-12-31T19:00:00.000Z',
    prMeta: {
      prNumber: 7,
      prTitle: 'PAY-50: test',
      prHeadShaAtMerge: 'a'.repeat(40),
      prMergeSha: 'a'.repeat(40),
      prMergedAtUtc: '2026-12-31T18:55:00.000Z',
      authorLogin: 'alice',
      authorType: 'User',
      reviewerLogin: 'bob',
      reviewerType: 'User',
      reviewState: 'APPROVED',
      reviewedHeadSha: 'a'.repeat(40),
      reviewedAtUtc: '2026-12-31T18:50:00.000Z',
    },
    commitMessage: '',
    authorLogin: 'alice',
    providerPrefix: 'gitlab',
    authorActorClassOverride: 'SUPERVISED_AGENT',
    reviewerActorClassOverride: 'HUMAN',
  });

  assert.equal(p.payload.gitPr.authorProviderId, 'gitlab:alice');
  assert.equal(p.payload.codeReview.reviewerProviderId, 'gitlab:bob');
  assert.equal(p.payload.gitPr.authorActorClass, 'SUPERVISED_AGENT');
  assert.equal(p.payload.jiraSpine.rollbackPlan, '');
});
