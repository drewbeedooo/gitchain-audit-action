#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const JIRA_KEY_RE = /\b([A-Z][A-Z0-9_]+-\d+)\b/;
const VALID_CI_STATUSES = new Set(['PASSED', 'FAILED', 'SKIPPED', 'UNKNOWN']);
const VALID_ACTOR_CLASSES = new Set(['HUMAN', 'BOT', 'SUPERVISED_AGENT', 'UNSUPERVISED_AGENT']);

function fetchTimeoutSignal(ms = 15000) {
  return typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
    ? AbortSignal.timeout(ms)
    : undefined;
}

export function detectProviderPrefix(env = process.env) {
  const explicit = String(env.GITCHAIN_PROVIDER || '').trim().toLowerCase().replace(/:$/, '');
  if (explicit) return explicit;
  if (env.GITLAB_CI) return 'gitlab';
  if (env.BITBUCKET_BUILD_NUMBER) return 'bitbucket';
  if (env.TF_BUILD) return 'ado';
  return 'github';
}

function utf16Compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) serializer
 * matching GitChain Audit Forge `src/core/canonicalJson.ts` byte-for-byte.
 */
export function canonicalizeJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new Error('Non-finite number in JCS');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value
      .map((el) =>
        el === undefined || typeof el === 'function' || typeof el === 'symbol'
          ? 'null'
          : canonicalizeJson(el)
      )
      .join(',')}]`;
  }
  const keys = Object.keys(value).sort(utf16Compare);
  const parts = [];
  for (const k of keys) {
    const v = value[k];
    if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
    parts.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
  }
  return `{${parts.join(',')}}`;
}

function sha256Hex(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

export function computeScopeSealHash({ summary, description, rollbackPlan }) {
  return sha256Hex(canonicalizeJson({ summary, description, rollbackPlan }));
}

function safeGit(args) {
  try {
    return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
}

export function extractJiraIssueKey({ explicit, prTitle, branch, commitMessage }) {
  for (const candidate of [explicit, prTitle, branch, commitMessage]) {
    if (!candidate) continue;
    const m = String(candidate).match(JIRA_KEY_RE);
    if (m) return m[1];
  }
  return 'UNLINKED-0';
}

export function signWebhookBody(secret, timestampSec, rawBody) {
  const ts = String(timestampSec);
  const sig = createHmac('sha256', secret).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
  return { timestamp: ts, signature: `sha256=${sig}` };
}

/**
 * Resolves effective PR review status across ALL reviewers by tracking each
 * reviewer's latest decisive state (`APPROVED`, `CHANGES_REQUESTED`, `DISMISSED`).
 * Revokes prior approvals superseded by `CHANGES_REQUESTED` or `DISMISSED`.
 */
export function resolveEffectiveReview(reviews) {
  if (!Array.isArray(reviews) || reviews.length === 0) {
    return { reviewState: 'NONE', reviewerLogin: '', reviewerType: 'User', reviewedHeadSha: '', reviewedAtUtc: '' };
  }
  const decisive = reviews
    .filter((r) => ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state) && r.submitted_at)
    .sort((a, b) => Date.parse(a.submitted_at) - Date.parse(b.submitted_at));

  const latestByReviewer = new Map();
  for (const r of decisive) {
    const login = String(r.user?.login ?? '').trim();
    if (!login) continue;
    latestByReviewer.set(login.toLowerCase(), r);
  }

  const states = [...latestByReviewer.values()];
  const hasBlockingChangesRequested = states.some((r) => r.state === 'CHANGES_REQUESTED');
  if (hasBlockingChangesRequested) {
    const blocker = states
      .filter((r) => r.state === 'CHANGES_REQUESTED')
      .sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at))[0];
    return {
      reviewState: 'CHANGES_REQUESTED',
      reviewerLogin: String(blocker.user?.login ?? ''),
      reviewerType: String(blocker.user?.type ?? 'User'),
      reviewedHeadSha: String(blocker.commit_id ?? ''),
      reviewedAtUtc: String(blocker.submitted_at ?? ''),
    };
  }

  const approvals = states
    .filter((r) => r.state === 'APPROVED')
    .sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at));
  if (approvals.length === 0) {
    return { reviewState: 'NONE', reviewerLogin: '', reviewerType: 'User', reviewedHeadSha: '', reviewedAtUtc: '' };
  }
  const best = approvals[0];
  return {
    reviewState: 'APPROVED',
    reviewerLogin: String(best.user?.login ?? ''),
    reviewerType: String(best.user?.type ?? 'User'),
    reviewedHeadSha: String(best.commit_id ?? ''),
    reviewedAtUtc: String(best.submitted_at ?? ''),
  };
}

async function fetchGitHubPrMetadata({ repository, commitSha, token, fetchFn = fetch }) {
  if (!repository || !commitSha || !token) return null;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'gitchain-audit-action/1.1.0',
  };
  try {
    const prRes = await fetchFn(
      `https://api.github.com/repos/${repository}/commits/${commitSha}/pulls`,
      { headers, signal: fetchTimeoutSignal() }
    );
    if (!prRes.ok) {
      console.error(`gitchain-emit warn: GitHub pulls lookup failed status=${prRes.status}`);
      return null;
    }
    const prs = await prRes.json();
    if (!Array.isArray(prs) || prs.length === 0) return null;
    const pr = prs.find((p) => p.merged_at) ?? prs[0];

    // Paginate reviews up to 10 pages (1,000 reviews) so no decisive review is missed.
    const allReviews = [];
    for (let page = 1; page <= 10; page++) {
      const revRes = await fetchFn(
        `https://api.github.com/repos/${repository}/pulls/${pr.number}/reviews?per_page=100&page=${page}`,
        { headers, signal: fetchTimeoutSignal() }
      );
      if (!revRes.ok) {
        console.error(`gitchain-emit warn: GitHub reviews lookup failed page=${page} status=${revRes.status}`);
        break;
      }
      const chunk = await revRes.json();
      if (!Array.isArray(chunk) || chunk.length === 0) break;
      allReviews.push(...chunk);
      if (chunk.length < 100) break;
    }

    const effective = resolveEffectiveReview(allReviews);
    return {
      prNumber: Number(pr.number ?? 0),
      prTitle: String(pr.title ?? ''),
      prHeadShaAtMerge: String(pr.head?.sha ?? commitSha),
      prMergeSha: String(pr.merge_commit_sha ?? commitSha),
      prMergedAtUtc: String(pr.merged_at ?? new Date().toISOString()),
      authorLogin: String(pr.user?.login ?? 'unknown'),
      authorType: String(pr.user?.type ?? 'User'),
      ...effective,
    };
  } catch (err) {
    console.error(`gitchain-emit warn: GitHub API error=${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

export async function fetchGitLabMrMetadata({
  apiBase = 'https://gitlab.com/api/v4',
  projectId,
  commitSha,
  token,
  isJobToken = false,
  fetchFn = fetch,
}) {
  if (!projectId || !commitSha || !token) return null;
  const base = String(apiBase).replace(/\/+$/, '');
  const authHeader = isJobToken ? { 'JOB-TOKEN': token } : { 'PRIVATE-TOKEN': token };
  const headers = {
    Accept: 'application/json',
    'User-Agent': 'gitchain-audit-action/1.1.0',
    ...authHeader,
  };
  try {
    const mrRes = await fetchFn(
      `${base}/projects/${encodeURIComponent(String(projectId))}/repository/commits/${commitSha}/merge_requests`,
      { headers, signal: fetchTimeoutSignal() }
    );
    if (!mrRes.ok) {
      console.error(`gitchain-emit warn: GitLab MR lookup failed status=${mrRes.status}`);
      return null;
    }
    const mrs = await mrRes.json();
    if (!Array.isArray(mrs) || mrs.length === 0) return null;
    const mr = mrs.find((m) => m.merged_at) ?? mrs[0];

    let reviewerLogin = '';
    let reviewState = 'NONE';
    let reviewedHeadSha = '';
    let reviewedAtUtc = '';
    const appRes = await fetchFn(
      `${base}/projects/${encodeURIComponent(String(projectId))}/merge_requests/${mr.iid}/approvals`,
      { headers, signal: fetchTimeoutSignal() }
    );
    if (appRes.ok) {
      const approvals = await appRes.json();
      const first = Array.isArray(approvals?.approved_by) ? approvals.approved_by[0] : null;
      if (first?.user?.username) {
        reviewerLogin = String(first.user.username);
        reviewState = 'APPROVED';
        reviewedHeadSha = String(mr.sha || commitSha);
        reviewedAtUtc = String(mr.merged_at || '');
      }
    } else {
      console.error(`gitchain-emit warn: GitLab MR approvals lookup failed status=${appRes.status}`);
    }

    return {
      prNumber: Number(mr.iid ?? 0),
      prTitle: String(mr.title ?? ''),
      prHeadShaAtMerge: String(mr.sha || commitSha),
      prMergeSha: String(mr.merge_commit_sha || commitSha),
      prMergedAtUtc: String(mr.merged_at || new Date().toISOString()),
      authorLogin: String(mr.author?.username || 'unknown'),
      authorType: 'User',
      reviewerLogin,
      reviewerType: 'User',
      reviewState,
      reviewedHeadSha,
      reviewedAtUtc,
    };
  } catch (err) {
    console.error(`gitchain-emit warn: GitLab API error=${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

export function buildCanonicalPayload({
  deliveryId,
  windowId,
  environment,
  changeCategory,
  repoFullName,
  commitSha,
  gitTreeSha,
  approvedPrTreeSha,
  parentShas,
  jiraIssueKey,
  rollbackPlan,
  artifactDigest,
  ciStatus,
  deploymentId,
  deployerId,
  deployerName,
  nowIso,
  prMeta,
  commitMessage,
  authorLogin,
  providerPrefix = 'github',
  authorActorClassOverride,
  reviewerActorClassOverride,
  cabApproverAccountId,
  cabApproverName,
  cabApprovedAtUtc,
}) {
  const summary = prMeta?.prTitle || commitMessage || `Deployment ${commitSha.slice(0, 10)}`;
  const description = prMeta?.prTitle
    ? `Automated CI/CD evidence for PR #${prMeta.prNumber}: ${prMeta.prTitle}`
    : `Automated CI/CD evidence for commit ${commitSha}`;
  const scopeSealHash = computeScopeSealHash({ summary, description, rollbackPlan });
  const issueNum = jiraIssueKey.includes('-') ? jiraIssueKey.split('-').pop() : '0';
  const mergedAt = prMeta?.prMergedAtUtc || nowIso;
  const resolvedAuthor = prMeta?.authorLogin || authorLogin || 'unknown';
  const rawAuthorClass = String(authorActorClassOverride || '').toUpperCase();
  const authorClass = VALID_ACTOR_CLASSES.has(rawAuthorClass)
    ? rawAuthorClass
    : prMeta?.authorType === 'Bot'
      ? 'BOT'
      : 'HUMAN';
  const rawReviewerClass = String(reviewerActorClassOverride || '').toUpperCase();
  const reviewerClass = VALID_ACTOR_CLASSES.has(rawReviewerClass)
    ? rawReviewerClass
    : prMeta?.reviewerType === 'Bot'
      ? 'BOT'
      : 'HUMAN';
  const normalizedCi = VALID_CI_STATUSES.has(String(ciStatus || '').toUpperCase())
    ? String(ciStatus).toUpperCase()
    : 'PASSED';
  const prefix = String(providerPrefix || 'github').trim().toLowerCase().replace(/:$/, '') || 'github';

  return {
    deliveryId,
    eventType: 'CHANGE_DEPLOYED',
    windowId,
    payload: {
      jiraSpine: {
        jiraIssueId: issueNum || '0',
        jiraIssueKey,
        summary,
        description,
        rollbackPlan,
        issueType: 'Change Request',
        changeCategory,
        issueCreatedAtUtc: mergedAt,
        scopeSealHash,
        currentScopeSealHashAtDeploy: scopeSealHash,
        tenantIssueVerified: false,
        linkedJiraIssueIds: jiraIssueKey === 'UNLINKED-0' ? [] : [issueNum || '0'],
      },
      cabApproval: {
        businessApproverAccountId: cabApproverAccountId || '',
        businessApproverCanonicalId: cabApproverAccountId || '',
        businessApproverActorClass: 'HUMAN',
        approverDisplayName: cabApproverName || 'Pending Jira Snapshot',
        approvedAtUtc: cabApprovedAtUtc || mergedAt,
        approvedScopeSealHash: scopeSealHash,
        transitionId: '',
      },
      gitPr: {
        repoFullName,
        commitSha,
        gitTreeSha,
        approvedPrTreeSha: approvedPrTreeSha || gitTreeSha,
        parentShas,
        cherryPickSourceSha: null,
        prNumber: prMeta?.prNumber ?? 0,
        prTitle: summary,
        prHeadShaAtMerge: prMeta?.prHeadShaAtMerge || commitSha,
        prMergeSha: prMeta?.prMergeSha || commitSha,
        prMergedAtUtc: mergedAt,
        authorProviderId: `${prefix}:${resolvedAuthor}`,
        authorCanonicalId: resolvedAuthor,
        authorDisplayName: resolvedAuthor,
        authorActorClass: authorClass,
      },
      codeReview: {
        reviewerProviderId: prMeta?.reviewerLogin ? `${prefix}:${prMeta.reviewerLogin}` : '',
        reviewerCanonicalId: prMeta?.reviewerLogin || '',
        reviewerDisplayName: prMeta?.reviewerLogin || '',
        reviewerActorClass: reviewerClass,
        reviewState: prMeta?.reviewState ?? 'NONE',
        reviewedHeadSha: prMeta?.reviewedHeadSha || '',
        reviewedAtUtc: prMeta?.reviewedAtUtc || '',
      },
      ciCdDeploy: {
        environment,
        deploymentId,
        deployedCommitSha: commitSha,
        deployedGitTreeSha: gitTreeSha,
        artifactDigest: artifactDigest || `sha256:${sha256Hex(commitSha)}`,
        deployerProviderId: deployerId,
        deployerCanonicalId: deployerId,
        deployerDisplayName: deployerName,
        deployedAtUtc: nowIso,
        hmacVerified: false,
        deliveryId,
        ciStatus: normalizedCi,
      },
      emergencyPir: null,
    },
  };
}

export async function sendWithRetry({
  url,
  secret,
  payload,
  fetchFn = fetch,
  nowFn = () => Date.now(),
  maxAttempts = 4,
  baseDelayMs = 1000,
}) {
  const rawBody = JSON.stringify(payload);
  let lastStatus = 0;
  let lastBody = '';

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const tsSec = Math.floor(nowFn() / 1000);
    const { timestamp, signature } = signWebhookBody(secret, tsSec, rawBody);
    const res = await fetchFn(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitchain-timestamp': timestamp,
        'x-gitchain-signature': signature,
      },
      body: rawBody,
      signal: fetchTimeoutSignal(),
    });
    lastStatus = res.status;
    lastBody = await res.text();
    if (res.status === 503 && attempt < maxAttempts) {
      await new Promise((r) => setTimeout(r, baseDelayMs * attempt));
      continue;
    }
    return { ok: res.ok, status: lastStatus, body: lastBody, attempts: attempt };
  }

  return { ok: false, status: lastStatus, body: lastBody, attempts: maxAttempts };
}

function writeGithubOutputs(pairs) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = Object.entries(pairs).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]+/g, ' ')}`);
  appendFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');
}

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  const url = process.env.GITCHAIN_WEBTRIGGER_URL || '';
  const secret = process.env.GITCHAIN_WEBHOOK_SECRET || '';
  if (!dryRun && (!url || !secret)) {
    console.error('Missing GITCHAIN_WEBTRIGGER_URL or GITCHAIN_WEBHOOK_SECRET.');
    process.exit(1);
  }
  if (!dryRun && secret.length < 16) {
    console.error('GITCHAIN_WEBHOOK_SECRET must be at least 16 characters.');
    process.exit(1);
  }

  const commitSha =
    process.env.COMMIT_SHA ||
    process.env.GITHUB_SHA ||
    process.env.CI_COMMIT_SHA ||
    process.env.BITBUCKET_COMMIT ||
    process.env.BUILD_SOURCEVERSION ||
    safeGit(['rev-parse', 'HEAD']) ||
    '0'.repeat(40);
  const gitTreeSha = process.env.TREE_SHA || safeGit(['rev-parse', 'HEAD^{tree}']) || commitSha;
  const approvedPrTreeSha = process.env.GITCHAIN_APPROVED_TREE_SHA || gitTreeSha;
  const parentLine = safeGit(['show', '-s', '--format=%P', 'HEAD']);
  const parentShas = parentLine ? parentLine.split(/\s+/).filter(Boolean) : [];
  const commitMessage = process.env.COMMIT_MESSAGE || safeGit(['log', '-1', '--pretty=%s']);
  const repoFullName =
    process.env.GITCHAIN_REPO ||
    process.env.GITHUB_REPOSITORY ||
    process.env.CI_PROJECT_PATH ||
    process.env.BITBUCKET_REPO_FULL_NAME ||
    'unknown/repo';
  const branch =
    process.env.GITHUB_REF_NAME ||
    process.env.CI_COMMIT_BRANCH ||
    process.env.BITBUCKET_BRANCH ||
    '';

  let prMeta = await fetchGitHubPrMetadata({
    repository: process.env.GITHUB_REPOSITORY,
    commitSha,
    token: process.env.GITHUB_TOKEN,
  });

  if (!prMeta && process.env.CI_PROJECT_ID && (process.env.GITLAB_TOKEN || process.env.CI_JOB_TOKEN)) {
    prMeta = await fetchGitLabMrMetadata({
      apiBase: process.env.CI_API_V4_URL || 'https://gitlab.com/api/v4',
      projectId: process.env.CI_PROJECT_ID,
      commitSha,
      token: process.env.GITLAB_TOKEN || process.env.CI_JOB_TOKEN,
      isJobToken: !process.env.GITLAB_TOKEN && Boolean(process.env.CI_JOB_TOKEN),
    });
  }

  // Allow non-GitHub CI runners (GitLab, Bitbucket, Azure DevOps) to supply PR/review metadata via env vars.
  const hasManualPrEnv = Boolean(
    process.env.GITCHAIN_REVIEWER_LOGIN ||
      process.env.GITCHAIN_PR_NUMBER ||
      process.env.GITCHAIN_PR_TITLE ||
      process.env.GITCHAIN_AUTHOR_LOGIN
  );
  if (!prMeta && hasManualPrEnv) {
    const rawState = String(
      process.env.GITCHAIN_REVIEW_STATE || (process.env.GITCHAIN_REVIEWER_LOGIN ? 'APPROVED' : 'NONE')
    ).toUpperCase();
    prMeta = {
      prNumber: Number(process.env.GITCHAIN_PR_NUMBER || 0),
      prTitle: process.env.GITCHAIN_PR_TITLE || commitMessage,
      prHeadShaAtMerge: process.env.GITCHAIN_PR_HEAD_SHA || commitSha,
      prMergeSha: process.env.GITCHAIN_PR_MERGE_SHA || commitSha,
      prMergedAtUtc: process.env.GITCHAIN_PR_MERGED_AT || new Date().toISOString(),
      authorLogin: process.env.GITCHAIN_AUTHOR_LOGIN || process.env.GITLAB_USER_LOGIN || 'ci-author',
      authorType: 'User',
      reviewerLogin: process.env.GITCHAIN_REVIEWER_LOGIN || '',
      reviewerType: 'User',
      reviewState: ['APPROVED', 'CHANGES_REQUESTED', 'PENDING', 'NONE'].includes(rawState)
        ? rawState
        : 'NONE',
      reviewedHeadSha: process.env.GITCHAIN_REVIEWED_SHA || (process.env.GITCHAIN_REVIEWER_LOGIN ? commitSha : ''),
      reviewedAtUtc: process.env.GITCHAIN_REVIEWED_AT || '',
    };
  }

  const jiraIssueKey = extractJiraIssueKey({
    explicit: process.env.GITCHAIN_JIRA_ISSUE_KEY,
    prTitle: prMeta?.prTitle,
    branch,
    commitMessage,
  });

  const environment = process.env.GITCHAIN_ENVIRONMENT || 'production';
  const envSlug =
    environment.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-|-$/g, '').slice(0, 24) || 'prod';
  const runId =
    process.env.GITHUB_RUN_ID ||
    process.env.CI_PIPELINE_ID ||
    process.env.BITBUCKET_BUILD_NUMBER ||
    process.env.BUILD_BUILDID ||
    String(Date.now());
  const deliveryId = process.env.DELIVERY_ID || `ci-${runId}-${envSlug}-${commitSha.slice(0, 8)}`;
  const providerPrefix = detectProviderPrefix(process.env);
  const validCat = ['STANDARD', 'NORMAL', 'EMERGENCY'].includes(
    (process.env.GITCHAIN_CHANGE_CATEGORY || '').toUpperCase()
  )
    ? process.env.GITCHAIN_CHANGE_CATEGORY.toUpperCase()
    : 'STANDARD';

  const payload = buildCanonicalPayload({
    deliveryId,
    windowId: process.env.GITCHAIN_WINDOW_ID || 'WIN-2026-Q4-PROD',
    environment,
    changeCategory: validCat,
    repoFullName,
    commitSha,
    gitTreeSha,
    approvedPrTreeSha,
    parentShas,
    jiraIssueKey,
    rollbackPlan: process.env.GITCHAIN_ROLLBACK_PLAN || '',
    artifactDigest: process.env.GITCHAIN_ARTIFACT_DIGEST || '',
    ciStatus: process.env.GITCHAIN_CI_STATUS || 'PASSED',
    deploymentId: deliveryId,
    deployerId:
      process.env.GITCHAIN_DEPLOYER_ID ||
      (process.env.GITHUB_ACTIONS ? 'github-actions' : 'ci-runner'),
    deployerName:
      process.env.GITCHAIN_DEPLOYER_NAME ||
      (process.env.GITHUB_ACTIONS ? 'GitHub Actions' : 'CI/CD Runner'),
    nowIso: new Date().toISOString(),
    prMeta,
    commitMessage,
    authorLogin: process.env.GITHUB_ACTOR || process.env.GITLAB_USER_LOGIN || 'ci-author',
    providerPrefix,
    authorActorClassOverride: process.env.GITCHAIN_AUTHOR_CLASS,
    reviewerActorClassOverride: process.env.GITCHAIN_REVIEWER_CLASS,
    cabApproverAccountId: process.env.GITCHAIN_CAB_ACCOUNT_ID || '',
    cabApproverName: process.env.GITCHAIN_CAB_NAME || '',
    cabApprovedAtUtc: process.env.GITCHAIN_CAB_APPROVED_AT || '',
  });

  if (dryRun) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  const res = await sendWithRetry({ url, secret, payload });
  console.log(
    `gitchain-emit deliveryId=${deliveryId} issueKey=${jiraIssueKey} status=${res.status} attempts=${res.attempts} body=${res.body}`
  );
  writeGithubOutputs({
    delivery_id: deliveryId,
    http_status: res.status,
    jira_issue_key: jiraIssueKey,
    git_tree_sha: gitTreeSha,
  });

  if (!res.ok) {
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`gitchain-emit error=${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
