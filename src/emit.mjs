#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const JIRA_KEY_RE = /\b([A-Z][A-Z0-9_]+-\d+)\b/;

function sha256Hex(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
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

async function fetchGitHubPrMetadata({ repository, commitSha, token }) {
  if (!repository || !commitSha || !token) return null;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'gitchain-audit-action/1.0.0',
  };
  try {
    const prRes = await fetch(
      `https://api.github.com/repos/${repository}/commits/${commitSha}/pulls`,
      { headers }
    );
    if (!prRes.ok) return null;
    const prs = await prRes.json();
    if (!Array.isArray(prs) || prs.length === 0) return null;
    const pr = prs.find((p) => p.merged_at) ?? prs[0];

    let latestApproval = null;
    const revRes = await fetch(
      `https://api.github.com/repos/${repository}/pulls/${pr.number}/reviews`,
      { headers }
    );
    if (revRes.ok) {
      const reviews = await revRes.json();
      if (Array.isArray(reviews)) {
        const approvals = reviews
          .filter((r) => r.state === 'APPROVED' && r.submitted_at)
          .sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at));
        latestApproval = approvals[0] ?? null;
      }
    }

    return {
      prNumber: Number(pr.number ?? 0),
      prTitle: String(pr.title ?? ''),
      prHeadShaAtMerge: String(pr.head?.sha ?? commitSha),
      prMergeSha: String(pr.merge_commit_sha ?? commitSha),
      prMergedAtUtc: String(pr.merged_at ?? new Date().toISOString()),
      authorLogin: String(pr.user?.login ?? 'unknown'),
      authorType: String(pr.user?.type ?? 'User'),
      reviewerLogin: latestApproval ? String(latestApproval.user?.login ?? '') : '',
      reviewerType: latestApproval ? String(latestApproval.user?.type ?? 'User') : '',
      reviewState: latestApproval ? 'APPROVED' : 'NONE',
      reviewedHeadSha: latestApproval ? String(latestApproval.commit_id ?? '') : '',
      reviewedAtUtc: latestApproval ? String(latestApproval.submitted_at ?? '') : '',
    };
  } catch {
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
  parentShas,
  jiraIssueKey,
  rollbackPlan,
  artifactDigest,
  deploymentId,
  deployerId,
  deployerName,
  nowIso,
  prMeta,
  commitMessage,
  authorLogin,
  cabApproverAccountId,
  cabApproverName,
  cabApprovedAtUtc,
}) {
  const summary = prMeta?.prTitle || commitMessage || `Deployment ${commitSha.slice(0, 10)}`;
  const description = prMeta?.prTitle
    ? `Automated CI/CD evidence for PR #${prMeta.prNumber}: ${prMeta.prTitle}`
    : `Automated CI/CD evidence for commit ${commitSha}`;
  const scopeSealHash = sha256Hex(`${summary}|${description}|${rollbackPlan}`);
  const issueNum = jiraIssueKey.includes('-') ? jiraIssueKey.split('-').pop() : '0';
  const mergedAt = prMeta?.prMergedAtUtc || nowIso;
  const resolvedAuthor = prMeta?.authorLogin || authorLogin || 'unknown';
  const authorClass = prMeta?.authorType === 'Bot' ? 'BOT' : 'HUMAN';
  const reviewerClass = prMeta?.reviewerType === 'Bot' ? 'BOT' : 'HUMAN';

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
        approvedPrTreeSha: gitTreeSha,
        parentShas,
        cherryPickSourceSha: null,
        prNumber: prMeta?.prNumber ?? 0,
        prTitle: summary,
        prHeadShaAtMerge: prMeta?.prHeadShaAtMerge || commitSha,
        prMergeSha: prMeta?.prMergeSha || commitSha,
        prMergedAtUtc: mergedAt,
        authorProviderId: `github:${resolvedAuthor}`,
        authorCanonicalId: resolvedAuthor,
        authorDisplayName: resolvedAuthor,
        authorActorClass: authorClass,
      },
      codeReview: {
        reviewerProviderId: prMeta?.reviewerLogin ? `github:${prMeta.reviewerLogin}` : '',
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
      },
      emergencyPir: null,
    },
  };
}

export async function sendWithRetry({ url, secret, payload, fetchFn = fetch, nowFn = () => Date.now(), maxAttempts = 4, baseDelayMs = 1000 }) {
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
  const gitTreeSha =
    process.env.TREE_SHA ||
    safeGit(['rev-parse', 'HEAD^{tree}']) ||
    commitSha;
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

  const prMeta = await fetchGitHubPrMetadata({
    repository: process.env.GITHUB_REPOSITORY,
    commitSha,
    token: process.env.GITHUB_TOKEN,
  });

  const jiraIssueKey = extractJiraIssueKey({
    explicit: process.env.GITCHAIN_JIRA_ISSUE_KEY,
    prTitle: prMeta?.prTitle,
    branch,
    commitMessage,
  });

  const runId =
    process.env.GITHUB_RUN_ID ||
    process.env.CI_PIPELINE_ID ||
    process.env.BITBUCKET_BUILD_NUMBER ||
    process.env.BUILD_BUILDID ||
    String(Date.now());
  const deliveryId = process.env.DELIVERY_ID || `ci-${runId}-${commitSha.slice(0, 8)}`;
  const validCat = ['STANDARD', 'NORMAL', 'EMERGENCY'].includes(
    (process.env.GITCHAIN_CHANGE_CATEGORY || '').toUpperCase()
  )
    ? process.env.GITCHAIN_CHANGE_CATEGORY.toUpperCase()
    : 'STANDARD';

  const payload = buildCanonicalPayload({
    deliveryId,
    windowId: process.env.GITCHAIN_WINDOW_ID || 'WIN-2026-Q4-PROD',
    environment: process.env.GITCHAIN_ENVIRONMENT || 'production',
    changeCategory: validCat,
    repoFullName,
    commitSha,
    gitTreeSha,
    parentShas,
    jiraIssueKey,
    rollbackPlan:
      process.env.GITCHAIN_ROLLBACK_PLAN || 'Revert deployment to previous immutable release tag.',
    artifactDigest: process.env.GITCHAIN_ARTIFACT_DIGEST || '',
    deploymentId: deliveryId,
    deployerId: process.env.GITCHAIN_DEPLOYER_ID || (process.env.GITHUB_ACTIONS ? 'github-actions' : 'ci-runner'),
    deployerName: process.env.GITCHAIN_DEPLOYER_NAME || (process.env.GITHUB_ACTIONS ? 'GitHub Actions' : 'CI/CD Runner'),
    nowIso: new Date().toISOString(),
    prMeta,
    commitMessage,
    authorLogin: process.env.GITHUB_ACTOR || process.env.GITLAB_USER_LOGIN || 'ci-author',
    cabApproverAccountId: process.env.GITCHAIN_CAB_ACCOUNT_ID || '',
    cabApproverName: process.env.GITCHAIN_CAB_NAME || '',
    cabApprovedAtUtc: process.env.GITCHAIN_CAB_APPROVED_AT || '',
  });

  if (dryRun) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  const res = await sendWithRetry({ url, secret, payload });
  console.log(`gitchain-emit deliveryId=${deliveryId} issueKey=${jiraIssueKey} status=${res.status} attempts=${res.attempts} body=${res.body}`);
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
