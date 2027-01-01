# GitChain Audit Action (`gitchain-audit-action`)

Zero-dependency **Node.js 24** GitHub Action & cross-CI CLI that extracts Git commit, `gitTreeSha` (`git rev-parse HEAD^{tree}`), PR metadata, and review approvals inside your CI runner and emits **HMAC-SHA256 signed** deployment evidence directly to your zero-egress **GitChain Audit** Static Web Trigger in Jira Cloud.

- **Product site & free tools:** https://gitchainaudit.com/
- **CI/CD Blueprints & JSON Schema:** https://gitchainaudit.com/docs/cicd-blueprints/
- **Atlassian Marketplace App (`3606837506`):** https://marketplace.atlassian.com/apps/3606837506
- **Interactive Rule Playground:** https://gitchainaudit.com/tools/change-control-playground/

## Why Zero-Egress?
GitChain Audit runs 100% inside Atlassian Forge (`Runs on Atlassian`) with zero external servers and zero outbound network requests. Your CI runner signs `${X-GitChain-Timestamp}.${rawBody}` with HMAC-SHA256 and pushes directly to Atlassian Cloud — no third-party SaaS aggregator ever touches your source code or Jira tickets.

## Quickstart: GitHub Actions (10 Lines)

```yaml
name: Emit Signed GitChain Evidence
on:
  push:
    branches: [main]

jobs:
  emit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - uses: drewbeedooo/gitchain-audit-action@v1
        with:
          webtrigger-url: ${{ secrets.GITCHAIN_WEBTRIGGER_URL }}
          webhook-secret: ${{ secrets.GITCHAIN_WEBHOOK_SECRET }}
          window-id: WIN-2026-Q4-PROD
```

## GitLab CI / Bitbucket Pipelines / Azure DevOps

Run `src/emit.mjs` directly with Node.js 24 (zero `npm install` required):

```bash
export GITCHAIN_WEBTRIGGER_URL="https://..."
export GITCHAIN_WEBHOOK_SECRET="..."
export GITCHAIN_WINDOW_ID="WIN-2026-Q4-PROD"
node src/emit.mjs
```

Pass `--dry-run` to print the canonical 5-stage JSON payload (`jiraSpine`, `cabApproval`, `gitPr`, `codeReview`, `ciCdDeploy`) locally without sending a request.

## Guarantees
- Zero runtime dependencies (pure Node.js `node:crypto`, `node:child_process`, and `fetch`).
- Strictly timestamped HMAC-SHA256 (`X-GitChain-Signature: sha256=<hex>` + `X-GitChain-Timestamp: <unix-sec>`).
- Never asserts `tenantIssueVerified` or `hmacVerified` from the caller — Jira Cloud Forge verifies both authoritatively.
- Automatic exponential-backoff retry on HTTP `503 ledger_contention_retry` (accepts `202` and `200`, exits non-zero on `401`/`402`/`422`/5xx).
- Never logs secrets or auth tokens.

## License
MIT © 2026 GitChain Audit
