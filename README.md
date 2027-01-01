# GitChain Audit Action (`gitchain-audit-action`)

Zero-dependency **Node.js 24** GitHub Action & cross-CI CLI that extracts Git commit, `gitTreeSha` (`git rev-parse HEAD^{tree}`), PR metadata, and effective review approvals inside your CI runner and emits **timestamped HMAC-SHA256 signed** deployment evidence directly to your zero-egress **GitChain Audit** Static Web Trigger in Jira Cloud.

- **Product site & free tools:** https://gitchainaudit.com/
- **CI/CD Blueprints & JSON Schema:** https://gitchainaudit.com/docs/cicd-blueprints/
- **Atlassian Marketplace App (`3606837506`):** https://marketplace.atlassian.com/apps/3606837506
- **Interactive Rule Playground:** https://gitchainaudit.com/tools/change-control-playground/

## Quickstart: GitHub Actions (Recommended SHA-Pinned or `@v1`)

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
      - uses: drewbeedooo/gitchain-audit-action@v1 # or pin full 40-char release commit SHA
        with:
          webtrigger-url: ${{ secrets.GITCHAIN_WEBTRIGGER_URL }}
          webhook-secret: ${{ secrets.GITCHAIN_WEBHOOK_SECRET }}
          window-id: WIN-2026-Q4-PROD
          ci-status: PASSED
```

*(Recommended for SOC 2 / enterprise repos: pin to the full 40-character release commit SHA instead of `@v1` — e.g. `drewbeedooo/gitchain-audit-action@<full-sha> # v1.1.0`.)*

## Non-GitHub CI (GitLab CI, Bitbucket Pipelines, Azure DevOps)
Pin the downloaded `src/emit.mjs` with its published SHA-256 checksum (never run unverified remote scripts in pipelines holding secrets!).

- **Native GitLab MR Fetching (`v1.1.0`):** When `CI_PROJECT_ID` and `GITLAB_TOKEN` (or `CI_JOB_TOKEN`) are set, `emit.mjs` automatically fetches the merged MR and approval list from GitLab REST v4 (`gitlab:<username>` prefix auto-detected!).
- **Manual Env Fallback (Bitbucket, Azure DevOps, etc.):** Supply PR/review metadata via env vars (decoupled from `GITCHAIN_REVIEWER_LOGIN` in `v1.1.0`):

```bash
GITCHAIN_PR_NUMBER="42" \
GITCHAIN_PR_TITLE="PAY-142: Enforce TLS 1.3" \
GITCHAIN_AUTHOR_LOGIN="alice" \
GITCHAIN_REVIEWER_LOGIN="bob" \
GITCHAIN_REVIEW_STATE="APPROVED" \
GITCHAIN_REVIEWED_SHA="$COMMIT_SHA" \
GITCHAIN_REVIEWED_AT="2026-12-31T17:50:00Z" \
GITCHAIN_CI_STATUS="PASSED" \
node emit.mjs
```

## Identity Mapping Prefix
In the GitChain Audit Console (`identity-map`), map Git logins using the auto-detected provider prefix (`github:<login>`, `gitlab:<login>`, `bitbucket:<login>`, or `ado:<login>` — matched case-insensitively in `v2.2.0`) so `CTRL-04`/`CTRL-05` cross-system Segregation of Duties resolves accurately.

## All Supported Environment Variables
| Variable | Purpose |
| :--- | :--- |
| `GITCHAIN_WEBTRIGGER_URL` | Required Forge Static Web Trigger URL |
| `GITCHAIN_WEBHOOK_SECRET` | Required `>=16`-char shared HMAC-SHA256 secret |
| `GITCHAIN_WINDOW_ID` | Release window ID (default `WIN-2026-Q4-PROD`) |
| `GITCHAIN_ENVIRONMENT` | Environment name (default `production`) |
| `GITCHAIN_CHANGE_CATEGORY` | `STANDARD` \| `NORMAL` \| `EMERGENCY` |
| `GITCHAIN_JIRA_ISSUE_KEY` | Explicit Jira key (auto-extracted otherwise) |
| `GITCHAIN_CI_STATUS` | `PASSED` \| `FAILED` \| `SKIPPED` \| `UNKNOWN` (`CTRL-08`) |
| `GITCHAIN_ARTIFACT_DIGEST` | Optional OCI/build SHA-256 digest (`CTRL-08`) |
| `GITCHAIN_APPROVED_TREE_SHA` | Optional approved PR `gitTreeSha` override (`CTRL-06`) |
| `GITCHAIN_ROLLBACK_PLAN` | Rollback plan reference (defaults to empty `""` in `v1.1.0` so missing plans are never rubber-stamped) |
| `GITCHAIN_PROVIDER` | Optional provider prefix override (`github`, `gitlab`, `bitbucket`, `ado`) |
| `GITLAB_TOKEN` / `CI_JOB_TOKEN` | Enables native GitLab MR & approval fetching (`CI_API_V4_URL` + `CI_PROJECT_ID`) |
| `GITCHAIN_AUTHOR_CLASS`, `GITCHAIN_REVIEWER_CLASS` | Optional actor class overrides (`HUMAN`, `BOT`, `SUPERVISED_AGENT`, `UNSUPERVISED_AGENT`) |
| `GITCHAIN_REPO`, `GITCHAIN_DEPLOYER_ID`, `GITCHAIN_DEPLOYER_NAME` | Repo & deployer overrides |
| `COMMIT_SHA`, `TREE_SHA`, `COMMIT_MESSAGE`, `DELIVERY_ID` | Git / delivery overrides (default `deliveryId` includes environment slug in `v1.1.0`) |
| `GITCHAIN_CAB_ACCOUNT_ID`, `GITCHAIN_CAB_NAME`, `GITCHAIN_CAB_APPROVED_AT` | Optional CAB metadata (overridden by Forge Jira snapshot) |
| `GITCHAIN_PR_NUMBER`, `GITCHAIN_PR_TITLE`, `GITCHAIN_PR_HEAD_SHA`, `GITCHAIN_PR_MERGE_SHA`, `GITCHAIN_PR_MERGED_AT`, `GITCHAIN_AUTHOR_LOGIN`, `GITCHAIN_REVIEWER_LOGIN`, `GITCHAIN_REVIEW_STATE`, `GITCHAIN_REVIEWED_SHA`, `GITCHAIN_REVIEWED_AT` | Non-GitHub CI PR/review metadata |

## Zero-Egress Trust Boundary & Guarantees
- Zero runtime dependencies (pure Node.js 24 built-ins).
- **`scopeSealHash`** uses **RFC 8785 JCS** (`SHA-256(JCS({ description, rollbackPlan, summary }))`), matching Forge `src/core/canonicalJson.ts` byte-for-byte.
- **Paginated review resolution:** reads up to 1,000 PR reviews and revokes prior approvals superseded by `CHANGES_REQUESTED` or `DISMISSED`.
- **Never self-asserts `tenantIssueVerified` or `hmacVerified`** — Jira Cloud Forge verifies both authoritatively.
- **Trust boundary:** Because zero egress prevents Forge from polling GitHub directly, pair this action with GitHub Enterprise rulesets / org-level reusable workflows so individual repos cannot omit or spoof CI reports.

## License
MIT © 2026 GitChain Audit
