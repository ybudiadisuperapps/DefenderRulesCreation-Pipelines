# Defender Rule CI/CD Pipelines

This repository implements a pull-request-first Microsoft Defender XDR custom detection rule pipeline using GitHub Actions, Bicep metadata packaging, and PowerShell deployment adapters.

## Repository layout

- `rules/<rule-id>/` contains one `.kql` file and optionally `metadata.json`.
- `config/policy.json` controls overlap and simulation feature switches.
- `scripts/` contains validation, overlap, simulation, AI review, and deployment adapters.
- `infra/bicep/` contains the optional immutable deployment payload template.
- `.github/workflows/` contains pull-request and production deployment automation.

## Creating a rule

1. Create a feature branch and add one KQL file under `rules/<rule-id>/`.
2. Analyse it locally, then use `.github/prompts/defender-metadata.prompt.md`
   with GitHub Copilot to draft a JSON envelope matching
   `schemas/pr.metadata.schema.json`. Copilot supplies recommendations, not approval.
3. Review/edit the proposal. Include every added or modified rule exactly once,
   its normalized KQL SHA256, metadata, exact KQL evidence, and unresolved findings.
4. Validate and render the PR body locally; commit and push your KQL separately.
   Use `-Create` only when ready to open the PR, or paste the rendered body into
   GitHub's **Add a description** field.
5. The trusted snapshot workflow validates the structured PR description and
   freezes derived `metadata.json` files and `.defender/metadata-snapshot.json`
   in one GitHub App commit. It never executes feature-branch code.
6. Obtain independent review of that latest commit and pass deterministic PR,
   overlap, and simulation checks. Editing metadata in the description or changing
   KQL invalidates the snapshot. Narrative-only edits do not create a commit.
7. Merge to `main`, obtain the protected production-environment approval, and
   verify the deployment readback.

```powershell
pwsh .\scripts\New-DefenderRulePullRequest.ps1 -RuleId my-rule -AnalyseOnly
# Review the Copilot-generated envelope saved outside the repository.
pwsh .\scripts\New-DefenderRulePullRequest.ps1 `
  -ProposalPath "$env:TEMP\defender-proposal.json" `
  -OutputPath "$env:TEMP\defender-pr-body.md"
# After committing and pushing the feature branch:
gh pr create --base main --title "Add Defender detection rule" `
  --body-file "$env:TEMP\defender-pr-body.md"
```

The envelope belongs inside exactly one marked block:

````text
<!-- defender-metadata:v1 -->
```json
{"version":1,"rules":[{"id":"my-rule","kqlSha256":"<64 lowercase hex characters>","metadata":{},"evidence":[{"field":"mitre/T1059.001","quote":"powershell.exe","reason":"The query selects PowerShell processes."}],"findings":[]}]}
```
<!-- /defender-metadata -->
````

Replace the illustrative empty metadata with all required schema fields.
Use `mitre/<technique-id>` evidence for every mapped technique. Error findings
block snapshots; warnings remain visible for human review and live validation.
Optional `operationalRecommendations.scope` is advisory and is not submitted to
Graph. No automated response actions are supported by this authoring flow.

The PR description is authoritative during authoring. Committed metadata is a
derived immutable deployment snapshot, not a second editable source. Direct
metadata edits are overwritten from the description when a snapshot is made.
Changes after merge cannot alter the deployed snapshot. Missing, forged, or stale
snapshots and missing independent review block deployment; reruns never regenerate
metadata or call AI. Same-repository feature branches are supported; fork snapshots,
rule renames, and deletions require a separate migration.

The former approval-flag/comment workflow has been removed. A GitHub App is used
only for snapshot authentication and commits, not AI inference or approval.
GitHub Models is retired; this implementation uses local Copilot-assisted drafting
and makes no inference calls in CI. It is not an unattended model API.

Static analysis recognizes simple final projections and aliases but explicitly
leaves complex output shapes unknown. Schema checks and pinned ATT&CK relationships
cannot prove detection intent: humans must verify the KQL evidence. Before live
deployment, Advanced Hunting checks mapped string columns against the actual
output schema. Create and update readback checks verify all submitted settings.
Failures do not roll back the rule automatically; review it in Defender before retrying.

`queryTimeRange`, `owner`, `criticality`, and `reviewCadence` are repository
metadata, not Microsoft Graph detection-rule properties. In particular,
`queryTimeRange` does not configure Defender's service lookback. Review the
query's own time filters and Defender's schedule-dependent lookback separately.
The hourly schedule, one-hour query window, medium severity, and owner in
automatic drafts are starting points, not inferred facts.

## Required GitHub configuration

The repository variables can be configured with the provided PowerShell script:

```powershell
pwsh ./scripts/Set-GitHubVariables.ps1 `
  -DefenderRuleInventoryUrl "<approved-inventory-url>" `
  -DefenderDeploymentUrl "<approved-deployment-url>" `
  -DefenderAppId "<github-app-id>"
```

The script defaults `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and
`DEFENDER_ADVANCED_HUNTING_URL` for this implementation. Use `-WhatIf` to preview
the repository variable changes. An AI review endpoint is not needed for this flow.

Configure repository or environment variables:

- `AZURE_CLIENT_ID`
- `AZURE_TENANT_ID`
- `DEFENDER_DEPLOYMENT_URL`
- `DEFENDER_RULE_INVENTORY_URL`
- `DEFENDER_ADVANCED_HUNTING_URL`

Configure repository or environment secrets:

- `DEFENDER_APP_ID` (GitHub App ID)
- `DEFENDER_APP_PRIVATE_KEY` (GitHub App private key)

The Azure identity must use federated identity credentials and have only the Defender permissions required for advanced hunting, deployed-rule inventory, and custom-rule deployment.

## Local validation

```powershell
pwsh ./scripts/Validate-DefenderRule.ps1
pwsh ./scripts/Invoke-DefenderRuleSimulation.ps1 -Enabled -Iterations 5
```

Live simulation requires `DEFENDER_ACCESS_TOKEN`.

### MITRE and entity mappings

`mitre` entries use a tactic name and ATT&CK technique or subtechnique ID.
`entities` is an object containing Graph entity mapping collections, for example
`"ips": [{"addressColumn": "IPAddress"}]`. Each column must be a scalar column
returned by the final query, not merely mentioned earlier in the query.
Review the actual Advanced Hunting result schema before approving metadata.
Empty mappings are appropriate for sample queries with no supported entity or
attack classification; do not deploy a sample query as a threat detection.

The deployment adapter submits these values under `detectionAction.alertTemplate`
and reads the rule back to check the mappings. Each deployed mapping must contain
exactly the approved populated columns with unchanged values; empty columns returned
by Graph are ignored, and any extra populated column fails the deployment.
Before changing a rule with entity
mappings, it runs the query against Advanced Hunting and verifies the returned
schema has the mapped string columns. This requires a Graph-audience
`DEFENDER_HUNTING_ACCESS_TOKEN` with `ThreatHunting.Read.All` and
`DEFENDER_ADVANCED_HUNTING_URL`, in addition to the Graph deployment token.
Queries on Microsoft Sentinel tables (for example `SigninLogs`) require the
Sentinel workspace to be connected to the Defender portal. Hunting errors block deployment. A successful
dry-run only verifies payload construction, not acceptance by Defender.
Changed metadata requires renewed human approval before deployment.

## Merge controls

Apply `.github/rulesets/main.json` to the GitHub repository with an administrator account or configure equivalent branch protection. The ruleset requires pull-request reviews, status checks, branch freshness, and blocks merge by the author.

Before retiring the old gate on the default branch, configure the installed App
with contents read/write and pull request read access. Set `DEFENDER_APP_ID` as
an Actions variable and `DEFENDER_APP_PRIVATE_KEY` as a secret. The trusted
snapshot workflow's job is named **Validate Defender Metadata Snapshot**, so the
job result is the check (every run, including description edits, reports it on
the PR head); make that check required with the GitHub Actions source. Enable stale-review
dismissal and last-push approval with no bypass actors.

Replace placeholder `@org/...` CODEOWNERS entries with real authorized reviewers
and verify the actual GitHub ruleset is enforced. The checked-in ruleset file
does not change GitHub settings by itself. Deploy the trusted workflow to the
default branch through an independently reviewed migration PR before opening
new rule PRs. Existing rule PRs must supply the new envelope and receive a fresh
snapshot/review. Initial rollout does not grant approval to existing metadata.

Local regression checks:

```powershell
Invoke-Pester -Path .\scripts\tests -CI
pwsh .\scripts\Test-Implementation.ps1
```

Live acceptance requires an authorized staging identity with Graph custom-detection
and Advanced Hunting access, real CODEOWNERS, and protected environment approvals.
A dry-run or service-unavailable simulation is not a successful live acceptance test.

## Step-by-step implementation setup

The following sequence configures the repository and external identities before the first live deployment.

### 1. Create the Microsoft Entra workload identity

Run the provided PowerShell automation after logging in with Azure CLI:

```powershell
az login --tenant "<tenant-id>"

pwsh ./scripts/New-DefenderGitHubWorkloadIdentity.ps1 `
  -Repository "<owner>/<repository>" `
  -TenantId "<tenant-id>" `
  -DisplayName "Defender GitHub Actions"
```

If GitHub displays an organization/repository ID-qualified OIDC subject, add
the exact subject claims reported by `azure/login`:

```powershell
pwsh ./scripts/New-DefenderGitHubWorkloadIdentity.ps1 `
  -Repository "<owner>/<repository>" `
  -TenantId "<tenant-id>" `
  -AdditionalIdentitySubjects @(
    "repo:<owner>@<owner-id>/<repository>@<repository-id>:pull_request",
    "repo:<owner>@<owner-id>/<repository>@<repository-id>:ref:refs/heads/main",
    "repo:<owner>@<owner-id>/<repository>@<repository-id>:environment:production-defender"
  )
```

The script creates or reuses the application registration, creates the service principal,
and adds the pull-request, `main` branch, and `production-defender` federated
credentials. The default run writes a summary to
`defender-workload-identity.json`.

To preview the Entra changes before creation:

```powershell
pwsh ./scripts/New-DefenderGitHubWorkloadIdentity.ps1 `
  -Repository "<owner>/<repository>" `
  -TenantId "<tenant-id>" `
  -WhatIf
```

To assign approved Defender application or delegated permissions, supply the
Defender resource application ID and permission IDs confirmed by the tenant
administrator:

```powershell
pwsh ./scripts/New-DefenderGitHubWorkloadIdentity.ps1 `
  -Repository "<owner>/<repository>" `
  -TenantId "<tenant-id>" `
  -DefenderResourceAppId "<approved-resource-app-id>" `
  -DefenderApplicationPermissionIds @("<approved-app-role-id>") `
  -DefenderDelegatedPermissionIds @("<approved-delegated-scope-id>") `
  -GrantAdminConsent
```

Do not guess Defender permission IDs or resource application IDs. A global
administrator or privileged role administrator must approve the final permissions
and, where required, tenant-wide admin consent.

1. Open **Microsoft Entra admin center**.
2. Create or select an application registration for GitHub Actions.
3. Record the application/client ID and tenant ID.
4. Under **Certificates & secrets → Federated credentials**, add credentials for:
   - Pull requests:
     `repo:<owner>/<repository>:pull_request`
   - Production environment:
     `repo:<owner>/<repository>:environment:production-defender`
   - `main` branch:
     `repo:<owner>/<repository>:ref:refs/heads/main`
5. Set the issuer to `https://token.actions.githubusercontent.com`.
6. Set the audience to `api://AzureADTokenExchange`.
7. Obtain approval for only the Defender API permissions required for:
   - Advanced Hunting read access.
   - Deployed custom-detection rule read access.
   - Custom-detection rule create/update access.
   - Custom-detection rule read access for verification and rollback.

### 2. Confirm the Defender API contracts

With the Defender tenant administrator, confirm and document the exact endpoints for:

- Advanced Hunting: query execution.
- Rule inventory: deployed rule discovery.
- Rule deployment: create and update operations.
- Rule rollback: restore or replace the previous definition.

The implementation defaults to the Microsoft Graph Advanced Hunting endpoint.
The older `api.security.microsoft.com/api/advancedhunting/run` API is being
retired and does not support the full unified schema; do not use it.

```text
https://graph.microsoft.com/v1.0/security/runHuntingQuery
```

Do not assume the inventory and deployment URLs are correct. Test them with an approved read-only or staging identity before storing them in GitHub.

### 3. Add GitHub variables

Open **Settings → Secrets and variables → Actions → Variables** and add:

| Name                            | Purpose                                                                |
| ------------------------------- | ---------------------------------------------------------------------- |
| `AZURE_CLIENT_ID`               | Microsoft Entra application/client ID                                  |
| `AZURE_TENANT_ID`               | Microsoft Entra tenant ID                                              |
| `DEFENDER_ADVANCED_HUNTING_URL` | `https://graph.microsoft.com/v1.0/security/runHuntingQuery`            |
| `DEFENDER_RULE_INVENTORY_URL`   | `https://graph.microsoft.com/v1.0/security/rules/detectionRules`       |
| `DEFENDER_DEPLOYMENT_URL`       | `https://graph.microsoft.com/v1.0/security/rules/detectionRules`       |
| `DEFENDER_DEPLOYMENT_ENABLED`   | Set to `true` only after the deployment endpoint contract is confirmed |
| `DEFENDER_APP_ID`               | GitHub App ID                                                          |
| `OVERLAP_ANALYSIS_ENABLED`      | `true` or `false`                                                      |
| `SIMULATION_ENABLED`            | `true` or `false`                                                      |

### 4. Add GitHub secrets

Open **Settings → Secrets and variables → Actions → Secrets** and add:

| Name                       | Purpose                                                |
| -------------------------- | ------------------------------------------------------ |
| `DEFENDER_APP_PRIVATE_KEY` | Private key generated for the Defender Rule GitHub App |

Never commit live Defender tokens or private keys.

### 5. Create and install the GitHub App

1. Open **GitHub → Settings → Developer settings → GitHub Apps**.
2. Create an app named `Defender Rule Automation`.
3. Grant repository permissions for:
   - Pull requests: read/write.
   - Issues: read/write.
   - Checks: read/write.
   - Contents: read.
4. Subscribe to pull request and check-run events.
5. Install the app on this repository.
6. Record the app ID as `DEFENDER_APP_ID`.
7. Generate a private key.
8. Store the private key as `DEFENDER_APP_PRIVATE_KEY`.

### 6. Configure the production environment

1. Open **Settings → Environments**.
2. Create `production-defender`.
3. Add required reviewers.
4. Configure approval so the deployment author cannot approve their own deployment.
5. Restrict the environment to the `main` branch.
6. Keep the environment protection enabled until the staging and rollout process is complete.

### 7. Configure CODEOWNERS teams

Update [.github/CODEOWNERS](.github/CODEOWNERS):

- Replace `org/security-detection-maintainers` with the GitHub team that owns workflows, configuration, infrastructure, and deployment scripts.
- Replace `org/security-detection-owners` with the GitHub team that owns detection rules.
- Confirm that every listed team has write access to the repository.

### 8. Apply branch protection

Authenticate GitHub CLI:

```powershell
gh auth login
```

Apply the repository ruleset:

```powershell
pwsh ./scripts/Set-GitHubRuleset.ps1 `
  -Repository "<owner>/<repository>"
```

The user running this command must have repository administration permission.

Verify under **Settings → Rules → Rulesets**:

- Direct pushes to `main` are blocked.
- Pull requests are required.
- One independent approval is required.
- Stale approvals are dismissed.
- CODEOWNER approval is required.
- Required checks are enforced:
  - `Validate Defender Metadata Snapshot`
  - `Validate Defender Rule`
  - `Analyze Existing Rules`
  - `Run Live Simulation`
- Branch freshness is required.
- No bypass actor can merge without review.

### 9. Validate locally

Run the implementation smoke test:

```powershell
pwsh ./scripts/Test-Implementation.ps1
```

Run the metadata workflow tests with Pester 5 installed:

```powershell
Invoke-Pester -Path ./scripts/tests -CI
```

Run the rule validator directly:

```powershell
pwsh ./scripts/Validate-DefenderRule.ps1
```

Compile the Bicep template:

```powershell
az bicep build `
  --file ./infra/bicep/defender-rule.bicep `
  --stdout
```

Do not continue until the local validation and Bicep compilation succeed.

### 10. Test read-only live access

Before enabling pull-request simulation:

1. Configure `AZURE_CLIENT_ID` and `AZURE_TENANT_ID`.
2. Confirm the identity can acquire a Defender API token.
   For a local app-only check, use the temporary client secret securely:

   ```powershell
   pwsh ./scripts/Test-DefenderAdvancedHunting.ps1
   ```

   The script prompts for the secret, verifies
   Graph `ThreatHunting.Read.All` in the token, and runs `print test=1`.
   Do not place the secret in source control or GitHub variables.

3. Test Advanced Hunting with a tightly bounded historical query.
4. Confirm that live simulation performs only read operations.
5. Confirm that the workflow does not export raw query rows to GitHub artifacts.
6. Confirm that only aggregate match counts and bounded sanitized summaries are published.

### 11. Create a test pull request

Create a test branch:

```powershell
git switch -c test/defender-pipeline
git add .
git commit -m "Test Defender detection rule pipeline"
git push -u origin test/defender-pipeline
```

Generate the structured description using the local authoring flow, then open
a pull request into `main`. Verify:

- `Validate Defender Metadata Snapshot` freezes the proposal and passes on the bot commit.
- `Validate Defender Rule` passes.
- `Analyze Existing Rules` retrieves or clearly reports disabled/inaccessible inventory data.
- `Run Live Simulation` executes five live-query iterations when enabled; these
  are repeated queries, not distinct historical windows.
- `AI and Human Review Summary` publishes its advisory findings.
- No raw production telemetry is exposed in comments or artifacts.

An independent reviewer must approve the latest frozen KQL/metadata commit.
An edited structured description requires a new snapshot and fresh review.

### 12. Approve and merge

Merge only when:

- Required status checks pass.
- An independent, non-author approval exists.
- CODEOWNER approval exists.
- Review threads are resolved.
- The branch is current with `main`.
- The live simulation findings have been reviewed.
- No deployed rule materially overlaps the proposed rule without accepted justification.

### 13. Dry-run production deployment

Before real deployment, run the example rule manually:

```powershell
pwsh ./scripts/Deploy-DefenderRule.ps1 `
  -RuleId "example-suspicious-powershell" `
  -WhatIf
```

Inspect the output and confirm:

- The rule ID and metadata are correct.
- The KQL payload is expected.
- The deployment endpoint is authorized.
- The service identity has only the required permissions.

### 14. Approve the first production deployment

After merging the test pull request:

1. Open **Actions → Deploy Defender Rules to Production**.
2. Confirm the workflow starts on `main`.
3. Confirm the `production-defender` environment requests independent approval.
4. Verify the Bicep build check.
5. Verify the dry-run step.
6. Require an authorized reviewer to approve the environment deployment.
7. Confirm the deployment script targets the intended tenant and endpoint.

### 15. Verify and retain the audit trail

After deployment:

1. Open the Defender portal and locate the deployed rule.
2. Compare its ID, name, description, schedule, query time range, entities, severity, and MITRE metadata with repository metadata.
3. Confirm the rule query matches `rule.kql`.
4. Confirm the workflow run and environment approval are retained.
5. Retain the overlap and simulation artifacts where tenant policy permits.
6. Document the deployed rule ID and deployment commit SHA.

The first live deployment must remain blocked until the Defender API endpoint contract, permissions, and dry-run behavior are validated against the target tenant.
