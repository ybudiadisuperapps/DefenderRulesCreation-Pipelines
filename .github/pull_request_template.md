## Detection metadata proposal

Use the local Copilot-assisted drafting flow in README.md to generate this body.
Replace the placeholder with a JSON envelope matching schemas/pr.metadata.schema.json.
The PR description is the authoring source; the trusted workflow freezes it for review.

<!-- defender-metadata:v1 -->
```json
{"version":1,"rules":[]}
```
<!-- /defender-metadata -->

## Reviewer notes

Review the latest snapshot commit, KQL evidence, unresolved findings, and deployment
scope. AI recommendations and a successful schema check are not human approval.
