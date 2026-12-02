# Contract: `.github/workflows/context7-refresh.yml`

**Triggers**: `push` of tags matching `v*`, and `workflow_dispatch`. It does not trigger on branch
pushes (R2).

**Job**: one step on `ubuntu-latest` with `permissions: {}` (it reads nothing from the repo). It
runs:

```text
POST https://context7.com/api/v1/refresh
Content-Type: application/json
Authorization: Bearer ${{ secrets.CONTEXT7_API_KEY }}
{"libraryName": "/madstone-tech/cipher-core"}
```

**Behaviour**:
- When `CONTEXT7_API_KEY` is unset, the step prints a notice and exits 0. A fork, or a repo that has
  not been claimed yet, must not fail release CI.
- When the HTTP status is not 2xx, the step fails and prints the status and response body. The
  authorization header is never echoed (use `curl --fail-with-body -sS`, no `-v`).
- `libraryName` is a literal, not `${{ github.repository }}`, so a fork cannot refresh the upstream
  entry with its own key.

**Independence**: the workflow does not gate `release.yml`. A Context7 outage never blocks a release.
