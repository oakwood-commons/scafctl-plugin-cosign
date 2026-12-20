# AGENTS.md

Agent guide for `oakwood-commons/scafctl-plugin-cosign`, a scafctl provider plugin exposing the `cosign` provider for daemonless OCI artifact and blob signing and verification.

## Commands

Repository tasks live in root `actions.yaml`. Run them with `scafctl run action <name>`:

~~~bash
scafctl run action build         # Build dist/scafctl-plugin-cosign (CGO_ENABLED=0)
scafctl run action test          # Run unit tests with -race and -shuffle=on
scafctl run action test-cover    # Run tests with atomic coverage into cover/cover.out
scafctl run action format-check  # Fail if any Go file needs gofmt -s
scafctl run action lint          # Run golangci-lint run ./...
scafctl run action lint-fix      # Run golangci-lint run --fix ./...
scafctl run action bench         # Run benchmarks with memory allocation stats
scafctl run action clean         # Remove dist/, cover/, coverage.out
scafctl run action ci            # Full local gate: format-check, lint, test, build
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

To test `examples/solution.yaml` against a locally built binary before publishing:

~~~bash
scafctl run action build
scafctl build plugin --force --name cosign --kind provider --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-cosign$(go env GOEXE)"
scafctl validate -f examples/solution.yaml
scafctl run solution -f examples/solution.yaml --dry-run
~~~

## Package Layout

- `cmd/scafctl-plugin-cosign/main.go`: Plugin entrypoint calling `sdkplugin.Serve(&cosign.Plugin{})`.
- `internal/cosign/provider.go`: `cosign.Plugin` implementation of `ProviderPlugin`, input/output schemas, and `DescribeWhatIf`.
- `internal/cosign/sign.go`: `sign` operation for OCI artifacts by digest (`oci-1-1` referrers or `legacy` tags, key-based or keyless Fulcio + Rekor).
- `internal/cosign/signblob.go`: `sign-blob` operation for detached signatures and legacy/sigstore bundles.
- `internal/cosign/verifyblob.go`: `verify-blob` operation asserting detached blob signatures against a public key or pinned keyless identity/issuer.
- `internal/cosign/auth.go`: Layered registry credential chain (explicit settings, host CLI store, Docker/Podman config, host auth broker, anonymous).
- `internal/cosign/kms.go`: In-process sigstore KMS backend registration and key-scheme allowlist guard.
- `internal/cosign/helpers.go`: Retry/backoff parsing, registry transport error hints, and scalar/map coercion helpers.
- `internal/cosign/*_test.go`: Unit tests, cosign library interoperability tests, `TestNoShellOut` import guard, and benchmarks.
- `actions.yaml`: Root scafctl Solution defining local and CI tasks.
- `examples/solution.yaml`: Minimal valid example solution exercising `sign` with the `cosign` provider.
- `examples/sign.yaml`, `examples/sign-blob.yaml`: Additional OCI and file-based signing examples.
- `.github/workflows/ci.yaml`: Calls `oakwood-commons/.github/.github/workflows/go-ci.yml@v1` (`CI / DCO`, `CI / Lint`, `CI / Test`, `CI / Validate`).
- `.github/workflows/release.yaml`: Calls `oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` using built-in `GITHUB_TOKEN`.
- `.github/workflows/benchmark.yaml`: Pull-request `Benchmark Comparison` workflow.

## Key Invariants

- **Provider contract coherence**: `GetProviders`, `GetProviderDescriptor`, `ExecuteProvider`, `DescribeWhatIf`, `ConfigureProvider`, `ExecuteProviderStream`, `ExtractDependencies`, and `StopProvider` must agree on `ProviderName` (`"cosign"`), operations (`sign`, `sign-blob`, `verify-blob`), `WriteOperations` (`sign`, `sign-blob`), and `CapabilityAction` `OutputSchemas`.
- **In-process, no-shell execution**: Never import `os/exec` (`TestNoShellOut` enforces this) and keep key references guarded by `validateKeyRef` so unrecognized `scheme://` references never shell out to external KMS plugins.
- **Side-effect-free and redacted WhatIf**: `DescribeWhatIf` must perform no network, filesystem, or process mutations and must never expose raw credentials or tokens.
- **Formatting, lint, and vulnerability hygiene**: Keep all Go code `gofmt -s` clean, pass `golangci-lint` (`.golangci.yml`), `go mod tidy` with zero diff, and `govulncheck ./...` with zero reachable vulnerabilities.
- **Testing**: Write table-driven tests using `testify`, keep tests `-race`-clean, and maintain 70%+ coverage on new or changed code.

## Commits and PRs

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Every commit must include both DCO sign-off (`-s`) and a cryptographic signature (`-S`): `git commit -s -S`.
- Keep all code, comments, docs, and examples strictly public open-source content.
- Required pull request checks are `CI / DCO`, `CI / Lint`, `CI / Test`, and `CI / Validate`.
- Follow `REVIEW.md` for code review criteria.
