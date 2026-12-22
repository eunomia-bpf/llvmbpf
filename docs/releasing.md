# Releasing llvmbpf

The five public crates share version 0.1.0: `llvmbpf-compiler-core`,
`llvmbpf-runtime-core`, `llvmbpf-compiler`, `llvmbpf-runtime` and `llvmbpf-cli`.
The conformance plugin is private (`publish = false`). All five names were
unregistered on crates.io when checked on 2026-12-22; availability is not a reservation.

Update every package version and internal dependency version together, refresh
`Cargo.lock`, and run all checks listed in the README. `tests/package.sh` runs
`cargo package --locked` on the public workspace packages together, allowing
Cargo to stage unpublished dependencies in its temporary registry. It then
unpacks each `.crate` into a clean directory and builds/tests offline using only
the packaged dependencies, with checksums enforced. Use a clean working tree.

Run `packaging/sdk.sh x86_64` or `packaging/sdk.sh aarch64` on matching Linux
hardware. Each tarball contains `bin/llvmbpf`, `lib/libllvmbpf_compiler.a`,
`lib/libllvmbpf_runtime.a`, both C headers, the license and internal `SHA256SUMS`.
The script links and executes the C ABI suite against the shipped archives.
The runtime archive uses a minimal std wrapper around the default no_std loader
so both static archives share Rust's panic runtime. The `standalone` feature is
reserved for the libc-only shared library; Rust consumers use default features. C consumers link both archives with
`-ldl -lpthread -lm`. LLVM is loaded dynamically; install LLVM 18 and lld 18
and put `/usr/lib/llvm-18/bin` on PATH for the flat-image compiler and CLI.

## Credentials and first publication

The [release workflow](../.github/workflows/release.yml) uses
[rust-lang/crates-io-auth-action@v1](https://github.com/rust-lang/crates-io-auth-action)
for OIDC Trusted Publishing. Configure each crate to trust repository
`eunomia-bpf/llvmbpf`, workflow `release.yml`.
[crates.io requires an initial publication](https://crates.io/docs/trusted-publishing)
before Trusted Publishing can be configured. For that first release, set the
repository secret `CARGO_REGISTRY_TOKEN` to a token permitted to publish these
crates. The workflow uses that fallback when present; remove it after configuring
all five Trusted Publishers to use OIDC on subsequent releases.

## Workflow

1. Dispatch **Release** with `dry_run: true` on the candidate ref. Both native
   Linux SDK builds and all package isolation checks run, with artifacts uploaded
   for inspection. No crates, attestations or GitHub release are published.
2. After review, push `v<version>` (for example `v0.1.0`). The workflow checks
   that the tag matches every public crate version, builds both SDKs, attests
   their provenance, publishes crates in dependency order and creates a GitHub
   release containing the tarballs and checksums. A manual non-dry dispatch must
   select that same version tag. Cargo waits for each published dependency to
   become available before advancing to its dependents.
3. Download the release and run `sha256sum -c SHA256SUMS`; after extraction, run
   `sha256sum -c SHA256SUMS` inside the SDK too. Verify SLSA build provenance with
   `gh attestation verify <tarball> --repo eunomia-bpf/llvmbpf`.

Publishing is irreversible. A failed partial publication must be inspected before
retrying: Cargo will reject versions already published. Complete the remaining
crates manually from the same reviewed tag, or release a new coordinated version.
