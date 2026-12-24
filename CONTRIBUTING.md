# Contributing to llvmbpf

Start from an up-to-date main branch. Open one feature branch and one pull
request per change. Include the original request or a reproducible failure.
Use the pull request template, describe the tradeoffs and keep unrelated
formatting and generated artifacts out of the diff.

Follow the [quickstart](README.md#quickstart) from the repository root.
Use default rustfmt settings. Run `tests/native.sh` and the relevant
[verification checks](README.md#reproduce-the-checks). Report the Rust
and LLVM versions, OS and architecture.

For changes to either extracted core, run
`cargo hax into --output-dir "$out" lean --charon-args='--rustc-arg=--cfg=charon'` in `compiler`, `runtime`, `cli`, or `plugin`
using a fresh absolute output directory and cargo-hax 0.5.1. Copy
`Extraction.lean`, `Extraction/` and `Assumptions/` from the generated
namespace into its counterpart in `verification/`. Commit the regenerated
definitions with the change. Run `verification/check.sh` from the root.

Explain changes to ABI, execution permissions, helper lifetimes, memory
accesses and error handling. Measure hot-path changes under comparable
conditions. Use upstream conformance tests where possible. Identify which
properties are proved and which depend on callers or tools.

Wait for required checks and independent review. Address feedback on the
same branch. Leave merging to the maintainers.
