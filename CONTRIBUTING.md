# Contributing to llvmbpf

Start from an up-to-date main branch. Open one feature branch and one pull
request per change. Include the original request or a reproducible failure.
Use the pull request template, describe the tradeoffs and keep unrelated
formatting and generated artifacts out of the diff.

Follow the build instructions in [README.md](README.md) for the C++ library.
Run the relevant tests and report the LLVM version, OS and architecture.
For Rust AOT changes follow [rust/README.md](rust/README.md). Keep the
existing CMake build independent. Include regenerated definitions with any
change to an extracted crate.

Explain changes to ABI, execution permissions, helper lifetimes, memory
accesses and error handling. Measure hot-path changes under comparable
conditions. Use upstream conformance tests where possible. Identify which
properties are proved and which depend on callers or tools.

Wait for required checks and independent review. Address feedback on the
same branch. Leave merging to the maintainers.
