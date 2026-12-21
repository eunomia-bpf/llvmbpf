## Requirement Source (Verbatim Human Quote)

<!-- Quote the request and link the public discussion when available. For an independent bug fix, give the failing command and evidence. -->

## Real-World Trigger & Reproduction

<!-- Identify the workload, failure or requested capability. -->

## Description

**Problem statement**

**Necessity & why existing primitives are insufficient**

**Scope & diff size** (production, tests, documentation, generated files)

## Mechanisms & Simplicity

- Mechanism introduced
- Measured value and real benefit
- Simpler alternatives considered and why ruled out

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor or cleanup
- [ ] Breaking change
- [ ] Documentation update

## How Has This Been Tested?

**Test configuration**

- OS and kernel
- Architecture
- Toolchain and compiler
- Build options and commands

## Benchmark and performance impact

**Performance impact analysis**

<!-- Identify hot paths, allocation, locking, syscalls and shared state. -->

| Benchmark | main | this PR | change |
| --- | --- | --- | --- |

- Commands
- Machine and runs per measurement

## Checklist

- [ ] Requirement source, reproduction and scope match.
- [ ] Mechanisms and simpler alternatives are justified.
- [ ] Project style, self-review and warning checks are complete.
- [ ] Changes address one capability, with exact line deltas.
- [ ] No unnecessary dependencies, caches, shared state or duplicate tests.
- [ ] Hot-path safety, ownership and error handling reviewed.
- [ ] Benchmark numbers or reasons for inapplicability supplied.
- [ ] Tests pass and verification limits are stated.
- [ ] Documentation updated where applicable.
