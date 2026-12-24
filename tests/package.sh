#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Cargo stages interdependent workspace packages in a temporary registry.
cargo package --workspace --exclude llvmbpf-conformance-plugin --locked
out=$(realpath "${CARGO_TARGET_DIR:-target}")/package
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/vendor" "$tmp/clean"
python3 - "$out" "$tmp" <<'PYTHON'
import hashlib, json, pathlib, subprocess, sys, tarfile, tomllib
out, tmp = map(pathlib.Path, sys.argv[1:])
packages = json.loads(subprocess.check_output(
    ['cargo', 'metadata', '--no-deps', '--format-version', '1']))['packages']
for package in packages:
    if package['publish'] == []:
        continue
    archive = out / f"{package['name']}-{package['version']}.crate"
    with tarfile.open(archive) as tar:
        tar.extractall(tmp / 'vendor', filter='data')
    root = tmp / 'vendor' / archive.name.removesuffix('.crate')
    files = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in root.rglob('*') if p.is_file()}
    (root / '.cargo-checksum.json').write_text(json.dumps({
        'files': files, 'package': hashlib.sha256(archive.read_bytes()).hexdigest()}))
    # A separate clean tree must build using packaged dependencies only.
    with tarfile.open(archive) as tar:
        tar.extractall(tmp / 'clean', filter='data')
assert len(list((tmp / 'clean').iterdir())) == 3
for root in (tmp / 'clean').iterdir():
    manifest = tomllib.loads((root / 'Cargo.toml').read_text())
    assert manifest['package']['readme'] == 'README.md'
    assert (root / 'README.md').is_file()
PYTHON
mkdir -p "$tmp/clean/.cargo"
cat >"$tmp/clean/.cargo/config.toml" <<TOML
[source.crates-io]
replace-with = "packaged"
[source.packaged]
directory = "$tmp/vendor"
TOML
export CARGO_TARGET_DIR="$tmp/target"
for crate in "$tmp/clean"/*; do
    (cd "$crate" && cargo build --locked --offline && cargo test --locked --offline)
done
echo 'Packaged, unpacked and built/tested all 3 crates offline'
