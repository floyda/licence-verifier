#!/bin/sh
# Builds licence-verify into out/: the program, its locked dependencies and a launcher.
set -eu
export UV_CACHE_DIR="${TMPDIR:-/tmp}/uv-cache" UV_PYTHON_DOWNLOADS=never
rm -rf out
mkdir -p out/bin out/lib
uv export --frozen --no-dev --no-hashes --no-emit-project -o "${TMPDIR:-/tmp}/licence-requirements.txt" >/dev/null
uv pip install --python "$(command -v python3)" --target out/lib --no-deps --compile-bytecode \
    -r "${TMPDIR:-/tmp}/licence-requirements.txt"
cp -R src/licence_verify out/lib/licence_verify
find out -name __pycache__ -path '*licence_verify*' -prune -exec rm -rf {} +
cat > out/bin/licence-verify <<'LAUNCHER'
#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))

from licence_verify.cli import main  # noqa: E402

sys.exit(main())
LAUNCHER
chmod +x out/bin/licence-verify
