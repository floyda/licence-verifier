#!/bin/sh
# Builds the verifier into out/: out/bin/licence-verify plus out/lib (the package and its dependencies).
set -eu
cd "$(dirname "$0")"
export PIP_CACHE_DIR="${TMPDIR:-/tmp}/licence-pip-cache"
export PIP_DISABLE_PIP_VERSION_CHECK=1
rm -rf out
mkdir -p out/bin out/lib
python3 -m pip install --quiet --no-input --target out/lib -r requirements.lock
cp -R src/licence_verify out/lib/licence_verify
cp src/licence_verify_main.py out/lib/licence_verify_main.py
find out/lib -name __pycache__ -prune -exec rm -rf {} +
python3 -m compileall -q out/lib >/dev/null
cat > out/bin/licence-verify <<'LAUNCH'
#!/bin/sh
here=$(cd "$(dirname "$0")" && pwd -P)
exec python3 -I "$here/../lib/licence_verify_main.py" "$@"
LAUNCH
chmod 755 out/bin/licence-verify
