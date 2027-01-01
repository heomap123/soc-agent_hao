#!/bin/bash
# Tao bo cai ORCH01 tren may co Internet (Git Bash hoac Linux): ma nguon + thu vien Linux, khong can Internet tren ORCH01.
#   bash deploy/orch01/build-bundle.sh [commit]     mac dinh: HEAD. Ket qua: logs/handoff/orch01/
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"; REF="${1:-HEAD}"; OUT=logs/handoff/orch01
PY=.venv/Scripts/python.exe; [ -x "$PY" ] || PY=.venv/bin/python
mkdir -p "$OUT/wheels"
git archive --format=tar.gz -o "$OUT/soc-agent.tar.gz" "$REF"
"$PY" -m pip download -q --disable-pip-version-check --only-binary=:all: --implementation cp --python-version 312 \
  --platform manylinux2014_x86_64 --platform manylinux_2_28_x86_64 --platform any \
  -d "$OUT/wheels" -r requirements.txt "pywinrm>=0.4.3" "setuptools>=77" wheel
cp deploy/orch01/{setup-orch01.sh,connect-soar.sh,live-test.sh,live_test.py} "$OUT/"
(cd "$OUT" && sha256sum soc-agent.tar.gz wheels/*.whl | sed 's/ \*/  /' > SHA256SUMS)
echo "Xong: $OUT. Chep sang ORCH01:"
echo "  scp -r $OUT labadmin@10.10.30.20:"
echo "  ssh -t labadmin@10.10.30.20 \"sudo bash orch01/setup-orch01.sh\""
