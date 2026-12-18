#!/bin/sh
set -eu
export PYTHONDONTWRITEBYTECODE=1

python_env_dir="$(mktemp -d "${TMPDIR:-/tmp}/hpke-envelope-python.XXXXXX")"
cleanup() {
  rm -rf "$python_env_dir"
}
trap cleanup EXIT HUP INT TERM

python3 -m venv "$python_env_dir"
"$python_env_dir/bin/python" -m pip install --disable-pip-version-check --quiet -r python/requirements.txt
"$python_env_dir/bin/python" -m unittest discover -s python/tests -v
"$python_env_dir/bin/python" python/run_game.py python/solutions/auth_kci.py --trials 3
