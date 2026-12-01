#!/usr/bin/env bash
# Run a command with the native libs pip-torch needs on NixOS:
#   - libstdc++ from gcc (torch's C++ runtime)
#   - libcuda from the NVIDIA driver (/run/opengl-driver)
# Usage: training/run.sh python training/train.py ...
set -euo pipefail
GCCLIB="$(nix build --no-link --print-out-paths nixpkgs#stdenv.cc.cc.lib)"
export LD_LIBRARY_PATH="${GCCLIB}/lib:/run/opengl-driver/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
# Triton locates libcuda via /sbin/ldconfig, which NixOS lacks; point it directly.
export TRITON_LIBCUDA_PATH="/run/opengl-driver/lib"
# Triton JIT-compiles a Python C extension at runtime; the system python ships no
# headers, so give gcc matching Python.h via CPATH.
PYINC="$(nix build --no-link --print-out-paths nixpkgs#python313)/include/python3.13"
export CPATH="${PYINC}${CPATH:+:${CPATH}}"
exec "$@"
