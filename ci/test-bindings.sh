#!/usr/bin/env bash
# Build the library and run the Python and Node binding tests. Works in Git Bash too.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --workspace
out=target/debug
export HTK_FIXTURE="$PWD/target/fixture"
cargo run -q -p libhtk --example make_fixture -- target/fixture
case "$(uname -s)" in
  MINGW* | MSYS*) lib=htk.dll node=htk_node.dll py=python
    HTK_FIXTURE=$(cygpath -m "$HTK_FIXTURE") root=$(pwd -W) ;;
  Darwin) lib=libhtk.dylib node=libhtk_node.dylib py=python3 root=$PWD ;;
  *) lib=libhtk.so node=libhtk_node.so py=python3 root=$PWD ;;
esac
cp "$out/$node" "$out/htk.node"
HTK_LIBRARY="$root/$out/$lib" "$py" bindings/python/test_htk.py
HTK_NODE="$root/$out/htk.node" node --test bindings/node/test.js
