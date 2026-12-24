#!/usr/bin/env bash
# No HiTech Kids product may contact a network (specification 0.4 and 12.6).
set -euo pipefail
cd "$(dirname "$0")/.."
crates='reqwest|hyper|hyper-util|ureq|isahc|curl|curl-sys|attohttpc|minreq|tungstenite|tokio-tungstenite|async-tungstenite|quinn|h2|h3|rustls|native-tls|openssl|openssl-sys|socket2|mio|trust-dns-resolver|hickory-resolver|sentry|lettre'
tree=$(cargo tree --workspace --locked --target all -e normal,build --prefix none)
if grep -E "^($crates) v" <<<"$tree"; then
  echo "error: networking crate in the dependency tree" >&2
  exit 1
fi
if grep -rnE 'std::net|Win32_Networking|TcpStream|UdpSocket' crates bindings --include='*.rs' --include='*.toml'; then
  echo "error: networking API used in our code" >&2
  exit 1
fi
echo "no networking code found"
