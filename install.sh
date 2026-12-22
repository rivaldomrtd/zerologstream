#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -x "./target/release/zerologstream" ]; then
  echo "Building ZeroLogStream (by VALDOOS) release binary..."
  cargo build --release -p zerologstream-cli --features pcap
fi

echo "Installing zerologstream to /usr/local/bin/zerologstream (may ask for sudo)..."
sudo install -m 0755 ./target/release/zerologstream /usr/local/bin/zerologstream
sudo mkdir -p /usr/local/share/zerologstream
sudo install -m 0755 ./scripts/net_probe.sh /usr/local/share/zerologstream/net_probe.sh

echo "Done! You can now run 'zerologstream' from anywhere."
