#!/usr/bin/env bash
set -u

# Personal local network & process flow telemetry probe for ZeroLogStream.
iface="$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')"
local_ip="$(ip -4 addr show dev "${iface:-lo}" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}')"
flows_file="/tmp/zls-flows-$(id -u).txt"
touch "$flows_file"
chmod 600 "$flows_file"
: > "$flows_file"

prev_rx=0
prev_tx=0
prev_ts=$(date +%s%N)
tick_count=0

read_iface_bytes() {
  local dev="$1"
  if [ -n "$dev" ] && [ -r /proc/net/dev ]; then
    awk -v d="${dev}:" '$1 == d {print $2, $10; exit}' /proc/net/dev
  else
    echo "0 0"
  fi
}

if [ -n "$iface" ]; then
  read -r prev_rx prev_tx < <(read_iface_bytes "$iface")
fi

audit_live_flows() {
  local ts_now="$1"
  local seed_only="$2"
  local tmp_flows="${flows_file}.new"
  : > "$tmp_flows"

  ss -Htanp state established 2>/dev/null | while read -r _ _ laddr raddr proc; do
    [ -z "${raddr:-}" ] && continue
    case "$raddr" in 127.*|"[::1]"*|"[::ffff:127."*) continue ;; esac

    proc_name="$(printf '%s' "${proc:-}" | sed -n 's/.*"\([^"]*\)".*/\1/p')"
    [ -z "$proc_name" ] && proc_name="app"
    # Deduplicate by process + remote endpoint so ephemeral local ports don't flood the stream.
    flow_key="${proc_name}|${raddr}"
    if grep -Fxq "$flow_key" "$tmp_flows"; then
      continue
    fi
    printf '%s\n' "$flow_key" >> "$tmp_flows"

    if ! grep -Fxq "$flow_key" "$flows_file"; then
      dst_port="${raddr##*:}"
      level="INFO"
      msg="new connection"
      case "$dst_port" in
        21|23|80) level="WARN"; msg="cleartext http/ftp flow" ;;
        443) msg="https tls flow" ;;
        22) msg="ssh session" ;;
        3389|8291) level="WARN"; msg="remote admin winbox/rdp flow" ;;
      esac
      if [ "$seed_only" -eq 1 ] && [ "$level" = "INFO" ]; then
        continue
      fi
      printf '{"ts":"%s","level":"%s","user":"%s","src_ip":"%s","dst_ip":"%s","msg":"%s"}\n' \
        "$ts_now" "$level" "$proc_name" "$laddr" "$raddr" "$msg"
    fi
  done

  mv -f "$tmp_flows" "$flows_file"
}

while true; do
  sleep 2
  tick_count=$((tick_count + 1))
  now_ts=$(date +%s%N)
  ts="$(date -Iseconds)"
  gw="$(ip route 2>/dev/null | awk '/default/ {print $3; exit}')"
  estab="$(ss -Htan state established 2>/dev/null | wc -l | tr -d ' ')"

  rx_mbps="0.00"
  tx_mbps="0.00"
  if [ -n "$iface" ]; then
    read -r cur_rx cur_tx < <(read_iface_bytes "$iface")
    dt_ns=$((now_ts - prev_ts))
    if [ "$dt_ns" -gt 0 ] && [ "$cur_rx" -ge "$prev_rx" ] && [ "$cur_tx" -ge "$prev_tx" ]; then
      rx_mbps="$(awk -v drx="$((cur_rx - prev_rx))" -v dt="$dt_ns" 'BEGIN { printf "%.2f", (drx * 8000.0) / dt }')"
      tx_mbps="$(awk -v dtx="$((cur_tx - prev_tx))" -v dt="$dt_ns" 'BEGIN { printf "%.2f", (dtx * 8000.0) / dt }')"
    fi
    prev_rx=$cur_rx
    prev_tx=$cur_tx
  fi
  prev_ts=$now_ts

  is_spike="$(awk -v rx="$rx_mbps" -v tx="$tx_mbps" 'BEGIN { print (rx >= 2.0 || tx >= 2.0) ? 1 : 0 }')"
  if [ "$tick_count" -eq 1 ] || [ $((tick_count % 5)) -eq 0 ] || [ "$is_spike" -eq 1 ]; then
    if [ -n "$gw" ]; then
      ping_out="$(ping -n -c 1 -W 1 "$gw" 2>/dev/null || true)"
      lat_raw="$(printf '%s' "$ping_out" | sed -n 's/.*time=\([0-9.]*\).*/\1/p')"
      if [ -n "$lat_raw" ]; then
        lat_ms="$(printf '%.0f' "$lat_raw" 2>/dev/null || echo 1)"
        level="INFO"
        if [ "$lat_ms" -ge 150 ] 2>/dev/null; then level="WARN"; fi
        printf '{"ts":"%s","level":"%s","src_ip":"%s","dst_ip":"%s","rx_mbps":%s,"tx_mbps":%s,"latency_ms":%s,"tcp_estab":%s,"msg":"local net ok (%s)"}\n' \
          "$ts" "$level" "${local_ip:-127.0.0.1}" "$gw" "$rx_mbps" "$tx_mbps" "$lat_ms" "${estab:-0}" "${iface:-net}"
      else
        printf '{"ts":"%s","level":"ERROR","src_ip":"%s","dst_ip":"%s","rx_mbps":%s,"tx_mbps":%s,"tcp_estab":%s,"msg":"gateway timeout unreachable"}\n' \
          "$ts" "${local_ip:-127.0.0.1}" "$gw" "$rx_mbps" "$tx_mbps" "${estab:-0}"
      fi
    fi
  fi

  seed_only=0
  if [ "$tick_count" -eq 1 ]; then
    seed_only=1
  fi
  audit_live_flows "$ts" "$seed_only"
done
