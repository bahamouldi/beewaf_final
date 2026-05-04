#!/usr/bin/env bash
# BeeWAF monitoring tunnel — bootstrap once per session
# Requires ~/.ssh/config with Host "testha" (ProxyJump chain) + ControlMaster
set -e

# 1. Bootstrap: open the auth chain (asks 2FA × 2 once)
echo "[+] Opening SSH chain (2FA expected on passrelle and haproxystage)..."
ssh -fN testha
echo "[+] SSH chain established (cached for 8h via ControlPersist)"

# 2. Open all monitoring port-forwards in background
declare -A FORWARDS=(
  [kibana]="5601 elk      svc/kibana             5601:5601"
  [beewaf]="8000 beewaf   svc/beewaf-svc         8000:80"
  [grafana]="3000 monitoring svc/prom-grafana    3000:80"
  [prometheus]="9090 monitoring svc/prom-kube-prometheus-stack-prometheus 9090:9090"
)

for name in "${!FORWARDS[@]}"; do
  read local_port ns target <<< "${FORWARDS[$name]}"
  echo "[+] $name → http://localhost:$local_port"
  ssh -fN -L "$local_port:localhost:$local_port" testha \
    "kubectl -n $ns port-forward $target" 2>/dev/null || \
    echo "    (skipped — $name not deployed)"
done

echo ""
echo "[✓] Tunnels prêts. Pour fermer : ssh -O exit testha"
