# BeeWAF — Architecture du Déploiement
> Projet de Fin d'Études (PFE) — DPC Tunisie  
> Version déployée : **V-8.26** | Cluster : DPC HA | Mise à jour : 2026-05-15

## 1. Vue d'ensemble

BeeWAF est un WAF Python 3.11 / FastAPI en reverse proxy transparent devant les applications web de DPC (IDTS, Kairos). Il inspecte chaque requête HTTP entrante via **27 modules de sécurité, 9824 règles regex et un moteur ML ensemble**.

```
Internet ──► HAProxy ──► Nginx Ingress ──► BeeWAF ──► Applications Backend
                                              │
                                              └──► Bloc 403 si attaque détectée
```

## 2. Infrastructure Kubernetes (Cluster HA)

| Paramètre | Valeur |
|-----------|--------|
| Version K8s | v1.29.15 |
| Container runtime | containerd v2.2.1 |
| CNI | Calico v3.25.0 (CrossSubnet) |
| DNS | CoreDNS (2 réplicas) |
| OS | Ubuntu 22.04.5 LTS |
| Architecture | 3 masters HA etcd + 2 workers |
| Pod CIDR | 192.168.0.0/16 |
| Service CIDR | 10.96.0.0/12 |

### Nœuds

| Nœud | IP | Rôle |
|------|----|------|
| testhamaster1 | 192.168.90.10 | Control-plane + **BeeWAF pod** (taint toléré) |
| testhamaster2 | 192.168.90.20 | Control-plane + etcd |
| testhamaster3 | 192.168.90.30 | Control-plane + etcd + CoreDNS |
| testhaworker1 | 192.168.90.40 | ArgoCD, Grafana/kube-stack, Kairos-back |
| testhaworker2 | 192.168.90.50 | Nginx Ingress, Apps front/back, Prometheus |

## 3. Flux de trafic complet

```
INTERNET (client) — IP publique: 207.180.211.157
    │ HTTPS (443)
    ▼
HAProxy (Load Balancer externe)
    │ Rôle: Point d'entrée unique, PROXY Protocol v2
    │ Ajoute PROXY Protocol pour préserver IP réelle du client
    ▼
Nginx Ingress Controller (testhaworker2 — 192.168.230.165)
    │ Namespace: ingress-nginx | Service: 10.96.45.88
    │ NodePorts: 80→30439, 443→32419
    │ Config: use-proxy-protocol: true
    │ Routing par Virtual Host:
    │   dev.idts.dpc.com.tn       → beewaf-proxy (idts-test)
    │   idts.back.dpc.com.tn      → beewaf-proxy (idts-test)
    │   front.kairos.dpc.com.tn   → beewaf-proxy (kairos-test)
    │   dev.kairos.dpc.com.tn     → beewaf-proxy (kairos-test)
    │   beewaf.dpc.com.tn         → beewaf-svc (beewaf)
    │   argocd.dpc.com.tn         → argocd-server (argocd)
    │   kibana.dpc.com.tn         → kibana (beewaf)
    │   beewaf.dpc.com.tn/grafana → grafana (monitoring)
    │
    ├── Via Service ExternalName "beewaf-proxy"
    │   → CoreDNS résout vers beewaf-svc.beewaf.svc.cluster.local:80
    │   → Pod BeeWAF (testhamaster1 — 192.168.2.62)
    │
    ▼
BeeWAF Pod (beewaf-56f74d7fc4-6tfzr)
    │ Namespace: beewaf
    │ Service: beewaf-svc (ClusterIP 10.107.50.128, port 80→8000)
    │ Image: depot.dpc.com.tn:8443/dev/beewaf:V-8.26
    │ [INSPECTION WAF — 27 modules]
    │
    ├── BLOQUÉE → 403
    │
    ▼ PROPRE
Applications Backend:
    ├── dev.idts.dpc.com.tn    → idts-front-service.idts-test:80 (Angular, testhaworker2)
    ├── idts.back.dpc.com.tn   → idts-back.idts-test:80 (Spring Boot 2.4, testhaworker2)
    ├── front.kairos.dpc.com.tn → kairos-front-service.kairos-test:80 (Angular, testhaworker2)
    └── dev.kairos.dpc.com.tn  → kairos-back-dev.kairos-test:80 (Spring Boot 2.4, testhaworker1)
```

### Mécanisme ExternalName

Dans chaque namespace applicatif, un Service ExternalName redirige vers BeeWAF:
```yaml
kind: Service
spec:
  type: ExternalName
  externalName: beewaf-svc.beewaf.svc.cluster.local
```

## 4. Positionnement (Couches de sécurité)

```
Couche 1 (Réseau)      : HAProxy — LB, DDoS volumétrique
Couche 2 (Ingress K8s) : Nginx Ingress — TLS termination, routing vhost
Couche 3 (WAF L7)      : BeeWAF — 27 modules, ML, 9824 règles   ◄── ICI
Couche 4 (Application) : Backends IDTS/Kairos (Spring Boot + Angular)
```

## 5. Namespaces et Workloads

| Namespace | Workloads |
|-----------|-----------|
| beewaf | BeeWAF engine + Elasticsearch + PVC 2Gi |
| idts-test | idts-front (Angular) + idts-back (Spring Boot) |
| kairos-test | kairos-front (Angular) + kairos-back-dev (Spring Boot) |
| ingress-nginx | Nginx Ingress Controller |
| argocd | ArgoCD (7 composants) |
| cert-manager | cert-manager + cainjector + webhook |
| grafana | kube-prometheus-stack (Prometheus + Grafana + AlertManager) |
| monitoring | Grafana custom dashboard BeeWAF v11.2.0 |
| kube-system | etcd(x3), apiserver(x3), controller-manager(x3), scheduler(x3), CoreDNS(x2), Calico(x5+1) |

## 6. BACKEND_MAP (routage par Host)

```json
{
  "dev.idts.dpc.com.tn":       "http://idts-front-service.idts-test.svc.cluster.local:80",
  "idts.back.dpc.com.tn":      "http://idts-back.idts-test.svc.cluster.local:80",
  "front.kairos.dpc.com.tn":   "http://kairos-front-service.kairos-test.svc.cluster.local:80",
  "dev.kairos.dpc.com.tn":     "http://kairos-back-dev.kairos-test.svc.cluster.local:80"
}
```

## 7. Applications protégées

### IDTS (Identification et Traçabilité des Salariés)
- Frontend: Angular SPA → https://dev.idts.dpc.com.tn
- Backend: Spring Boot 2.4 → https://idts.back.dpc.com.tn
- GitLab: https://gitlab.dpc.com.tn/DPCProject/idts_back.git (branche `securite`)

### Kairos (Gestion RH / pointage)
- Frontend: Angular SPA → https://front.kairos.dpc.com.tn
- Backend: Spring Boot 2.4 → https://dev.kairos.dpc.com.tn

## 8. Monitoring Stack

```
BeeWAF /metrics (8000) ──scrape 15s──► Prometheus (testhaworker2)
                                           │ datasource
                                           ▼
                                     Grafana v11.2.0 (monitoring ns)
                                     Dashboard: 26 panels, 6 sections
                                       - Vue d'ensemble (8)
                                       - Trafic & Blocage (5)
                                       - Performance P50/P95/P99 (2)
                                       - HTTP Analysis (3)
                                       - Modules WAF (2)
                                       - FP & Learning (6)
```

### ELK Stack
```
Filebeat → Logstash → Elasticsearch → Kibana
Index: beewaf-logs-{YYYY.MM.dd}
8 visualisations: pie (attacks by reason, attack types, status codes),
line (over time), table (top IPs), metrics (blocked, requests), bar (by method)
```

## 9. CI/CD — GitOps avec ArgoCD

```
Git push develop → GitLab DPC
    │ ArgoCD surveille branche main, path: k8s/
    ▼
ArgoCD (argocd.dpc.com.tn) → compare Git vs cluster → sync auto
    ▼
K8s cluster → applique manifests → nouveau pod
```

### Pipeline Jenkins
1. Checkout → 2. Install → 3. Unit Tests → 4. Security Scan (pip-audit + bandit) → 5. Build Docker → 6. Integration Tests → 7. Deploy ArgoCD → 8. Verify

### Transport image (3-hop SCP)
```
Kali → passrelle.dpc.com.tn:258 → haproxystage.dpc.com.tn:8520 → K8s master
```

### Workflow déploiement
```
1. git push develop
2. git merge develop→main
3. ArgoCD détecte changement
4. docker build -f Dockerfile.k8s (ML pré-entraîné)
5. docker push → depot.dpc.com.tn:8443/dev/beewaf:V-8.x
6. ctr import → containerd testhamaster1
7. kubectl rollout restart
```

## 10. TLS & Certificats

- Let's Encrypt Production via cert-manager
- ClusterIssuer: letsencrypt-prod
- ACME auto-renewal

| Domaine | Secret TLS | Namespace |
|---------|-----------|-----------|
| beewaf.dpc.com.tn | beewaf-tls | beewaf |
| dev.idts.dpc.com.tn | idts-front-tls | idts-test |
| idts.back.dpc.com.tn | idts-back-tls | idts-test |
| dev.kairos.dpc.com.tn | (kairos) | kairos-test |
| front.kairos.dpc.com.tn | (kairos) | kairos-test |
| argocd.dpc.com.tn | (argocd) | argocd |

## 11. Stockage persistant

| Ressource | Taille | Montage | Contenu |
|-----------|--------|---------|---------|
| PVC beewaf-data | 2Gi | /app/data | security_policy.json, ml_collected.jsonl, ml_engine.pkl |
| hostPath | - | /opt/beewaf-projects (ro) | Code source apps |

## 12. Interfaces

| Interface | URL | Auth |
|-----------|-----|------|
| FP Dashboard | https://beewaf.dpc.com.tn/fp-dashboard/ | X-FP-API-Key |
| Grafana | https://beewaf.dpc.com.tn/grafana/ | admin / CHANGE_ME |
| ArgoCD | https://argocd.dpc.com.tn | admin / (secret) |
| Kibana | https://kibana.dpc.com.tn | - |
| Admin API | https://beewaf.dpc.com.tn/admin/* | X-API-Key |
| IDTS App | https://dev.idts.dpc.com.tn | - |
| Kairos App | https://dev.kairos.dpc.com.tn | - |

## 13. Placement des pods par nœud

- **testhamaster1**: BeeWAF (192.168.2.62), etcd, apiserver, controller, scheduler, calico, kube-proxy, node-exporter
- **testhamaster2**: etcd, apiserver, controller, scheduler, calico, kube-proxy, node-exporter
- **testhamaster3**: etcd, apiserver, controller, scheduler, CoreDNS(x2), calico-controller, calico-node, kube-proxy, node-exporter
- **testhaworker1**: ArgoCD(5 pods), Grafana(kube-stack), kairos-back-dev, cert-manager(2), calico, kube-proxy, node-exporter
- **testhaworker2**: ingress-nginx, ArgoCD(3), Prometheus, Grafana(monitoring), idts-back, idts-front, kairos-front, cert-manager, calico, kube-proxy, node-exporter

## 14. Variables d'environnement (production)

```ini
BEEWAF_API_KEY=aw9iNhDsr7ULhnj9A20lXHI4_sPXogpuLxBSmmhtPShtTomwmgR-Aw
BEEWAF_MODEL_PATH=/app/data/model.pkl
BEEWAF_ML_ENGINE_PATH=/app/data/ml_engine.pkl
BEEWAF_ML_MODE=advanced
BEEWAF_ML_LIFECYCLE=observation
BEEWAF_RATE_LIMIT_MAX=500
BEEWAF_RATE_LIMIT_WINDOW=60
BEEWAF_DDOS_RPM_LIMIT=3000
BEEWAF_DDOS_THROTTLE_MODE=delay
BACKEND_URL=http://idts-back.idts-test.svc.cluster.local:80
BACKEND_MAP={...}
```

## 15. Historique des versions déployées

| Version | Fix |
|---------|-----|
| v8.10 | Initiale déployée |
| v8.10+ | Calico ipipMode→CrossSubnet |
| v8.11 | NoSQL bypass sur allowlist |
| v8.12 | HIGH_SEVERITY allowlist bypass |
| v8.13 | Trusted IPs bypass DDoS blocklist |
| v8.14 | FP rate formula, Dashboard fixes |
| v8.15 | Dataset CSIC dans /app/static/, ML async |
| v8.26 | Actuelle |
