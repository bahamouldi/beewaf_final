# BeeWAF — Architecture Complète du Système
> Projet de Fin d'Études (PFE) — DPC Tunisie  
> Version déployée : **V-8.15** | Cluster : DPC HA | Mise à jour : 2026-05-12

---

## Table des matières

1. [Vue d'ensemble](#1-vue-densemble)
2. [Infrastructure Kubernetes (Cluster HA)](#2-infrastructure-kubernetes-cluster-ha)
3. [Flux de trafic — De l'Internet aux applications](#3-flux-de-trafic--de-linternet-aux-applications)
4. [Positionnement de BeeWAF](#4-positionnement-de-beewaf)
5. [Pipeline d'inspection WAF](#5-pipeline-dinspection-waf)
6. [Namespaces et workloads](#6-namespaces-et-workloads)
7. [Applications protégées (Backends)](#7-applications-protégées-backends)
8. [Stack de monitoring](#8-stack-de-monitoring)
9. [CI/CD — GitOps avec ArgoCD](#9-cicd--gitops-avec-argocd)
10. [TLS et certificats](#10-tls-et-certificats)
11. [Stockage persistant](#11-stockage-persistant)
12. [Moteur ML](#12-moteur-ml)
13. [Métriques Prometheus exposées](#13-métriques-prometheus-exposées)
14. [Accès aux interfaces](#14-accès-aux-interfaces)
15. [Placement des pods par nœud](#15-placement-des-pods-par-nœud)

---

## 1. Vue d'ensemble

BeeWAF est un **Web Application Firewall (WAF)** développé en Python 3.11 / FastAPI qui s'intercale en tant que **reverse proxy transparent** devant les applications web de DPC. Il inspecte chaque requête HTTP entrante avant de la transmettre au backend légitime.

```
Internet ──► HAProxy ──► Nginx Ingress ──► BeeWAF ──► Applications Backend
                                             │
                                             └──► Bloc 403 si attaque détectée
```

**Caractéristiques clés :**
- 9 824 règles de détection par regex
- 12 modules WAF actifs (IP blacklist, DDoS, bot, ML, SSTI, SQLi, XSS…)
- Moteur ML ensemble (Random Forest + Gradient Boosting) — accuracy 98.26%
- FP Dashboard (interface de gestion des faux positifs, politique ASM-style)
- Métriques Prometheus + Dashboard Grafana (26 panels)
- Déploiement GitOps via ArgoCD

---

## 2. Infrastructure Kubernetes (Cluster HA)

### Caractéristiques du cluster

| Paramètre | Valeur |
|-----------|--------|
| Version Kubernetes | v1.29.15 |
| Container runtime | containerd v2.2.1 |
| CNI | Calico v3.25.0 (mode CrossSubnet depuis fix Calico IPIP) |
| DNS interne | CoreDNS (2 réplicas) |
| OS | Ubuntu 22.04.5 LTS (kernel 5.15.0-176-generic) |
| Architecture | 3 masters (HA etcd) + 2 workers |
| Uptime | ~89 jours |
| Pod CIDR | 192.168.0.0/16 |
| Service CIDR | 10.96.0.0/12 |

### Nœuds du cluster

```
┌─────────────────┬────────────────┬─────────────────────────────────────────────────┐
│ Nœud            │ IP interne     │ Rôle et workloads principaux                    │
├─────────────────┼────────────────┼─────────────────────────────────────────────────┤
│ testhamaster1   │ 192.168.90.10  │ control-plane + BeeWAF pod (taint toléré)       │
│ testhamaster2   │ 192.168.90.20  │ control-plane + etcd                            │
│ testhamaster3   │ 192.168.90.30  │ control-plane + etcd + CoreDNS                  │
│ testhaworker1   │ 192.168.90.40  │ worker — ArgoCD, Grafana/kube-stack, Kairos-back│
│ testhaworker2   │ 192.168.90.50  │ worker — Nginx Ingress, Apps IDTS/Kairos-front  │
└─────────────────┴────────────────┴─────────────────────────────────────────────────┘
```

> **Note :** BeeWAF tourne sur `testhamaster1` car son `Deployment` contient une tolérance pour le taint `control-plane:NoSchedule`. Le pod a l'IP `192.168.2.x` (réseau overlay Calico).

---

## 3. Flux de trafic — De l'Internet aux applications

### Schéma complet

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│                              INTERNET (client)                                   │
│                         IP publique : 207.180.211.157                            │
└──────────────────────────────┬───────────────────────────────────────────────────┘
                               │ HTTPS (port 443) / HTTP (port 80)
                               ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  HAProxy (Load Balancer externe)                                                 │
│  ─────────────────────────────────────────────────────────────────────────────── │
│  Rôle : Point d'entrée unique, terminaison PROXY Protocol v2                    │
│  → Ajoute l'en-tête PROXY Protocol pour préserver l'IP réelle du client         │
│  → Forward vers les NodePorts du Nginx Ingress :                                 │
│     HTTP  : NodePort 30439 (port 80)                                             │
│     HTTPS : NodePort 32419 (port 443)                                            │
└──────────────────────────────┬───────────────────────────────────────────────────┘
                               │ PROXY Protocol v2
                               ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Nginx Ingress Controller                                                        │
│  Namespace : ingress-nginx                                                       │
│  Pod : ingress-nginx-controller-588fdbdff4-hhm57                                 │
│  Node : testhaworker2 (192.168.90.50) | IP pod : 192.168.230.165                │
│  Service ClusterIP : 10.96.45.88 | NodePorts : 80→30439, 443→32419              │
│  ─────────────────────────────────────────────────────────────────────────────── │
│  Configuration :                                                                 │
│    use-proxy-protocol: true         ← lit l'IP réelle depuis PROXY Protocol      │
│    real-ip-header: proxy_protocol                                                │
│    proxy-real-ip-cidr: 207.180.211.157/32, 192.168.0.0/16, 10.0.0.0/8          │
│    compute-full-forwarded-for: true                                              │
│  ─────────────────────────────────────────────────────────────────────────────── │
│  Routing par Virtual Host (Host header) :                                        │
│                                                                                  │
│    dev.idts.dpc.com.tn       ──► Service beewaf-proxy (ns: idts-test)    :80    │
│    idts.back.dpc.com.tn      ──► Service beewaf-proxy (ns: idts-test)    :80    │
│    front.kairos.dpc.com.tn   ──► Service beewaf-proxy (ns: kairos-test)  :80    │
│    dev.kairos.dpc.com.tn     ──► Service beewaf-proxy (ns: kairos-test)  :80    │
│    beewaf.dpc.com.tn         ──► Service beewaf-svc   (ns: beewaf)       :80    │
│    beewaf.dpc.com.tn/grafana ──► Service grafana      (ns: monitoring)   :80    │
│    argocd.dpc.com.tn         ──► Service argocd-server (ns: argocd)      :80    │
│    kibana.dpc.com.tn         ──► Service kibana       (ns: beewaf)       :80    │
└───────────────┬──────────────────────────────────────────────┬───────────────────┘
                │ HTTP (TLS terminé par Nginx)                  │ (routes directes)
                │ Via Service ExternalName "beewaf-proxy"       │ beewaf.dpc.com.tn
                │ → beewaf-svc.beewaf.svc.cluster.local:80     │ argocd.dpc.com.tn
                ▼                                               ▼
┌──────────────────────────────────────┐    ┌──────────────────────────────────────┐
│  BeeWAF (WAF Engine)                 │    │  Services directs (non proxifiés)    │
│  Namespace : beewaf                  │    │  beewaf.dpc.com.tn → UI BeeWAF       │
│  Pod : beewaf-56f74d7fc4-6tfzr       │    │  beewaf.dpc.com.tn/grafana → Grafana │
│  Node : testhamaster1                │    │  argocd.dpc.com.tn → ArgoCD UI       │
│  IP pod : 192.168.2.62              │    └──────────────────────────────────────┘
│  Service : beewaf-svc (ClusterIP)    │
│  ClusterIP : 10.107.50.128           │
│  Port : 8000/TCP → 80/TCP            │
│  Image : depot.dpc.com.tn:8443/      │
│          dev/beewaf:V-8.15           │
│  ─────────────────────────────────── │
│  [INSPECTION — voir §5]              │
│  ─────────────────────────────────── │
│  → BLOQUÉE : 403 renvoyé au client   │
│  → PROPRE  : forward vers backend    │
└──────────────┬───────────────────────┘
               │ HTTP (reverse proxy)
               │ Routage par Host header via BACKEND_MAP
               ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Applications Backend (protégées)                                                │
│  ─────────────────────────────────────────────────────────────────────────────── │
│  dev.idts.dpc.com.tn     → idts-front-service.idts-test.svc.cluster.local:80    │
│                             (Angular SPA | testhaworker2 | 192.168.230.159)     │
│                                                                                  │
│  idts.back.dpc.com.tn    → idts-back.idts-test.svc.cluster.local:80             │
│                             (Spring Boot 2.4 | testhaworker2 | 192.168.230.168) │
│                                                                                  │
│  front.kairos.dpc.com.tn → kairos-front-service.kairos-test.svc.cluster.local:80│
│                             (Angular SPA | testhaworker2 | 192.168.230.144)     │
│                                                                                  │
│  dev.kairos.dpc.com.tn   → kairos-back-dev.kairos-test.svc.cluster.local:80     │
│                             (Spring Boot 2.4 | testhaworker1 | 192.168.35.85)   │
└──────────────────────────────────────────────────────────────────────────────────┘
```

### Détail du service ExternalName (mécanisme de redirection)

Dans chaque namespace applicatif (`idts-test`, `kairos-test`), un service de type `ExternalName` est créé :

```yaml
# Service beewaf-proxy dans idts-test
kind: Service
spec:
  type: ExternalName
  externalName: beewaf-svc.beewaf.svc.cluster.local
  ports:
    - port: 80
```

L'Ingress pointe vers `beewaf-proxy:80` → CoreDNS résout vers `beewaf-svc.beewaf.svc.cluster.local` → arrive au pod BeeWAF. L'en-tête `Host` original est préservé, permettant à BeeWAF de router vers le bon backend via `BACKEND_MAP`.

---

## 4. Positionnement de BeeWAF

### Dans la chaîne de sécurité

```
Internet
   │
   ▼  [Couche 1 — Réseau]
HAProxy           : Load balancing, protection DDoS volumétrique (externe)
   │
   ▼  [Couche 2 — Ingress K8s]
Nginx Ingress     : TLS termination, routing par vhost, PROXY Protocol
   │
   ▼  [Couche 3 — WAF Applicatif]  ◄── BeeWAF est ici
BeeWAF            : Inspection L7 (HTTP), 12 modules, ML, 9824 règles
   │
   ▼  [Couche 4 — Application]
Backend Apps      : IDTS, Kairos (Spring Boot + Angular)
```

### BACKEND_MAP (configuration actuelle)

```json
{
  "dev.idts.dpc.com.tn":       "http://idts-front-service.idts-test.svc.cluster.local:80",
  "idts.back.dpc.com.tn":      "http://idts-back.idts-test.svc.cluster.local:80",
  "front.kairos.dpc.com.tn":   "http://kairos-front-service.kairos-test.svc.cluster.local:80",
  "dev.kairos.dpc.com.tn":     "http://kairos-back-dev.kairos-test.svc.cluster.local:80"
}
```

---

## 5. Pipeline d'inspection WAF

Chaque requête HTTP traverse les modules dans l'ordre suivant :

```
Requête entrante
       │
       ▼
┌─────────────────────────────────────────────────────────────────────┐
│  0. Trusted IPs bypass (v8.13)                                      │
│     → IPs de confiance (admin/pentest) passent directement          │
├─────────────────────────────────────────────────────────────────────┤
│  1. IP Blacklist / Disallowed IPs                                   │
│     → IPs auto-bloquées (attaquants détectés) → 403                 │
│     → IPs disallowed (liste noire manuelle) → 403                   │
├─────────────────────────────────────────────────────────────────────┤
│  2. Path Traversal (basique)                                        │
│     → Détecte ../ et encodages → 403                                │
├─────────────────────────────────────────────────────────────────────┤
│  3. Host Header Injection                                           │
│     → Valide l'en-tête Host → 403                                   │
├─────────────────────────────────────────────────────────────────────┤
│  4. Sensitive Path Protection                                       │
│     → Bloque .git/, .env, wp-admin, phpMyAdmin, etc. → 403          │
├─────────────────────────────────────────────────────────────────────┤
│  5. XFF Spoof Detection                                             │
│     → Vérifie la cohérence X-Forwarded-For → 403                   │
├─────────────────────────────────────────────────────────────────────┤
│  6. Business Logic Validation                                       │
│     → Règles métier spécifiques à l'application → 403               │
├─────────────────────────────────────────────────────────────────────┤
│  7. HTTP Smuggling Detection                                        │
│     → Détecte Transfer-Encoding / Content-Length conflits → 403     │
├─────────────────────────────────────────────────────────────────────┤
│  8. Range Header Abuse                                              │
│     → Limite les Range requests abusives → 400                      │
├─────────────────────────────────────────────────────────────────────┤
│  9. Brute Force Protection                                          │
│     → Compteur par IP/endpoint → 403 + auto-blacklist               │
├─────────────────────────────────────────────────────────────────────┤
│ 10. DDoS Protection (rate limiting + slow-rate)                     │
│     → BEEWAF_DDOS_RPM_LIMIT=3000, mode=delay → 429                 │
├─────────────────────────────────────────────────────────────────────┤
│ 11. Protocol Validation                                             │
│     → Méthodes HTTP invalides, headers malformés → 403              │
├─────────────────────────────────────────────────────────────────────┤
│ 12. Geo-blocking                                                    │
│     → Blocage par pays (configurable) → 403                         │
├─────────────────────────────────────────────────────────────────────┤
│ 13. Bot Detection (basique + avancé)                                │
│     → User-Agent fingerprinting, comportement → 403                 │
├─────────────────────────────────────────────────────────────────────┤
│ 14. Threat Intelligence                                             │
│     → IP reputation feeds externes → 403                            │
├─────────────────────────────────────────────────────────────────────┤
│ 15. Session Protection                                              │
│     → Anomalie de session, session hijacking → 403                  │
├─────────────────────────────────────────────────────────────────────┤
│ 16. API Rate Limiting / API Security                                │
│     → Limite par endpoint API, schéma validation → 403             │
├─────────────────────────────────────────────────────────────────────┤
│ 17. Virtual Patching                                                │
│     → Patches temporaires pour vulnérabilités connues → 403         │
├─────────────────────────────────────────────────────────────────────┤
│ 18. Cookie Security                                                 │
│     → Tampering de cookies, flags manquants → 403                   │
├─────────────────────────────────────────────────────────────────────┤
│ 19. WebSocket Inspection                                            │
│     → Valide les upgrades WebSocket → 403                           │
├─────────────────────────────────────────────────────────────────────┤
│ 20. Payload Analyzer (DLP)                                          │
│     → Détection de fuite de données sensibles → 403/masquage        │
├─────────────────────────────────────────────────────────────────────┤
│ 21. Evasion Detector                                                │
│     → Double encoding, unicode bypass, case variation → 403         │
├─────────────────────────────────────────────────────────────────────┤
│ 22. Regex Rules Engine (9 824 règles)                               │
│     → SQLi, XSS, RCE, SSTI, PATH TRAVERSAL, SCANNER, etc.          │
│     → FP Filter — vérifie exceptions avant blocage                  │
│     → HIGH_SEVERITY : blocage immédiat → 403                        │
│     → HIGH_SEVERITY avec allowlist bypass (fix v8.12) : protégé     │
├─────────────────────────────────────────────────────────────────────┤
│ 23. ML Engine (v8.15 — mode active)                                 │
│     → Random Forest + Gradient Boosting (ensemble)                  │
│     → Entraîné sur 61 065 samples CSIC 2010 + 572 samples trafic   │
│     → Accuracy : 98.26% | F1 : 94.74% | ROC AUC : 0.9995           │
│     → lifecycle: active → peut bloquer → 403                        │
├─────────────────────────────────────────────────────────────────────┤
│ 24. Zero-Day Detector                                               │
│     → Patterns anomaux non classifiés → 403                         │
├─────────────────────────────────────────────────────────────────────┤
│ 25. Adaptive Learning / Correlation Engine                          │
│     → Corrélation d'événements multi-modules → 403 si pattern       │
├─────────────────────────────────────────────────────────────────────┤
│ 26. Policy Manager (F5 ASM Style)                                   │
│     → 56 signatures actives, 302 exceptions, 8 IPs disallowed       │
│     → FP Rate : ~31% (382 violations pending review)                │
└────────────────────────┬────────────────────────────────────────────┘
                         │
               ┌─────────┴──────────┐
               │                    │
           BLOQUÉE               PROPRE
          403 → client     Forward → backend
                           + record violation
                           dans FP Manager
```

### Modules WAF (hits sur 1h)

| Module | Hits/h | Rôle |
|--------|--------|------|
| ip-blacklist | 49 835 | Vérification liste noire auto |
| brute-force | 49 571 | Protection brute force |
| ddos | 49 571 | Protection DDoS / rate limiting |
| geo-block | 3 489 | Blocage géographique |
| advanced-bot | 3 489 | Détection bots avancés |
| session | 3 488 | Protection session |
| api-security | 3 487 | Sécurité API |
| virtual-patching | 276 | Patches virtuels |
| cookie-security | 276 | Sécurité cookies |
| evasion | 275 | Détection évasion |
| regex | 273 | Moteur règles regex |
| ml-engine | actif | ML ensemble (mode active) |

---

## 6. Namespaces et workloads

```
┌──────────────────────┬───────────────────────────────────────────────────────────┐
│ Namespace            │ Workloads / Rôle                                          │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ beewaf               │ BeeWAF WAF engine (V-8.15)                                │
│                      │ Elasticsearch (ELK — logs WAF)                            │
│                      │ PVC beewaf-data (2Gi — policy, dataset ML, logs)          │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ idts-test            │ idts-front (Angular SPA)                                  │
│                      │ idts-back (Spring Boot 2.4)                               │
│                      │ Service beewaf-proxy (ExternalName → BeeWAF)              │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ kairos-test          │ kairos-front (Angular SPA)                                │
│                      │ kairos-back-dev (Spring Boot 2.4)                         │
│                      │ Service beewaf-proxy (ExternalName → BeeWAF)              │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ ingress-nginx        │ Nginx Ingress Controller (point d'entrée K8s)             │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ argocd               │ ArgoCD (7 composants — GitOps CD)                         │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ cert-manager         │ cert-manager + cainjector + webhook (Let's Encrypt)       │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ grafana              │ kube-prometheus-stack (Prometheus + Grafana + AlertMgr)   │
│                      │ Node Exporter (5 nœuds)                                   │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ monitoring           │ Grafana custom (dashboard BeeWAF — V11.2.0)               │
│                      │ Accessible : https://beewaf.dpc.com.tn/grafana/           │
├──────────────────────┼───────────────────────────────────────────────────────────┤
│ kube-system          │ etcd (x3), kube-apiserver (x3), controller-manager (x3)   │
│                      │ kube-scheduler (x3), CoreDNS (x2), kube-proxy (x5)        │
│                      │ Calico (x5 calico-node + 1 controller)                    │
└──────────────────────┴───────────────────────────────────────────────────────────┘
```

---

## 7. Applications protégées (Backends)

### IDTS (Identification et Traçabilité des Salariés)

| Composant | Image | Node | IP Pod | Service K8s | URL publique |
|-----------|-------|------|--------|-------------|--------------|
| idts-front | Angular SPA | testhaworker2 | 192.168.230.159 | idts-front-service:80 | https://dev.idts.dpc.com.tn |
| idts-back | Spring Boot 2.4 | testhaworker2 | 192.168.230.168 | idts-back:80 | https://idts.back.dpc.com.tn |

### Kairos (Gestion RH / pointage)

| Composant | Image | Node | IP Pod | Service K8s | URL publique |
|-----------|-------|------|--------|-------------|--------------|
| kairos-front | Angular SPA | testhaworker2 | 192.168.230.144 | kairos-front-service:80 | https://front.kairos.dpc.com.tn |
| kairos-back-dev | Spring Boot 2.4 | testhaworker1 | 192.168.35.85 | kairos-back-dev:80 | https://dev.kairos.dpc.com.tn |

> **Repos GitLab :**  
> - IDTS back : `https://gitlab.dpc.com.tn/DPCProject/idts_back.git` (branche `securite`)  
> - BeeWAF : `https://gitlab.dpc.com.tn/DPCProject/beewaf.git` (branche `main`)

---

## 8. Stack de monitoring

```
┌─────────────────────────────────────────────────────────────────────┐
│  BeeWAF pod                                                         │
│  endpoint /metrics (port 8000)                                      │
│  → 19 métriques beewaf_* (counters, gauges, histograms)            │
└────────────────────────┬────────────────────────────────────────────┘
                         │ scrape toutes les 15s
                         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  Prometheus                                                         │
│  Namespace : grafana                                                │
│  ServiceMonitor : beewaf (ns: beewaf)                               │
│  Pod : prometheus-prometheus-kube-prometheus-prometheus-0           │
│  Node : testhaworker2 | IP : 192.168.230.171                        │
│  ClusterIP : 10.96.44.124:9090                                      │
│  + kube-prometheus-stack : surveillance de tout le cluster K8s      │
└────────────────────────┬────────────────────────────────────────────┘
                         │ datasource
                         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  Grafana BeeWAF Dashboard (ns: monitoring)                          │
│  Pod : grafana-6c66b7bbf8-z4rs7                                     │
│  Node : testhaworker2 | IP : 192.168.230.189                        │
│  Version : Grafana v11.2.0                                          │
│  URL : https://beewaf.dpc.com.tn/grafana/                           │
│  Auth : admin / CHANGE_ME_BEFORE_APPLYING                           │
│  Dashboard : BeeWAF — Security Overview (26 panels, v2)             │
│                                                                     │
│  Sections du dashboard :                                            │
│    📊 Vue d'ensemble — Indicateurs clés (8 panels)                  │
│    🚦 Trafic & Blocage (5 panels)                                   │
│    ⚡ Performance & Latence — P50/P95/P99 + heatmap (2 panels)     │
│    🌐 Analyse HTTP — Endpoints, Méthodes (3 panels)                 │
│    🛡️ Modules WAF — Activité (2 panels)                             │
│    🎯 Faux Positifs & Apprentissage (6 panels)                      │
└─────────────────────────────────────────────────────────────────────┘

  AlertManager (ns: grafana) : alertmanager-prometheus-kube-prometheus-0
  Node Exporter : 1 par nœud (5 total) — métriques CPU/RAM/disque
  kube-state-metrics : métriques K8s (deployments, pods, nodes)
```

---

## 9. CI/CD — GitOps avec ArgoCD

```
Développeur
    │ git push → branche develop
    ▼
GitLab (gitlab.dpc.com.tn)
    │
    │  ArgoCD surveille la branche main du repo BeeWAF
    │  Path : k8s/ (deployment.yaml, services, configmaps, secrets)
    ▼
ArgoCD (argocd.dpc.com.tn)
    │ compare état désiré (Git) vs état réel (cluster)
    │ si diff → sync automatique
    ▼
Kubernetes cluster
    │ applique les manifests kubectl
    ▼
Nouveau pod BeeWAF démarré
```

### Applications ArgoCD

| App | Repo | Branche | Health |
|-----|------|---------|--------|
| beewaf | gitlab.dpc.com.tn/DPCProject/beewaf.git | main | Healthy ✅ |
| idts | gitlab.dpc.com.tn/DPCProject/idts_back.git | securite | Progressing |
| idts-front-dev | — | — | Progressing |
| kairos-back-dev | — | — | Progressing |
| kairos-front-dev | — | — | Progressing |

### Workflow de déploiement BeeWAF

```
1. git push develop        → développeur pousse ses corrections
2. Vérification des diffs  → s'assurer que les fixes metrics/dashboard sont intacts
3. git merge develop→main  → fusion dans main
4. git push main           → ArgoCD détecte le changement
5. docker build -f Dockerfile.k8s  → build avec ML pré-entraîné (CSIC 61K samples)
6. docker push V-8.x       → poussé dans depot.dpc.com.tn:8443/dev/beewaf
7. ctr import              → importé dans containerd de testhamaster1
8. kubectl rollout restart → ArgoCD ou manuel
```

> **Note :** Le registre privé Harbor est `depot.dpc.com.tn:8443`. Le secret `harbor-dev-secret` dans le namespace `beewaf` contient les credentials de pull.

---

## 10. TLS et certificats

- **Émetteur** : Let's Encrypt Production (`letsencrypt-prod` ClusterIssuer)
- **Gestionnaire** : cert-manager v1.x (namespace `cert-manager`)
- **Renouvellement** : automatique (ACME challenge)

| Domaine | Secret TLS | Namespace |
|---------|------------|-----------|
| beewaf.dpc.com.tn | beewaf-tls | beewaf |
| dev.idts.dpc.com.tn | idts-front-tls | idts-test |
| idts.back.dpc.com.tn | idts-back-tls | idts-test |
| dev.kairos.dpc.com.tn | (kairos) | kairos-test |
| front.kairos.dpc.com.tn | (kairos) | kairos-test |
| argocd.dpc.com.tn | (argocd) | argocd |

---

## 11. Stockage persistant

| PVC | Namespace | Taille | Chemin monté | Contenu |
|-----|-----------|--------|-------------|---------|
| beewaf-data | beewaf | 2Gi | `/app/data` | Policy JSON, dataset ML, ml_collected.jsonl |
| (hostPath) | beewaf | — | `/app/data` (PV) | Monté depuis `/var/lib/beewaf-data` sur testhamaster1 |

> **Note importante :** La PVC monte sur `/app/data/`. Le dataset CSIC (`csic_database.csv`) a été déplacé vers `/app/static/` dans le Dockerfile (fix v8.15) pour ne pas être masqué par ce mount.

```
testhamaster1 (host)          BeeWAF pod
/var/lib/beewaf-data  ──────► /app/data/
                               ├── security_policy.json   (FP Manager state)
                               ├── ml_collected.jsonl     (572 samples ML)
                               ├── ml_engine.pkl          (modèle ML entraîné)
                               └── logs/

/opt/beewaf-projects  ──────► /app/data/projects/         (projets WAF)
(hostPath, ReadOnly)
```

---

## 12. Moteur ML

| Paramètre | Valeur |
|-----------|--------|
| Mode | `advanced` (ensemble RF + GB) |
| Lifecycle | `active` (peut bloquer) |
| is_trained | `true` (depuis v8.15) |
| Dataset d'entraînement | CSIC 2010 (61 065 samples) + trafic collecté (572 samples) |
| Accuracy ensemble | 98.26% |
| F1 score | 94.74% |
| ROC AUC | 0.9995 |
| Seuil de blocage | 0.70 |
| Modèles | Random Forest (weight=0.45) + Gradient Boosting (weight=0.55) |
| Top feature | header_count (24.9%), url_length (15.7%), path_length (14.8%) |

**Entraînement asynchrone (fix v8.15) :**  
Les endpoints `/api/ml/train` et `/admin/retrain-ml-dataset` utilisent `asyncio.run_in_executor()` pour ne pas bloquer l'event loop FastAPI pendant l'entraînement (évite les timeouts de liveness probe).

---

## 13. Métriques Prometheus exposées

Endpoint : `http://beewaf-svc.beewaf.svc.cluster.local/metrics`  
ServiceMonitor : `beewaf` dans namespace `beewaf`

| Métrique | Type | Description |
|----------|------|-------------|
| `beewaf_requests_total` | Counter | Requêtes totales (labels: method, endpoint, status) |
| `beewaf_blocked_total` | Counter | Requêtes bloquées (label: reason) |
| `beewaf_active_requests` | Gauge | Requêtes en cours |
| `beewaf_request_latency_seconds` | Histogram | Latence par requête |
| `beewaf_module_hits_total` | Counter | Hits par module WAF |
| `beewaf_fp_rate` | Gauge | Taux de faux positifs instantané |
| `beewaf_fp_total` | Counter | FP confirmés par admin (label: reason) |
| `beewaf_attack_confirmed_total` | Counter | Attaques confirmées par admin (label: reason) |
| `beewaf_violations_pending` | Gauge | Violations en attente de review |
| `beewaf_allowlist_size` | Gauge | Taille de l'allowlist dynamique |
| `beewaf_rules_count` | Gauge | Nombre de règles actives (9 824) |
| `beewaf_model_loaded` | Gauge | ML chargé (1=oui, 0=non) |

---

## 14. Accès aux interfaces

| Interface | URL | Auth |
|-----------|-----|------|
| BeeWAF FP Dashboard | https://beewaf.dpc.com.tn/fp-dashboard/ | X-FP-API-Key header |
| Grafana (BeeWAF dashboard) | https://beewaf.dpc.com.tn/grafana/ | admin / CHANGE_ME_BEFORE_APPLYING |
| ArgoCD UI | https://argocd.dpc.com.tn | admin / (voir secret argocd-initial-admin-secret) |
| Kibana (logs ELK) | https://kibana.dpc.com.tn | — |
| BeeWAF Admin API | https://beewaf.dpc.com.tn/admin/* | X-API-Key header |
| Application IDTS | https://dev.idts.dpc.com.tn | — |
| Application Kairos | https://dev.kairos.dpc.com.tn | — |

---

## 15. Placement des pods par nœud

### testhamaster1 (192.168.90.10) — Control plane + BeeWAF

```
beewaf-56f74d7fc4-6tfzr          (192.168.2.62)   ← WAF principal
etcd-testhamaster1               (192.168.90.10)
kube-apiserver-testhamaster1     (192.168.90.10)
kube-controller-manager-testhamaster1
kube-scheduler-testhamaster1
calico-node-vq6xz                (192.168.90.10)
kube-proxy-g98t7
prometheus-node-exporter         (192.168.90.10)
```

### testhamaster2 (192.168.90.20) — Control plane

```
etcd-testhamaster2               (192.168.90.20)
kube-apiserver-testhamaster2
kube-controller-manager-testhamaster2
kube-scheduler-testhamaster2
calico-node-t9546
kube-proxy-7pv9j
prometheus-node-exporter         (192.168.90.20)
```

### testhamaster3 (192.168.90.30) — Control plane + CoreDNS

```
etcd-testhamaster3               (192.168.90.30)
kube-apiserver-testhamaster3
kube-controller-manager-testhamaster3
kube-scheduler-testhamaster3
coredns-76f75df574-4d57n         (192.168.37.5)
coredns-76f75df574-mtp5t         (192.168.37.4)
calico-kube-controllers          (192.168.37.6)
calico-node-5cspl
kube-proxy-f8j8v
prometheus-node-exporter         (192.168.90.30)
```

### testhaworker1 (192.168.90.40) — ArgoCD + Monitoring

```
argocd-dex-server-7946579c94    (192.168.35.88)
argocd-notifications-controller (192.168.35.81)
argocd-redis-6d6d6cdb9          (192.168.35.82)
argocd-server-5974b55474        (192.168.35.77)
prometheus-grafana              (192.168.35.94)   ← Grafana kube-stack
prometheus-kube-prometheus-alertmanager           ← AlertManager
prometheus-kube-prometheus-operator (192.168.35.92)
prometheus-kube-state-metrics   (192.168.35.91)
kairos-back-dev-86b6b9bc4c      (192.168.35.85)   ← Backend Kairos
cert-manager-cainjector         (192.168.35.72)
cert-manager-webhook            (192.168.35.80)
calico-node-q7tjt
kube-proxy-p4pcn
prometheus-node-exporter        (192.168.90.40)
```

### testhaworker2 (192.168.90.50) — Ingress + Apps + Prometheus

```
ingress-nginx-controller        (192.168.230.165) ← Point d'entrée HTTPS
argocd-application-controller-0 (192.168.230.177)
argocd-applicationset-controller (192.168.230.167)
argocd-repo-server              (192.168.230.169)
prometheus-prometheus-0         (192.168.230.171) ← Prometheus
grafana (monitoring ns)         (192.168.230.189) ← Grafana BeeWAF dashboard
idts-back-646dd985fd            (192.168.230.168) ← Backend IDTS
idts-front-deployment           (192.168.230.159) ← Frontend IDTS
kairos-front-deployment         (192.168.230.144) ← Frontend Kairos
cert-manager-7d75f47cc5         (192.168.230.166)
calico-node-qnc5w
kube-proxy-cs6z2
prometheus-node-exporter        (192.168.90.50)
```

---

## Historique des corrections majeures (depuis déploiement)

| Version | Fix |
|---------|-----|
| v8.10 | Version initiale déployée |
| v8.10+ | Fix Calico ipipMode Always→CrossSubnet (ArgoCD TLS timeout) |
| v8.11 | Fix NoSQL injection bypass sur routes allowlistées |
| v8.12 | Fix HIGH_SEVERITY allowlist bypass + patterns SSTI/deserialisation |
| v8.13 | Trusted IPs bypass DDoS auto-blocklist |
| v8.14 | Fix REQUESTS_TOTAL sur 33 chemins de blocage + FP rate formula (fps/(fps+attacks+undecided)) + Dashboard Grafana (taux blocage increase[1h], top signatures filtre 0) + fp_rate cappé à 1.0 + trusted-ip accepte ip_address field + learning suggestion résout préfixe url: |
| v8.15 | Dataset CSIC dans /app/static/ (fix PVC masquage) + entraînement ML async (fix health probe crash) |
