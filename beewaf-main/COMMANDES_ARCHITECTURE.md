# 🐝 BeeWAF — Commandes d'Exploration de l'Architecture

> **Prérequis :** Tu es connecté sur `TESTHAmaster1` en root :
> ```
> ssh -p 2563 baha@passrelle.dpc.com.tn
> ssh -p 8520 baha@haproxystage.dpc.com.tn
> ssh baha@192.168.90.10
> sudo su
> ```

---

## 1. 🏗️ Architecture du Cluster Kubernetes

### 1.1 Informations du cluster
```bash
# Version de Kubernetes
kubectl version --short

# Détails du cluster
kubectl cluster-info

# Voir TOUS les nœuds (masters + workers) avec leurs rôles, versions et IPs
kubectl get nodes -o wide

# Ressources détaillées de chaque nœud (CPU, RAM, pods, allocations)
kubectl describe nodes | grep -A 15 "Allocated resources"

# Voir la capacité totale du cluster
kubectl top nodes
```

### 1.2 Tous les namespaces
```bash
# Lister tous les namespaces
kubectl get namespaces

# Compter les pods par namespace
kubectl get pods --all-namespaces | awk '{print $1}' | sort | uniq -c | sort -rn
```

### 1.3 Composants système (kube-system)
```bash
# Voir tous les composants du control plane
kubectl get pods -n kube-system -o wide

# Vérifier le CNI (Calico)
kubectl get pods -n calico-system -o wide 2>/dev/null || kubectl get pods -n kube-system -l k8s-app=calico-node -o wide

# Vérifier le DNS
kubectl get pods -n kube-system -l k8s-app=kube-dns -o wide
```

---

## 2. 🐝 BeeWAF — Déploiement

### 2.1 Pods BeeWAF
```bash
# Voir les pods BeeWAF (tous les namespaces possibles)
kubectl get pods --all-namespaces -l app=beewaf -o wide

# Si tu connais le namespace (par exemple beewaf ou default)
kubectl get pods -n beewaf -o wide

# Détails complets du pod (events, volumes, env, probes, resources)
kubectl describe pod -l app=beewaf -n beewaf
```

### 2.2 Deployment BeeWAF
```bash
# Voir le deployment
kubectl get deployment -l app=beewaf --all-namespaces -o wide

# Détails du deployment (stratégie, replicas, image, env vars)
kubectl describe deployment beewaf -n beewaf

# Voir l'image Docker utilisée
kubectl get deployment beewaf -n beewaf -o jsonpath='{.spec.template.spec.containers[0].image}'
echo

# Voir TOUTES les variables d'environnement du conteneur
kubectl get deployment beewaf -n beewaf -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}={.value}{"\n"}{end}'

# Voir les resources (CPU/RAM limits et requests)
kubectl get deployment beewaf -n beewaf -o jsonpath='{.spec.template.spec.containers[0].resources}' | python3 -m json.tool
```

### 2.3 Service et Ingress
```bash
# Voir le service BeeWAF
kubectl get svc -l app=beewaf --all-namespaces -o wide

# Détails du service (endpoints, ports)
kubectl describe svc beewaf-svc -n beewaf

# Voir l'Ingress (règles de routage, TLS, annotations)
kubectl get ingress --all-namespaces -o wide

# Détails complets de l'Ingress
kubectl describe ingress -n beewaf
```

### 2.4 Logs BeeWAF (TRÈS IMPORTANT)
```bash
# Logs en temps réel du WAF
kubectl logs -f -l app=beewaf -n beewaf --tail=50

# Dernières 100 lignes de logs
kubectl logs -l app=beewaf -n beewaf --tail=100

# Logs des requêtes bloquées uniquement
kubectl logs -l app=beewaf -n beewaf --tail=500 | grep '"event": "blocked"'

# Logs des erreurs
kubectl logs -l app=beewaf -n beewaf --tail=200 | grep -i error
```

### 2.5 Tester le WAF depuis le master
```bash
# Health check
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/health | python3 -m json.tool

# Test SQL Injection (doit être bloqué → 403)
curl -s -o /dev/null -w "%{http_code}" -X POST http://beewaf-svc.beewaf.svc.cluster.local:80/echo -d "username=admin' OR 1=1--"

# Test XSS (doit être bloqué → 403)
curl -s -o /dev/null -w "%{http_code}" -X POST http://beewaf-svc.beewaf.svc.cluster.local:80/echo -d "name=<script>alert(1)</script>"

# Test Command Injection (doit être bloqué → 403)
curl -s -o /dev/null -w "%{http_code}" -X POST http://beewaf-svc.beewaf.svc.cluster.local:80/echo -d "cmd=;cat /etc/passwd"

# Test requête normale (doit passer → 200)
curl -s -o /dev/null -w "%{http_code}" http://beewaf-svc.beewaf.svc.cluster.local:80/health
```

---

## 3. 🌐 Nginx Ingress Controller

```bash
# Voir le Nginx Ingress Controller
kubectl get pods -n ingress-nginx -o wide

# Voir la configuration de l'Ingress Controller
kubectl get svc -n ingress-nginx

# Voir les certificats TLS
kubectl get secrets --all-namespaces | grep tls

# Détails du certificat BeeWAF
kubectl describe secret beewaf-tls -n beewaf 2>/dev/null
```

---

## 4. 📊 ELK Stack (Logging)

```bash
# Voir les pods ELK (Elasticsearch, Logstash, Kibana, Filebeat)
kubectl get pods --all-namespaces | grep -iE "elastic|logstash|kibana|filebeat"

# Vérifier Elasticsearch
kubectl logs -l app=elasticsearch --all-namespaces --tail=20

# Vérifier Logstash
kubectl logs -l app=logstash --all-namespaces --tail=20

# Vérifier que les logs arrivent dans Elasticsearch
# (exécuter depuis un pod qui a accès à ES)
kubectl exec -it $(kubectl get pod -l app=elasticsearch -n beewaf -o jsonpath='{.items[0].metadata.name}') -n beewaf -- curl -s http://localhost:9200/_cat/indices?v | grep beewaf
```

---

## 5. 🔄 ArgoCD (GitOps)

```bash
# Voir les pods ArgoCD
kubectl get pods -n argocd -o wide

# Voir les applications ArgoCD
kubectl get applications -n argocd

# Détails de l'application BeeWAF dans ArgoCD
kubectl describe application beewaf -n argocd 2>/dev/null

# Statut de synchronisation
kubectl get applications -n argocd -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.sync.status}{"\t"}{.status.health.status}{"\n"}{end}'
```

---

## 6. 🔒 Secrets et ConfigMaps

```bash
# Voir les secrets du namespace BeeWAF (clés API, TLS, etc.)
kubectl get secrets -n beewaf

# Voir les ConfigMaps
kubectl get configmaps -n beewaf

# Voir le contenu d'un ConfigMap (sans les secrets sensibles)
kubectl get configmap -n beewaf -o yaml 2>/dev/null
```

---

## 7. 🏠 HAProxy (Load Balancer Externe)

> **Ces commandes sont à exécuter sur la machine HAProxy** (`207.180.211.157`)
> ```
> ssh -p 2563 baha@passrelle.dpc.com.tn
> ssh -p 8520 baha@haproxystage.dpc.com.tn
> ```

```bash
# Voir la config HAProxy
sudo cat /etc/haproxy/haproxy.cfg

# Statut HAProxy
sudo systemctl status haproxy

# Statistiques HAProxy (si stats page activée)
echo "show stat" | sudo socat stdio /var/run/haproxy/admin.sock 2>/dev/null

# Voir les connexions actives
sudo ss -tlnp | grep haproxy

# Voir les frontends/backends
grep -E "^(frontend|backend)" /etc/haproxy/haproxy.cfg
```

---

## 8. 🖥️ Réseau du Cluster

```bash
# Voir toutes les IPs des services
kubectl get svc --all-namespaces -o wide

# Voir les endpoints (IPs des pods derrière chaque service)
kubectl get endpoints --all-namespaces | grep -i beewaf

# Voir le réseau Calico
kubectl get ippools.crd.projectcalico.org 2>/dev/null

# Tester la connectivité entre pods
kubectl get pods -o wide --all-namespaces | head -20
```

---

## 9. 📦 Images Docker

```bash
# Voir toutes les images sur le nœud
sudo ctr -n k8s.io images list | grep beewaf

# Voir la taille de l'image BeeWAF
sudo ctr -n k8s.io images list | grep beewaf | awk '{print $1, $3}'

# Voir les images importées récemment
sudo ctr -n k8s.io images list | tail -20
```

---

## 10. 🩺 Diagnostic Complet (one-liner)

```bash
# === HEALTH CHECK COMPLET ===
echo "=== NODES ===" && kubectl get nodes -o wide && \
echo -e "\n=== BEEWAF PODS ===" && kubectl get pods -l app=beewaf --all-namespaces -o wide && \
echo -e "\n=== BEEWAF SVC ===" && kubectl get svc -l app=beewaf --all-namespaces && \
echo -e "\n=== INGRESS ===" && kubectl get ingress --all-namespaces && \
echo -e "\n=== ARGOCD APPS ===" && kubectl get applications -n argocd 2>/dev/null && \
echo -e "\n=== ELK ===" && kubectl get pods --all-namespaces | grep -iE "elastic|logstash|kibana" && \
echo -e "\n=== RECENT EVENTS ===" && kubectl get events -n beewaf --sort-by='.lastTimestamp' | tail -10
```

---

## 11. 🔍 Commandes Avancées

### Entrer dans le conteneur BeeWAF
```bash
# Shell interactif dans le pod BeeWAF
kubectl exec -it $(kubectl get pod -l app=beewaf -n beewaf -o jsonpath='{.items[0].metadata.name}') -n beewaf -- /bin/bash

# Une fois dedans :
ls -la /app/                    # Code source
ls -la /app/waf/                # Modules WAF
ls -la /app/models/             # Modèles ML
python3 -c "import sklearn; print(sklearn.__version__)"  # Version scikit-learn
cat /app/requirements.txt       # Dépendances
```

### Métriques Prometheus
```bash
# Depuis le master (via le service)
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/metrics | head -30
```

### Statistiques WAF Admin
```bash
# Stats de tous les modules enterprise
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/admin/enterprise-stats | python3 -m json.tool

# Liste des règles actives
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/admin/rules | python3 -m json.tool | head -50

# Stats ML
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/admin/ml-stats | python3 -m json.tool

# Rapport de conformité
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/admin/compliance | python3 -m json.tool

# Virtual patches actifs
curl -s http://beewaf-svc.beewaf.svc.cluster.local:80/admin/virtual-patches | python3 -m json.tool
```

---

> **Note :** Adapte le namespace `-n beewaf` si BeeWAF est déployé dans un autre namespace.
> Pour trouver le bon namespace : `kubectl get pods --all-namespaces | grep beewaf`
