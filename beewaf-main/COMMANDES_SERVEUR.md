# Commandes à exécuter pour comprendre l'architecture déployée

## Connexion au serveur
```
ssh -p 2563 baha@passrelle.dpc.com.tn
ssh -p 8520 baha@haproxystage.dpc.com.tn
ssh baha@192.168.90.10
```

---

## 1. INFORMATIONS CLUSTER KUBERNETES (sur Master 192.168.90.10)

### Nœuds et cluster
```bash
kubectl get nodes -o wide
kubectl get namespaces
kubectl cluster-info
```

### Tous les pods
```bash
kubectl get pods -A -o wide
```

### Tous les services
```bash
kubectl get svc -A
```

### Tous les ingress
```bash
kubectl get ingress -A
```

### Tous les deployments
```bash
kubectl get deployments -A
```

---

## 2. NAMESPACE BEEWAF

```bash
kubectl get all -n beewaf
kubectl describe pod -n beewaf -l app=beewaf
kubectl logs -n beewaf -l app=beewaf --tail=50
kubectl get ingress -n beewaf -o yaml
kubectl get configmap -n beewaf
kubectl get secrets -n beewaf
```

---

## 3. AUTRES NAMESPACES (IDTS, KAIROS)

```bash
kubectl get all -n idts-test
kubectl get all -n kairos-test
kubectl get ingress -n idts-test
kubectl get ingress -n kairos-test
```

---

## 4. ARGOCD (GitOps)

```bash
kubectl get applications -n argocd
kubectl get application -n argocd beewaf -o yaml
kubectl get pods -n argocd
```

---

## 5. INGRESS CONTROLLER

```bash
kubectl get pods -n ingress-nginx
kubectl get svc -n ingress-nginx
kubectl get ingressclass
```

---

## 6. SUR HAPROXY (haproxystage.dpc.com.tn)

```bash
cat /etc/haproxy/haproxy.cfg
systemctl status haproxy
haproxy -vv
```

---

## 7. RESEAU ET DNS

```bash
kubectl get endpoints -A
kubectl get svc -A | grep -E "ClusterIP|LoadBalancer|NodePort"
```

---

## 8. RESSOURCES ET STOCKAGE

```bash
kubectl top nodes
kubectl top pods -A
kubectl get pvc -A
```

---

## 9. LOGS ET MONITORING

```bash
kubectl logs -n beewaf -l app=beewaf --tail=100
kubectl get pods -n monitoring
kubectl get pods -n elk
```

---

## Résumé rapide (une seule commande)
```bash
echo "=== NODES ===" && kubectl get nodes -o wide && echo "" && echo "=== NAMESPACES ===" && kubectl get ns && echo "" && echo "=== ALL PODS ===" && kubectl get pods -A -o wide && echo "" && echo "=== ALL SERVICES ===" && kubectl get svc -A && echo "" && echo "=== ALL INGRESS ===" && kubectl get ingress -A && echo "" && echo "=== ALL DEPLOYMENTS ===" && kubectl get deploy -A
```
