#!/bin/bash
# ============================================================
# BeeWAF — Build Docker Image + Push to Harbor + Deploy to K8s
# ============================================================
# Usage:
#   ./build-and-deploy.sh              # Build + push to Harbor
#   ./build-and-deploy.sh deploy       # Build + push + kubectl set image
#   ./build-and-deploy.sh V-8.27       # Build with specific tag
# ============================================================

set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
HARBOR_REGISTRY="depot.dpc.com.tn:8443"
HARBOR_PROJECT="dev"
IMAGE_NAME="beewaf"

# Get tag from argument or extract from deployment.yaml
if [ -n "$1" ] && [ "$1" != "deploy" ]; then
    IMAGE_TAG="$1"
elif [ -n "$2" ] && [ "$2" != "deploy" ]; then
    IMAGE_TAG="$2"
else
    IMAGE_TAG=$(grep 'image:.*beewaf:' k8s/deployment.yaml | sed 's/.*beewaf://' | tr -d ' ')
fi

FULL_IMAGE="${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:${IMAGE_TAG}"

echo ""
echo "========================================================"
echo "  BeeWAF — Build & Deploy Pipeline"
echo "========================================================"
echo "  Tag    : ${IMAGE_TAG}"
echo "  Image  : ${FULL_IMAGE}"
echo "========================================================"
echo ""

# ────────────────────────────────────────────────────────────
# Step 1: Build Docker image
# ────────────────────────────────────────────────────────────
echo "[1/4] Building Docker image..."
cd "${PROJECT_DIR}"
docker build -t "${FULL_IMAGE}" .
echo "  Built: ${FULL_IMAGE}"
docker images "${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}" \
    --format "  {{.Repository}}:{{.Tag}}  Size: {{.Size}}" | head -3
echo ""

# ────────────────────────────────────────────────────────────
# Step 2: Quick validation
# ────────────────────────────────────────────────────────────
echo "[2/4] Validating image..."
CONTAINER_ID=$(docker run -d --rm -p 18765:8000 \
    -e BEEWAF_API_KEY=ci-test-key \
    -e BEEWAF_ML_LIFECYCLE=observation \
    "${FULL_IMAGE}")
echo "  Container: ${CONTAINER_ID:0:12}"

HEALTHY=false
for i in $(seq 1 30); do
    sleep 2
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:18765/health 2>/dev/null || echo "000")
    if [ "$HTTP_CODE" = "200" ]; then
        HEALTHY=true
        break
    fi
done

if [ "$HEALTHY" = true ]; then
    echo "  Health: OK"

    # Security tests
    SQLI=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:18765/?id=1%27%20OR%201%3D1--")
    XSS=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:18765/?q=%3Cscript%3Ealert(1)%3C/script%3E")
    SSRF=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:18765/?url=http://169.254.169.254/")
    echo "  SQLi: ${SQLI} $([ "$SQLI" = "403" ] && echo 'PASS' || echo 'FAIL')"
    echo "  XSS:  ${XSS} $([ "$XSS" = "403" ] && echo 'PASS' || echo 'FAIL')"
    echo "  SSRF: ${SSRF} $([ "$SSRF" = "403" ] && echo 'PASS' || echo 'FAIL')"
else
    echo "  Health check TIMEOUT — checking logs:"
    docker logs "${CONTAINER_ID}" 2>&1 | tail -15
fi
docker stop "${CONTAINER_ID}" >/dev/null 2>&1 || true
echo ""

# ────────────────────────────────────────────────────────────
# Step 3: Push to Harbor
# ────────────────────────────────────────────────────────────
echo "[3/4] Pushing to Harbor (${HARBOR_REGISTRY})..."
docker push "${FULL_IMAGE}"
echo "  Pushed: ${FULL_IMAGE}"
echo ""

# ────────────────────────────────────────────────────────────
# Step 4: Deploy (optional)
# ────────────────────────────────────────────────────────────
DEPLOY_REQUESTED=false
for arg in "$@"; do
    [ "$arg" = "deploy" ] && DEPLOY_REQUESTED=true
done

if [ "$DEPLOY_REQUESTED" = true ]; then
    echo "[4/4] Deploying to K8s..."
    kubectl set image deployment/beewaf beewaf="${FULL_IMAGE}" -n beewaf
    kubectl rollout status deployment/beewaf -n beewaf --timeout=120s
    echo ""
    echo "  Pod status:"
    kubectl get pods -n beewaf -l app=beewaf -o wide
    echo ""
    echo "  Deployed: ${FULL_IMAGE}"
else
    echo "[4/4] Skipped (run with 'deploy' argument to deploy)"
    echo ""
    echo "  To deploy manually:"
    echo "    kubectl set image deployment/beewaf beewaf=${FULL_IMAGE} -n beewaf"
    echo ""
    echo "  Or let ArgoCD auto-sync from GitLab main branch"
fi

echo ""
echo "========================================================"
echo "  Done. Image: ${FULL_IMAGE}"
echo "========================================================"
