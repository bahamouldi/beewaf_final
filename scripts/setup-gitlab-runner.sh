#!/bin/bash
# =============================================================================
# BeeWAF — Setup GitLab Runner on K8s Master
# =============================================================================
# Run this ONCE on testhamaster1 (the K8s master node) to register a
# GitLab Runner that will execute the .gitlab-ci.yml pipeline.
#
# Prerequisites:
#   - Docker installed (already present on K8s nodes)
#   - kubectl access (already present on masters)
#   - Harbor access (depot.dpc.com.tn:8443)
#
# After this, every `git push` to GitLab will trigger the pipeline
# automatically — build, test, push to Harbor, deploy to K8s.
#
# Usage:
#   sudo bash scripts/setup-gitlab-runner.sh
# =============================================================================

set -e

GITLAB_URL="https://gitlab.dpc.com.tn"
RUNNER_TAG="beewaf-runner"

echo "========================================================"
echo "  GitLab Runner Setup for BeeWAF"
echo "========================================================"
echo ""

# Step 1: Install gitlab-runner
if command -v gitlab-runner &>/dev/null; then
    echo "[1/3] gitlab-runner already installed: $(gitlab-runner --version 2>&1 | head -1)"
else
    echo "[1/3] Installing gitlab-runner..."
    curl -L --output /tmp/gitlab-runner-install.sh https://packages.gitlab.com/install/repositories/runner/gitlab-runner/script.deb.sh
    sudo bash /tmp/gitlab-runner-install.sh
    sudo apt-get install -y gitlab-runner
    rm -f /tmp/gitlab-runner-install.sh
    echo "  Installed: $(gitlab-runner --version 2>&1 | head -1)"
fi

echo ""

# Step 2: Register the runner
echo "[2/3] Registering runner with GitLab..."
echo ""
echo "  You need a registration token from GitLab:"
echo "  1. Go to: ${GITLAB_URL}/DPCProject/beewaf/-/settings/ci_cd"
echo "  2. Expand 'Runners' section"
echo "  3. Copy the registration token"
echo ""
read -p "  Paste the registration token: " REGISTRATION_TOKEN

if [ -z "$REGISTRATION_TOKEN" ]; then
    echo "  ERROR: No token provided. Exiting."
    exit 1
fi

sudo gitlab-runner register \
    --non-interactive \
    --url "${GITLAB_URL}" \
    --registration-token "${REGISTRATION_TOKEN}" \
    --executor "shell" \
    --description "BeeWAF Runner (${HOSTNAME})" \
    --tag-list "${RUNNER_TAG}" \
    --run-untagged="false" \
    --locked="true"

echo "  Runner registered with tag: ${RUNNER_TAG}"
echo ""

# Step 3: Verify and start
echo "[3/3] Starting runner..."
sudo gitlab-runner start
sudo gitlab-runner verify
echo ""

# Add gitlab-runner user to docker group (for docker build/push)
sudo usermod -aG docker gitlab-runner 2>/dev/null || true

echo ""
echo "========================================================"
echo "  Setup Complete!"
echo "========================================================"
echo ""
echo "  Runner tag: ${RUNNER_TAG}"
echo "  Executor:   shell (uses local docker + kubectl)"
echo ""
echo "  Next steps:"
echo "  1. In GitLab, go to Settings > CI/CD > Variables and add:"
echo "     - HARBOR_USER   = your Harbor username"
echo "     - HARBOR_PASS   = your Harbor password (masked)"
echo "     - BEEWAF_API_KEY = WAF API key (masked)"
echo ""
echo "  2. Push code to trigger the pipeline:"
echo "     git push origin main"
echo ""
echo "  3. Check pipeline at:"
echo "     ${GITLAB_URL}/DPCProject/beewaf/-/pipelines"
echo ""
