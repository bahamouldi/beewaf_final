// =============================================================================
// BeeWAF — Jenkins Pipeline CI/CD Complet
// =============================================================================
// Pipeline complet: Build → Test → Push Harbor → ArgoCD Sync → Verify
//
// Fonctionne depuis:
//   - Kali Linux (Jenkins Docker): pipeline complet via API ArgoCD
//   - K8s Master: pipeline complet (local kubectl + ArgoCD)
//
// Prerequisites (Jenkins container):
//   - Docker socket monte (-v /var/run/docker.sock)
//   - python3 + pip installes
//   - curl installe
//
// Credentials (Jenkins > Manage > Credentials):
//   - harbor-dev-credentials  (Username/Password: robot$dev+dev / ...)
//   - argocd-credentials      (Username/Password: admin / ...)
//   - gitlab-dpc-credentials  (Username/Password: baha.mouldi@dpc.com.tn / ...)
// =============================================================================

pipeline {
    agent any

    environment {
        // Docker / Harbor
        HARBOR_REGISTRY = 'depot.dpc.com.tn:8443'
        HARBOR_PROJECT  = 'dev'
        IMAGE_NAME      = 'beewaf'
        HARBOR_CRED_ID  = 'harbor-dev-credentials'

        // ArgoCD
        ARGOCD_SERVER   = 'https://argocd.dpc.com.tn'
        ARGOCD_APP_NAME = 'beewaf'
        ARGOCD_CRED_ID  = 'argocd-credentials'

        // GitLab
        GITLAB_CRED_ID  = 'gitlab-dpc-credentials'
        GITLAB_REPO     = 'https://gitlab.dpc.com.tn/DPCProject/beewaf.git'

        // BeeWAF production URL (via HAProxy → Nginx Ingress)
        BEEWAF_PROD_URL = 'https://beewaf.dpc.com.tn'

        // Test container port (avoid conflicts with Jenkins 8080)
        TEST_PORT = '18765'

        // WAF API key for integration tests
        CI_API_KEY = 'ci-test-key-beewaf-2026'
    }

    options {
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '15'))
        timestamps()
        ansiColor('xterm')
    }

    stages {
        // =====================================================================
        // STAGE 1: Checkout + Determine Version Tag
        // =====================================================================
        stage('Checkout') {
            steps {
                script {
                    env.GIT_SHORT_COMMIT = sh(
                        script: 'git rev-parse --short HEAD 2>/dev/null || echo "unknown"',
                        returnStdout: true
                    ).trim()

                    env.GIT_BRANCH_NAME = sh(
                        script: 'git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown"',
                        returnStdout: true
                    ).trim()

                    // Read image tag from deployment.yaml (e.g. V-8.26)
                    env.IMAGE_TAG = sh(
                        script: "grep 'image:.*beewaf:' k8s/deployment.yaml | sed 's/.*beewaf://' | tr -d ' '",
                        returnStdout: true
                    ).trim()

                    env.FULL_IMAGE = "${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:${env.IMAGE_TAG}"
                }

                echo "=========================================="
                echo "  BeeWAF CI/CD Pipeline Complet"
                echo "=========================================="
                echo "  Commit : ${env.GIT_SHORT_COMMIT}"
                echo "  Branch : ${env.GIT_BRANCH_NAME}"
                echo "  Tag    : ${env.IMAGE_TAG}"
                echo "  Image  : ${env.FULL_IMAGE}"
                echo "  Build  : #${env.BUILD_NUMBER}"
                echo "=========================================="
            }
        }

        // =====================================================================
        // STAGE 2: Code Quality (Python syntax check)
        // =====================================================================
        stage('Code Quality') {
            steps {
                echo "Checking Python syntax..."
                sh '''
                    ERRORS=0
                    for f in app/main.py app/fp_dashboard.py waf/rules.py waf/fp_manager.py waf/ml_engine.py waf/route_registry.py waf/auto_allowlist.py; do
                        if python3 -m py_compile "$f" 2>/dev/null; then
                            echo "  OK: $f"
                        else
                            echo "  FAIL: $f"
                            ERRORS=$((ERRORS+1))
                        fi
                    done
                    if [ $ERRORS -gt 0 ]; then
                        echo "FATAL: $ERRORS file(s) failed syntax check"
                        exit 1
                    fi
                    echo "All core modules compile OK"
                '''
            }
        }

        // =====================================================================
        // STAGE 3: Build Docker Image
        // =====================================================================
        stage('Build Docker Image') {
            steps {
                sh """
                    echo "Building ${env.FULL_IMAGE}..."
                    docker build \
                        --no-cache \
                        -t ${env.FULL_IMAGE} \
                        -t ${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:latest \
                        .
                """
                echo "Image built: ${env.FULL_IMAGE}"
                sh "docker images ${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME} --format '  {{.Tag}}\\t{{.Size}}\\t{{.CreatedSince}}' | head -5"
            }
        }

        // =====================================================================
        // STAGE 4: Integration Tests (WAF Security Validation)
        // =====================================================================
        // NOTE: Jenkins runs inside a Docker container with the Docker socket
        // mounted. When we launch beewaf_ci, port mapping (-p) binds to the
        // Kali HOST, not to the Jenkins container. So we use "docker exec"
        // to run curl INSIDE the beewaf_ci container (localhost:8000).
        // =====================================================================
        stage('Integration Tests') {
            steps {
                sh """
                    #!/bin/bash
                    set +e

                    echo "=== Starting BeeWAF test container ==="
                    docker rm -f beewaf_ci 2>/dev/null || true
                    docker run -d --name beewaf_ci \
                        -e BEEWAF_API_KEY=${CI_API_KEY} \
                        -e BEEWAF_ML_MODE=advanced \
                        -e BEEWAF_ML_LIFECYCLE=observation \
                        ${env.FULL_IMAGE}

                    echo "Waiting for BeeWAF startup (max 90s)..."
                    HEALTHY=false
                    for i in \$(seq 1 45); do
                        sleep 2
                        HTTP=\$(docker exec beewaf_ci curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/health 2>/dev/null)
                        if [ "\$HTTP" = "200" ]; then
                            HEALTHY=true
                            echo "  Health check OK after \$((i*2))s"
                            break
                        fi
                        echo "  Waiting... \$((i*2))s (HTTP: \$HTTP)"
                    done

                    if [ "\$HEALTHY" != "true" ]; then
                        echo ""
                        echo "FATAL: BeeWAF failed to start!"
                        echo "=== Container logs ==="
                        docker logs beewaf_ci 2>&1 | tail -40
                        docker rm -f beewaf_ci 2>/dev/null
                        exit 1
                    fi

                    echo ""
                    echo "=== WAF Security Tests ==="
                    PASS=0
                    FAIL=0
                    TOTAL=0
                    BASE="http://localhost:8000"

                    # run_test: uses docker exec to curl inside beewaf_ci
                    run_test() {
                        local NAME="\$1"
                        local URL="\$2"
                        local EXPECT="\$3"
                        TOTAL=\$((TOTAL+1))
                        CODE=\$(docker exec beewaf_ci curl -s -o /dev/null -w '%{http_code}' "\$URL" 2>/dev/null)
                        if [ "\$CODE" = "\$EXPECT" ]; then
                            echo "  PASS: \$NAME (\$CODE)"
                            PASS=\$((PASS+1))
                        else
                            echo "  FAIL: \$NAME (expected \$EXPECT, got \$CODE)"
                            FAIL=\$((FAIL+1))
                        fi
                    }

                    # --- Attack Detection Tests (must return 403) ---
                    echo ""
                    echo "--- Attack Detection ---"
                    run_test "SQLi (OR 1=1)"           "\$BASE/?id=1%27%20OR%201%3D1--"                            "403"
                    run_test "SQLi (UNION SELECT)"      "\$BASE/?id=1%20UNION%20SELECT%20username%20FROM%20users--" "403"
                    run_test "XSS (script tag)"         "\$BASE/?q=%3Cscript%3Ealert(1)%3C/script%3E"              "403"
                    run_test "XSS (img onerror)"        "\$BASE/?q=%3Cimg%20onerror%3Dalert(1)%3E"                 "403"
                    run_test "RCE (cat passwd)"         "\$BASE/?cmd=%3Bcat%20/etc/passwd"                         "403"
                    run_test "RCE (command sub)"        "\$BASE/?x=%24(whoami)"                                    "403"
                    run_test "Path Traversal"           "\$BASE/..%2F..%2F..%2Fetc%2Fpasswd"                       "403"
                    run_test "SSRF (metadata)"          "\$BASE/?url=http://169.254.169.254/"                      "403"
                    run_test "SSRF (localhost)"          "\$BASE/?url=http://127.0.0.1:8080/admin"                  "403"
                    run_test "SSRF (file://)"            "\$BASE/?url=file:///etc/passwd"                           "403"

                    # --- FP Dashboard Tests ---
                    echo ""
                    echo "--- FP Dashboard ---"
                    run_test "Dashboard (with key)"     "\$BASE/fp-dashboard/?fp_api_key=${CI_API_KEY}"             "200"
                    run_test "Dashboard API (no auth)"   "\$BASE/fp-dashboard/api/policy"                           "401"

                    # Dashboard API with header auth
                    CODE=\$(docker exec beewaf_ci curl -s -o /dev/null -w '%{http_code}' -H "X-FP-API-Key: ${CI_API_KEY}" "\$BASE/fp-dashboard/api/violation-stats" 2>/dev/null)
                    TOTAL=\$((TOTAL+1))
                    if [ "\$CODE" = "200" ]; then
                        echo "  PASS: Dashboard API with header (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: Dashboard API with header (expected 200, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # ML Engine status
                    CODE=\$(docker exec beewaf_ci curl -s -o /dev/null -w '%{http_code}' -H "X-FP-API-Key: ${CI_API_KEY}" "\$BASE/fp-dashboard/api/ml/status" 2>/dev/null)
                    TOTAL=\$((TOTAL+1))
                    if [ "\$CODE" = "200" ]; then
                        echo "  PASS: ML Engine status API (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: ML Engine status API (expected 200, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- Health & Version ---
                    echo ""
                    echo "--- Health & Info ---"
                    run_test "Health endpoint"          "\$BASE/health"                                             "200"

                    # Summary
                    echo ""
                    echo "=========================================="
                    echo "  Results: \$PASS/\$TOTAL passed, \$FAIL failed"
                    echo "=========================================="

                    # Cleanup
                    docker rm -f beewaf_ci 2>/dev/null || true

                    if [ \$FAIL -gt 0 ]; then
                        echo "FATAL: \$FAIL test(s) failed — pipeline aborted"
                        exit 1
                    fi
                """
            }
        }

        // =====================================================================
        // STAGE 5: Push to Harbor Registry
        // =====================================================================
        stage('Push to Harbor') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.HARBOR_CRED_ID,
                    usernameVariable: 'HARBOR_USER',
                    passwordVariable: 'HARBOR_PASS'
                )]) {
                    sh """
                        echo "Logging in to Harbor..."
                        echo "\${HARBOR_PASS}" | docker login ${HARBOR_REGISTRY} -u "\${HARBOR_USER}" --password-stdin

                        echo "Pushing ${env.FULL_IMAGE}..."
                        docker push ${env.FULL_IMAGE}

                        echo "Pushing latest tag..."
                        docker push ${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:latest

                        docker logout ${HARBOR_REGISTRY} || true
                        echo "Harbor push complete: ${env.FULL_IMAGE}"
                    """
                }
            }
        }

        // =====================================================================
        // STAGE 6: Push to GitLab (sync both branches)
        // =====================================================================
        stage('Push to GitLab') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.GITLAB_CRED_ID,
                    usernameVariable: 'GIT_USER',
                    passwordVariable: 'GIT_PASS'
                )]) {
                    sh '''
                        #!/bin/bash
                        set -e

                        # Configure git push URL with credentials
                        PUSH_URL=$(echo "${GITLAB_REPO}" | sed "s|https://|https://${GIT_USER}:${GIT_PASS}@|")

                        echo "Pushing to GitLab (main)..."
                        git push "${PUSH_URL}" HEAD:main 2>&1 | grep -v "${GIT_PASS}" || true

                        echo "Syncing develop branch..."
                        git push "${PUSH_URL}" HEAD:develop 2>&1 | grep -v "${GIT_PASS}" || true

                        echo "GitLab push complete (main + develop)"
                    '''
                }
            }
        }

        // =====================================================================
        // STAGE 7: ArgoCD Sync + Wait for Deployment
        // =====================================================================
        stage('ArgoCD Sync') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.ARGOCD_CRED_ID,
                    usernameVariable: 'ARGOCD_USER',
                    passwordVariable: 'ARGOCD_PASS'
                )]) {
                    sh """
                        #!/bin/bash
                        set -e

                        ARGOCD="${ARGOCD_SERVER}"
                        APP="${ARGOCD_APP_NAME}"

                        echo "=== ArgoCD Deployment ==="
                        echo "  Server : \$ARGOCD"
                        echo "  App    : \$APP"
                        echo ""

                        # --- Step 1: Get auth token ---
                        echo "[1/4] Authenticating with ArgoCD..."
                        TOKEN=\$(curl -sk -X POST "\$ARGOCD/api/v1/session" \\
                            -H "Content-Type: application/json" \\
                            -d '{"username":"'\${ARGOCD_USER}'","password":"'\${ARGOCD_PASS}'"}' \\
                            | python3 -c "import sys,json; print(json.load(sys.stdin).get('token',''))" 2>/dev/null)

                        if [ -z "\$TOKEN" ]; then
                            echo "FATAL: Failed to authenticate with ArgoCD"
                            echo "Check argocd-credentials in Jenkins and ArgoCD server at \$ARGOCD"
                            exit 1
                        fi
                        echo "  Authenticated OK"

                        # --- Step 2: Refresh app (pull latest from GitLab) ---
                        echo ""
                        echo "[2/4] Refreshing application..."
                        curl -sk -X GET "\$ARGOCD/api/v1/applications/\$APP?refresh=hard" \\
                            -H "Authorization: Bearer \$TOKEN" > /dev/null 2>&1
                        sleep 3
                        echo "  Refresh triggered"

                        # --- Step 3: Trigger sync ---
                        echo ""
                        echo "[3/4] Triggering sync..."
                        SYNC_RESULT=\$(curl -sk -X POST "\$ARGOCD/api/v1/applications/\$APP/sync" \\
                            -H "Authorization: Bearer \$TOKEN" \\
                            -H "Content-Type: application/json" \\
                            -d '{
                                "strategy": {"hook": {}},
                                "prune": false,
                                "dryRun": false
                            }' 2>/dev/null)

                        SYNC_STATUS=\$(echo "\$SYNC_RESULT" | python3 -c "
import sys,json
try:
    d = json.load(sys.stdin)
    s = d.get('status',{}).get('sync',{}).get('status','Unknown')
    print(s)
except:
    print('Triggered')
" 2>/dev/null)
                        echo "  Sync status: \$SYNC_STATUS"

                        # --- Step 4: Wait for healthy deployment (max 120s) ---
                        echo ""
                        echo "[4/4] Waiting for deployment to be healthy (max 120s)..."
                        DEPLOYED=false
                        for i in \$(seq 1 24); do
                            sleep 5

                            APP_STATUS=\$(curl -sk "\$ARGOCD/api/v1/applications/\$APP" \\
                                -H "Authorization: Bearer \$TOKEN" 2>/dev/null)

                            SYNC=\$(echo "\$APP_STATUS" | python3 -c "
import sys,json
try:
    d = json.load(sys.stdin)
    print(d['status']['sync']['status'])
except:
    print('Unknown')
" 2>/dev/null)

                            HEALTH=\$(echo "\$APP_STATUS" | python3 -c "
import sys,json
try:
    d = json.load(sys.stdin)
    print(d['status']['health']['status'])
except:
    print('Unknown')
" 2>/dev/null)

                            echo "  [\$((i*5))s] Sync=\$SYNC  Health=\$HEALTH"

                            if [ "\$SYNC" = "Synced" ] && [ "\$HEALTH" = "Healthy" ]; then
                                DEPLOYED=true
                                break
                            fi

                            if [ "\$HEALTH" = "Degraded" ] && [ \$i -gt 6 ]; then
                                echo "FATAL: Deployment is Degraded after 30s"
                                exit 1
                            fi
                        done

                        if [ "\$DEPLOYED" != "true" ]; then
                            echo ""
                            echo "WARNING: Deployment did not reach Healthy state within 120s"
                            echo "  Last: Sync=\$SYNC  Health=\$HEALTH"
                            echo "  Check ArgoCD UI: \$ARGOCD/applications/\$APP"
                            exit 1
                        fi

                        echo ""
                        echo "  Deployment successful! (Synced + Healthy)"
                    """
                }
            }
        }

        // =====================================================================
        // STAGE 8: Post-Deploy Verification (production health check)
        // =====================================================================
        stage('Verify Production') {
            steps {
                sh """
                    #!/bin/bash
                    set +e

                    echo "=== Production Verification ==="
                    echo "  URL: ${BEEWAF_PROD_URL}"
                    echo ""

                    PASS=0
                    FAIL=0

                    # --- Health check ---
                    CODE=\$(curl -sk -o /dev/null -w '%{http_code}' "${BEEWAF_PROD_URL}/health" 2>/dev/null)
                    if [ "\$CODE" = "200" ]; then
                        echo "  PASS: /health (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: /health (expected 200, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- WAF blocking (SQLi must return 403) ---
                    CODE=\$(curl -sk -o /dev/null -w '%{http_code}' "${BEEWAF_PROD_URL}/?id=1%27%20OR%201%3D1--" 2>/dev/null)
                    if [ "\$CODE" = "403" ]; then
                        echo "  PASS: SQLi blocked (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: SQLi not blocked (expected 403, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- XSS blocking ---
                    CODE=\$(curl -sk -o /dev/null -w '%{http_code}' "${BEEWAF_PROD_URL}/?q=%3Cscript%3Ealert(1)%3C/script%3E" 2>/dev/null)
                    if [ "\$CODE" = "403" ]; then
                        echo "  PASS: XSS blocked (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: XSS not blocked (expected 403, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- SSRF blocking ---
                    CODE=\$(curl -sk -o /dev/null -w '%{http_code}' "${BEEWAF_PROD_URL}/?url=http://169.254.169.254/" 2>/dev/null)
                    if [ "\$CODE" = "403" ]; then
                        echo "  PASS: SSRF blocked (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: SSRF not blocked (expected 403, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- FP Dashboard accessible ---
                    CODE=\$(curl -sk -o /dev/null -w '%{http_code}' "${BEEWAF_PROD_URL}/fp-dashboard/" 2>/dev/null)
                    if [ "\$CODE" = "200" ] || [ "\$CODE" = "401" ] || [ "\$CODE" = "302" ]; then
                        echo "  PASS: FP Dashboard reachable (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: FP Dashboard unreachable (got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # --- TLS Certificate check ---
                    CERT_EXPIRY=\$(curl -sk -vI "${BEEWAF_PROD_URL}" 2>&1 | grep "expire date:" | sed 's/.*expire date: //')
                    if [ -n "\$CERT_EXPIRY" ]; then
                        echo "  INFO: TLS cert expires: \$CERT_EXPIRY"
                    fi

                    echo ""
                    echo "=========================================="
                    echo "  Production: \$PASS/\$((PASS+FAIL)) checks passed"
                    echo "=========================================="

                    if [ \$FAIL -gt 0 ]; then
                        echo "WARNING: \$FAIL production check(s) failed"
                        echo "  The deployment succeeded but production verification has issues"
                        echo "  Check: ${BEEWAF_PROD_URL}"
                        exit 1
                    fi
                """
            }
        }
    }

    post {
        success {
            echo """
==========================================
  BeeWAF Pipeline SUCCESS
==========================================
  Image    : ${env.FULL_IMAGE}
  Tag      : ${env.IMAGE_TAG}
  Commit   : ${env.GIT_SHORT_COMMIT}
  Build    : #${env.BUILD_NUMBER}
  ArgoCD   : ${ARGOCD_SERVER}/applications/${ARGOCD_APP_NAME}
  Prod URL : ${BEEWAF_PROD_URL}
==========================================
  Flow completed:
    Build -> Test -> Harbor -> GitLab -> ArgoCD -> Verified
==========================================
            """
        }
        failure {
            echo """
==========================================
  BeeWAF Pipeline FAILED
==========================================
  Build  : #${env.BUILD_NUMBER}
  Stage  : Check console output for details
  ArgoCD : ${ARGOCD_SERVER}/applications/${ARGOCD_APP_NAME}
==========================================
            """
        }
        always {
            sh 'docker rm -f beewaf_ci 2>/dev/null || true'
        }
    }
}
