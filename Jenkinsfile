// =============================================================================
// BeeWAF — Jenkins Pipeline CI/CD
// =============================================================================
// Works from:
//   - Kali Linux (local Jenkins in Docker): Build + Test + Push Harbor
//   - K8s Master (direct): Build + Test + Push + Deploy
//
// Prerequisites (Jenkins container):
//   - Docker socket mounted (-v /var/run/docker.sock)
//   - python3 + pip installed
//   - curl installed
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

                    // Read image tag from deployment.yaml (e.g. V-8.26)
                    env.IMAGE_TAG = sh(
                        script: "grep 'image:.*beewaf:' k8s/deployment.yaml | sed 's/.*beewaf://' | tr -d ' '",
                        returnStdout: true
                    ).trim()

                    env.FULL_IMAGE = "${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:${env.IMAGE_TAG}"
                }

                echo "=========================================="
                echo "  BeeWAF CI/CD Pipeline"
                echo "=========================================="
                echo "  Commit : ${env.GIT_SHORT_COMMIT}"
                echo "  Tag    : ${env.IMAGE_TAG}"
                echo "  Image  : ${env.FULL_IMAGE}"
                echo "  Build  : #${env.BUILD_NUMBER}"
                echo "=========================================="
            }
        }

        // =====================================================================
        // STAGE 2: Code Quality (Python syntax check - no venv needed)
        // =====================================================================
        stage('Code Quality') {
            steps {
                echo "Checking Python syntax..."
                sh '''
                    python3 -m py_compile app/main.py && echo "  app/main.py OK"
                    python3 -m py_compile app/fp_dashboard.py && echo "  app/fp_dashboard.py OK"
                    python3 -m py_compile waf/rules.py && echo "  waf/rules.py OK"
                    python3 -m py_compile waf/fp_manager.py && echo "  waf/fp_manager.py OK"
                    python3 -m py_compile waf/ml_engine.py && echo "  waf/ml_engine.py OK"
                    python3 -m py_compile waf/route_registry.py && echo "  waf/route_registry.py OK"
                    python3 -m py_compile waf/auto_allowlist.py && echo "  waf/auto_allowlist.py OK"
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
        stage('Integration Tests') {
            steps {
                sh """
                    #!/bin/bash
                    set +e

                    echo "=== Starting BeeWAF test container ==="
                    docker rm -f beewaf_ci 2>/dev/null || true
                    docker run -d --name beewaf_ci \
                        -p ${TEST_PORT}:8000 \
                        -e BEEWAF_API_KEY=${CI_API_KEY} \
                        -e BEEWAF_ML_MODE=advanced \
                        -e BEEWAF_ML_LIFECYCLE=observation \
                        ${env.FULL_IMAGE}

                    echo "Waiting for BeeWAF startup (max 60s)..."
                    HEALTHY=false
                    for i in \$(seq 1 30); do
                        sleep 2
                        HTTP=\$(curl -s -o /dev/null -w '%{http_code}' http://localhost:${TEST_PORT}/health 2>/dev/null)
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
                    BASE="http://localhost:${TEST_PORT}"

                    run_test() {
                        local NAME="\$1"
                        local URL="\$2"
                        local EXPECT="\$3"
                        TOTAL=\$((TOTAL+1))
                        CODE=\$(curl -s -o /dev/null -w '%{http_code}' "\$URL" 2>/dev/null)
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
                    run_test "Dashboard API (policy)"    "\$BASE/fp-dashboard/api/policy"                           "401"

                    # Dashboard API with header auth
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' -H "X-FP-API-Key: ${CI_API_KEY}" "\$BASE/fp-dashboard/api/violation-stats" 2>/dev/null)
                    TOTAL=\$((TOTAL+1))
                    if [ "\$CODE" = "200" ]; then
                        echo "  PASS: Dashboard API with header (\$CODE)"
                        PASS=\$((PASS+1))
                    else
                        echo "  FAIL: Dashboard API with header (expected 200, got \$CODE)"
                        FAIL=\$((FAIL+1))
                    fi

                    # ML Engine status
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' -H "X-FP-API-Key: ${CI_API_KEY}" "\$BASE/fp-dashboard/api/ml/status" 2>/dev/null)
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

                    # Fail pipeline if any critical test failed
                    if [ \$FAIL -gt 0 ]; then
                        echo "WARNING: \$FAIL test(s) failed"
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
                script {
                    try {
                        withCredentials([usernamePassword(
                            credentialsId: env.HARBOR_CRED_ID,
                            usernameVariable: 'HARBOR_USER',
                            passwordVariable: 'HARBOR_PASS'
                        )]) {
                            sh """
                                echo "\${HARBOR_PASS}" | docker login ${HARBOR_REGISTRY} -u "\${HARBOR_USER}" --password-stdin
                                docker push ${env.FULL_IMAGE}
                                docker push ${HARBOR_REGISTRY}/${HARBOR_PROJECT}/${IMAGE_NAME}:latest
                                docker logout ${HARBOR_REGISTRY} || true
                                echo "Pushed: ${env.FULL_IMAGE}"
                            """
                        }
                    } catch (Exception e) {
                        echo "WARNING: Harbor push failed (network unreachable from this machine?)"
                        echo "Error: ${e.getMessage()}"
                        echo "Image is built locally — push manually or from cluster"
                    }
                }
            }
        }
    }

    post {
        success {
            echo """
========================================
  BeeWAF Pipeline SUCCESS
========================================
  Image  : ${env.FULL_IMAGE}
  Tag    : ${env.IMAGE_TAG}
  Commit : ${env.GIT_SHORT_COMMIT}
  Build  : #${env.BUILD_NUMBER}
========================================

  Next: push to GitLab and ArgoCD auto-deploys
  git push origin main
========================================
            """
        }
        failure {
            echo """
========================================
  BeeWAF Pipeline FAILED
========================================
  Build  : #${env.BUILD_NUMBER}
  Check console output for details
========================================
            """
        }
        always {
            sh 'docker rm -f beewaf_ci 2>/dev/null || true'
        }
    }
}
