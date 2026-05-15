// =============================================================================
// BeeWAF — Jenkins Pipeline CI/CD + ArgoCD GitOps (Cluster DPC)
// =============================================================================
// Architecture:
//   CI: Jenkins → Checkout, Test, Security Scan, Docker Build+Push to Harbor
//   CD: ArgoCD (selfHeal) watches k8s/ in GitLab main branch
//
// Cluster DPC:
//   5 nodes (3 masters + 2 workers), K8s v1.29.15, containerd
//   HAProxy (207.180.211.157) → Nginx Ingress → BeeWAF → Backend Apps
//   Harbor Registry: depot.dpc.com.tn:8443/dev/beewaf
//   ArgoCD auto-sync from GitLab main → k8s/ directory
//
// SECRETS: All credentials stored in Jenkins Credentials store
// =============================================================================

pipeline {
    agent any

    environment {
        // Docker / Harbor
        HARBOR_REGISTRY = 'depot.dpc.com.tn:8443'
        HARBOR_PROJECT  = 'dev'
        IMAGE_NAME      = 'beewaf'
        HARBOR_CRED_ID  = 'harbor-dev-credentials'

        // Kubernetes & ArgoCD
        K8S_NAMESPACE    = 'beewaf'
        K8S_DEPLOYMENT   = 'beewaf'
        ARGOCD_APP_NAME  = 'beewaf'
        ARGOCD_NAMESPACE = 'argocd'
        ARGOCD_CRED_ID   = 'argocd-credentials'
        ARGOCD_SERVER    = 'argocd-server.argocd.svc.cluster.local'

        // GitLab
        GITLAB_CRED_ID = 'gitlab-dpc-credentials'
    }

    options {
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '15'))
        timestamps()
        ansiColor('xterm')
    }

    stages {
        // =====================================================================
        // STAGE 1: Checkout + Version
        // =====================================================================
        stage('Checkout') {
            steps {
                script {
                    env.GIT_SHORT_COMMIT = sh(
                        script: 'git rev-parse --short HEAD',
                        returnStdout: true
                    ).trim()

                    // Read current version from deployment.yaml
                    def currentTag = sh(
                        script: "grep 'image:.*beewaf:' k8s/deployment.yaml | sed 's/.*beewaf://' | tr -d ' '",
                        returnStdout: true
                    ).trim()
                    env.CURRENT_TAG = currentTag

                    // Build image with same tag as deployment.yaml
                    env.FULL_IMAGE = "${env.HARBOR_REGISTRY}/${env.HARBOR_PROJECT}/${env.IMAGE_NAME}:${currentTag}"
                }

                echo "Commit  : ${env.GIT_SHORT_COMMIT}"
                echo "Image   : ${env.FULL_IMAGE}"
                echo "Tag     : ${env.CURRENT_TAG}"
            }
        }

        // =====================================================================
        // STAGE 2: Install Dependencies
        // =====================================================================
        stage('Install Dependencies') {
            steps {
                sh '''
                    python3 -m venv .venv || true
                    . .venv/bin/activate
                    pip install --upgrade pip setuptools wheel 2>&1 | tail -3
                    pip install -r requirements.txt 2>&1 | tail -5
                    pip install pytest pytest-cov pip-audit bandit 2>&1 | tail -3
                '''
            }
        }

        // =====================================================================
        // STAGE 3: Unit Tests
        // =====================================================================
        stage('Unit Tests') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pytest tests/ -v --tb=short --junitxml=test-results.xml || true
                '''
            }
        }

        // =====================================================================
        // STAGE 4: Security Scan (parallel)
        // =====================================================================
        stage('Security Scan') {
            parallel {
                stage('Dependency Audit') {
                    steps {
                        sh '''
                            . .venv/bin/activate
                            pip-audit --format json --output pip-audit-report.json 2>&1 || true
                        '''
                    }
                }
                stage('Static Analysis') {
                    steps {
                        sh '''
                            . .venv/bin/activate
                            bandit -r app/ waf/ -f json -o bandit-report.json 2>&1 || true
                        '''
                    }
                }
            }
        }

        // =====================================================================
        // STAGE 5: Build Docker Image
        // =====================================================================
        stage('Build Docker Image') {
            steps {
                sh """
                    docker build \
                        -t ${env.FULL_IMAGE} \
                        --build-arg BUILD_DATE=\$(date -u +'%Y-%m-%dT%H:%M:%SZ') \
                        --build-arg VCS_REF=${env.GIT_SHORT_COMMIT} \
                        .
                """
                echo "Image built: ${env.FULL_IMAGE}"
            }
        }

        // =====================================================================
        // STAGE 6: Integration Tests
        // =====================================================================
        stage('Integration Tests') {
            steps {
                sh """
                    docker rm -f beewaf_ci 2>/dev/null || true
                    docker run -d --name beewaf_ci \
                        -e BEEWAF_API_KEY=test-ci-key-for-integration \
                        -e BEEWAF_ML_MODE=advanced \
                        -e BEEWAF_ML_LIFECYCLE=observation \
                        ${env.FULL_IMAGE}

                    echo "Waiting for BeeWAF startup..."
                    HEALTHY=false
                    for i in \$(seq 1 30); do
                        sleep 2
                        IP=\$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' beewaf_ci)
                        HTTP=\$(curl -s -o /dev/null -w '%{http_code}' http://\${IP}:8000/health 2>/dev/null || echo "000")
                        if [ "\$HTTP" = "200" ]; then
                            HEALTHY=true
                            break
                        fi
                    done

                    if [ "\$HEALTHY" != "true" ]; then
                        echo "FAIL: Health check timeout"
                        docker logs beewaf_ci 2>&1 | tail -30
                        docker rm -f beewaf_ci
                        exit 1
                    fi

                    echo "Health check OK"
                    IP=\$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' beewaf_ci)

                    # Test SQLi blocked
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/?id=1%27%20OR%201%3D1--")
                    [ "\$CODE" = "403" ] && echo "PASS: SQLi blocked (403)" || echo "FAIL: SQLi returned \$CODE"

                    # Test XSS blocked
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/?q=%3Cscript%3Ealert(1)%3C/script%3E")
                    [ "\$CODE" = "403" ] && echo "PASS: XSS blocked (403)" || echo "FAIL: XSS returned \$CODE"

                    # Test RCE blocked
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/?cmd=%3Bcat%20/etc/passwd")
                    [ "\$CODE" = "403" ] && echo "PASS: RCE blocked (403)" || echo "FAIL: RCE returned \$CODE"

                    # Test SSRF blocked
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/?url=http://169.254.169.254/")
                    [ "\$CODE" = "403" ] && echo "PASS: SSRF blocked (403)" || echo "FAIL: SSRF returned \$CODE"

                    # Test Path Traversal blocked
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/..%2F..%2Fetc%2Fpasswd")
                    [ "\$CODE" = "403" ] && echo "PASS: Path traversal blocked (403)" || echo "FAIL: Path traversal returned \$CODE"

                    # Test FP Dashboard accessible with key
                    CODE=\$(curl -s -o /dev/null -w '%{http_code}' "http://\${IP}:8000/fp-dashboard/?fp_api_key=test-ci-key-for-integration")
                    [ "\$CODE" = "200" ] && echo "PASS: FP Dashboard accessible (200)" || echo "FAIL: FP Dashboard returned \$CODE"

                    docker rm -f beewaf_ci
                    echo "All integration tests completed"
                """
            }
        }

        // =====================================================================
        // STAGE 7: Push to Harbor Registry
        // =====================================================================
        stage('Push to Harbor') {
            steps {
                withCredentials([usernamePassword(
                    credentialsId: env.HARBOR_CRED_ID,
                    usernameVariable: 'HARBOR_USER',
                    passwordVariable: 'HARBOR_PASS'
                )]) {
                    sh """
                        echo "\${HARBOR_PASS}" | docker login ${env.HARBOR_REGISTRY} -u "\${HARBOR_USER}" --password-stdin
                        docker push ${env.FULL_IMAGE}
                        docker logout ${env.HARBOR_REGISTRY} || true
                    """
                }
                echo "Pushed: ${env.FULL_IMAGE}"
            }
        }

        // =====================================================================
        // STAGE 8: Trigger ArgoCD Sync
        // =====================================================================
        stage('ArgoCD Sync') {
            when {
                anyOf {
                    branch 'main'
                    branch 'develop'
                }
            }
            steps {
                script {
                    withCredentials([usernamePassword(
                        credentialsId: env.ARGOCD_CRED_ID,
                        usernameVariable: 'ARGOCD_USER',
                        passwordVariable: 'ARGOCD_PASS'
                    )]) {
                        sh """
                            # Port-forward to ArgoCD
                            kubectl port-forward svc/argocd-server -n ${env.ARGOCD_NAMESPACE} 8080:443 &
                            PF_PID=\$!
                            sleep 3

                            # Login and sync
                            argocd login localhost:8080 \
                                --username \${ARGOCD_USER} \
                                --password \${ARGOCD_PASS} \
                                --insecure

                            argocd app sync ${env.ARGOCD_APP_NAME} \
                                --server localhost:8080 --insecure

                            argocd app wait ${env.ARGOCD_APP_NAME} \
                                --server localhost:8080 --insecure \
                                --timeout 300

                            # Cleanup
                            kill \$PF_PID 2>/dev/null || true
                        """
                    }
                }
            }
        }

        // =====================================================================
        // STAGE 9: Verify Deployment
        // =====================================================================
        stage('Verify Deployment') {
            when {
                anyOf {
                    branch 'main'
                    branch 'develop'
                }
            }
            steps {
                sh """
                    echo "=== Pod Status ==="
                    kubectl get pods -n ${env.K8S_NAMESPACE} -o wide

                    echo ""
                    echo "=== Rollout Status ==="
                    kubectl rollout status deployment/${env.K8S_DEPLOYMENT} -n ${env.K8S_NAMESPACE} --timeout=120s

                    echo ""
                    echo "=== Image Deployed ==="
                    kubectl get deployment ${env.K8S_DEPLOYMENT} -n ${env.K8S_NAMESPACE} \
                        -o jsonpath='{.spec.template.spec.containers[0].image}'
                    echo ""

                    echo ""
                    echo "=== Health Check ==="
                    POD=\$(kubectl get pod -n ${env.K8S_NAMESPACE} -l app=beewaf \
                        -o jsonpath='{.items[0].metadata.name}')
                    kubectl exec -n ${env.K8S_NAMESPACE} \$POD -- \
                        curl -sf http://localhost:8000/health
                    echo ""
                """
            }
        }
    }

    post {
        success {
            echo """
            ========================================
            BeeWAF PIPELINE SUCCESS
            ========================================
            Image  : ${env.FULL_IMAGE}
            Commit : ${env.GIT_SHORT_COMMIT}
            Build  : #${env.BUILD_NUMBER}
            ========================================
            """
        }
        failure {
            echo """
            ========================================
            BeeWAF PIPELINE FAILED
            ========================================
            Build  : #${env.BUILD_NUMBER}
            Check Jenkins logs for details
            ========================================
            """
        }
        always {
            sh 'docker rm -f beewaf_ci 2>/dev/null || true'
            archiveArtifacts artifacts: '**/test-results.xml, **/bandit-report.json, **/pip-audit-report.json',
                allowEmptyArchive: true
        }
    }
}
