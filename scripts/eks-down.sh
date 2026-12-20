#!/usr/bin/env bash
# M5e: remove everything scripts/eks-deploy.sh created (ADR 0021):
#   the port-forwards, the `saw` namespace (and with it every lab pod, Secret and ConfigMap),
#   and the ECR repository saw/mcp-servers with its images.
# It does not touch the platform. Afterwards, in ~/self-hosted-llm-platform:
#   ./scripts/down.sh            removes the GPU node, the add-ons and the cluster
#   ./scripts/whats-running.sh   must report nothing left billing
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_PAGER=""
NS=saw
REPO=saw/mcp-servers
OUT="$ROOT/lab/out/eks"
mkdir -p "$OUT"
fail=0

"$ROOT/scripts/eks-forward.sh" stop

if kubectl get namespace "$NS" >/dev/null 2>&1; then
  echo "Deleting namespace $NS (waits for every pod to go)"
  kubectl delete namespace "$NS" --wait --timeout=5m || fail=1
else
  echo "namespace $NS: already gone (or no cluster)"
fi

if aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1; then
  echo "Deleting ECR repository $REPO and its images"
  aws ecr delete-repository --repository-name "$REPO" --force >/dev/null || fail=1
else
  echo "ECR repository $REPO: already gone"
fi

# Verify, rather than assume (the platform's incident #6: a failed check once read as "none").
if kubectl get namespace "$NS" >/dev/null 2>&1; then
  echo "STILL THERE: namespace $NS"; fail=1
fi
if aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1; then
  echo "STILL THERE: ECR repository $REPO"; fail=1
fi
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/down-at.txt"

if (( fail )); then
  echo "Teardown incomplete: see above."
  exit 1
fi
echo
echo "The lab is gone from the cluster and ECR. Now, in ~/self-hosted-llm-platform:"
echo "  ./scripts/down.sh"
echo "  ./scripts/whats-running.sh"
