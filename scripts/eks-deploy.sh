#!/usr/bin/env bash
# M5e: deploy the lab into the self-hosted-llm-platform cluster, namespace `saw` (ADR 0021).
#
#   ./scripts/eks-deploy.sh
#
# Needs the platform up first (in ~/self-hosted-llm-platform: ./scripts/up.sh, then
# ./scripts/vllm-smoke.sh --keep for the model). This script:
#   1. checks the cluster, the AWS account and that this checkout is committed
#   2. builds the server image for linux/amd64 from this commit and pushes it to ECR
#      (repository saw/mcp-servers, immutable tags, scanned on push), unless already there
#   3. creates the saw-env Secret from lab/.env and the realm and policy ConfigMaps
#   4. applies k8s/saw with the server image pinned by digest, restarts OPA (incident #8)
#      and waits for every deployment
#   5. records what was deployed in lab/out/eks/deploy.json (the gate checks it)
# Creates in AWS: one ECR repository and its images. scripts/eks-down.sh deletes both.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_PAGER=""
CLUSTER=self-hosted-llm-platform-demo
NS=saw
REPO=saw/mcp-servers
PLATFORM_DIR="${PLATFORM_DIR:-$HOME/self-hosted-llm-platform}"
OUT="$ROOT/lab/out/eks"

for tool in aws kubectl docker git jq; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done
T0=$(date +%s)
ts() { echo "[$(date -u +%H:%M:%SZ) +$(( $(date +%s) - T0 ))s] $*"; }

# ------------------------------------------------------------------ 1. checks
account=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) \
  || { echo "AWS credentials not working. Run: export AWS_PROFILE=personal"; exit 1; }
echo "AWS account ending ${account: -4}, profile ${AWS_PROFILE:-default}, region $AWS_REGION"
aws eks describe-cluster --name "$CLUSTER" >/dev/null 2>&1 \
  || { echo "No cluster $CLUSTER: run ./scripts/up.sh in $PLATFORM_DIR first"; exit 1; }
aws eks update-kubeconfig --region "$AWS_REGION" --name "$CLUSTER" >/dev/null
[[ "$(kubectl config current-context)" == *"cluster/$CLUSTER" ]] \
  || { echo "kubectl is not pointing at $CLUSTER"; exit 1; }

if [[ -n "$(git status --porcelain -- src lab k8s policy data)" ]]; then
  echo "Uncommitted changes in src, lab, k8s, policy or data: commit them first, so the"
  echo "deployment and the evidence name one commit."
  git status --short -- src lab k8s policy data
  exit 1
fi
[[ -f lab/.env ]] || python lab/labctl.py env

# The model the platform serves must be the one this repo pins for the EKS target.
want_rev=$(jq -r .revision k8s/eks.lock.json)
if [[ -f "$PLATFORM_DIR/k8s/vllm/kustomization.yaml" ]]; then
  have_rev=$(grep -oE 'MODEL_REVISION=[^[:space:]]+' "$PLATFORM_DIR/k8s/vllm/kustomization.yaml" | cut -d= -f2)
  [[ "$have_rev" == "$want_rev" ]] || {
    echo "The platform pins model revision $have_rev; k8s/eks.lock.json pins $want_rev."
    exit 1; }
else
  echo "warning: $PLATFORM_DIR not found; can't compare the platform's model pin (set PLATFORM_DIR)"
fi

# ------------------------------------------------------------------ 2. image
commit=$(git rev-parse HEAD)
tag=$(git rev-parse --short=12 HEAD)
registry="$account.dkr.ecr.$AWS_REGION.amazonaws.com"
if ! aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1; then
  ts "Creating ECR repository $REPO (immutable tags, scan on push)"
  aws ecr create-repository --repository-name "$REPO" \
    --image-tag-mutability IMMUTABLE \
    --image-scanning-configuration scanOnPush=true \
    --encryption-configuration encryptionType=AES256 >/dev/null
fi
if aws ecr describe-images --repository-name "$REPO" --image-ids "imageTag=$tag" >/dev/null 2>&1; then
  ts "Image $REPO:$tag already in ECR"
else
  ts "Building $REPO:$tag for linux/amd64 and pushing"
  aws ecr get-login-password | docker login --username AWS --password-stdin "$registry" >/dev/null
  docker buildx build --platform linux/amd64 --provenance=false \
    -f lab/servers.Dockerfile -t "$registry/$REPO:$tag" --push .
fi
digest=$(aws ecr describe-images --repository-name "$REPO" --image-ids "imageTag=$tag" \
  --query 'imageDetails[0].imageDigest' --output text)
image="$registry/$REPO@$digest"
ts "Server image $REPO@$digest"

# ------------------------------------------------------------------ 3. secret and config
kubectl apply -f k8s/saw/namespace.yaml >/dev/null
kubectl -n "$NS" create secret generic saw-env --from-env-file=lab/.env \
  --dry-run=client -o yaml | kubectl apply --server-side -f - >/dev/null
kubectl -n "$NS" create configmap saw-realm \
  --from-file=realm-saw.json=lab/keycloak/realm-saw.json \
  --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f - >/dev/null
# OPA gets policy/ without its tests, flattened (file names are unique; checked here).
policy_args=()
names=""
for f in $(find policy -type f \( -name '*.rego' -o -name 'data.json' \) ! -name '*_test.rego' | sort); do
  n=$(basename "$f")
  case " $names " in *" $n "*) echo "duplicate policy file name $n"; exit 1 ;; esac
  names="$names $n"
  policy_args+=("--from-file=$n=$f")
done
kubectl -n "$NS" create configmap saw-policy "${policy_args[@]}" \
  --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f - >/dev/null
ts "Secret saw-env (from lab/.env), ConfigMaps saw-realm and saw-policy ($names )"

# ------------------------------------------------------------------ 4. apply and wait
rendered=$(kubectl kustomize k8s/saw | sed "s#image: saw/mcp-servers:local#image: $image#")
if grep -q 'saw/mcp-servers:local' <<<"$rendered"; then
  echo "the server image placeholder is still in the rendered manifests"; exit 1
fi
kubectl apply --server-side --force-conflicts -f - <<<"$rendered" >/dev/null
kubectl -n "$NS" rollout restart deploy/opa >/dev/null
ts "Applied k8s/saw; waiting for the deployments"
for d in postgres opa keycloak fhir mcp-matters mcp-idp approvals edge mcp-incidents mcp-fhir mcp-records; do
  if ! kubectl -n "$NS" rollout status "deploy/$d" --timeout=10m >/dev/null; then
    echo "deploy/$d did not become ready. Diagnose with:"
    echo "  kubectl -n $NS describe deploy/$d | tail -20"
    echo "  kubectl -n $NS logs deploy/$d --tail=50"
    exit 1
  fi
  ts "ready: $d"
done

# ------------------------------------------------------------------ 5. record
mkdir -p "$OUT"
nodes=$(kubectl get nodes -o json | jq '[.items[] | {
  name: .metadata.name,
  instance_type: .metadata.labels["node.kubernetes.io/instance-type"],
  capacity_type: (.metadata.labels["karpenter.sh/capacity-type"] // .metadata.labels["eks.amazonaws.com/capacityType"]),
  zone: .metadata.labels["topology.kubernetes.io/zone"]}]')
vllm_image=$(kubectl -n llm get deploy vllm -o jsonpath='{.spec.template.spec.containers[?(@.name=="vllm")].image}' 2>/dev/null || true)
jq -n --arg commit "$commit" --arg image "$image" --arg cluster "$CLUSTER" \
  --arg region "$AWS_REGION" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg vllm "$vllm_image" --argjson nodes "$nodes" \
  '{commit: $commit, image: $image, cluster: $cluster, region: $region, at: $at,
    vllm_image: $vllm, nodes: $nodes}' > "$OUT/deploy.json"
ts "Recorded lab/out/eks/deploy.json"
[[ -n "$vllm_image" ]] || echo "note: no vLLM deployment in namespace llm yet (run ./scripts/vllm-smoke.sh --keep in $PLATFORM_DIR)"
echo
echo "Next: ./scripts/eks-forward.sh start   (stop the local lab first: make lab-down)"
