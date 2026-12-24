#!/usr/bin/env bash
# M5e: run the regression gate inside the cluster (k8s/runner/job.yaml, incident #22).
#
#   ./scripts/eks-gate.sh
#
# Port-forwards from this machine kept dropping during the first EKS gate run, so the gate now
# runs in a Job next to the servers. This script:
#   1. checks the deployment is this commit's, the model is up and the kill switch is released
#   2. builds the runner image from this commit (linux/amd64) and pushes it to ECR
#      (repository saw/lab-runner, immutable tags, scanned on push), unless already there
#   3. gives the Job lab/.env and the EKS Keycloak secrets as a Secret, and the deploy record
#   4. starts the Job and follows it; a dropped log stream only reconnects, the Job carries on
#   5. copies the results back: lab/out/eval and, if the gate passed, data/gate-eks.json
#   6. deletes the Job, its Secret and the deploy record ConfigMap
# Needs: eks-deploy.sh run from this commit, and `make lab-bootstrap` run with
# SAW_LAB_TARGET=eks in this session (it writes lab/.secrets-eks.json).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_PAGER=""
NS=saw
REPO=saw/lab-runner
JOB=saw-gate
OUT="$ROOT/lab/out/eks"
mkdir -p "$OUT" lab/out/eval
T0=$(date +%s)
ts() { echo "[$(date -u +%H:%M:%SZ) +$(( $(date +%s) - T0 ))s] $*"; }
for tool in aws kubectl docker git jq; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done

# ------------------------------------------------------------------ 1. checks
account=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) \
  || { echo "AWS credentials not working. Run: export AWS_PROFILE=personal"; exit 1; }
if [[ -n "$(git status --porcelain -- src lab k8s policy data)" ]]; then
  echo "Uncommitted changes in src, lab, k8s, policy or data: commit them first."
  exit 1
fi
commit=$(git rev-parse HEAD)
record="$OUT/deploy.json"
[[ -f "$record" ]] || { echo "No deploy record: run ./scripts/eks-deploy.sh"; exit 1; }
[[ "$(jq -r .commit "$record")" == "$commit" ]] \
  || { echo "The deployment is not this commit: run ./scripts/eks-deploy.sh"; exit 1; }
running=$(kubectl -n "$NS" get deploy mcp-fhir -o jsonpath='{.spec.template.spec.containers[0].image}')
[[ "$running" == "$(jq -r .image "$record")" ]] \
  || { echo "The running server image is not the deploy record's: run ./scripts/eks-deploy.sh"; exit 1; }
[[ -f lab/.secrets-eks.json ]] \
  || { echo "No lab/.secrets-eks.json: run make lab-bootstrap with SAW_LAB_TARGET=eks"; exit 1; }
kubectl -n llm rollout status deploy/vllm --timeout=10s >/dev/null 2>&1 \
  || { echo "vLLM is not ready: run ./scripts/vllm-smoke.sh --keep in the platform repo"; exit 1; }
if kubectl -n "$NS" exec deploy/mcp-idp -c killswitch -- test -e /run/saw/killswitch/ENGAGED 2>/dev/null; then
  echo "The kill switch is engaged: run make lab-unkill (with SAW_LAB_TARGET=eks) first"; exit 1
fi
ts "Checks passed: deployment is commit ${commit:0:12}, vLLM ready, kill switch released"

# ------------------------------------------------------------------ 2. runner image
tag=${commit:0:12}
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
  docker buildx build --platform linux/amd64 --provenance=false --build-arg "SAW_COMMIT=$commit" \
    -f lab/runner.Dockerfile -t "$registry/$REPO:$tag" --push .
fi
digest=$(aws ecr describe-images --repository-name "$REPO" --image-ids "imageTag=$tag" \
  --query 'imageDetails[0].imageDigest' --output text)
image="$registry/$REPO@$digest"
ts "Runner image $REPO@$digest"

# ------------------------------------------------------------------ 3. inputs
kubectl -n "$NS" delete job "$JOB" --ignore-not-found --wait=true >/dev/null
kubectl -n "$NS" create secret generic saw-runner \
  --from-file=env=lab/.env --from-file=secrets-eks.json=lab/.secrets-eks.json \
  --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f - >/dev/null
kubectl -n "$NS" create configmap saw-deploy-record --from-file=deploy.json="$record" \
  --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f - >/dev/null
pg_port=$(grep -E '^LAB_POSTGRES_PORT=' lab/.env | cut -d= -f2 || true)
pg_port=${pg_port:-15432}

# ------------------------------------------------------------------ 4. run and follow
sed -e "s#image: saw/lab-runner:local#image: $image#" -e "s#@PGPORT@#$pg_port#" \
  k8s/runner/job.yaml | kubectl apply -f - >/dev/null
ts "Job $JOB started; following it (a dropped log stream reconnects, the Job carries on)"
pod=""
for _ in $(seq 1 60); do
  pod=$(kubectl -n "$NS" get pods -l job-name="$JOB" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
  phase=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)
  [[ "$phase" == "Running" ]] && break
  sleep 5
done
[[ "$phase" == "Running" ]] || { echo "The Job's pod did not start:"; kubectl -n "$NS" describe pod "$pod" | tail -20; exit 1; }

done_code() { kubectl -n "$NS" exec "$pod" -c runner -- cat lab/out/EXIT 2>/dev/null || true; }
wait_for_code() {
  for _ in $(seq 1 "$1"); do
    code=$(done_code)
    [[ -n "$code" ]] && return 0
    sleep 5
  done
  return 1
}
# Follow the runner's log until the gate's summary, or until the stream drops (incident #23).
# The stream runs in the background and is stopped here: after the summary the runner prints
# nothing more, and `kubectl logs -f` only notices its reader has gone when it next writes, so
# a pipeline into a reader that stops early would wait for it forever. Each stream is kept in
# lab/out/eks/gate-stream.log (overwritten by the next one).
stream="$OUT/gate-stream.log"
follow_log() {
  : > "$stream"
  kubectl -n "$NS" logs -f "$pod" -c runner ${since:+--since-time="$since"} > "$stream" 2>/dev/null &
  local lp=$! shown=0 n
  while :; do
    n=$(wc -l < "$stream" | tr -d ' ')
    if (( n > shown )); then sed -n "$((shown + 1)),${n}p" "$stream"; shown=$n; fi
    if grep -q '^=== Gate' "$stream"; then summary=yes; break; fi
    kill -0 "$lp" 2>/dev/null || break   # the stream dropped
    sleep 2
  done
  kill "$lp" 2>/dev/null || true
  wait "$lp" 2>/dev/null || true
}
code=""
since=""
summary=no
while [[ -z "$code" ]]; do
  [[ "$summary" == no ]] && follow_log
  since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [[ "$summary" == yes ]]; then
    # The gate has finished: the runner writes the record and its exit code within seconds.
    wait_for_code 24 || { echo "The gate printed its summary but no exit code after 2 minutes"; break; }
  else
    wait_for_code 2 && break
    phase=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    [[ "$phase" == "Failed" ]] && { echo "The Job's pod failed"; break; }
    ts "(log stream ended; the Job is still running, reconnecting)"
  fi
done

# ------------------------------------------------------------------ 5. collect
kubectl -n "$NS" logs "$pod" -c runner > "$OUT/gate-job.log" 2>&1 || true
kubectl -n "$NS" logs "$pod" -c relay > "$OUT/gate-relay.log" 2>&1 || true
tmp=$(mktemp -d)
kubectl -n "$NS" cp "$pod:/app/lab/out/eval" "$tmp/eval" -c runner >/dev/null
cp -n "$tmp"/eval/* lab/out/eval/ 2>/dev/null || true
if [[ "${code:-1}" == "0" ]]; then
  kubectl -n "$NS" cp "$pod:/app/lab/out/gate-eks.json" data/gate-eks.json -c runner >/dev/null
  ts "Gate PASSED. Wrote data/gate-eks.json (commit it); results in lab/out/eval"
else
  ts "Gate did not pass (exit ${code:-unknown}). Results in lab/out/eval; full log in lab/out/eks/gate-job.log"
fi
rm -rf "$tmp"

# ------------------------------------------------------------------ 6. clean up
kubectl -n "$NS" delete job "$JOB" --wait=false >/dev/null || true
kubectl -n "$NS" delete secret saw-runner --ignore-not-found >/dev/null || true
kubectl -n "$NS" delete configmap saw-deploy-record --ignore-not-found >/dev/null || true
ts "Job, Secret and ConfigMap deleted"
[[ "${code:-1}" == "0" ]]
