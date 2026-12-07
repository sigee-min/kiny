#!/usr/bin/env bash
# End-to-end test on two kind clusters: builds the image and kinyctl, deploys
# the shipped manifests with a stand-in IdP, adds the second cluster to kiny,
# and runs e2e.py.
#
#   tests/e2e/run.sh           set up (reusing existing clusters) and test
#   tests/e2e/run.sh up        only set up; the dashboard is then at
#                              https://localhost:18443/kiny/
#   tests/e2e/run.sh down      delete the clusters
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${E2E_WORK:-$root/target/e2e}
hub=kiny-e2e
member=kiny-e2e-member
export KUBECONFIG=$work/kubeconfig

if [ "${1:-}" = down ]; then
  kind delete clusters "$hub" "$member"
  rm -rf "$work"
  exit
fi

mkdir -p "$work"
(cd "$root" && cargo build --locked --bin kinyctl)
docker build -q -t kiny:e2e "$root"
for image in python:3-alpine busybox; do
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image"
done
create() { # name, extra arguments
  if ! kind get clusters 2>/dev/null | grep -qx "$1"; then
    kind create cluster --name "$1" --wait 120s "${@:2}"
  fi
  kind export kubeconfig --name "$1"
}
create "$member"
# Last, so it is the current context.
create "$hub" --config "$here/kind.yaml"

# `kind load` fails on multi-platform images with some Docker versions.
load() { # cluster, images
  for image in "${@:2}"; do
    docker save "$image" | docker exec -i "$1-control-plane" \
      ctr --namespace=k8s.io images import --snapshotter=overlayfs - >/dev/null
  done
}
load "$hub" kiny:e2e python:3-alpine busybox
load "$member" busybox

if [ ! -f "$work/tls.crt" ]; then
  cd "$work"
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=kiny e2e CA" -addext keyUsage=critical,keyCertSign \
    -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout tls.key -out tls.csr 2>/dev/null
  printf 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n' > ext
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile ext -out tls.crt 2>/dev/null
  openssl rand -hex 32 | tr -d '\n' > scim-token
  openssl rand -hex 32 | tr -d '\n' > session-key
  python3 "$here/idp.py" keygen > key.json
fi
secret() { kubectl -n kube-system create secret "$@" --dry-run=client -o yaml | kubectl apply -f -; }
secret tls kiny-tls --cert="$work/tls.crt" --key="$work/tls.key"
secret generic kiny-scim-token --from-file=token="$work/scim-token"
secret generic kiny-session-key --from-file=key="$work/session-key"
secret generic e2e-idp --from-file="$here/idp.py" --from-file="$work/key.json"
secret generic kiny-webhook --from-literal=url=http://localhost:19000/hook
"$root/deploy/add-cluster.sh" edge "kind-$member"
kubectl --context "kind-$member" apply -k "$here/shell"
# Pods that mount a changed Secret are not restarted by themselves.
kubectl -n kube-system delete pod e2e-idp --ignore-not-found --grace-period=0 --force
kubectl apply -k "$here/overlay"
kubectl -n kube-system rollout restart deployment/kiny
kubectl -n kube-system rollout status deployment/kiny --timeout=180s
kubectl -n kube-system wait --for=condition=Ready pod/e2e-idp --timeout=120s
kubectl -n default wait --for=condition=Ready pod/e2e-shell --timeout=120s
kubectl --context "kind-$member" -n default wait --for=condition=Ready pod/e2e-shell --timeout=120s

[ "${1:-}" = up ] || E2E_WORK=$work python3 "$here/e2e.py"
