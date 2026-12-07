#!/usr/bin/env bash
# Let kiny relay requests to another cluster.
#
#   deploy/add-cluster.sh <name> <member-context> [<hub-context>]
#
# Applies deploy/member to the member and stores its token and CA certificate
# in the Secret `kiny-clusters` of the cluster kiny runs in (the current
# context by default). Then add the cluster to policy.json, as printed.
set -euo pipefail
if [ $# -lt 2 ] || ! [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; then
  sed -n '2,8s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
name=$1
here=$(cd "$(dirname "$0")" && pwd)
member=(kubectl --context "$2" -n kube-system)
hub=(kubectl --context "${3:-$(kubectl config current-context)}" -n kube-system)

kubectl --context "$2" apply -k "$here/member"
field() { "${member[@]}" get secret kiny-token -o "jsonpath={.data.$1}"; }
for _ in $(seq 30); do
  token=$(field token)
  [ -n "$token" ] && break
  sleep 1
done
ca=$(field 'ca\.crt')
[ -n "$token" ] && [ -n "$ca" ] || { echo "the member did not issue a token" >&2; exit 1; }

"${hub[@]}" get secret kiny-clusters >/dev/null 2>&1 || "${hub[@]}" create secret generic kiny-clusters
# Through a pipe, so the token is in no process list and no file.
printf '{"data":{"%s.token":"%s","%s.ca.crt":"%s"}}' "$name" "$token" "$name" "$ca" |
  "${hub[@]}" patch secret kiny-clusters --type=merge --patch-file=/dev/stdin

server=$(kubectl config view --minify --context "$2" -o 'jsonpath={.clusters[0].cluster.server}')
cat <<EOF

Running pods pick the credentials up within two minutes. If it isn't there
yet, add the cluster to policy.json and apply it. The address must be one the
kiny pods can reach, and be covered by the apiserver's certificate:

  {"name": "$name", "server": "$server", "description": ""}
EOF
