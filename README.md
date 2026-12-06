# scim-k8s-proxy

[![CI](https://github.com/sigee-min/scim-k8s-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/sigee-min/scim-k8s-proxy/actions/workflows/ci.yml)

IdP(Okta, Entra ID)의 SCIM 2.0 프로비저닝을 받아 사용자/그룹 상태를 K8s `Secret` 하나에 저장하고, OIDC로 인증된 `kubectl` 요청을 `Impersonate-*` 헤더를 붙여 `kube-apiserver`로 넘기는 초경량 프록시입니다.

- 단일 스레드 tokio, HTTP/1.1, rustls(ring), OpenSSL 없음, `FROM scratch` 이미지 **3.4 MB**
- 관리 평면(SCIM, `:8444`)과 데이터 평면(K8s 프록시, `:8443`)은 포트가 분리됨
- 상태 저장소는 `Secret` 하나: 낙관적 락으로 쓰고 watch로 동기화하므로 DB/PVC가 필요 없음

## 구조

| 파일 | 역할 |
| --- | --- |
| `src/state.rs` | `ScimStore`(영속 모델), `StateSnapshot`(O(1) 조회 인덱스), 권한 축소 diff, `SessionTracker`(유저별 `CancellationToken`) |
| `src/kube.rs` | apiserver 클라이언트: SA 토큰 5분 주기 리로드, Secret GET/POST/PATCH/WATCH |
| `src/sync.rs` | Secret watch 루프(지수 백오프, 410/단절 시 전체 재조회), 그룹 커밋 writer + 409 재시도 |
| `src/scim.rs` | SCIM `/Users`, `/Groups`, `ServiceProviderConfig`, `ResourceTypes`; 순수 함수로 작성되어 단위 테스트 가능 |
| `src/oidc.rs` | discovery → JWKS 캐시, RS256/ES256, 모르는 `kid`면 강제 리프레시(최대 30초에 1회), 1시간 주기 리프레시 |
| `src/proxy.rs` | 헤더 제거/주입, 스트리밍 프록시, 업그레이드(SPDY/WebSocket) 파이프, 세션 취소 |
| `src/server.rs` | TLS 리스너, `Semaphore` 연결 상한, `max_buf_size(16 KiB)`, 헤더 읽기 타임아웃 |

## 빌드 / 배포

```bash
cargo test
```

```bash
docker build -t scim-k8s-proxy:0.1.0 .
```

```bash
kubectl apply -f deploy/rbac.yaml -f deploy/deployment.yaml
```

`deploy/deployment.yaml` 상단 주석의 TLS Secret, SCIM 토큰 Secret을 먼저 만들어야 합니다. 상태 Secret은 `rbac.yaml`이 빈 값으로 미리 만들기 때문에 RBAC에 `create` 권한이 없습니다.

사용자 kubeconfig 예시([kubelogin](https://github.com/int128/kubelogin)):

```yaml
users:
- name: oidc
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubectl
      args: [oidc-login, get-token, --oidc-issuer-url=https://org.okta.com/oauth2/default, --oidc-client-id=kubernetes, --oidc-extra-scope=email]
```

`server`에는 프록시 Service 주소를, `certificate-authority`에는 프록시 TLS 인증서의 CA를 넣습니다.

## CI / 릴리즈

| 워크플로 | 트리거 | 하는 일 |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `main` push, PR, 릴리즈에서 재사용 | `cargo fmt --check`, `clippy -D warnings`, `cargo test`, 이미지 빌드(push 없음) |
| `.github/workflows/release.yml` | **수동** (`workflow_dispatch`) | 검증 → CI → amd64/arm64 네이티브 빌드 → GHCR 멀티아키 이미지 → `vX.Y.Z` 태그 + GitHub Release |

릴리즈 절차:

1. `Cargo.toml`의 `version`을 올리고(`cargo check`로 `Cargo.lock`도 갱신) `main`에 머지합니다.
2. GitHub → Actions → **Release** → Run workflow에서 `version`(예: `0.2.0`)을 입력합니다. `:latest`를 옮기지 않으려면 체크를 끕니다.

```bash
gh workflow run release.yml -f version=0.2.0
```

워크플로가 막는 경우: `main`이 아닌 브랜치에서 실행, semver가 아닌 입력, `Cargo.toml`과 다른 버전, 이미 있는 태그.

결과물:
- `ghcr.io/sigee-min/scim-k8s-proxy:X.Y.Z`, `:X.Y`, `:latest` (linux/amd64 + linux/arm64, buildx provenance 포함)
- 프리릴리즈(`1.0.0-rc.1`)는 `:X.Y.Z-rc.1` 태그만 붙고 GitHub Release에 prerelease로 표시됩니다.
- Release 자산: `scim-k8s-proxy-linux-{amd64,arm64}` 정적 바이너리와 `SHA256SUMS`, 이미지 digest가 담긴 릴리즈 노트

Dependabot이 cargo, GitHub Actions, Docker 베이스 이미지 업데이트를 주 1회 PR로 올립니다.

## 환경변수

설계서 6.1의 변수는 모두 그대로 지원합니다. 아래는 추가된 변수입니다(전부 선택).

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `SCIM_BEARER_TOKEN_FILE` | – | 파일에서 SCIM 토큰 읽기(`SCIM_BEARER_TOKEN` 대신). 16자 이상 필요 |
| `OIDC_CA_PATH` | 시스템 CA | 사설 CA를 쓰는 IdP용 |
| `K8S_API_URL` | `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` | 업스트림 apiserver |
| `SA_TOKEN_PATH` / `SA_CA_PATH` | `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt}` | |
| `IMPERSONATE_SYSTEM_AUTHENTICATED` | `false` | `Impersonate-Group: system:authenticated` 추가. apiserver가 이미 자동으로 붙여 주므로 보통 필요 없음 |
| `MAX_CONNECTIONS` | `256` | 리스너별 동시 연결 상한 |
| `STATE_WRITE_MAX_RETRIES` | `3` | 409 Conflict 발생 시 쓰기 배치 재시도 횟수 |

## 설계서와 다르게 구현한 부분

1. **Secret 쓰기는 `PUT` 대신 `resourceVersion`을 담은 JSON merge `PATCH`** – 409 기반 낙관적 락 의미는 같지만, Helm 등이 붙인 label/annotation을 덮어쓰지 않습니다.
2. **레플리카마다 단일 writer + 그룹 커밋** – PATCH가 진행 중일 때 들어온 SCIM 변경들을 다음 PATCH 한 번에 모아 씁니다. 두 레플리카가 동시에 계속 쓰는 상황에서 방금 쓴 쪽이 계속 이기고 다른 쪽이 굶는 현상을 실측해서 넣었습니다. 재시도 사이에는 jitter 백오프를 두고, 백오프 *후에* Secret을 다시 읽습니다.
3. **세션 종료 조건 확대** – 비활성화·삭제뿐 아니라 `userName` 변경이나 **그룹 하나라도 빠질 때**도 활성 스트림을 끊습니다(권한 축소를 즉시 반영).
4. **`system:` 접두사 차단** – SCIM 그룹명이 `system:masters` 같은 예약 그룹이면 주입하지 않고, `system:`으로 시작하는 username은 403으로 거절합니다. IdP 쪽 그룹명 실수로 cluster-admin이 되는 것을 막습니다.
5. **`email_verified: false` 거절** – 기본 클레임이 `email`일 때 적용됩니다.
6. **헬스체크는 SCIM 포트(8444)에만 있음** – 8443의 `/healthz`는 apiserver의 `/healthz`와 겹치기 때문입니다.
7. PEM 파싱은 deprecated된 `rustls-pemfile` 대신 `rustls-pki-types`를 사용합니다. 암호 provider는 musl 정적 빌드에 cmake/clang이 필요 없는 `ring`입니다.
8. `GET /Groups/{id}`, `ServiceProviderConfig`, `ResourceTypes`, `id`/`externalId` 필터, `excludedAttributes=members`, Entra의 `"True"`/`"False"` 문자열 boolean처럼 IdP 연동에 실제로 필요한 것들을 추가했습니다.

## 검증 결과 (kind 단일 노드, replicas 2, 이미지 `FROM scratch`)

| 항목 | 결과 |
| --- | --- |
| 메모리: 500 유저 / 51 그룹 로드, 20개 동시 `kubectl` × 3회 + 활성 watch·exec | RSS 유휴 **4.7 MB**, 부하 중 **5.6–6.0 MB**, 최대(VmHWM, 대량 SCIM 쓰기 포함) **8.3 MB** |
| 헤더 스푸핑: `Impersonate-Group: system:masters`, `impersonate-user: admin`, `IMPERSONATE-EXTRA-x` 전송 | apiserver가 본 신원: `alice@company.com`, `[k8s-dev-group, system:authenticated]` |
| 즉시 차단: Pod B 경유 `exec`·`get -w`·`logs -f` 활성 중 Pod A로 `PATCH active=false` | Pod B가 PATCH 시작 **~85 ms 후** 세 스트림을 종료(curl이 200을 받기 전). 이후 요청은 403 |
| HA 전파: Pod A로 그룹 제거 PATCH → Pod B로 즉시 조회 | PATCH 직후 첫 조회부터 반영됨(PATCH 포함 170 ms) |
| 재기동: 두 Pod 강제 삭제 | 새 Pod 둘 다 `500 users, 51 groups`를 로드했고 권한도 그대로 |
| 동시 쓰기: 8개 병렬 SCIM writer를 두 Pod에 분산, ~550회 쓰기 | 409 충돌 33회는 재시도로 흡수, 일시적 503 2회는 클라이언트 재시도로 처리 |
| 단위 테스트 | 18개 통과 (`cargo test`) |

참고: 두 레플리카가 동시에 계속 쓰는 상황에서는 기본 재시도 3회로 가끔 `503`이 나갑니다. Okta와 Entra ID는 5xx를 재시도하므로 정상 동작에는 지장이 없지만, 초기 대량 동기화가 잦다면 `STATE_WRITE_MAX_RETRIES`를 5–8로 올리면 됩니다.

## 남은 한계

- TLS 인증서 핫 리로드는 없습니다(교체 시 롤링 재시작).
- Secret 하나의 최대 크기는 1 MiB입니다. 현재 스키마 기준 사용자 약 3,000명까지 수용합니다(500명에 이름·이메일 포함 165 KB).
- SCIM 필터는 `attr eq "value"`만 지원합니다(Okta/Entra 프로비저닝에는 충분).
