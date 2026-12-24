# Administrator guide

## Keys and operating modes

The operator and webservice must use matching key material. Generate a key pair with `kubectl-paas` and configure the operator's `PaasConfig.spec.decryptKeySecret` as described in the [operator secret encryption guide](https://github.com/belastingdienst/opr-paas/blob/main/docs/administrators-guide/secrets.md). Users can encrypt locally with the public key or use the webservice.

- **Encrypt-only**: set `PAAS_ENCRYPT_ONLY=true` and mount the public key only. This is recommended for a web-facing service: private keys are not needed and both check endpoints return 503. If private keys are mounted anyway, they are ignored and a warning is logged.
- **Private keys** (default): mount a private key file or a directory of private key files. The check endpoints can decrypt the secrets in a Paas. If there is exactly one private key, or one named `current`, its public key can be used for encryption when no public key is configured. A missing private key path is an error, not an automatic switch to encrypt-only.

Key file changes are watched and cached cryptographic objects are refreshed. During rotation, keep the old private keys available until the Paas secrets have been re-encrypted with the new public key. The operator guide describes the rotation procedure. With multiple private keys and no public key, checks can remain available while encryption fails; supply the current public key to encrypt during rotation.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `PAAS_PUBLIC_KEY_PATH` | empty | Path to the public key file. Required in encrypt-only mode. |
| `PAAS_PRIVATE_KEYS_PATH` | `/secrets/paas/privateKeys` | Private key file or directory; ignored in encrypt-only mode. |
| `PAAS_ENCRYPT_ONLY` | `false` | Set to `true` to disable private-key use and checks. |
| `PAAS_ENDPOINT` | unset (listens on `:8080`) | Listen address as `hostname` or `hostname:port`. A hostname without a port uses 8080. An explicitly configured port-only value (such as `:9090`) or an IP address with a port is rejected at startup. |
| `PAAS_WS_ALLOWED_ORIGINS` | none (required) | Comma-separated CORS origins, or `*` to allow all origins. The service fails to start if this is empty or unset. Configure the actual browser origins as appropriate. |
| `PAAS_DEBUG` | empty | Any non-empty value enables debug logging. |
| `PAAS_DEBUG_COMPONENTS` | empty | Comma-separated debug components: `runtime`, `router`, `encrypt`, `check_paas`. |

## Deployment and operations

Build an image with `make image-build` (override its name with `IMG`). The manifests under `test/e2e/manifests/webservice` are **local test examples**, not a production deployment: they use a test secret, a local image and permissive CORS. Adapt image, key mounts, resource limits, ingress, TLS and access controls to your environment. For local cluster setup see the [developer guide](../development-guide/index.md).

The API has no built-in authentication. Protect it at the ingress or network layer as appropriate, use TLS for traffic carrying plaintext secrets, and restrict access to private key material and check endpoints. CORS is a browser policy, not authentication.

Use `/healthz` for liveness and `/readyz` for readiness. Readiness returns 503 when keys cannot be loaded, or in encrypt-only mode when encryption fails. In private-key mode it can remain ready if checking works but encryption cannot. `/metrics` exposes Prometheus metrics; `/version` reports the build version. See the [API reference](../user-guide/index.md) for request failures.
