# User guide and API reference

The service encrypts with the key configured by an administrator. Use the same Paas name as the target resource: ciphertext is tied to that name. See the operator's [user guide](https://github.com/belastingdienst/opr-paas/blob/main/docs/user-guide/02_secrets.md) for where to place encrypted values in a Paas or PaasNs.

## Encrypt a secret

Send JSON with `paas` and `secret` to an encrypt endpoint. For example, with a service available locally on port 8080:

```bash
printf '%s' 'example secret' | python3 -c 'import json,sys; print(json.dumps({"paas":"tst-tst", "secret":sys.stdin.read()}))' |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- http://localhost:8080/v2/encrypt
```

A successful response has `paas`, `encrypted` and `valid: true`. Use the value of `encrypted` in the operator resource. Use a protected connection and avoid putting real secrets in shell history or logs.

| Method and path | Behavior |
| --- | --- |
| `POST /v2/encrypt` | Encrypt arbitrary text. |
| `POST /v2/encryptSSH` | Validate an unencrypted SSH private key, then encrypt it. Invalid or passphrase-protected keys return 422 with `valid: false` and an `error`. |
| `POST /v1/encrypt` | Legacy SSH private key validation and encryption. An invalid key returns HTTP 200 with `valid: false`. |

Malformed JSON returns 400. Encryption or key loading errors return 500 with `valid: false` and an `error`.

For an SSH key file, JSON-encode its contents (including newlines), for example:

```bash
python3 -c 'import json,sys; print(json.dumps({"paas":"tst-tst", "secret":sys.stdin.read()}))' < ~/.ssh/id_rsa |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- http://localhost:8080/v2/encryptSSH
```

## Check a Paas

`POST /v1/checkpaas` and `POST /v2/checkpaas` accept JSON with `paas` containing a complete Paas object. They check secrets in `spec.secrets` and `spec.capabilities[*].secrets` using the configured private keys. They do not check separate PaasNs resources. For example, using a local JSON export:

```bash
kubectl get paas tst-tst -o json | python3 -c 'import json,sys; print(json.dumps({"paas":json.load(sys.stdin)}))' |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- http://localhost:8080/v2/checkpaas
```

Success returns 200 with `paas`, `decrypted: true` and an `error` field. A secret that cannot be decrypted returns 422; v1 includes details in JSON, while v2 returns an empty body. Invalid JSON returns 400. Both versions return 503 when checks are disabled in encrypt-only mode and 500 when keys cannot be loaded.

## Operational endpoints

| Method and path | Behavior |
| --- | --- |
| `GET /healthz` | Process liveness. |
| `GET /readyz` | Key readiness; returns 503 when not ready. |
| `GET /version` | JSON build version. |
| `GET /metrics` | Prometheus metrics. |
