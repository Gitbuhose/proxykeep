# secrets/

Passwords for ProxyKeep live in files in this folder, one password per file, no other
content. Git ignores everything here except this README.

| File | Needed for | Variable inside the container |
| --- | --- | --- |
| `npm_password` | always (`compose.yaml`) | `NPM_PASSWORD_FILE` |
| `adguard_password` | always (`compose.yaml`); leave it empty with `DNS_PROVIDER=none` | `ADGUARD_PASSWORD_FILE` |
| `db_password` | `compose.mysql.yaml`, or your own MySQL | `DATABASE_PASSWORD_FILE` |
| `db_root_password` | `compose.mysql.yaml` only | (MySQL container) |
| `tls_cert`, `tls_key` | HTTPS for ProxyKeep (lines in `compose.yaml`) | `TLS_CERT_FILE`, `TLS_KEY_FILE` |
| `ssh_key` | SSH targets (lines in `compose.yaml`) | `SSH_KEY_FILE` |
| `acme_key_secret` | ACME (lines in `compose.yaml`) | `ACME_KEY_SECRET_FILE` |
| `acme_eab_hmac` | ACME, only to register the account | `ACME_EAB_HMAC_FILE` |
| `ionos_api_key` | ACME with `ACME_DNS_PROVIDER=ionos` | `IONOS_API_KEY_FILE` |

```sh
chmod 700 secrets
printf '%s' 'the NPM password'     > secrets/npm_password
printf '%s' 'the AdGuard password' > secrets/adguard_password
chmod 644 secrets/*_password
```

Docker Compose (without Swarm) mounts these files as they are, with the owner and mode
they have on the host. ProxyKeep runs as user 10001 and the MySQL image as user 999, so
the files have to be readable for them: mode 644 on the files, and mode 700 on this
folder so nobody else on the host gets in. (Alternatively `chown 10001 npm_password` and
mode 600 for files only ProxyKeep reads.)

A trailing line break is ignored. An empty file counts as "not set".

The TLS key is a private key: give it to the container user only,
`chown 10001 secrets/tls_key && chmod 600 secrets/tls_key` (the certificate may stay 644).
It must not carry a password.

The SSH key for [SSH targets](../README.md#ssh-targets) is a private key as well, Ed25519
without passphrase, for the container user only:

```sh
ssh-keygen -t ed25519 -N '' -C proxykeep -f secrets/ssh_key
sudo chown 10001 secrets/ssh_key && chmod 600 secrets/ssh_key
rm secrets/ssh_key.pub      # ProxyKeep shows the public key on its page "SSH targets"
```

The ACME secret encrypts the account key and the key of a running order under `/data/acme`.
It must not lie in the same backup as `/data`, and without it these keys are lost:

```sh
(umask 077; openssl rand -hex 32 > secrets/acme_key_secret)
sudo chown 10001 secrets/acme_key_secret
```

The IONOS API key is one line, `<public prefix>.<secret>`. It can change every zone of the
account, so give it to the container user only as well:
`chown 10001 secrets/ionos_api_key && chmod 600 secrets/ionos_api_key`.
