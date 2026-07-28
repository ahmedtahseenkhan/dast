# License gate (on-prem trial / subscription lock)

This ships the product to a client's server but makes the API **stop working after
an expiry date** you control. It uses an Ed25519 **signed license**: you sign a
license file with a private key that never leaves your machine; the app verifies it
with an embedded public key and refuses to serve once `expires_at` passes. The
client can't extend the date without your private key.

> **Honest limits.** The code runs on the client's hardware, so this is a *tamper-
> evident deterrent*, not DRM. A determined operator could set the server clock back,
> or edit/patch the Python source, to bypass it. It stops the honest client who
> forgot the eval ended, and makes any bypass a deliberate, contract-breaking act.
> **Always back it with a written evaluation agreement** — that is your real
> enforcement.

## Shipping a client bundle (the usual path)

`tools/package_client.sh` does the whole job — key, licence, bundle, zip:

```bash
tools/package_client.sh --client "Acme Corp" --days 14
# -> dist/novascan-acme-corp-<date>/  and  dist/novascan-acme-corp-<date>.zip
```

Send the client the zip. They unzip it, run `./start.sh`, and the dashboard comes
up on port 45173 with the licence already in place; `START_HERE.md` inside the
bundle walks them through it.

What the script does, and deliberately leaves out:

- copies only the source needed to run — no `tests/`, no `PLAN.md` /
  `PARITY_ROADMAP.md` / this file, no sample reports, no `.env` or `.secret_key`
- deletes `licensing/issuer.py` from the copy, so the client cannot mint licences
  even with the source in hand
- embeds the public key in the copy's `licensing/gate.py`, which flips the gate
  from fail-open to **fail-closed**
- issues and drops in `license.key`, and mounts it in the bundle's compose file
- swaps in a client compose: auth **on**, the vulnerable practice targets moved
  behind a `demo` profile (off by default), `PUBLIC_HOST` defaulting to localhost

**Renewing:** re-run the same command with a new `--days`. It reuses
`vendor-license-key.pem`, so you can send just the fresh `license.key` — the
client drops it in place of the old one and runs `./start.sh`. Guard that key
file: lose it and no already-shipped bundle can ever be renewed.

## One-time setup (vendor)

Generate your signing key pair. Keep the private key secret and off the client's box.

```bash
python -m licensing.issuer keygen --out vendor-license-key.pem
# prints the PUBLIC key hex
```

Embed the printed public key so client builds enforce the gate. Either:

- paste it into `EMBEDDED_PUBKEY_HEX` in [licensing/gate.py](licensing/gate.py), **or**
- set `DAST_LICENSE_PUBKEY=<hex>` in the client's `.env` (used by docker-compose).

If neither is set, licensing "fails open" (unlocked) — that's the default for local
dev and CI, so nothing here affects your own testing.

## Per client: issue a license

```bash
python -m licensing.issuer issue \
  --key vendor-license-key.pem \
  --client "Acme Corp" \
  --days 5 \
  --out license.key
```

Hand `license.key` to the client (or drop it in yourself during install).

## Client deployment

1. Set the pubkey (if not embedded) in `.env`:
   ```
   DAST_LICENSE_PUBKEY=<public key hex>
   ```
2. Place `license.key` next to the app and mount it. In
   [docker-compose.yml](docker-compose.yml), uncomment:
   ```yaml
   volumes:
     - ./license.key:/app/license.key:ro
   ```
   (The path is `DAST_LICENSE_FILE`, default `/app/license.key`.)
3. `docker compose up --build`.

On boot the API logs the license state. Once expired, every endpoint except
`/healthz` and `/license` returns **403**, and the dashboard shows a red
"License expired" banner. Within 5 days of expiry it shows an amber renewal warning.

## Renewing / revoking

- **Renew:** issue a new `license.key` with a later expiry and replace the file
  (restart the API, or it re-reads on the next request).
- **Revoke early:** you can't remotely revoke an already-issued offline license —
  that needs the phone-home model (option 3). For offline licenses, keep the terms
  short and re-issue.

## Config reference

| Env var | Purpose | Default |
|---|---|---|
| `DAST_LICENSE_PUBKEY` | Verifying key (hex). Activates the gate. | embedded `EMBEDDED_PUBKEY_HEX` |
| `DAST_LICENSE_FILE` | Path to the license file. | `<data-dir>/license.key` |
| `DAST_LICENSE_DISABLED` | Set to `1` to force-disable the gate (dev). | unset |

## What to keep secret

- `vendor-license-key.pem` — your signing key. If it leaks, anyone can mint licenses.
- Issued `license.key` files — not secret, but per-client.

Both are git-ignored.
