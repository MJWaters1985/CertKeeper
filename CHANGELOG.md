# Changelog

All notable changes to CertKeeper. Versions follow [semantic versioning](https://semver.org/).

## 1.0.4 — 2027-01-01

Security fixes. Update soon, especially if CertKeeper manages servers that other people or apps can log in to.

- Discovery and deploys no longer trust files that other users on a host can change: they skip an nginx
  configuration like that, and don't write through a symbolic link in such a folder. If a deploy now says it's
  *refusing to install* a file, set the deployment's path to the real file instead of the link.
- The built-in deploys only replace files that are certificates or keys (or empty), so a wrong path can't
  overwrite anything else.
- Discovery only accepts the settings it expects from a host, and never a command to run.
- A malformed certificate or device reply, or an out-of-range setting, can't stop CertKeeper any more.
- Discovery's saved output no longer contains `.pfx` passwords, and only CertKeeper can read it. Files saved by
  earlier versions are cleaned up at the first start.
- Failed sign-ins are limited more strictly, and can't fill the activity log. A browser that has signed in
  before isn't locked out by someone else's wrong passwords.
- Importing a configuration checks its hosts and settings, and says when the file brings commands that run on your hosts.
- The secrets key isn't passed to the programs CertKeeper starts.

## 1.0.3 — 2027-01-01

- Connections to Cloudflare, Let's Encrypt and the public DNS resolvers now offer post-quantum key exchange
  (X25519MLKEM768), as the web interface, device connections and SSH already did. Where the other side supports
  it, traffic recorded today, your Cloudflare token included, can't be decrypted later with a quantum computer.
- When one of these services can't be reached, the error says which one and why.
- A rotation pass no longer ends with *Everything is current* when a certificate couldn't be issued, a deployment
  failed or a service sends an incomplete chain. The summary counts them.
- The documentation covers [encryption in transit](https://github.com/MJWaters1985/CertKeeper/blob/main/docs/server.md#encryption-in-transit).

## 1.0.2 — 2026-12-24

- Certificates can be issued on networks that block DNS-over-HTTPS, for example with a Pi-hole blocklist.
  When neither public resolver can be reached, CertKeeper logs a warning, gives the challenge record a
  minute to appear and lets Let's Encrypt check it, instead of failing with *Timed out waiting for TXT record*.
- If only one resolver can be reached, its answer is enough. A timeout names any resolver that couldn't be reached.
- Issuance no longer fails with *Certificate not found* or *authorizations for these identifiers not found* when
  Let's Encrypt needs a moment to catch up with itself: both steps are retried briefly.

## 1.0.1 — 2026-11-30

- **Forget host key** on each SSH host's page. When a host is reinstalled or gets a new SSH key, it shows
  the pinned key and removes it after you confirm, instead of running `ssh-keygen -R` in the app's shell.
- **Test connection** also shows the host's SSH key fingerprint, and the *HOST IDENTIFICATION HAS CHANGED*
  error points to the new button.

## 1.0.0 — 2026-11-18

The first public release: a TrueNAS app with a web interface (`ghcr.io/mjwaters1985/certkeeper`).

- Issues Let's Encrypt certificates (ECDSA or RSA, wildcards included) with DNS-01 validation through
  Cloudflare. Hosts never need an ACME client or the Cloudflare token.
- Finds the certificates your hosts serve: run **Discover** on a host, then adopt what it finds.
- Installs them over SSH on nginx (including separate instances, such as a KVM's web UI), Apache,
  Proxmox VE, TrueNAS (the web UI and catalog apps), UniFi OS, OPNsense, Pi-hole, apps that read
  certificate files (PEM or PKCS#12), devices with an HTTPS install API, or with your own script.
- Renews and redeploys only when needed. Each rotation pass compares the certificate a service actually
  serves with the current one, and checks that the served chain is complete.
- Watches certificates that another system renews (monitor only), with expiry warnings.
- Exports certificates as PEM, PKCS#12, PKCS#7 or DER, and the whole configuration as one file with the
  secrets encrypted by a password.
- One administrator account, protected on first start by a one-time setup code in the log.
- HTTPS for its own web interface: a certificate CertKeeper manages for itself, one you provide, or a
  self-signed one. Renewals apply without a restart.
- Secrets in an AES-GCM encrypted file, and an SSH key of its own for hosts to trust.
- Safe stops: an update or restart waits for a running deployment to finish.
