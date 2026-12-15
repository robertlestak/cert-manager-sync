<img src="./devops/docs/logo.png" style="width:150px">

# cert-manager-sync

Enable Kubernetes `cert-manager` to sync TLS certificates to AWS ACM, GCP, HashiCorp Vault, and other remote certificate stores.

- [cert-manager-sync](#cert-manager-sync)
  - [Architecture](#architecture)
  - [Background](#background)
  - [Certificate Stores](#certificate-stores)
    - [AWS ACM](#aws-acm)
    - [Cloudflare](#cloudflare)
    - [DigitalOcean](#digitalocean)
    - [Filepath](#filepath)
    - [Google Cloud](#google-cloud)
    - [HashiCorp Vault](#hashicorp-vault)
    - [Heroku](#heroku)
    - [Hetzner Cloud](#hetzner-cloud)
    - [Incapsula](#incapsula)
    - [ThreatX](#threatx)
  - [Multiple Sync Destinations](#multiple-sync-destinations)
  - [Exponential backoff after a failed sync](#exponential-backoff-after-a-failed-sync)
  - [Forcing an immediate sync](#forcing-an-immediate-sync)
  - [Configuration](#configuration)
  - [Deployment](#deployment)
    - [Using Helm Repository (Recommended)](#using-helm-repository-recommended)
    - [Using Local Chart](#using-local-chart)
    - [Optional Operator Configuration](#optional-operator-configuration)
  - [Monitoring](#monitoring)
    - [Prometheus Metrics](#prometheus-metrics)
    - [Error Logging](#error-logging)
  - [PKCS#12 Support for HashiCorp Vault](#pkcs12-support-for-hashicorp-vault)
    - [Configuration](#configuration-1)
    - [Password Management](#password-management)
    - [Storage in Vault](#storage-in-vault)
    - [Example](#example)

## Architecture

![architecture](./devops/docs/cert-manager-sync-architecture.svg)

## Background

In containerized environments, we use `cert-manager` to automatically provision, manage, and renew TLS certificates for our applications.

These certificates are managed entirely through code using git ops, and developers / operators never need to touch / see the actual plain-text certificate as it is automatically provisioned and attached to gateway.

However for applications that sit behind the Incapsula WAF, or have components in both EKS and CloudFront, there was not a seamless and secure process to attach certificates without operators manually passing DNS01 challenge records back and forth or worse, passing TLS certs back and forth. 

In addition to the security risk this poses, it also introduces a level of human error and manual tracking of expiry / renewals.

This operator fully automates this process, so that developers must only annotate their `cert-manager` kube tls secrets with a flag indicating they want the certificate synced and to where they want it synced.

When the certificate is provisioned by `cert-manager`, the `cert-manager-sync` operator will sync the certificate to the upstream certificate provider(s) defined in the TLS secret annotations.

## Certificate Stores

Certificate stores are configured via Kubernetes annotations on the TLS secret created / managed by `cert-manager`. Before a store can be used, you must enable the sync on the TLS secret by setting the `cert-manager-sync.lestak.sh/sync-enabled` annotation to `true`.

```yaml
    cert-manager-sync.lestak.sh/sync-enabled: "true" # enable sync on tls secret
```

### AWS ACM

Create an IRSA role with `acm:*` access, and attach the IAM Role to the k8s ServiceAccount in `devops/k8s/sa.yaml`. If your workload does not run in EKS, you can create a k8s secret with the AWS credentials and annotate the TLS secret with the secret name with your `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.

```bash
kubectl -n cert-manager \
	create secret generic example-aws-secret \
	--from-literal AWS_ACCESS_KEY_ID=XXXXX --from-literal AWS_SECRET_ACCESS_KEY=XXXXX
```

Annotations:

```yaml
    cert-manager-sync.lestak.sh/acm-enabled: "true" # sync certificate to ACM
    cert-manager-sync.lestak.sh/acm-role-arn: "" # Role ARN to assume if set
    cert-manager-sync.lestak.sh/acm-region: "" # Region to use. If not set, will use AWS_REGION env var, or us-east-1 if not set
    cert-manager-sync.lestak.sh/acm-certificate-arn: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/acm-secret-name: "" # (optional if not using IRSA) secret in same namespace which contains the aws credentials. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/acm-adopt-existing: "false" # reuse an already-imported certificate tagged for this secret instead of importing a new one. See "Adopting an existing ACM certificate"
```

#### Adopting an existing ACM certificate

"We have no recorded ARN" and "no certificate exists in ACM for this secret"
are not the same thing. A secret restored from backup, a GitOps tool that
strips the `acm-certificate-arn` annotation, or a cluster rebuilt against the
same AWS account all leave a working ACM certificate behind with nothing
pointing at it. Importing without an ARN in those cases mints a duplicate and
orphans the original — never `InUse`, never cleaned up, and counted against
the account's rolling 365-day import quota.

The operator tags every certificate it imports with
`cert-manager-sync.lestak.sh/secret-name = <namespace>/<secret>`. With adoption
enabled, a sync that has no recorded ARN looks for that tag first and updates
the certificate it finds, in place:

```yaml
    cert-manager-sync.lestak.sh/acm-adopt-existing: "true"
```

Or cluster-wide with `ACM_ADOPT_EXISTING=true`; the annotation wins where both
are set.

**Adoption is opt-in, and should stay off if two clusters sync same-named
secrets into one AWS account.** Their tags are identical, so each cluster would
adopt and overwrite the other's certificate — worse than the duplicates it
prevents. Enable it only where the tag is unambiguous within the account.

Adoption needs `acm:ListCertificates` and `acm:ListTagsForCertificate` on top
of `acm:ImportCertificate` (both covered by the `acm:*` policy above). If
either is denied, the operator logs a warning and imports normally rather than
failing the sync.

If more than one certificate carries the tag, the operator adopts the one in
use — preferring the most recently imported when none are — and logs the other
ARNs as needing manual cleanup. **Nothing here deletes certificates**;
duplicates that already exist are yours to remove.

### Cloudflare

Create a Cloudflare API Token with the necessary permissions for your zone and create a kube secret containing this token.

```bash
kubectl -n cert-manager \
	create secret generic example-cloudflare-secret \
	--from-literal api_token=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the Cloudflare API token from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/cloudflare-enabled: "true" # sync certificate to Cloudflare
    cert-manager-sync.lestak.sh/cloudflare-secret-name: "example-cloudflare-secret" # secret in same namespace which contains the cloudflare api token. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/cloudflare-zone-id: "example-zone-id" # cloudflare zone id
    cert-manager-sync.lestak.sh/cloudflare-cert-id: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/cloudflare-mode: "custom-certificate" # "custom-certificate" (default) uploads an edge certificate served to visitors, which must chain to a publicly trusted CA. "origin-pull" uploads a zone-level Authenticated Origin Pulls client certificate that Cloudflare presents to your origin: the certificate from tls.crt (the leaf and any intermediates) and the key are sent, ca.crt is not, and the issuing CA may be private. "origin-pull-hostname" does the same, scoped to the hostnames below.
    cert-manager-sync.lestak.sh/cloudflare-hostnames: "" # comma-separated fully qualified domain names to associate the certificate with. Required by, and only valid with, mode "origin-pull-hostname"
```

#### Choosing a mode

The modes target different Cloudflare certificate stores, and they are not
interchangeable:

- `custom-certificate` (default) uploads an **edge certificate**, the one
  Cloudflare serves to visitors. Cloudflare bundles it against its own trust
  store, so it must chain to a publicly trusted CA. Syncing a certificate issued
  by an internal CA here fails with `The certificate chain you uploaded cannot
  be bundled using Cloudflare's trust store`.
- `origin-pull` uploads a **zone-level client certificate for Authenticated
  Origin Pulls**, which Cloudflare presents to your origin so the origin can
  authenticate incoming requests. The certificate from `tls.crt` (the leaf and
  any intermediates) and the private key are sent, `ca.crt` is not, and the
  issuing CA may be private, which is the usual setup for origin mTLS.
- `origin-pull-hostname` uploads the same kind of client certificate, but
  associates it with the hostnames listed in `cloudflare-hostnames` instead of
  applying to the entire zone:

  ```yaml
      cert-manager-sync.lestak.sh/cloudflare-mode: "origin-pull-hostname"
      cert-manager-sync.lestak.sh/cloudflare-hostnames: "api.example.com,geo.example.com"
  ```

  Reach for this when different hostnames in one zone need different client
  certificates. Per-hostname certificates take precedence over the zone-level
  one for the hostnames they cover, and the two settings are otherwise
  independent — enabling one does not change the other.

Authenticated Origin Pulls has no update endpoint in either mode, so a renewal
uploads the new certificate and then removes the one it replaced.

### DigitalOcean

Create a DigitalOcean API Key and create a kube secret containing this key.

```bash
kubectl -n cert-manager \
	create secret generic example-digitalocean-secret \
	--from-literal api_key=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the DigitalOcean API secret from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/digitalocean-enabled: "true" # sync certificate to DigitalOcean
    cert-manager-sync.lestak.sh/digitalocean-secret-name: "example-digitalocean-secret" # secret in same namespace which contains the digitalocean api key. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/digitalocean-cert-name: "my-cert" # unique name to give your cert in DigitalOcean
    cert-manager-sync.lestak.sh/digitalocean-cert-id: "" # will be auto-filled by operator for in-place renewals
```

### Filepath

If you want to store the certs in a directory mounted to the operator, you can use the `filepath` sync method. This is useful for storing certs in a shared volume that can be mounted on systems which do not support other sync methods.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/filepath-enabled: "true" # sync certificate to filepath
    cert-manager-sync.lestak.sh/filepath-dir: "/path/to/certs" # directory to store cert
    cert-manager-sync.lestak.sh/filepath-cert: "example.com.crt" # filename to store cert, default is "tls.crt"
    cert-manager-sync.lestak.sh/filepath-ca: "example.com.ca.crt" # filename to store cert, default is "ca.crt"
    cert-manager-sync.lestak.sh/filepath-key: "example.com.key" # filename to store key, default is "tls.key"
```

### Google Cloud

Create a service account with `roles/certificatemanager.editor` rolem and attach the service account to the k8s Service Account in `devops/k8s/sa.yaml`.
```yaml
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cert-manager-sync
  namespace: cert-manager
  annotations:
    iam.gke.io/gcp-service-account: GSA_NAME@PROJECT_ID.iam.gserviceaccount.com
```

If your workload does not run in GKE, you can create a k8s secret with the GCP credentials and annotate the TLS secret with the secret name with your `GOOGLE_APPLICATION_CREDENTIALS`.

```bash
kubectl -n cert-manager \
  create secret generic example-gcp-secret \
  --from-file=GOOGLE_APPLICATION_CREDENTIALS=/path/to/credentials.json
```

Annotations:

```yaml
    cert-manager-sync.lestak.sh/gcp-enabled: "true" # sync certificate to GCP
    cert-manager-sync.lestak.sh/gcp-location: LOCATION # GCP location to store cert
    cert-manager-sync.lestak.sh/gcp-project: PROJECT_ID # GCP project to store cert
    cert-manager-sync.lestak.sh/gcp-certificate-name: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/gcp-secret-name: "" # (optional if not using GKE) secret in same namespace which contains the gcp credentials. If provided in format "namespace/secret-name", will look in that namespace for the secret
```

### HashiCorp Vault

HashiCorp Vault relies on the [Kubernetes Auth Method](https://www.vaultproject.io/docs/auth/kubernetes) to securely issue the operator a short-lived token according to your Vault policy. This token is then used to sync the updated certs to Vault so that they can be used by Vault-integrated applications and services.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/vault-addr: "https://vault.example.com" # HashiCorp Vault address
    cert-manager-sync.lestak.sh/vault-namespace: "my-ns/example" # HashiCorp Vault namespace. Only required for Vault EE.
    cert-manager-sync.lestak.sh/vault-role: "role-name" # HashiCorp Vault role name
    cert-manager-sync.lestak.sh/vault-auth-method: "auth-method" # HashiCorp Vault auth method name
    cert-manager-sync.lestak.sh/vault-path: "kv-name/path/to/secret" # HashiCorp Vault path to store cert
    cert-manager-sync.lestak.sh/vault-base64-decode: "true" # base64 decode the cert before storing in Vault. Default is "false"
    cert-manager-sync.lestak.sh/vault-pkcs12: "true" # convert the cert to PKCS#12 format before storing in Vault. Default is "false"
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret: "secret-name" # name of the secret containing the password (if not specified, a random password will be generated and stored in Vault)
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-key: "password" # key in the secret containing the password (defaults to "password")
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-namespace: "namespace" # namespace of the secret (defaults to certificate's namespace)
```

### Heroku

Create a Heroku API Key and create a kube secret containing this key.

```bash
kubectl -n cert-manager \
	create secret generic example-heroku-secret \
	--from-literal api_key=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the Heroku API secret from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/heroku-enabled: "true" # sync certificate to Heroku
    cert-manager-sync.lestak.sh/heroku-app: "example-app" # heroku app to attach cert
    cert-manager-sync.lestak.sh/heroku-secret-name: "example-heroku-secret" # secret in same namespace which contains the heroku api key. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/heroku-cert-name: "" # will be auto-filled by operator for in-place renewals
```

### Hetzner Cloud

Create a Hetzner Cloud API Token with `Read & Write` permissions for Certificates. The token can be created in the [Hetzner Cloud Console](https://console.hetzner.cloud) under Security → API Tokens.

**Project Scope**: Hetzner Cloud organizes resources into projects, and API tokens are scoped to a specific project. When you use cert-manager-sync with a Hetzner Cloud API token:
- Certificates will be uploaded to the **same project** that issued the API token
- You cannot cross project boundaries with a single token
- Ensure you're using an API token from the correct project where you want the certificates to be available for your Load Balancers

```bash
kubectl -n cert-manager \
	create secret generic example-hetzner-secret \
	--from-literal api_token=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the Hetzner Cloud API secret from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/hetznercloud-enabled: "true" # sync certificate to Hetzner Cloud
    cert-manager-sync.lestak.sh/hetznercloud-secret-name: "example-hetzner-secret" # secret in same namespace which contains the hetzner cloud api token. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/hetznercloud-cert-name: "my-cert" # unique name to give your cert in Hetzner Cloud (optional, defaults to secret name)
    cert-manager-sync.lestak.sh/hetznercloud-cert-id: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/hetznercloud-services: "traefik/traefik" # (optional) comma-separated namespace/name of LoadBalancer Services to keep on the current certificate, see below
    cert-manager-sync.lestak.sh/hetznercloud-label-environment: "production" # (optional) add labels to the certificate in Hetzner Cloud
    cert-manager-sync.lestak.sh/hetznercloud-label-team: "devops" # (optional) add more labels as needed
```

**Certificate Updates and Load Balancer Integration:**

When cert-manager-sync updates a certificate in Hetzner Cloud:

Every certificate it uploads gets a `cert-manager-sync.lestak.sh/owner` label derived from the secret and the certificate name. On each sync, all earlier copies with that label (plus the certificate recorded in `hetznercloud-cert-id`) are treated as superseded:

1. **Not in use**: deleted before the new certificate is uploaded, so the new one keeps the same name. This also cleans up copies left behind by an interrupted sync, for example one that uploaded a certificate but restarted before recording its ID.
2. **In use by a Load Balancer**: Hetzner Cloud refuses to delete it, so the new certificate is uploaded as `original-name-{old-cert-id}`. The old one is deleted in the background as soon as it is detached (retried for 5 minutes without blocking other syncs, then again on the next sync of the secret).

**Hetzner Cloud Controller Manager users:**

The Hetzner Cloud Controller Manager identifies certificates by the exact name or ID in the Service annotation:
```yaml
load-balancer.hetzner.cloud/http-certificates: "my-cert-name"
```

Set `cert-manager-sync.lestak.sh/hetznercloud-services` to the Services that should use the certificate, and enable `clusterRole.patchServices` in the Helm chart. On every sync the operator makes each listed Service's `load-balancer.hetzner.cloud/http-certificates` reference the current certificate ID: it replaces references to superseded copies, adds the certificate if it's missing (first attach), and keeps any other certificates in the list. The cloud controller manager then moves the Load Balancer over, and the old certificate is deleted once it's detached.

If the Service is rendered by Helm or another tool, leave `load-balancer.hetzner.cloud/http-certificates` out of its manifest so the two don't fight over the value.

Without `hetznercloud-services`, update the Service annotation yourself after a renewal; the old certificate is cleaned up automatically once it's detached.

Only put inputs (`hetznercloud-enabled`, `-secret-name`, `-cert-name`, `-services`, labels) in a cert-manager `Certificate`'s `spec.secretTemplate.annotations`. cert-manager resets template keys to their template values, which would wipe the `hetznercloud-cert-id` the operator writes back.

**Labels Support:**
Certificates can be labeled for organization and tracking purposes. Use annotations like:
- `cert-manager-sync.lestak.sh/hetznercloud-label-environment: "production"`
- `cert-manager-sync.lestak.sh/hetznercloud-label-managed-by: "cert-manager-sync"`

**Automated Certificate Rotation Monitoring:**

For production environments, you can automate the certificate rotation process using monitoring:

1. **Use Prometheus Blackbox Exporter** to monitor SSL certificate expiry:
   - The `probe_ssl_earliest_cert_expiry` metric provides Unix timestamp of certificate expiration
   - Calculate days until expiry: `(probe_ssl_earliest_cert_expiry - time()) / 86400`

2. **Configure cert-manager to renew certificates early** (before your monitoring alerts):
   ```yaml
   # In your Certificate resource
   spec:
     renewBefore: 720h  # 30 days - renew well before the 7-day alert
   ```

3. **Set up alerts** for certificates expiring soon (example for 7 days):
   ```yaml
   - alert: HetznerCertificateExpiringSoon
     expr: (probe_ssl_earliest_cert_expiry{job="blackbox"} - time()) < 86400 * 7
     annotations:
       summary: "Certificate expiring soon for {{ $labels.instance }}"
       description: "Update load-balancer.hetzner.cloud/http-certificates annotation"
   ```

4. **Automate the update process** (via CI/CD or operators):
   - When alert triggers, the new certificate should already exist in Hetzner Cloud (thanks to early renewal)
   - Update the Service annotation to the new certificate name: `original-name-{old-cert-id}`
   - The Hetzner Cloud Controller Manager will switch to the new certificate on next reconciliation
   - Old certificates can be manually deleted after the switch is confirmed

Hetzner Cloud store supports optional integration testing with a real API. To run:

```bash
export HETZNER_TEST_TOKEN="your-hetzner-api-token"
go test ./stores/hetznercloud/... -v
```

**Note**: Use a test project token to avoid affecting production resources. The test will create and clean up test certificates in the project associated with the API token.

#### Upgrading from versions without owner labels

Certificates uploaded by earlier versions have no `cert-manager-sync.lestak.sh/owner` label. On the first sync after upgrading, the certificate recorded in `hetznercloud-cert-id` is adopted: it gets the label and is reused if its content hasn't changed, otherwise replaced and cleaned up as usual. Copies created by earlier in-use renewals (`original-name-{old-cert-id}`) aren't tracked anywhere and need a one-off manual cleanup.

To list them, with `rpc-cert` as the configured `hetznercloud-cert-name` (or the secret name if unset):

```bash
hcloud certificate list -o json | jq -r --arg base rpc-cert '.[]
  | select(.type == "uploaded"
      and (.labels["cert-manager-sync.lestak.sh/owner"] // "") == ""
      and (.used_by | length) == 0
      and (.name | test("^" + $base + "-[0-9]+$")))
  | "\(.id)\t\(.name)"'
```

Check the list, then delete with `hcloud certificate delete <id>`. Certificates still attached to a Load Balancer are excluded; move the Service to the current certificate first.

To have the operator manage existing Services, add `cert-manager-sync.lestak.sh/hetznercloud-services`, set `clusterRole.patchServices: true`, and remove `load-balancer.hetzner.cloud/http-certificates` from any Helm-rendered Service manifest. The next sync points those Services at the current certificate.

### Incapsula

Create an Incapsula API Key and create a kube secret containing this key.

```bash
kubectl -n cert-manager \
	create secret generic example-incapsula-api-secret \
	--from-literal api_id=XXXXX --from-literal api_key=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the Incapsula API secret from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/incapsula-site-id: "12345" # incapsula site to attach cert
    cert-manager-sync.lestak.sh/incapsula-secret-name: "cert-manager-sync-poc" # secret in same namespace which contains the incapsula api key. If provided in format "namespace/secret-name", will look in that namespace for the secret
```

### ThreatX

Create a ThreatX API Key and create a kube secret in the namespace in which the operator runs.

```bash
kubectl -n cert-manager \
	create secret generic example-threatx-api-secret \
	--from-literal api_token=XXXXX --from-literal customer_name=XXXXX
```

You will then annotate your k8s TLS secret with this secret name to tell the operator to retrieve the ThreatX API secret from this location.

Annotations:

```yaml
    cert-manager-sync.lestak.sh/threatx-hostname: "example.com" # threatx hostname to attach cert
    cert-manager-sync.lestak.sh/threatx-secret-name: "example-threatx-api-secret" # secret in same namespace which contains the threatx api key. If provided in format "namespace/secret-name", will look in that namespace for the secret
```

## Multiple Sync Destinations

You are able to sync to multiple destinations from a single source secret by suffixing your config keys with a common index.

```yaml
    cert-manager-sync.lestak.sh/incapsula-site-id: "12345" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name: "cert-manager-sync-poc" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-site-id.0: "67890" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name.0: "another-secret-here" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-site-id.1: "98765" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name.1: "and-another-secret-here" # the default, as seen above
```

Note that if you are using multiple destinations, each key must be defined for each index. For example, if you are syncing to 3 Incapsula sites, but are using the same secret, you still need to define the secret name for each index.

```yaml
    cert-manager-sync.lestak.sh/incapsula-site-id: "12345" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name: "cert-manager-sync-poc" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-site-id.0: "67890" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-site-id.1: "98765" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-site-id.2: "54321" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name.0: "cert-manager-sync-poc" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name.1: "cert-manager-sync-poc" # the default, as seen above
    cert-manager-sync.lestak.sh/incapsula-secret-name.2: "cert-manager-sync-poc" # the default, as seen above
```

## Exponential backoff after a failed sync

Previously, a failed sync will be retried every `60s` which — especially in larger installations — could cause rate limits to be hit as well as overwhelm external services. Failed attempts are now retried with a binary exponential backoff starting with `60s` then `120s`, `240s` up to a maximum of `32h`. As part of the new backoff behavior, new `cert-manager-sync.lestak.sh/failed-sync-attempts`, `cert-manager-sync.lestak.sh/next-retry`, and `cert-manager-sync.lestak.sh/max-sync-attempts` fields were added to the `cert-manager-sync` Secret annotations to track the number of currently failed syncs and when the next retry will be attempted.

By default, the operator will continue to retry indefinitely until the sync is successful, or the sync annotation is removed. If you would like to limit the number of retries, you can set the `cert-manager-sync.lestak.sh/max-sync-attempts` annotation to the number of retries you would like to allow.

```yaml
    cert-manager-sync.lestak.sh/max-sync-attempts: "5" # limit the number of retries to 5, after which you will need to manually resolve the underlying issue and reset/remove the failed-sync-attempts annotation
```

If your sync gets put into a backoff and you've made the required changes and want to immediately retry, you can remove the `cert-manager-sync.lestak.sh/next-retry` annotation. This will cause the operator to immediately retry the sync.

```yaml
    cert-manager-sync.lestak.sh/next-retry: "2022-01-01T00:00:00Z" # next retry time (RFC3339), will be auto-filled by operator. Remove this if you want to retry immediately.
```

```bash
kubectl -n cert-manager \
	annotate secret secret-name \
	cert-manager-sync.lestak.sh/next-retry- \
	--overwrite
```

## Forcing an immediate sync

By default, the operator will only sync certs to the remote store(s) if the certificate or `cert-manager-sync` annotations have changed. This is to prevent unnecessary syncs and rate limiting on the remote stores. If however, you've deleted the remote certificate or otherwise need to force an immediate sync, you can update the `cert-manager-sync.lestak.sh/hash` annotation on the secret to a new value. This will cause the operator to immediately sync the certificate to the remote store(s).

```bash
kubectl -n cert-manager \
  annotate secret secret-name \
  cert-manager-sync.lestak.sh/hash- \
  --overwrite
```

## Cleaning up remote certificates on secret deletion

By default, deleting a Kubernetes TLS secret leaves the corresponding remote certificate in place. This preserves backwards-compatible behavior: some users rely on decoupling the K8s secret lifecycle from the remote certificate lifecycle, treat the K8s secret as ephemeral, or recreate secrets without disrupting downstream consumers.

You can opt in to **delete-on-delete** behavior either per-secret (annotation) or cluster-wide (operator env var). When opted in, the operator places a finalizer on the secret and deletes the corresponding remote certificate(s) when the secret is removed.

### Per-secret opt-in

Set the `delete-policy` annotation on the secret:

```yaml
metadata:
  annotations:
    cert-manager-sync.lestak.sh/sync-enabled: "true"
    cert-manager-sync.lestak.sh/delete-policy: "delete" # default is "retain"
    cert-manager-sync.lestak.sh/acm-enabled: "true"
    # ...usual sync annotations...
```

Once the operator sees an opted-in secret, it adds the finalizer `cert-manager-sync.lestak.sh/cleanup`. When the secret is deleted, the operator iterates each configured store, deletes the remote certificate, and then removes the finalizer.

### Cluster-wide default

To enable delete-on-delete for every watched secret without setting per-secret annotations, set `DELETE_POLICY=delete` on the operator. Per-secret annotations always win, so an individual secret can opt out by setting `cert-manager-sync.lestak.sh/delete-policy: retain`.

### Per-store support

| Store | Delete supported |
| --- | --- |
| AWS ACM | yes |
| Cloudflare | yes |
| DigitalOcean | yes |
| Filepath | yes (removes cert/key/ca files) |
| Google Cloud | yes |
| HashiCorp Vault | yes (KV v2 soft-delete on the latest version) |
| Heroku | yes (deletes the SNI endpoint) |
| Hetzner Cloud | yes |
| Imperva / Incapsula | **no** — remote state is left unchanged on delete |
| ThreatX | **no** — remote state is left unchanged on delete |

For stores that do not support delete, the operator emits a `DeleteSkipped` event for that store and treats the skip as success — the deletable stores are still attempted. The finalizer is removed once all deletable stores have succeeded. Imperva and ThreatX expose only "replace the active cert" operations rather than a true delete; if you need cleanup for those stores, do it manually or open an issue describing the desired semantics.

NotFound responses from remote APIs are treated as success so the operation is idempotent — re-running a delete after partial failure is safe.

### Failure handling

If a remote delete fails, the operator increments `cert-manager-sync.lestak.sh/delete-attempts`, schedules the next attempt via `cert-manager-sync.lestak.sh/next-delete` using the same binary exponential backoff as sync (1m, 2m, 4m, … capped at 32h), and retries on each subsequent reconcile.

What happens after `MAX_DELETE_ATTEMPTS` is reached depends on `DELETE_BLOCKING`:

- `DELETE_BLOCKING=true` (default): the operator never gives up. The secret remains in `Terminating` state until the remote delete succeeds (or the finalizer is removed manually). This matches standard Kubernetes finalizer semantics — a deletion you opted in to is not declared complete until cleanup actually succeeds. Failures here usually mean misconfigured credentials, revoked permissions, or transient API outages — fix the underlying issue and the next reconcile will complete the deletion.
- `DELETE_BLOCKING=false`: the operator force-removes its finalizer so the secret can finalize. The remote certificate may need manual cleanup. A `DeleteGaveUp` warning event is emitted. Use this when you'd rather have orphaned remote state than stuck Kubernetes objects.

`MAX_DELETE_ATTEMPTS` is only consulted when `DELETE_BLOCKING=false`. Setting it to `0` (combined with `DELETE_BLOCKING=false`) means retry forever without ever force-removing.

#### Per-secret opt-out for stuck deletes

If a single secret is stuck `Terminating` and you want to unblock just that one without changing operator config, switch its annotation to `retain`:

```bash
kubectl -n <namespace> annotate secret <name> \
  cert-manager-sync.lestak.sh/delete-policy=retain --overwrite
```

The operator will see the policy change on the next reconcile and remove its finalizer. The remote certificate is left in place.

### Namespace deletion caveat

When you delete a namespace, every secret in it gets a `DeletionTimestamp` simultaneously — including any K8s secret that the operator reads to fetch remote-store credentials (e.g. an `aws-creds` secret used by ACM). If the credentials secret is deleted before the operator gets a chance to read it, every cert-secret in that namespace will fail its remote delete (credentials lookup error) and, with `DELETE_BLOCKING=true`, block the entire namespace from finalizing.

To avoid this:

- Keep cross-cutting credentials in a separate namespace from the cert secrets, and reference them with the `<namespace>/<name>` form on the per-store `secret-name` annotation. The credentials namespace stays alive while the cert namespace finalizes.
- Or, before deleting a namespace that contains both the certs and their credentials, switch the cert secrets' policy to `retain` (or set `DELETE_POLICY=retain` cluster-wide), wait for the operator to drop its finalizers, then delete the namespace.
- Or, set `DELETE_BLOCKING=false` on the operator, accepting that the credentials secret might disappear first and remote certs may need manual cleanup.

### Uninstalling the operator

Finalizers placed by the operator can wedge secret deletion if the operator is uninstalled while opted-in secrets still exist. Before uninstalling:

1. Set `DELETE_POLICY=retain` on the operator (or remove the per-secret annotations) and let it drain — the operator drops its finalizer when policy flips to `retain`.
2. Confirm no watched secrets carry `cert-manager-sync.lestak.sh/cleanup` in their finalizers.
3. Uninstall.

If you need to remove a stuck finalizer manually:

```bash
kubectl patch secret <name> -n <namespace> \
  --type=json \
  -p='[{"op": "remove", "path": "/metadata/finalizers"}]'
```

## Configuration

The operator uses Kubernetes annotations to define the sync locations and configurations.

The following example secret contains all supported annotations.

```yaml
---
apiVersion: v1
type: kubernetes.io/tls
kind: Secret
metadata:
  name: example
  namespace: cert-manager
  annotations:
    cert-manager-sync.lestak.sh/sync-enabled: "true" # enable sync on tls secret
    cert-manager-sync.lestak.sh/acm-enabled: "true" # sync certificate to ACM
    cert-manager-sync.lestak.sh/acm-role-arn: "" # Role ARN to assume if set
    cert-manager-sync.lestak.sh/acm-region: "" # Region to use. If not set, will use AWS_REGION env var, or us-east-1 if not set
    cert-manager-sync.lestak.sh/acm-certificate-arn: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/acm-secret-name: "" # (optional if not using IRSA) secret in same namespace which contains the aws credentials. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/acm-adopt-existing: "false" # reuse an already-imported certificate tagged for this secret instead of importing a new one
    cert-manager-sync.lestak.sh/cloudflare-enabled: "true" # sync certificate to Cloudflare
    cert-manager-sync.lestak.sh/cloudflare-secret-name: "example-cloudflare-secret" # secret in same namespace which contains the cloudflare api token. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/cloudflare-zone-id: "example-zone-id" # cloudflare zone id
    cert-manager-sync.lestak.sh/cloudflare-cert-id: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/cloudflare-mode: "custom-certificate" # "custom-certificate" (default) uploads an edge certificate served to visitors, which must chain to a publicly trusted CA. "origin-pull" uploads a zone-level Authenticated Origin Pulls client certificate that Cloudflare presents to your origin: the certificate from tls.crt (the leaf and any intermediates) and the key are sent, ca.crt is not, and the issuing CA may be private. "origin-pull-hostname" does the same, scoped to the hostnames below.
    cert-manager-sync.lestak.sh/cloudflare-hostnames: "" # comma-separated fully qualified domain names to associate the certificate with. Required by, and only valid with, mode "origin-pull-hostname"
    cert-manager-sync.lestak.sh/digitalocean-enabled: "true" # sync certificate to DigitalOcean
    cert-manager-sync.lestak.sh/digitalocean-secret-name: "example-digitalocean-secret" # secret in same namespace which contains the digitalocean api key. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/digitalocean-cert-name: "my-cert" # unique name to give your cert in DigitalOcean
    cert-manager-sync.lestak.sh/digitalocean-cert-id: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/filepath-enabled: "true" # sync certificate to filepath
    cert-manager-sync.lestak.sh/filepath-dir: "/path/to/certs" # directory to store cert
    cert-manager-sync.lestak.sh/filepath-cert: "example.com.crt" # filename to store cert, default is "tls.crt"
    cert-manager-sync.lestak.sh/filepath-ca: "example.com.ca.crt" # filename to store ca cert, default is "ca.crt" (if provided)
    cert-manager-sync.lestak.sh/filepath-key: "example.com.key" # filename to store key, default is "tls.key"
    cert-manager-sync.lestak.sh/gcp-enabled: "true" # sync certificate to GCP
    cert-manager-sync.lestak.sh/gcp-location: LOCATION # GCP location to store cert
    cert-manager-sync.lestak.sh/gcp-project: PROJECT_ID # GCP project to store cert
    cert-manager-sync.lestak.sh/gcp-certificate-name: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/gcp-secret-name: "" # (optional if not using GKE) secret in same namespace which contains the gcp credentials. If provided in format "namespace/secret-name", will look in that namespace for the secret
    cert-manager-sync.lestak.sh/heroku-enabled: "true" # sync certificate to Heroku
    cert-manager-sync.lestak.sh/heroku-app: "example-app" # heroku app to attach cert
    cert-manager-sync.lestak.sh/heroku-secret-name: "example-heroku-secret" # secret in same namespace which contains heroku api key
    cert-manager-sync.lestak.sh/heroku-cert-name: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/hetznercloud-enabled: "true" # sync certificate to Hetzner Cloud
    cert-manager-sync.lestak.sh/hetznercloud-secret-name: "example-hetzner-secret" # secret in same namespace which contains hetzner cloud api token
    cert-manager-sync.lestak.sh/hetznercloud-cert-name: "my-cert" # unique name to give your cert in Hetzner Cloud
    cert-manager-sync.lestak.sh/hetznercloud-cert-id: "" # will be auto-filled by operator for in-place renewals
    cert-manager-sync.lestak.sh/hetznercloud-services: "traefik/traefik" # (optional) comma-separated namespace/name of LoadBalancer Services to keep on the current certificate
    cert-manager-sync.lestak.sh/incapsula-site-id: "12345" # incapsula site to attach cert
    cert-manager-sync.lestak.sh/incapsula-secret-name: "cert-manager-sync-poc" # secret in same namespace which contains incapsula api key
    cert-manager-sync.lestak.sh/threatx-hostname: "example.com" # threatx hostname to attach cert
    cert-manager-sync.lestak.sh/threatx-secret-name: "example-threatx-api-secret" # secret in same namespace which contains threatx api key
    cert-manager-sync.lestak.sh/vault-addr: "https://vault.example.com" # HashiCorp Vault address
    cert-manager-sync.lestak.sh/vault-namespace: "my-ns/example" # HashiCorp Vault namespace. Only required for Vault EE.
    cert-manager-sync.lestak.sh/vault-role: "role-name" # HashiCorp Vault role name
    cert-manager-sync.lestak.sh/vault-auth-method: "auth-method" # HashiCorp Vault auth method name
    cert-manager-sync.lestak.sh/vault-path: "kv-name/path/to/secret" # HashiCorp Vault path to store cert
    cert-manager-sync.lestak.sh/vault-base64-decode: "true" # base64 decode the cert before storing in Vault. Default is "false"
    cert-manager-sync.lestak.sh/vault-pkcs12: "true" # convert the cert to PKCS#12 format before storing in Vault. Default is "false"
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret: "secret-name" # name of the secret containing the password (if not specified, a random password will be generated and stored in Vault)
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-key: "password" # key in the secret containing the password (defaults to "password")
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-namespace: "namespace" # namespace of the secret (defaults to certificate's namespace)
    cert-manager-sync.lestak.sh/max-sync-attempts: "5" # limit the number of retries to 5, after which you will need to manually resolve the underlying issue and reset/remove the failed-sync-attempts annotation
    cert-manager-sync.lestak.sh/failed-sync-attempts: "0" # number of failed sync attempts, will be auto-filled by operator
    cert-manager-sync.lestak.sh/next-retry: "2022-01-01T00:00:00Z" # next retry time (RFC3339), will be auto-filled by operator. Remove this if you want to retry immediately.
    cert-manager-sync.lestak.sh/hash: "abc123" # hash of the secret for tracking changes, will be auto-filled by operator
    cert-manager-sync.lestak.sh/delete-policy: "delete" # opt-in to deleting remote certificates when this secret is deleted. "retain" (default) leaves remote state untouched. See "Cleaning up remote certificates on secret deletion" for details.
    cert-manager-sync.lestak.sh/delete-attempts: "0" # number of failed delete attempts, will be auto-filled by operator
    cert-manager-sync.lestak.sh/next-delete: "2022-01-01T00:00:00Z" # next delete retry time (RFC3339), will be auto-filled by operator
data:
  tls.crt: ""
  tls.key: ""
```

`cert-manager-sync` only looks at kubernetes secrets, however you can create a `cert-manager` `Certificate` resource with the annotations inline if you would like:

```yaml
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
 name: example.com
 namespace: cert-manager
spec:
 secretName: example.com
 secretTemplate:
  annotations:
    cert-manager-sync.lestak.sh/sync-enabled: "true" # enable sync on tls secret
    cert-manager-sync.lestak.sh/incapsula-site-id: "12345" # incapsula site to attach cert
    cert-manager-sync.lestak.sh/incapsula-secret-name: "cert-manager-sync-poc" # secret in same namespace which contains incapsula api key. if provided in format "namespace/secret-name", will look in that namespace for the secret
 issuerRef:
   name: my-issuer
   kind: Issuer
 dnsNames:
   - 'example.com'
```

## Deployment

### Using Helm Repository (Recommended)

Add the Helm repository:

```bash
helm repo add cert-manager-sync https://robertlestak.github.io/cert-manager-sync
helm repo update
```

Install the operator:

```bash
helm install cert-manager-sync cert-manager-sync/cert-manager-sync -n cert-manager --create-namespace
```

### Using Local Chart

Deploy the operator from source:

```bash
helm upgrade --install -n cert-manager cert-manager-sync ./deploy/cert-manager-sync
```

### Optional Operator Configuration

The operator can be deployed as-is with no additional configuration. However, you can configure the following environment variables to customize the operator:

```bash
DISABLED_NAMESPACES= # csv of namespaces to ignore. default is empty (all namespaces are watched)
ENABLED_NAMESPACES= # csv of namespaces to watch. default is empty (all namespaces are watched)
SECRET_TYPE_FILTER= # Only watch secrets of this type, filtered server-side to reduce memory in clusters with many secrets. e.g. kubernetes.io/tls. default is empty or "none" (all secret types are watched). Secrets of other types become invisible to the operator; see "Filtering secrets by type" below. The default is expected to become kubernetes.io/tls in a future major release
SECRET_TYPE_FILTER_STRICT=false # When "true" and SECRET_TYPE_FILTER is set, exit non-zero at startup if any secret the filter hides carries the operator finalizer or sync annotations, instead of only warning. See "Filtering secrets by type" below.
SECRETS_NAMESPACE= # DEPRECATED, replaced by ENABLED_NAMESPACES. Namespace to look for secrets in. overrides ENABLED_NAMESPACES if set
OPERATOR_NAME=cert-manager-sync.lestak.sh # Operator name. use for white-labeling
LOG_LEVEL=info # Log level. trace, debug, info, warn, error, fatal
CACHE_DISABLE=false # Disable cache
METRICS_PORT=9090 # Metrics port
ENABLE_METRICS=true # Enable metrics server
DELETE_POLICY=retain # Cluster-wide default for remote cert cleanup on secret deletion. "retain" (default) or "delete". Per-secret annotation overrides.
MAX_DELETE_ATTEMPTS=10 # Maximum failed delete attempts. Only used when DELETE_BLOCKING=false. 0 means retry forever.
DELETE_BLOCKING=true # When true (default), finalizers are never force-removed — secret deletion blocks until the remote delete succeeds (Kubernetes-idiomatic). Set to "false" to force-remove the finalizer after MAX_DELETE_ATTEMPTS.
LEADER_ELECTION_ENABLED=true # Run only one active replica at a time. Enabled by default. Set to "false" only if you run a single replica and do not want to grant Lease RBAC.
LEADER_ELECTION_REQUIRED=false # Refuse to start when the Lease RBAC is missing, instead of reconciling unelected. Set this whenever more than one replica runs; the chart derives it from replicaCount.
LEADER_ELECTION_NAMESPACE= # Namespace holding the Lease. Defaults to the pod's own namespace (POD_NAMESPACE, or the projected service account namespace).
LEADER_ELECTION_LOCK_NAME=cert-manager-sync-leader # Name of the Lease resource.
LEADER_ELECTION_LEASE_DURATION=15s # How long a lease is honored before another replica may claim it.
LEADER_ELECTION_RENEW_DEADLINE=10s # How long the leader keeps trying to renew before giving up leadership.
LEADER_ELECTION_RETRY_PERIOD=2s # How often candidates retry. Must satisfy leaseDuration > renewDeadline > retryPeriod.
ACM_ADOPT_EXISTING=false # Cluster-wide default for reusing an existing tagged ACM certificate instead of importing a new one. Per-secret acm-adopt-existing annotation overrides.
```

If deploying with helm, these are exposed as values in the `values.yaml` file.

```yaml
config:
  operatorName: cert-manager-sync.lestak.sh
  secretsNamespace: ""
  disabledNamespaces: ""
  enabledNamespaces: ""
  secretTypeFilter: ""
  secretTypeFilterStrict: "false"
  logLevel: "info"
  logFormat: "json"
  disableCache: "false"
  deletePolicy: "retain"
  maxDeleteAttempts: "10"
  deleteBlocking: "true"
  acmAdoptExisting: "false"

metrics:
  enabled: false
  port: 9090

leaderElection:
  enabled: true
  createRole: true
  required: ~
  lockName: cert-manager-sync-leader
  namespace: ""
  leaseDuration: 15s
  renewDeadline: 10s
  retryPeriod: 2s
```

#### Filtering secrets by type

In clusters with many secrets, `SECRET_TYPE_FILTER=kubernetes.io/tls` cuts the operator's memory use sharply: the API server only sends it secrets of that type, so all others are never cached. Unset, empty or `none` watches every secret, as before.

The operator does not otherwise check a secret's type. An `Opaque` secret (from external-secrets, sealed-secrets, or created by hand) with `tls.crt`/`tls.key` and the sync annotations is synced just like a cert-manager one. Once the filter hides such a secret:

- **Renewals silently stop syncing.** The operator never sees the secret again, so the remote store keeps the old certificate until it expires. Nothing errors or logs.
- **Deletes hang.** If the secret already carries the operator's finalizer (`cert-manager-sync.lestak.sh/cleanup`, or `<OPERATOR_NAME>/cleanup`, added when the delete policy is `delete`), deleting it leaves it `Terminating` forever. A secret's type is immutable, so the only fix is removing the finalizer by hand.

So when the filter is set, the operator (the leader, under leader election) runs a one-time check at startup. It pages through the secrets that are _not_ of the filtered type, 500 at a time, in the namespaces it watches (`ENABLED_NAMESPACES`, `DISABLED_NAMESPACES`, `SECRETS_NAMESPACE`), and logs a warning naming the namespace, name and type of each one that carries the finalizer (its deletion will hang) or would be synced (its renewals will stop), followed by a count. With `SECRET_TYPE_FILTER_STRICT=true` it exits non-zero instead of starting when any are found. If the check itself fails (an RBAC or API error), it logs a warning and the operator starts anyway, in strict mode too.

The default of `SECRET_TYPE_FILTER` is expected to become `kubernetes.io/tls` in a future major release. If you sync secrets of any other type, set `SECRET_TYPE_FILTER=none` explicitly, or migrate those secrets to `kubernetes.io/tls`.

## High Availability

The operator's remote writes are not idempotent until the remote id has been
written back to the secret. Two replicas that both observe a secret before
either has recorded `acm-certificate-arn.N` (or `cloudflare-cert-id`, or any
other write-back annotation) each take their store's *create* path: every
renewal cycle mints one duplicate remote certificate per replica, one replica's
write-back wins, and the rest are orphaned. Nothing ever cleans them up, and in
ACM they count against the account's rolling 365-day import quota.

Leader election prevents this. Only the leader runs the secret informer;
the other replicas stay up, keep serving `/metrics`, and take over within one
lease duration if the leader dies. It is **enabled by default**.

```yaml
replicaCount: 3

leaderElection:
  enabled: true
```

The leader holds a `Lease` in the release namespace, so the operator needs
`get`, `create` and `update` on `coordination.k8s.io/leases` there. The chart
creates that `Role` and `RoleBinding` unless you set
`leaderElection.createRole=false`. If you manage RBAC yourself, add it:

```yaml
apiGroups: ["coordination.k8s.io"]
resources: ["leases"]
verbs: ["get", "create", "update"]
```

**Election is gated on the cluster being able to support it.** The Lease RBAC
is new in 1.6.0, and an install whose RBAC lags the image must not stop syncing
certificates over a permission it did not previously need. At startup the
operator asks the API server (`SelfSubjectAccessReview`) whether it may
`get`/`create`/`update` the Lease:

| | |
|---|---|
| Allowed | Elects normally. |
| Not allowed, `replicaCount: 1` | Logs an error, sets `cert_manager_sync_leader_election_degraded` to `1`, and reconciles unelected — which is correct for a single writer. |
| Not allowed, `replicaCount > 1` | Refuses to start. Unelected replicas is the duplicate-certificate bug above, not a degraded mode. |

The last row is `leaderElection.required`, which the chart derives from
`replicaCount`; set it explicitly to override. Alert on the degraded gauge —
`get` without `update` is checked too, so the operator will not sit there
contending for a lease it can never acquire.

On `SIGTERM` the leader releases its lease immediately, so a rolling restart
hands over in seconds instead of waiting out `leaseDuration`. A replica that
loses leadership unexpectedly exits non-zero and re-contends on restart.

To run without a Lease, set `leaderElection.enabled=false` — but then keep
`replicaCount: 1`, since every replica will reconcile every secret.

## Monitoring

### Prometheus Metrics

The operator exposes Prometheus metrics on `/metrics` endpoint. You can use the following query to monitor the sync status:

```promql
cert_manager_sync_status{namespace="cert-manager",secret="example",store="acm",status="success"}
```

For each namespace, secret, and store, the metric represents the latest recorded
sync outcome. A successful sync sets `success=1` and `fail=0`; a failed sync sets
`fail=1` and `success=0`. Recovery clears the previous failure, so an alert on
`cert_manager_sync_status{status="fail"} == 1` can resolve after a successful sync.

Setting `ENABLE_METRICS=false` will disable the metrics server.

### Error Logging

The following log filter will display just errors syncing certificates:

```bash
level=error action=HandleSecret
```

Error logs now include detailed information about what failed and why:

```bash
# Store initialization failure
level=error action=HandleSecret namespace=cert-manager secret=example store=acm error="failed to initialize store acm: <error details>"

# Store configuration failure
level=error action=HandleSecret namespace=cert-manager secret=example store=acm error="failed to configure store acm: <error details>"

# Sync operation failure
level=error action=HandleSecret namespace=cert-manager secret=example store=acm error="failed to sync certificate to store acm: <error details>"
```

Each error includes:
- The specific operation that failed (initialization, configuration, or sync)
- The target store name
- The underlying error message with actionable details

## PKCS#12 Support for HashiCorp Vault

The Vault provider supports converting certificates to PKCS#12 format before storing them in Vault. This is useful for applications that require certificates in PKCS#12 format.

### Configuration

To enable PKCS#12 conversion, add the following annotation to your TLS secret:

```yaml
cert-manager-sync.lestak.sh/vault-pkcs12: "true"
```

### Password Management

The PKCS#12 format requires a password. You can provide a password in two ways:

1. **Using a Kubernetes Secret (Recommended)**:
   ```yaml
   cert-manager-sync.lestak.sh/vault-pkcs12-password-secret: "my-secret"
   cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-key: "password" # Optional, defaults to "password"
   cert-manager-sync.lestak.sh/vault-pkcs12-password-secret-namespace: "my-namespace" # Optional, defaults to certificate's namespace
   ```

2. **Automatic Password Generation**:
   If no password secret is specified, a random password will be generated and stored in Vault alongside the PKCS#12 file in the `pkcs12-password` field.

### Storage in Vault

When PKCS#12 conversion is enabled, the following data will be stored in Vault:

- `tls.crt`: The original certificate in PEM format
- `tls.key`: The original private key in PEM format
- `ca.crt`: The CA certificate in PEM format (if provided)
- `pkcs12`: The certificate in PKCS#12 format
- `pkcs12-password`: The password for the PKCS#12 file (only if a random password was generated)

### Example

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: example-tls
  namespace: default
  annotations:
    cert-manager-sync.lestak.sh/sync-enabled: "true"
    cert-manager-sync.lestak.sh/vault-enabled: "true"
    cert-manager-sync.lestak.sh/vault-addr: "https://vault.example.com"
    cert-manager-sync.lestak.sh/vault-path: "secret/data/certs/example"
    cert-manager-sync.lestak.sh/vault-pkcs12: "true"
    cert-manager-sync.lestak.sh/vault-pkcs12-password-secret: "my-password-secret"
type: kubernetes.io/tls
data:
  tls.crt: ...
  tls.key: ...
```
