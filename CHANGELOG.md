## 1.19.0 (December 15, 2026)

<!-- release-prep build/test: start -->
* Build with Go v1.27.5 (from 1.27.4)
<!-- release-prep build/test: end -->

DEPENDENCY UPDATES:

* Bump ubi10/ubi-minimal from 1795197047 to 1796161859 ([#602](https://github.com/hashicorp/vault-csi-provider/pull/602))
* Bump github.com/aws/aws-sdk-go-v2 from 1.48.1 to 1.48.2 ([#601](https://github.com/hashicorp/vault-csi-provider/pull/601))
* Bump github.com/aws/aws-sdk-go-v2/service/sts from 1.53.1 to 1.53.2 ([#601](https://github.com/hashicorp/vault-csi-provider/pull/601))
* Bump hashicorp/actions-docker-build from 2.2.1 to 2.3.0 ([#599](https://github.com/hashicorp/vault-csi-provider/pull/599))
* Bump hashicorp/actions-generate-metadata from 1.3.0 to 1.3.1 ([#599](https://github.com/hashicorp/vault-csi-provider/pull/599))

<!-- release-prep changes: start -->
* Bump Node.js from 26.13.1 to 26.15.0 in .github/workflows/tests.yaml
* Bump VAULT_HELM_VERSION from 0.34.1 to 0.35.0 in Makefile
* Bump hashicorp/vault-csi-provider from 1.8.0 to 1.19.0 in deployment/vault-csi-provider.yaml
* Bump hashicorp/vault-csi-provider from 1.8.0 to 1.19.0 in manifest_staging/deployment/vault-csi-provider.yaml
* Updated dependencies
  * github.com/aws/aws-sdk-go-v2 v1.48.2 -> v1.50.0
  * github.com/aws/aws-sdk-go-v2/service/sts v1.53.2 -> v1.57.0
  * google.golang.org/grpc v1.85.0 -> v1.86.0
  * k8s.io/api v0.37.3 -> v0.37.4
  * k8s.io/apimachinery v0.37.3 -> v0.37.4
  * k8s.io/client-go v0.37.3 -> v0.37.4
  * k8s.io/utils v0.0.0-20261023123148-ca04ba58ecab -> v0.0.0-20261209134722-0fdc4ec4e9cd
  * github.com/golangci/golangci-lint/v2 v2.15.0 -> v2.16.0 in /tools
<!-- release-prep changes: end -->

## 1.8.0 (November 26, 2026)

<!-- release-prep build/test: start -->
* Test with Kubernetes 1.37.0, 1.36.4, 1.35.8, 1.34.11, 1.33.12 (previously 1.36.1, 1.35.5, 1.34.8, 1.33.12, 1.32.11)
* Test with Vault 2.2.2, 1.21.14, 1.20.17, 1.19.26 (previously 2.0.4, 1.21.9, 1.20.14, 1.19.20)
* Build with Go v1.27.4 (from 1.27.1)
<!-- release-prep build/test: end -->

* Build with Go v1.27.1 (from 1.26.5) ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))

BUG FIXES:

* Fixed Helm test charts to use `apiVersion: v2` and updated image loading for compatibility with Docker 29. ([#587](https://github.com/hashicorp/vault-csi-provider/pull/587))

FEATURES:

* Add support for Vault's AWS auth method using IAM roles for service accounts (IRSA), configured with the new optional `auth` SecretProviderClass parameter [[GH-147](https://github.com/hashicorp/vault-csi-provider/issues/147)] ([#594](https://github.com/hashicorp/vault-csi-provider/pull/594))

DEPENDENCY UPDATES:

* Bump google.golang.org/grpc from 1.83.0 to 1.83.1 ([#533](https://github.com/hashicorp/vault-csi-provider/pull/533))
* Bump google.golang.org/grpc from 1.83.1 to 1.83.2 ([#534](https://github.com/hashicorp/vault-csi-provider/pull/534))
* Bump ubi10/ubi-minimal from 1785332777 to 1788941066 ([#536](https://github.com/hashicorp/vault-csi-provider/pull/536))
* Bump ubi10/ubi-micro from 1784668691 to 1787684528 ([#532](https://github.com/hashicorp/vault-csi-provider/pull/532))
* Bump github.com/stretchr/testify from 1.11.1 to 1.12.1 ([#537](https://github.com/hashicorp/vault-csi-provider/pull/537))
* Bump k8s.io/api from 0.36.3 to 0.37.0 ([#537](https://github.com/hashicorp/vault-csi-provider/pull/537))
* Bump k8s.io/apimachinery from 0.36.3 to 0.37.0 ([#537](https://github.com/hashicorp/vault-csi-provider/pull/537))
* Bump k8s.io/client-go from 0.36.3 to 0.37.0 ([#537](https://github.com/hashicorp/vault-csi-provider/pull/537))
* Bump k8s.io/utils from 0.0.0-20260507154919-ff6756f316d2 to 0.0.0-20260626114624-be93311217bd ([#537](https://github.com/hashicorp/vault-csi-provider/pull/537))
* Bump sigs.k8s.io/secrets-store-csi-driver from 1.6.0 to 1.6.1 ([#538](https://github.com/hashicorp/vault-csi-provider/pull/538))
* Bump ubi10/ubi-minimal from 1788941066 to 1789456844 ([#539](https://github.com/hashicorp/vault-csi-provider/pull/539))
* Bump ubi10/ubi-minimal from 1789456844 to 1789645544 ([#541](https://github.com/hashicorp/vault-csi-provider/pull/541))
* Bump alpine from 3.24.1 to 3.24.2 ([#540](https://github.com/hashicorp/vault-csi-provider/pull/540))
* Bump github.com/hashicorp/copywrite from 0.21.0 to 0.25.3 in /tools ([#547](https://github.com/hashicorp/vault-csi-provider/pull/547))
* Remove github.com/golangci/golangci-lint 1.64.6 in /tools ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))
* Add github.com/golangci/golangci-lint/v2 2.13.2 in /tools ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))
* Bump mvdan.cc/gofumpt from 0.7.0 to 0.12.0 in /tools ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))
* Remove github.com/golangci/golangci-lint/cmd/golangci-lint (unversioned) in tools/tools.go ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))
* Add github.com/golangci/golangci-lint/v2/cmd/golangci-lint (unversioned) in tools/tools.go ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))
* Bump ubi10/ubi-minimal from 1789645544 to 1795197047 ([#596](https://github.com/hashicorp/vault-csi-provider/pull/596))
* Bumps `actions/upload-artifact` from 7.0.1 to 7.0.2 to improve artifact download retries and update dependencies. ([#595](https://github.com/hashicorp/vault-csi-provider/pull/595))
* Bump ubi10/ubi-micro from 1787684528 to 1794483900 ([#585](https://github.com/hashicorp/vault-csi-provider/pull/585))
* Bump google.golang.org/grpc from 1.83.2 to 1.85.0 ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump k8s.io/api from 0.37.0 to 0.37.2 ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump k8s.io/apimachinery from 0.37.0 to 0.37.2 ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump k8s.io/client-go from 0.37.0 to 0.37.2 ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump k8s.io/utils from 0.0.0-20260626114624-be93311217bd to 0.0.0-20261023123148-ca04ba58ecab ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump sigs.k8s.io/secrets-store-csi-driver from 1.6.1 to 1.6.2 ([#573](https://github.com/hashicorp/vault-csi-provider/pull/573))
* Bump github.com/go-jose/go-jose/v4 from 4.1.4 to 4.1.6. ([#564](https://github.com/hashicorp/vault-csi-provider/pull/564))
* Upgraded Go to 1.27.1 and updated CI tooling ([#544](https://github.com/hashicorp/vault-csi-provider/pull/544))

<!-- release-prep changes: start -->
* Bump hashicorp/actions-docker-build from 2 to 2.2.1
* Bump hashicorp/actions-generate-metadata from 1 to 1.3.0
* Bump kind from 0.32.0 to 0.33.0 in .github/workflows/tests.yaml
* Bump Node.js from 19.8.1 to 26.13.1 in .github/workflows/tests.yaml
* Bump alpine from 3.24.2 to 3.24.4
* Bump CSI_DRIVER_VERSION from 1.6.0 to 1.6.2 in Makefile
* Bump VAULT_HELM_VERSION from 0.34.0 to 0.34.1 in Makefile
* Bump VAULT_VERSION from 2.0.4 to 2.2.2 in Makefile
* Bump hashicorp/vault-csi-provider from 1.7.4 to 1.8.0 in deployment/vault-csi-provider.yaml
* Bump hashicorp/vault-csi-provider from 1.7.4 to 1.8.0 in manifest_staging/deployment/vault-csi-provider.yaml
* Updated dependencies
  * github.com/aws/aws-sdk-go-v2 v1.47.4 -> v1.48.1
  * github.com/aws/aws-sdk-go-v2/service/sts v1.51.5 -> v1.53.1
  * k8s.io/api v0.37.2 -> v0.37.3
  * k8s.io/apimachinery v0.37.2 -> v0.37.3
  * k8s.io/client-go v0.37.2 -> v0.37.3
  * github.com/golangci/golangci-lint/v2 v2.13.2 -> v2.15.0 in /tools
<!-- release-prep changes: end -->

## 1.7.4 (August 6, 2026)

* Test with Vault 2.0.4, 1.21.9, 1.20.14, 1.19.20
* Build with Go v1.26.5
* Bump x/net, x/text and Go toolchain to fix GO-2026-5942, GO-2026-5970, GO-2026-4970, GO-2026-5856
* Add `ppc64le` (IBM Power) architecture support: build and publish UBI-based images to `icr.io/cpopen/ibm-vault` and `quay.io/redhat-isv-containers` ([#514](https://github.com/hashicorp/vault-csi-provider/pull/514))
* Bump actions/checkout from 7.0.0 to 7.0.1
* Bump actions/setup-go from 6.5.0 to 7.0.0
* Bump actions/setup-node from 6.4.0 to 7.0.0
* Bump ubi10/ubi-minimal from 1782283191 to 1785332777
* Bump ubi10/ubi-micro from 1779859645 to 1784668691
* Bump google.golang.org/grpc from 1.81.1 to 1.83.0
* Bump golang.org/x/crypto from 0.45.0 to 0.52.0 in /tools
* Updated dependencies
  * k8s.io/api v0.36.2 -> v0.36.3
  * k8s.io/apimachinery v0.36.2 -> v0.36.3
  * k8s.io/client-go v0.36.2 -> v0.36.3

## 1.7.3 (June 25, 2026)

* Test with Vault 2.0.3, 1.21.8, 1.20.13, 1.19.19
* Bump actions/checkout from 6.0.3 to 7.0.0
* Bump actions/download-artifact from 4.2.1 to 8.0.1
* Bump actions/setup-go from 6.4.0 to 6.5.0
* Bump actions/setup-node from 4.3.0 to 6.4.0
* Bump actions/upload-artifact from 4.6.2 to 7.0.1
* Bump alpine from 3.23.4 to 3.24.1
* Bump helm/kind-action from 1.12.0 to 1.14.0
* Bump ubi10/ubi-minimal from 1780550884 to 1782283191
* Updated dependencies
  * k8s.io/api v0.36.1 -> v0.36.2
  * k8s.io/apimachinery v0.36.1 -> v0.36.2
  * k8s.io/client-go v0.36.1 -> v0.36.2

## 1.7.2 (June 5, 2026)

* Test with Kind v0.32.0
* Test with bats v1.13.0
* Test with K8s v1.36-1.32
* Test with Vault 2.0.2, 1.21-1.19
* Test with secrets-store-csi-driver v1.6.0
* Build with go v1.26.4
* Bump actions/setup-go from 6.1.0 to 6.4.0 in the github-actions-backward-compatible group: ([#477](https://github.com/hashicorp/vault-csi-provider/pull/477))
* Bump ubi10/ubi-micro from 10.1-1778532954 to 10.2-1777510731: ([#476](https://github.com/hashicorp/vault-csi-provider/pull/476))
* Bump ubi10/ubi-minimal from 10.1-1778576723 to 10.2-1777462752: ([#475](https://github.com/hashicorp/vault-csi-provider/pull/475))
* Bump the gomod-backward-compatible group across 1 directory with 4 updates: ([#473](https://github.com/hashicorp/vault-csi-provider/pull/473))
* Bump ubi10/ubi-minimal from 10.1-1778461919 to 10.1-1778576723: ([#471](https://github.com/hashicorp/vault-csi-provider/pull/471))
* Bump ubi10/ubi-micro from 10.1-1777857595 to 10.1-1778532954: ([#470](https://github.com/hashicorp/vault-csi-provider/pull/470))
* go version update: ([#469](https://github.com/hashicorp/vault-csi-provider/pull/469))
* Bump ubi10/ubi-minimal from 10.1-1778058333 to 10.1-1778461919: ([#467](https://github.com/hashicorp/vault-csi-provider/pull/467))
* Bump ubi10/ubi-minimal from 10.1-1774228210 to 10.1-1778058333: ([#466](https://github.com/hashicorp/vault-csi-provider/pull/466))
* Bump ubi10/ubi-micro from 10.1-1773894746 to 10.1-1777857595: ([#465](https://github.com/hashicorp/vault-csi-provider/pull/465))
* Bump the gomod-backward-compatible group across 1 directory with 5 updates: ([#463](https://github.com/hashicorp/vault-csi-provider/pull/463))
* Bump alpine from 3.23.3 to 3.23.4: ([#458](https://github.com/hashicorp/vault-csi-provider/pull/458))
* Bump github.com/go-jose/go-jose/v4 from 4.1.3 to 4.1.4: ([#455](https://github.com/hashicorp/vault-csi-provider/pull/455))
* Bump github.com/hashicorp/vault/api from 1.22.0 to 1.23.0 in the gomod-backward-compatible group: ([#451](https://github.com/hashicorp/vault-csi-provider/pull/451))
* Bump the github-actions-breaking group across 1 directory with 2 updates: ([#419](https://github.com/hashicorp/vault-csi-provider/pull/419))
* Bump actions/checkout from 6.0.2 to 6.0.3 in the github-actions-backward-compatible group: ([#483](https://github.com/hashicorp/vault-csi-provider/pull/483))
* Bump ubi10/ubi-micro from 10.2-1777510731 to 1779859645: ([#482](https://github.com/hashicorp/vault-csi-provider/pull/482))
* Bump ubi10/ubi-minimal from 10.2-1777462752 to 1780413344: ([#481](https://github.com/hashicorp/vault-csi-provider/pull/481))
* Bump ubi10/ubi-minimal from 1780413344 to 1780550884: ([#484](https://github.com/hashicorp/vault-csi-provider/pull/484))
* Updated dependencies
  * k8s.io/utils v0.0.0-20260210185600-b8788abfbbc2 -> v0.0.0-20260507154919-ff6756f316d2
  * github.com/fatih/color v1.18.0 -> v1.19.0
  * github.com/fxamacker/cbor/v2 v2.9.0 -> v2.9.2
  * github.com/go-openapi/jsonpointer v0.21.0 -> v0.23.1
  * github.com/go-openapi/jsonreference v0.20.2 -> v0.21.6
  * github.com/go-openapi/swag v0.23.0 -> v0.26.0
  * github.com/google/gnostic-models v0.7.0 -> v0.7.1
  * github.com/mattn/go-isatty v0.0.20 -> v0.0.22
  * github.com/stretchr/testify v1.11.0 -> v1.11.1
  * go.yaml.in/yaml/v2 v2.4.3 -> v2.4.4
  * golang.org/x/net v0.51.0 -> v0.55.0
  * golang.org/x/sys v0.42.0 -> v0.45.0
  * golang.org/x/term v0.40.0 -> v0.43.0
  * golang.org/x/text v0.34.0 -> v0.37.0
  * golang.org/x/time v0.14.0 -> v0.15.0
  * google.golang.org/genproto/googleapis/rpc v0.0.0-20260226221140-a57be14db171 -> v0.0.0-20260526163538-3dc84a4a5aaa
  * google.golang.org/grpc v1.77.0 -> v1.81.1
  * k8s.io/api v0.35.3 -> v0.36.1
  * k8s.io/apimachinery v0.35.3 -> v0.36.1
  * k8s.io/client-go v0.35.3 -> v0.36.1
  * k8s.io/kube-openapi v0.0.0-20260317180543-43fb72c5454a -> v0.0.0-20260603220949-865597e52e25
  * sigs.k8s.io/secrets-store-csi-driver v1.5.6 -> v1.6.0
  * sigs.k8s.io/structured-merge-diff/v6 v6.3.2 -> v6.4.0
  * github.com/mattn/go-colorable v0.1.14 -> v0.1.15
* Added dependencies
  * github.com/go-openapi/swag/cmdutils v0.26.0
  * github.com/go-openapi/swag/conv v0.26.0
  * github.com/go-openapi/swag/fileutils v0.26.0
  * github.com/go-openapi/swag/jsonname v0.26.0
  * github.com/go-openapi/swag/jsonutils v0.26.0
  * github.com/go-openapi/swag/loading v0.26.0
  * github.com/go-openapi/swag/mangling v0.26.0
  * github.com/go-openapi/swag/netutils v0.26.0
  * github.com/go-openapi/swag/stringutils v0.26.0
  * github.com/go-openapi/swag/typeutils v0.26.0
  * github.com/go-openapi/swag/yamlutils v0.26.0
  * github.com/kr/text v0.2.0
* Removed dependencies
  * github.com/josharian/intern v1.0.0
  * github.com/mailru/easyjson v0.7.7

## 1.7.1 (March 23rd, 2026)

CHANGES:

* Build with Go v1.25.8
* Tested with Kubernetes versions 1.35-1.31
* Test with Kind v0.31.0
* Updated container base image from alpine 3.23.0 -> 3.23.3
* Updated container base image from ubi10/ubi-micro 10.1-1765178423 -> 10.1-1773894746
* Updated dependencies
  * google.golang.org/grpc v1.77.0 -> v1.79.3
  * k8s.io/api v0.34.2 -> v0.35.3
  * k8s.io/apimachinery v0.34.2 -> v0.35.3
  * k8s.io/client-go v0.34.2 -> v0.35.3
  * k8s.io/utils v0.0.0-20250604170112-4c0f3b243397 -> v0.0.0-20251002143259-bc988d571ff4
  * sigs.k8s.io/secrets-store-csi-driver v1.5.4 -> v1.5.6

## 1.7.0 (December 12th, 2025)

CHANGES:

* Build for linux/s390x
* Build with Go v1.25.5
* Test with Vault 1.21-1.19, 1.16

## 1.6.0 (September 3rd, 2025)

CHANGES:

* Build with Go v1.24.7
* Use "/var/run/secrets-store-csi-providers" for the provider hostPath volume in the deployment manifest
* Updated Docker base image from alpine 3.22.0 -> 3.22.1
* Updated dependencies
  * github.com/stretchr/testify v1.10.0 -> v1.11.0
  * google.golang.org/grpc v1.73.0 -> v1.75.0
  * k8s.io/api v0.33.2 -> v0.33.4
  * k8s.io/apimachinery v0.33.2 -> v0.33.4
  * k8s.io/client-go v0.33.2 -> v0.33.4
  * sigs.k8s.io/secrets-store-csi-driver v1.5.2 -> v1.5.3

FEATURES:

* Add UBI-based image to build and testing [[GH-382](https://github.com/hashicorp/vault-csi-provider/pull/382)]

## 1.5.1 (July 14th, 2025)

CHANGES:

* Build with Go v1.24.5
* Test with K8s 1.29-1.33
* Test with Vault 1.16,1.18-1.20
* Test with Kind v0.29.0
* Updated Docker base image from alpine 3.20.2 -> 3.22.0
* Updated dependencies:
  * github.com/hashicorp/vault/api v1.14.0 -> v1.20.0
  * github.com/stretchr/testify v1.9.0 -> v1.10.0
  * golang.org/x/crypto v0.26.0 => v0.36.0
  * golang.org/x/net v0.28.0 => v0.38.0
  * golang.org/x/oauth2 v0.20.0 => v0.28.0
  * golang.org/x/sys v0.23.0 => v0.31.0
  * golang.org/x/term v0.23.0 => v0.30.0
  * golang.org/x/text v0.17.0 => v0.23.0
  * google.golang.org/grpc v1.65.0 -> v1.73.0
  * k8s.io/api v0.30.3 -> v0.33.2
  * k8s.io/apimachinery v0.30.3 -> v0.33.2
  * k8s.io/client-go v0.30.3 -> v0.33.2
  * k8s.io/utils v0.0.0-20230726121419-3b25d923346b -> v0.0.0-20241104100929-3ea5e8cea738
  * sigs.k8s.io/secrets-store-csi-driver v1.4.4 -> v1.5.2

## 1.5.0 (August 8th, 2024)

FEATURES:

* Add ability to tune log levels with `-log-level` flag. [[GH-295](https://github.com/hashicorp/vault-csi-provider/pull/295)]

CHANGES:

* Build with Go v1.22.6
* Updated Docker base image from alpine 3.20.1 -> 3.20.2
* Updated dependencies:
  * k8s.io/api v0.30.2 -> v0.30.3
  * k8s.io/apimachinery v0.30.2 -> v0.30.3
  * k8s.io/client-go v0.30.2 -> v0.30.3
  * golang.org/x/crypto v0.24.0 -> v0.26.0
  * golang.org/x/net v0.26.0 -> v0.28.0
  * golang.org/x/sys v0.21.0 -> v0.23.0
  * golang.org/x/term v0.21.0 -> v0.23.0
  * golang.org/x/text v0.16.0 -> v0.17.0

## 1.4.3 (July 3rd, 2024)

CHANGES:

* Build with Go v1.22.5
* Test with K8s 1.26-1.30
* Test with Vault 1.15-1.17
* Updated Docker base image from alpine 3.19.1 -> 3.20.1
* Updated dependencies:
  * github.com/hashicorp/go-hclog v1.6.2 -> v1.6.3
  * github.com/hashicorp/vault/api v1.12.2 -> v1.14.0
  * golang.org/x/crypto v0.21.0 -> v0.24.0
  * golang.org/x/net v0.22.0 -> v0.26.0
  * golang.org/x/sys v0.18.0 -> v0.21.0
  * golang.org/x/term v0.18.0 -> v0.21.0
  * golang.org/x/text v0.14.0 -> v0.16.0
  * google.golang.org/grpc v1.62.1 -> v1.65.0
  * k8s.io/api v0.29.3 -> v0.30.2
  * k8s.io/apimachinery v0.29.3 -> v0.30.2
  * k8s.io/client-go v0.29.3 -> v0.30.2
  * sigs.k8s.io/secrets-store-csi-driver v1.4.2 -> v1.4.4

## 1.4.2 (March 27th, 2024)

CHANGES:

* Build with Go v1.22.1
* Test with K8s 1.25-1.29
* Test with Vault 1.13-1.15
* Updated Docker base image from alpine 3.18.4 -> 3.19.1
* Updated dependencies:
  * github.com/go-jose/go-jose/v3 v3.0.1 -> 3.0.3
  * github.com/hashicorp/go-hclog v1.5.0 -> v1.6.2
  * github.com/hashicorp/golang-lru/v2 v2.0.2 -> v2.0.7
  * github.com/hashicorp/vault/api v1.9.0 -> v1.12.2
  * github.com/stretchr/testify v1.8.2 -> v1.9.0
  * golang.org/x/crypto v0.14.0 -> v0.21.0
  * golang.org/x/net v0.17.0 -> v0.22.0
  * golang.org/x/sys v0.13.0 -> v0.18.0
  * golang.org/x/term v0.13.0 -> v0.18.0
  * google.golang.org/grpc v1.56.3 -> v1.62.1
  * google.golang.org/protobuf v1.30.0 -> v1.33.0
  * k8s.io/api v0.26.3 -> v0.29.3
  * k8s.io/apimachinery v0.26.3 -> v0.29.3
  * k8s.io/client-go v0.26.3 -> v0.29.3
  * k8s.io/utils v0.0.0-20230313181309-38a27ef9d749 -> v0.0.0-20230726121419-3b25d923346b
  * sigs.k8s.io/secrets-store-csi-driver v1.3.3 -> v1.4.2

## 1.4.1 (October 26th, 2023)

CHANGES:

* Build with Go v1.21.3
* Test with K8s 1.24-1.28
* Updated Docker base image from alpine 3.17.3 -> 3.18.4
* Updated dependencies:
  * golang.org/x/crypto v0.6.0 -> v0.14.0
  * golang.org/x/net v0.8.0 -> v0.17.0
  * golang.org/x/sys v0.6.0 -> v0.13.0
  * golang.org/x/term v0.6.0 -> v0.13.0
  * golang.org/x/text v0.8.0 -> v0.13.0
  * google.golang.org/grpc v1.54.0 -> v1.56.3
  * sigs.k8s.io/secrets-store-csi-driver v1.3.2 -> v1.3.3

## 1.4.0 (April 28th, 2023)

CHANGES:

* SecretProviderClass objects now also accept `spec.parameters.vaultAuthMountPath` as an alternative to `spec.parameters.vaultKubernetesMountPath`. [[GH-210](https://github.com/hashicorp/vault-csi-provider/pull/210)]

FEATURES:

* The Provider will cache a Vault token per requesting pod in memory and re-use it until it expires. [[GH-202](https://github.com/hashicorp/vault-csi-provider/pull/202)]
* JWT auth is supported by setting role name and auth mount path in the same way as for Kubernetes auth. [[GH-210](https://github.com/hashicorp/vault-csi-provider/pull/210)]

## 1.3.0 (April 5th, 2023)

CHANGES:

* Vault Secrets Store CSI Provider will use service account tokens passed from the Secrets Store CSI Driver instead of generating one if an appropriate token is provided. [[GH-163](https://github.com/hashicorp/vault-csi-provider/pull/163)]
  * The Secrets Store CSI driver needs to be configured to generate tokens with the correct audience for this feature. Vault Secrets Store CSI Provider
    will look for a token with the audience specified in the SecretProviderClass, or otherwise "vault". To configure the driver to generate
    a token with the correct audience, use the
    [`tokenRequests`](https://github.com/kubernetes-sigs/secrets-store-csi-driver/tree/main/charts/secrets-store-csi-driver#configuration)
    option from the _driver_ helm chart via the flag `--set tokenRequests[0].audience="vault"`. See
    [CSI TokenRequests documentation](https://kubernetes-csi.github.io/docs/token-requests.html) for further details.
* Vault Secrets Store CSI Provider now creates a Kubernetes secret with an HMAC key to produce consistent hashes for secret versions. [[GH-198](https://github.com/hashicorp/vault-csi-provider/pull/198)]
  * Requires RBAC permissions to create secrets, and read the same specific secret back. Versions are not generated otherwise and a warning
    is logged on each mount that fails to generate a version.
  * Supports creating the secret with custom name via `-hmac-secret-name`
* Updated Docker base image from alpine 3.16.3 -> 3.17.3
* Build with Go v1.20.3
* Updated dependencies:
  * github.com/hashicorp/go-hclog v1.3.1 -> v1.5.0
  * github.com/hashicorp/vault/api v1.8.2 -> v1.9.0
  * github.com/stretchr/testify v1.8.1 -> v1.8.2
  * google.golang.org/grpc v1.50.1 -> v1.54.0
  * k8s.io/api v0.25.4 -> v0.26.3
  * k8s.io/apimachinery v0.25.4 -> v0.26.3
  * k8s.io/client-go v0.25.4 -> v0.26.3
  * k8s.io/utils v0.0.0-20220728103510-ee6ede2d64ed -> v0.0.0-20230313181309-38a27ef9d749
  * sigs.k8s.io/secrets-store-csi-driver v1.2.4 -> v1.3.2
* Tests are now run against Kubernetes versions: 1.22.17, 1.23.17, 1.24.12, 1.25.8, 1.26.3

IMPROVEMENTS:

* Support utf-8 (default), hex, and base64 encoded secrets [[GH-194](https://github.com/hashicorp/vault-csi-provider/pull/194)]

## 1.2.1 (November 21st, 2022)

CHANGES:

* Updated dependencies:
  * github.com/hashicorp/go-hclog v1.0.0 -> v1.3.1
  * github.com/hashicorp/vault/api v1.2.0 -> v1.8.2
  * github.com/stretchr/testify v1.7.2 -> v1.8.1
  * google.golang.org/grpc v1.41.0 -> v1.50.1
  * k8s.io/api v0.22.2 -> v0.25.4
  * k8s.io/apimachinery v0.22.2 -> v0.25.4
  * k8s.io/client-go v0.22.2 -> v0.25.4
  * sigs.k8s.io/secrets-store-csi-driver v1.0.0 -> v1.2.4
  * golang.org/x/net v0.0.0-20220722155237-a158d28d115b -> v0.0.0-20221012135044-0b7e1fb9d458
  * golang.org/x/sys v0.0.0-20220722155257-8c9f86f7a55f -> v0.0.0-20220728004956-3c1f35247d10
  * golang.org/x/text v0.3.7 -> v0.3.8
* Updated Docker base image from alpine 3.15.0 -> 3.16.3

## 1.2.0 (August 8th, 2022)

CHANGES:

* Duplicate object names now trigger an error instead of silently overwriting files. [[GH-148](https://github.com/hashicorp/vault-csi-provider/pull/148)]

BUGS:

* `VAULT_ADDR` environment variable can now be used to set the Vault address. [[GH-160](https://github.com/hashicorp/vault-csi-provider/pull/160)]
* Secret mounting correctly fails now if the secret path exists but the requested secret key does not. [[GH-166](https://github.com/hashicorp/vault-csi-provider/issues/166)]

IMPROVEMENTS:

* Secret versions are now reported as a hash of their input and contents instead of hardcoded to 0. [[GH-148](https://github.com/hashicorp/vault-csi-provider/pull/148)]
* Bump github.com/stretchr/testify from v1.7.0 to v1.7.2. [[GH-161](https://github.com/hashicorp/vault-csi-provider/pull/161)]
* Bump gopkg.in/yaml.v3 from v3.0.0-20210107192922-496545a6307b to v3.0.1. [[GH-161](https://github.com/hashicorp/vault-csi-provider/pull/161)]

## 1.1.0 (April 26th, 2022)

IMPROVEMENTS:

* New flags to configure default Vault namespace and TLS details. [[GH-138](https://github.com/hashicorp/vault-csi-provider/pull/138)]
  * `-vault-namespace`
  * `-vault-tls-ca-cert`
  * `-vault-tls-ca-directory`
  * `-vault-tls-server-name`
  * `-vault-tls-client-cert`
  * `-vault-tls-client-key`
  * `-vault-tls-skip-verify`
* Add an optional SecretProviderClass parameter `audience` to customize the `aud` claim in the JWT [[GH-144](https://github.com/hashicorp/vault-csi-provider/pull/144)]
* New SecretProviderClass field `filePermission` can be used per-secret to set the file permissions it is written with. [[GH-139](https://github.com/hashicorp/vault-csi-provider/pull/139)]

## 1.0.0 (January 25th, 2022)

CHANGES:

* `-write-secrets` flag removed. All secrets are now written to the filesystem by the CSI secrets store driver. [[GH-133](https://github.com/hashicorp/vault-csi-provider/pull/133)]
  * **NOTE:** CSI secrets store driver v0.0.21+ is required.
* `-health_addr` flag removed, use `-health-addr` instead. [[GH-133](https://github.com/hashicorp/vault-csi-provider/pull/133)]
* Warning logs are no longer printed when deprecated SecretProviderClass fields `kubernetesServiceAccountPath` and `vaultCAPem` are used. [[GH-134](https://github.com/hashicorp/vault-csi-provider/pull/134)]

## 0.4.0 (January 12th, 2022)

CHANGES:

* `-write-secrets` flag now defaults to `false`, delegating file writes to the driver. [[GH-127](https://github.com/hashicorp/vault-csi-provider/pull/127)]
  * **Note:** `-write-secrets` is deprecated and will be removed in the next major version.

FEATURES:

* Support extracting JSON values using `secretKey` in the SecretProviderClass [[GH-126](https://github.com/hashicorp/vault-csi-provider/pull/126)]

## 0.3.0 (June 7th, 2021)

FEATURES:

* Support for changing the default Vault address and Kubernetes mount path via CLI flag to the vault-csi-provider binary [[GH-96](https://github.com/hashicorp/vault-csi-provider/pull/96)]
* Support for sending secret contents to driver for writing via `-write-secrets=false` [[GH-89](https://github.com/hashicorp/vault-csi-provider/pull/89)]
  * **Note:** `-write-secrets=false` will become the default from v0.4.0 and require secrets-store-csi-driver v0.0.21+

CHANGES:

* `-health_addr` flag is marked deprecated and replaced by `-health-addr`. Slated for removal in v0.5.0 [[GH-100](https://github.com/hashicorp/vault-csi-provider/pull/100)]

BUGS:

* Added missing error handling when transforming SecretProviderClass config to a Vault request [[GH-97](https://github.com/hashicorp/vault-csi-provider/pull/97)]

## 0.2.0 (April 14th, 2021)

FEATURES:

* Support for Vault namespaces, via `vaultNamespace` option in SecretProviderClass parameters [[GH-84](https://github.com/hashicorp/vault-csi-provider/pull/84)]

## 0.1.0 (March 24th, 2021)

CHANGES:

* All secret engines are now supported [[GH-63](https://github.com/hashicorp/vault-csi-provider/pull/63)]
  * **This makes several breaking changes to the configuration of the SecretProviderClass' `objects` entry**
  * There is no top-level `array` entry under `objects`
  * `objectVersion` is now ignored
  * `objectPath` is renamed to `secretPath`
  * `secretKey`, `secretArgs` and `method` are newly available options
  * `objectName` no longer determines which key is read from the secret's data
  * If `secretKey` is set, that is the key from the secret's data that will be written
  * If `secretKey` is not set, the whole JSON response from Vault will be written
  * `vaultSkipTLSVerify` is no longer required to be set to `"true"` if the `vaultAddress` scheme is not `https`
* The provider will now authenticate to Vault as the requesting pod's service account [[GH-64](https://github.com/hashicorp/vault-csi-provider/pull/64)]
  * **This is likely a breaking change for existing deployments being upgraded**
  * vault-csi-provider service account now requires cluster-wide permission to create service account tokens
  * auth/kubernetes mounts in Vault will now need to bind ACL policies to the requesting pods'
    service accounts instead of the provider's service account.
  * `spec.parameters.kubernetesServiceAccountPath` is now ignored and will log a warning if set
* The provider now supports mTLS [[GH-65](https://github.com/hashicorp/vault-csi-provider/pull/65)]
  * `spec.parameters.vaultCAPem` is now ignored and will log a warning if set. **This is a breaking change**
  * `spec.parameters.vaultTLSClientCertPath` and `spec.parameters.vaultTLSClientKeyPath` are newly available options

IMPROVEMENTS

* The provider now uses the `hashicorp/vault/api` package to communicate with Vault [[GH-61](https://github.com/hashicorp/vault-csi-provider/pull/61)]
* `-version` flag will now print the version of Go used to build the provider [[GH-62](https://github.com/hashicorp/vault-csi-provider/pull/62)]
* CircleCI linting, tests and integration tests added [[GH-60](https://github.com/hashicorp/vault-csi-provider/pull/60)]

## 0.0.7 (January 20th, 2021)

CHANGES:

* Switch provider to gRPC. [[GH-54](https://github.com/hashicorp/vault-csi-provider/pull/54)]
  * Note this requires at least v0.0.14 of the driver, and the driver should have 'vault' included in `--grpcSupportedProviders`.
