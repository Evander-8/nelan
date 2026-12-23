# Local zju-connect patch

This directory contains the non-test Go sources of `github.com/mythologyli/zju-connect`
at commit `8576e7a16076c4175d6dbe276573a353cf7260be` (v1.3.2), pinned through
`replace` in the root `go.mod`. Tests other than the local auth regression test were
omitted from this copy.

## Why

Some newer aTrust gateways enable a virtual network domain login policy and reject
password/CAS logins at `passport/v1/auth/authCheck` with code `75500000`:

> Login failed. Please log in from a client with the virtual network domain component installed

The upstream client only sent a browser-shaped `reportEnv` body without the
official client environment fields, so the gateway never saw the UEM virtual
network component (`endpoint.uem_client.version`).

## Changes

- `client/atrust/auth/env.go`: builds the official-client-style pre-login
  environment report (including `endpoint.uem_client.version` and
  `endpoint.sandboxType=WithUem`), while keeping the nested `endpoint` object.
- `client/atrust/auth/request.go`: calls `/controller/v1/public/endpointStrategy`
  best-effort and sends the expanded `reportEnv` envelope (`env`, `failure`,
  `timing`, `accessIp`) with both `X-Request-Sig` and `x-sdp-signature`.
- `client/atrust/auth/auth.go`: invokes `endpointStrategy` before `reportEnv`;
  failures are logged and do not block login on older gateways.
- `client/atrust/auth/env_virtualnet_test.go`: regression test for the signed
  strategy/report requests.

## Updating

Copy the upstream non-test `.go` files again, keep `LICENSE`, reapply the three
patches above, and run the root tests plus:

```sh
cd third_party/zju-connect && go test ./client/atrust/auth
```
