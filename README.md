# qryptex-go

The Go client for the [Qryptex PKI](https://qryptex.ai) API.

It authenticates with an **API key**. An organization admin makes one under
**Administration → API keys** and chooses what it may do. The organization comes from the
key, so a key can never reach another one.

Looking for the `qryptex` command-line tool? It ships with your PKI: download it from your
portal. To manage certificates from Terraform, use the `qryptexai/qryptex` provider from the
Terraform Registry.

```bash
go get github.com/QryptexAI/qryptex-go
```

```go
c := qryptex.New("https://pki.example.com", os.Getenv("QRYPTEX_API_KEY"))

key, _ := qryptex.GenerateKey("EC_P256")
csr, _ := qryptex.CreateCSR(key, "www.example.com", []string{"www.example.com"})
prof, _ := c.FindProfile(ctx, "web")

cert, err := c.IssueCertificate(ctx, qryptex.IssueRequest{CSR: csr, ProfileID: prof.ID})
var e *qryptex.Error
if errors.As(err, &e) && e.Status == 403 {
	// the key may not do this: e.Code and e.Message say why
}
```

Covered: certificates (issue, list, get, renew, revoke, chain), profiles, CAs, and making keys
and CSRs (`GenerateKey`: `EC_P256`, `EC_P384`, `RSA_2048`/`3072`/`4096`, `ED25519`,
`ML_DSA_44`/`65`/`87`). For anything else in the API, `c.Do` sends JSON to any endpoint and
`c.Send` sends any other body; every endpoint is described in `spec/openapi.yaml` (also served
by every PKI at `/api/v1/openapi.yaml`).

## Development

`spec/openapi.yaml` is a copy of the PKI's API description. `go test ./...` fails if the
client calls anything the description doesn't have. Refresh it from a PKI checkout with
`make spec PKI=../PKI`.

Go 1.27.3 or later (ML-DSA keys come from the standard library's `crypto/mldsa`).

## Licence

Apache-2.0
