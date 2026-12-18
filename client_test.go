package qryptex

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// TestEveryCallIsInTheSpec calls every client method against a recording server
// and checks each request against spec/openapi.yaml, the PKI's API description
// (copy it from a PKI release with `make spec`). A call the PKI does not serve
// fails here, not in a customer's pipeline.
func TestEveryCallIsInTheSpec(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer qpk_test" {
			t.Errorf("%s %s: no API key sent", r.Method, r.URL.Path)
		}
		if r.Method == "DELETE" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/chain") {
			_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\n"))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"p1","name":"web"}]}`))
	}))
	defer srv.Close()
	c, ctx := New(srv.URL, "qpk_test"), context.Background()

	_, _ = c.IssueCertificate(ctx, IssueRequest{CSR: "x", ProfileID: "p"})
	_, _ = c.ListCertificates(ctx, 1, 10)
	_, _ = c.GetCertificate(ctx, "c1")
	_, _ = c.RenewCertificate(ctx, "c1", "x")
	_, _ = c.RevokeCertificate(ctx, "c1", ReasonSuperseded)
	_, _ = c.CertificateChain(ctx, "c1")
	_, _ = c.ListProfiles(ctx)
	_, _ = c.GetProfile(ctx, "p1")
	_, _ = c.FindProfile(ctx, "web")
	_, _ = c.ListCAs(ctx)
	v := int64(86400)
	_, _ = c.CreateProfile(ctx, ProfileRequest{Name: "x", ValiditySeconds: &v})
	_, _ = c.UpdateProfile(ctx, "p1", ProfileRequest{ValiditySeconds: &v})
	_ = c.DeleteProfile(ctx, "p1")
	_, _ = c.CAChain(ctx, "ca1")

	spec := specOperations(t)
	if matchesAny("GET /api/v1/not-a-route", spec) || !matchesAny("GET /api/v1/certificates/abc", spec) {
		t.Fatal("the spec matcher is broken")
	}
	if len(calls) < 14 {
		t.Fatalf("only %d calls recorded", len(calls))
	}
	for _, call := range calls {
		if !matchesAny(call, spec) {
			t.Errorf("%s is not in the PKI's API description", call)
		}
	}
}

// specOperations reads "METHOD /path/{param}" from the spec's paths section.
func specOperations(t *testing.T) []string {
	b, err := os.ReadFile("spec/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pathRe := regexp.MustCompile(`^  "?(/[^":]+)"?:\s*$`)
	opRe := regexp.MustCompile(`^    (get|post|put|delete|patch|head):`)
	var out []string
	path, in := "", false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case line == "paths:":
			in = true
		case in && len(line) > 0 && line[0] != ' ':
			in = false
		case !in:
		case pathRe.MatchString(line):
			path = pathRe.FindStringSubmatch(line)[1]
		case opRe.MatchString(line):
			out = append(out, strings.ToUpper(opRe.FindStringSubmatch(line)[1])+" "+path)
		}
	}
	if len(out) < 100 {
		t.Fatalf("read only %d operations from the spec", len(out))
	}
	return out
}

var paramRe = regexp.MustCompile(`\\\{[^}]+\\\}`)

func matchesAny(call string, spec []string) bool {
	for _, op := range spec {
		if regexp.MustCompile("^" + paramRe.ReplaceAllString(regexp.QuoteMeta(op), `[^/]+`) + "$").MatchString(call) {
			return true
		}
	}
	return false
}

func TestKeysAndCSRs(t *testing.T) {
	for _, kt := range KeyTypes {
		key, err := GenerateKey(kt)
		if err != nil {
			t.Fatalf("%s: %v", kt, err)
		}
		csrPEM, err := CreateCSR(key, "svc.example.com", []string{"svc.example.com", "10.0.0.1", "ops@example.com"})
		if err != nil {
			t.Fatalf("%s CSR: %v", kt, err)
		}
		b, _ := pem.Decode([]byte(csrPEM))
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatalf("%s: CSR does not verify: %v", kt, err)
		}
		if len(csr.DNSNames) != 1 || len(csr.IPAddresses) != 1 || len(csr.EmailAddresses) != 1 {
			t.Errorf("%s: SANs = %v %v %v", kt, csr.DNSNames, csr.IPAddresses, csr.EmailAddresses)
		}
		keyPEM, err := MarshalKey(key)
		if err != nil {
			t.Fatalf("%s marshal: %v", kt, err)
		}
		if _, err := ParseKey(keyPEM); err != nil {
			t.Fatalf("%s parse back: %v", kt, err)
		}
	}
	if _, err := GenerateKey("DSA"); err == nil {
		t.Error("an unknown key type was accepted")
	}
}

func TestServerErrorsAreReadable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"API_KEY_NOT_ALLOWED","message":"API keys cannot call this"}}`))
	}))
	defer srv.Close()
	_, err := New(srv.URL, "qpk_x").ListCAs(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Status != 403 || e.Code != "API_KEY_NOT_ALLOWED" {
		t.Fatalf("err = %v", err)
	}
}

func TestDoAndSendReachAnyEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer qpk_test" {
			t.Errorf("%s: no API key sent", r.URL.Path)
		}
		if ua := r.Header.Get("User-Agent"); ua != "deploy-bot/2.1 qryptex-go/"+Version {
			t.Errorf("User-Agent %q", ua)
		}
		switch r.URL.Path {
		case "/api/v1/json":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("Do sent Content-Type %q", r.Header.Get("Content-Type"))
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/raw":
			if r.Header.Get("Content-Type") != "application/timestamp-query" {
				t.Errorf("Send sent Content-Type %q", r.Header.Get("Content-Type"))
			}
			_, _ = w.Write([]byte{0x30, 0x00})
		}
	}))
	defer srv.Close()
	c, ctx := New(srv.URL, "qpk_test").WithUserAgent("deploy-bot/2.1"), context.Background()

	var out struct{ OK bool }
	if err := c.Do(ctx, "POST", "/api/v1/json", map[string]string{"a": "b"}, &out); err != nil || !out.OK {
		t.Fatalf("Do: %v %+v", err, out)
	}
	b, err := c.Send(ctx, "POST", "/api/v1/raw", "application/timestamp-query", []byte{1})
	if err != nil || len(b) != 2 {
		t.Fatalf("Send: %v %x", err, b)
	}
}
