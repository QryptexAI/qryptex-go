// Package qryptex is the Go client for the Qryptex PKI API.
//
//	c := qryptex.New("https://pki.example.com", os.Getenv("QRYPTEX_API_KEY"))
//	cert, err := c.IssueCertificate(ctx, qryptex.IssueRequest{CSR: csrPEM, ProfileID: "..."})
//
// Authenticate with an API key (Administration → API keys). The organization comes
// from the key; nothing in a request can name another one.
package qryptex

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Version of this client. Sent as the User-Agent.
const Version = "0.1.0"

// Client calls one Qryptex PKI. Safe for concurrent use.
type Client struct {
	baseURL   string
	apiKey    string
	http      *http.Client
	userAgent string
}

// New returns a client for the PKI at baseURL (e.g. https://pki.example.com),
// authenticating with apiKey.
func New(baseURL, apiKey string) *Client {
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		apiKey:    apiKey,
		http:      &http.Client{Timeout: 60 * time.Second},
		userAgent: "qryptex-go/" + Version,
	}
}

// WithUserAgent names the program using this client, e.g. "deploy-bot/2.1".
// The PKI then sees "deploy-bot/2.1 qryptex-go/0.1.0".
func (c *Client) WithUserAgent(product string) *Client {
	c.userAgent = product + " qryptex-go/" + Version
	return c
}

// WithHTTPClient replaces the HTTP client (proxies, custom CAs, timeouts).
func (c *Client) WithHTTPClient(h *http.Client) *Client {
	c.http = h
	return c
}

// Error is a refusal from the PKI: the HTTP status and the server's error code
// and message, e.g. 403 FORBIDDEN "missing required permission".
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("qryptex: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("qryptex: %s (HTTP %d): %s", e.Code, e.Status, e.Message)
}

// Do calls an API endpoint this package has no method for yet: in is sent as
// JSON (nil for none), and a JSON answer is decoded into out (nil to ignore it).
// path starts at /api/v1, e.g. "/api/v1/certificates".
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, path, in, out)
}

// Send sends a body that is not JSON (an RFC 3161 query, for example) with its
// content type, and returns the answer's body as it came.
func (c *Client) Send(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	return c.send(ctx, method, path, contentType, body)
}

// do sends a JSON request and decodes a JSON answer into out (when out is not nil).
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	contentType := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, contentType = b, "application/json"
	}
	answer, err := c.send(ctx, method, path, contentType, body)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("qryptex: unexpected answer from %s %s: %w", method, path, err)
	}
	return nil
}

// send sends one request and returns the answer's body; a status of 300 or
// more comes back as an *Error.
func (c *Client) send(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("User-Agent", c.userAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		return nil, apiError(res.StatusCode, answer)
	}
	return answer, nil
}

func apiError(status int, body []byte) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && (e.Error.Code != "" || e.Error.Message != "") {
		return &Error{Status: status, Code: e.Error.Code, Message: e.Error.Message}
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &Error{Status: status, Message: msg}
}
