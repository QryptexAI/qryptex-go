package qryptex

import (
	"context"
	"fmt"
	"net/url"
)

// IssueRequest asks for a certificate for a CSR under a profile.
type IssueRequest struct {
	CSR       string `json:"csr"`       // PEM
	ProfileID string `json:"profileId"` //
	SubCAID   string `json:"subCaId,omitempty"`
	Owner     string `json:"owner,omitempty"`
}

// IssueCertificate issues a certificate for a CSR. A profile that needs approval
// refuses it; submit it for approval instead (a later version of this client).
func (c *Client) IssueCertificate(ctx context.Context, req IssueRequest) (*Certificate, error) {
	var out Certificate
	if err := c.do(ctx, "POST", "/api/v1/certificates", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CertificatePage is one page of certificates and how many there are in all.
type CertificatePage struct {
	Total int           `json:"total"`
	Items []Certificate `json:"items"`
}

// ListCertificates returns one page (from 1) of the certificates this key may see.
func (c *Client) ListCertificates(ctx context.Context, page, pageSize int) (*CertificatePage, error) {
	q := url.Values{}
	if page > 0 {
		q.Set("page", fmt.Sprint(page))
	}
	if pageSize > 0 {
		q.Set("pageSize", fmt.Sprint(pageSize))
	}
	path := "/api/v1/certificates"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out CertificatePage
	if err := c.do(ctx, "GET", path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCertificate returns one certificate.
func (c *Client) GetCertificate(ctx context.Context, id string) (*Certificate, error) {
	var out Certificate
	if err := c.do(ctx, "GET", "/api/v1/certificates/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RenewCertificate issues a replacement for a certificate, under the same profile
// and CA, for a new CSR (PEM). The old certificate is marked as replaced.
func (c *Client) RenewCertificate(ctx context.Context, id, csrPEM string) (*Certificate, error) {
	var out Certificate
	if err := c.do(ctx, "POST", "/api/v1/certificates/"+url.PathEscape(id)+"/renew", map[string]string{"csr": csrPEM}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeCertificate revokes a certificate with an RFC 5280 reason (see Reason*).
func (c *Client) RevokeCertificate(ctx context.Context, id string, reason int) (*Certificate, error) {
	var out Certificate
	if err := c.do(ctx, "POST", "/api/v1/certificates/"+url.PathEscape(id)+"/revoke", map[string]int{"reason": reason}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CertificateChain returns the certificate followed by its issuing CAs, as PEM.
func (c *Client) CertificateChain(ctx context.Context, id string) (string, error) {
	b, err := c.send(ctx, "GET", "/api/v1/certificates/"+url.PathEscape(id)+"/chain", "", nil)
	return string(b), err
}
