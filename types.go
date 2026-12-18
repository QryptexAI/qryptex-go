package qryptex

import "time"

// Certificate is an issued certificate.
type Certificate struct {
	ID                   string     `json:"id"`
	SerialNumber         string     `json:"serialNumber"`
	ProfileID            string     `json:"profileId,omitempty"`
	IssuerCAID           string     `json:"issuerCaId"`
	Owner                string     `json:"owner,omitempty"`
	SubjectDN            string     `json:"subjectDn"`
	SANs                 []string   `json:"sans,omitempty"`
	Status               string     `json:"status"`
	PEM                  string     `json:"pem"`
	ChainPEM             string     `json:"chainPem,omitempty"`
	NotBefore            time.Time  `json:"notBefore"`
	NotAfter             time.Time  `json:"notAfter"`
	RevokedAt            *time.Time `json:"revokedAt,omitempty"`
	RevocationReason     int        `json:"revocationReason,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
	RelatedCertificateID string     `json:"relatedCertificateId,omitempty"`
}

// Profile is a certificate profile: what a certificate issued under it contains.
type Profile struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Owner           string    `json:"owner,omitempty"`
	Public          bool      `json:"public"`
	Group           string    `json:"group,omitempty"`
	KeyUsages       []string  `json:"keyUsages"`
	ExtKeyUsages    []string  `json:"extKeyUsages"`
	ValiditySeconds int64     `json:"validitySeconds"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// CA is one of the organization's certificate authorities.
type CA struct {
	ID        string    `json:"id"`
	Tier      string    `json:"tier"` // ROOT, INTERMEDIATE or ISSUING
	ParentID  string    `json:"parentId,omitempty"`
	SubjectDN string    `json:"subjectDn"`
	CertPEM   string    `json:"certPem"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

// Revocation reasons (RFC 5280).
const (
	ReasonUnspecified          = 0
	ReasonKeyCompromise        = 1
	ReasonCACompromise         = 2
	ReasonAffiliationChanged   = 3
	ReasonSuperseded           = 4
	ReasonCessationOfOperation = 5
)
