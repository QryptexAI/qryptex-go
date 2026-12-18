package qryptex

import (
	"context"
	"net/url"
	"strings"
)

// ListProfiles returns the profiles this key may use.
func (c *Client) ListProfiles(ctx context.Context) ([]Profile, error) {
	var out struct {
		Items []Profile `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/certificate-profiles", nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// GetProfile returns one profile.
func (c *Client) GetProfile(ctx context.Context, id string) (*Profile, error) {
	var out Profile
	if err := c.do(ctx, "GET", "/api/v1/certificate-profiles/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FindProfile returns the profile whose id or name (ignoring case) is nameOrID.
func (c *Client) FindProfile(ctx context.Context, nameOrID string) (*Profile, error) {
	all, err := c.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for i, p := range all {
		if p.ID == nameOrID || strings.EqualFold(p.Name, nameOrID) {
			return &all[i], nil
		}
	}
	return nil, &Error{Status: 404, Code: "NOT_FOUND", Message: "no profile named " + nameOrID}
}

// ListCAs returns the organization's CAs.
func (c *Client) ListCAs(ctx context.Context) ([]CA, error) {
	var out struct {
		Items []CA `json:"items"`
	}
	if err := c.do(ctx, "GET", "/api/v1/certificate-authorities", nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// ProfileRequest creates or changes a profile. On update, nil fields are left as
// they are; the name cannot be changed.
type ProfileRequest struct {
	Name            string   `json:"name,omitempty"`
	KeyUsages       []string `json:"keyUsages,omitempty"`
	ExtKeyUsages    []string `json:"extKeyUsages,omitempty"`
	ValiditySeconds *int64   `json:"validitySeconds,omitempty"`
	Public          *bool    `json:"public,omitempty"`
	Group           *string  `json:"group,omitempty"`
}

// CreateProfile makes a profile.
func (c *Client) CreateProfile(ctx context.Context, req ProfileRequest) (*Profile, error) {
	var out Profile
	if err := c.do(ctx, "POST", "/api/v1/certificate-profiles", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateProfile changes a profile's usages, validity or visibility.
func (c *Client) UpdateProfile(ctx context.Context, id string, req ProfileRequest) (*Profile, error) {
	req.Name = ""
	var out Profile
	if err := c.do(ctx, "PUT", "/api/v1/certificate-profiles/"+url.PathEscape(id), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteProfile deletes a profile. Certificates issued under it are not affected.
func (c *Client) DeleteProfile(ctx context.Context, id string) error {
	return c.do(ctx, "DELETE", "/api/v1/certificate-profiles/"+url.PathEscape(id), nil, nil)
}

// CAChain returns a CA's certificate followed by its parents, as PEM.
func (c *Client) CAChain(ctx context.Context, caID string) (string, error) {
	b, err := c.send(ctx, "GET", "/api/v1/certificate-authorities/"+url.PathEscape(caID)+"/chain", "", nil)
	return string(b), err
}
