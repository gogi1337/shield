package pterodactyl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client calls the Pterodactyl 2.0 Application API (/api/application) with
// an Application API key. shield only reads: the key needs Nodes: Read and
// Allocations: Read, nothing else.
type Client struct {
	Base      string // panel URL, e.g. https://panel.example.com
	Key       string
	UserAgent string
	HTTP      *http.Client
}

const (
	perPage  = 100     // the API maximum
	maxPages = 200     // 20,000 allocations: anything beyond is a misconfiguration
	maxBody  = 8 << 20 // per response
)

// Node is the part of ApplicationNodeAttributes shield uses.
type Node struct {
	ID           int    `json:"id"`
	UUID         string `json:"uuid"`
	Name         string `json:"name"`
	FQDN         string `json:"fqdn"`
	DaemonListen int    `json:"daemon_listen"`
	DaemonSFTP   int    `json:"daemon_sftp"`
}

// Allocation is ApplicationAllocationAttributes.
type Allocation struct {
	ID       int     `json:"id"`
	IP       string  `json:"ip"`
	Alias    *string `json:"alias"`
	Port     int     `json:"port"`
	Notes    *string `json:"notes"`
	Assigned bool    `json:"assigned"`
}

// APIError is the API's error envelope: {"errors":[{code,status,detail}]}.
type APIError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter time.Duration // for 429
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("panel API: HTTP %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	switch e.Status {
	case 401:
		msg += " (check pterodactyl.api_key_file)"
	case 403:
		msg += " (the Application API key needs Nodes: Read and Allocations: Read)"
	}
	return msg
}

type pagination struct {
	Total       int `json:"total"`
	Count       int `json:"count"`
	PerPage     int `json:"per_page"`
	CurrentPage int `json:"current_page"`
	TotalPages  int `json:"total_pages"`
}

type list[T any] struct {
	Object string `json:"object"`
	Data   []struct {
		Object     string `json:"object"`
		Attributes T      `json:"attributes"`
	} `json:"data"`
	Meta struct {
		Pagination pagination `json:"pagination"`
	} `json:"meta"`
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("panel API: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("panel API: %w", err)
	}
	if len(body) > maxBody {
		return fmt.Errorf("panel API: response larger than %d bytes", maxBody)
	}
	if res.StatusCode != http.StatusOK {
		e := &APIError{Status: res.StatusCode}
		var env struct {
			Errors []struct {
				Code   string `json:"code"`
				Status string `json:"status"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		if json.Unmarshal(body, &env) == nil && len(env.Errors) > 0 {
			e.Code, e.Detail = env.Errors[0].Code, env.Errors[0].Detail
		}
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return e
	}
	if ct := res.Header.Get("Content-Type"); !strings.Contains(ct, "json") {
		return fmt.Errorf("panel API: %s answered %q, not JSON (is remote the panel's URL?)", path, ct)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("panel API: %s: %w", path, err)
	}
	return nil
}

// NodeByUUID finds this node: GET /api/application/nodes?filter[uuid]=.
func (c *Client) NodeByUUID(ctx context.Context, uuid string) (*Node, error) {
	var l list[Node]
	q := url.Values{"filter[uuid]": {uuid}, "per_page": {strconv.Itoa(perPage)}}
	if err := c.get(ctx, "/api/application/nodes", q, &l); err != nil {
		return nil, err
	}
	for _, d := range l.Data {
		if d.Attributes.UUID == uuid { // don't trust the filter to be exact
			n := d.Attributes
			return &n, nil
		}
	}
	return nil, fmt.Errorf("panel API: no node with uuid %s (is this the right panel?)", uuid)
}

// Allocations lists every allocation of a node, all pages:
// GET /api/application/nodes/{id}/allocations?per_page=100&page=N.
func (c *Client) Allocations(ctx context.Context, nodeID int) ([]Allocation, error) {
	var all []Allocation
	path := fmt.Sprintf("/api/application/nodes/%d/allocations", nodeID)
	for page := 1; ; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("panel API: more than %d allocations", maxPages*perPage)
		}
		var l list[Allocation]
		q := url.Values{"per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)}}
		if err := c.get(ctx, path, q, &l); err != nil {
			return nil, err
		}
		if l.Object != "list" {
			return nil, errors.New("panel API: allocations: not a list response")
		}
		for _, d := range l.Data {
			all = append(all, d.Attributes)
		}
		p := l.Meta.Pagination
		if len(l.Data) == 0 || p.CurrentPage >= p.TotalPages {
			return all, nil
		}
	}
}
