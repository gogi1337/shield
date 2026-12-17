package pterodactyl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testKey = "ptla_0123456789abcdef0123456789abcdef0123456789a"
const nodeUUID = "0f6c7c7d-2b1e-4a51-9b1a-3a0d5d1e8b11"

// nodeJSON is an ApplicationNode as openapi-v2.json describes it.
func nodeJSON(id int, uuid string) map[string]any {
	return map[string]any{"object": "node", "attributes": map[string]any{
		"id": id, "uuid": uuid, "public": true, "name": "node-" + strconv.Itoa(id), "description": nil,
		"location_id": 1, "fqdn": "node1.example.com", "scheme": "https", "behind_proxy": false,
		"maintenance_mode": false, "memory": 16384, "memory_overallocate": 0, "disk": 102400,
		"disk_overallocate": 0, "upload_size": 100, "daemon_listen": 8080, "daemon_sftp": 2022,
		"daemon_base": "/var/lib/pterodactyl/volumes", "created_at": "2026-12-01T10:00:00+00:00",
		"updated_at": "2026-12-01T10:00:00+00:00", "allocated_resources": map[string]any{"memory": 0, "disk": 0},
	}}
}

func pag(total, count, per, cur, pages int) map[string]any {
	return map[string]any{"pagination": map[string]any{"total": total, "count": count, "per_page": per,
		"current_page": cur, "total_pages": pages, "links": map[string]any{}}}
}

type fakePanel struct {
	allocs   int    // allocations on node 7, ports 25565+i, every third unassigned
	fail     int    // status to answer with, 0 = none
	paths    []string
	lastPerP string
}

func (f *fakePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.paths = append(f.paths, r.URL.Path+"?"+r.URL.RawQuery)
	w.Header().Set("Content-Type", "application/json")
	apiErr := func(code int, c, detail string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"code": c, "status": strconv.Itoa(code), "detail": detail}}})
	}
	if r.Header.Get("Authorization") != "Bearer "+testKey {
		apiErr(401, "AuthenticationException", "Unauthenticated.")
		return
	}
	switch f.fail {
	case 0:
	case 429:
		w.Header().Set("Retry-After", "42")
		apiErr(429, "TooManyRequestsHttpException", "Too Many Attempts.")
		return
	default:
		apiErr(f.fail, "AccessDeniedHttpException", "This action is unauthorized.")
		return
	}
	q := r.URL.Query()
	f.lastPerP = q.Get("per_page")
	switch {
	case r.URL.Path == "/api/application/nodes":
		data := []any{}
		for _, n := range []struct {
			id   int
			uuid string
		}{{3, "11111111-0000-0000-0000-000000000000"}, {7, nodeUUID}} {
			if u := q.Get("filter[uuid]"); u == "" || strings.HasPrefix(n.uuid, u) { // a loose filter
				data = append(data, nodeJSON(n.id, n.uuid))
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data, "meta": pag(len(data), len(data), 100, 1, 1)})
	case r.URL.Path == "/api/application/nodes/7/allocations":
		per, _ := strconv.Atoi(q.Get("per_page"))
		page, _ := strconv.Atoi(q.Get("page"))
		if per < 1 || per > 100 {
			apiErr(422, "ValidationException", "per_page must be 1..100")
			return
		}
		if page < 1 {
			page = 1
		}
		pages := (f.allocs + per - 1) / per
		if pages == 0 {
			pages = 1
		}
		data := []any{}
		for i := (page - 1) * per; i < f.allocs && i < page*per; i++ {
			data = append(data, map[string]any{"object": "allocation", "attributes": map[string]any{
				"id": i + 1, "ip": "203.0.113.10", "alias": nil, "port": 25565 + i, "notes": nil, "assigned": i%3 != 2}})
		}
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data, "meta": pag(f.allocs, len(data), per, page, pages)})
	default:
		apiErr(404, "NotFoundHttpException", "The requested resource could not be found on the server.")
	}
}

func setup(t *testing.T, f *fakePanel) *Client {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &Client{Base: srv.URL, Key: testKey, HTTP: &http.Client{Timeout: 5 * time.Second}}
}

func TestNodeAndAllocations(t *testing.T) {
	f := &fakePanel{allocs: 250}
	c := setup(t, f)
	ctx := context.Background()
	n, err := c.NodeByUUID(ctx, nodeUUID)
	if err != nil || n.ID != 7 || n.UUID != nodeUUID || n.DaemonListen != 8080 || n.Name != "node-7" {
		t.Fatalf("node: %+v %v", n, err)
	}
	if !strings.Contains(f.paths[0], "filter%5Buuid%5D="+nodeUUID) {
		t.Errorf("node query: %s", f.paths[0])
	}
	if _, err := c.NodeByUUID(ctx, "99999999-0000-0000-0000-000000000000"); err == nil || !strings.Contains(err.Error(), "no node") {
		t.Errorf("unknown node: %v", err)
	}

	f.paths = nil
	all, err := c.Allocations(ctx, 7)
	if err != nil || len(all) != 250 || all[0].Port != 25565 || all[249].Port != 25565+249 || all[2].Assigned {
		t.Fatalf("allocations: %d %v", len(all), err)
	}
	if len(f.paths) != 3 || f.lastPerP != "100" || !strings.Contains(f.paths[2], "page=3") {
		t.Errorf("pagination: %v", f.paths)
	}

	f.allocs = 0
	if all, err := c.Allocations(ctx, 7); err != nil || len(all) != 0 {
		t.Errorf("empty node: %d %v", len(all), err)
	}
	if _, err := c.Allocations(ctx, 8); err == nil {
		t.Error("missing node accepted")
	} else if ae := (*APIError)(nil); !errors.As(err, &ae) || ae.Status != 404 || ae.Code != "NotFoundHttpException" {
		t.Errorf("404: %v", err)
	}
}

func TestErrors(t *testing.T) {
	f := &fakePanel{}
	c := setup(t, f)
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		want   string
	}{{403, "Nodes: Read and Allocations: Read"}, {429, "429"}, {500, "500"}} {
		f.fail = tc.status
		_, err := c.NodeByUUID(ctx, nodeUUID)
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != tc.status || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d: %v", tc.status, err)
		}
		if tc.status == 429 && ae.RetryAfter != 42*time.Second {
			t.Errorf("Retry-After: %v", ae.RetryAfter)
		}
	}
	f.fail = 0
	c.Key = "wrong"
	if _, err := c.NodeByUUID(ctx, nodeUUID); err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "api_key_file") {
		t.Errorf("401: %v", err)
	}

	// An HTML page (wrong URL, login page) is not taken for data.
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>login</html>")
	}))
	defer html.Close()
	c = &Client{Base: html.URL, Key: testKey}
	if _, err := c.NodeByUUID(ctx, nodeUUID); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Errorf("html: %v", err)
	}
}
