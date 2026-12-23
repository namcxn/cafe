package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/cloudflare/cloudflare-go/v6"
	"github.com/cloudflare/cloudflare-go/v6/option"
)

// fakeAPI serves zones and DNS records with Cloudflare-style pagination.
func fakeAPI(t *testing.T, zoneCount, recordsPerZone int) *httptest.Server {
	t.Helper()
	page := func(w http.ResponseWriter, r *http.Request, total int, item func(i int) map[string]any) {
		perPage := 100
		if v := r.URL.Query().Get("per_page"); v != "" {
			perPage, _ = strconv.Atoi(v)
		}
		p := 1
		if v := r.URL.Query().Get("page"); v != "" {
			p, _ = strconv.Atoi(v)
		}
		result := []map[string]any{}
		for i := (p - 1) * perPage; i < total && i < p*perPage; i++ {
			result = append(result, item(i))
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success": true, "errors": []any{}, "messages": []any{},
			"result": result,
			"result_info": map[string]any{
				"page": p, "per_page": perPage, "count": len(result),
				"total_count": total, "total_pages": (total + perPage - 1) / perPage,
			},
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		page(w, r, zoneCount, func(i int) map[string]any {
			return map[string]any{"id": fmt.Sprintf("z%d", i), "name": fmt.Sprintf("zone%d.com", i)}
		})
	})
	mux.HandleFunc("/zones/", func(w http.ResponseWriter, r *http.Request) {
		page(w, r, recordsPerZone, func(i int) map[string]any {
			return map[string]any{"id": fmt.Sprintf("r%d", i), "type": "A", "name": fmt.Sprintf("r%d.zone.com", i), "content": "1.1.1.1", "ttl": 1}
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchRemoteFollowsAllPages(t *testing.T) {
	srv := fakeAPI(t, 1, 250)
	api := cloudflare.NewClient(option.WithAPIToken("t"), option.WithBaseURL(srv.URL+"/"), option.WithMaxRetries(0))

	zoneIds, records, err := fetchRemote(context.Background(), api)
	if err != nil {
		t.Fatal(err)
	}
	if len(zoneIds) != 1 || zoneIds["zone0.com"] != "z0" {
		t.Fatalf("zoneIds = %v", zoneIds)
	}
	if len(records) != 250 {
		t.Fatalf("got %d records, want 250 (only first page fetched?)", len(records))
	}
	seen := map[string]bool{}
	for _, r := range records {
		seen[r.ID] = true
	}
	if len(seen) != 250 {
		t.Fatalf("got %d distinct records, want 250", len(seen))
	}
}

func TestFetchRemoteFollowsZonePages(t *testing.T) {
	srv := fakeAPI(t, 120, 3)
	api := cloudflare.NewClient(option.WithAPIToken("t"), option.WithBaseURL(srv.URL+"/"), option.WithMaxRetries(0))

	zoneIds, records, err := fetchRemote(context.Background(), api)
	if err != nil {
		t.Fatal(err)
	}
	if len(zoneIds) != 120 {
		t.Fatalf("got %d zones, want 120", len(zoneIds))
	}
	if len(records) != 120*3 {
		t.Fatalf("got %d records, want %d", len(records), 120*3)
	}
}

func TestFetchRemoteReturnsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"success":false,"errors":[{"code":1,"message":"boom"}]}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	api := cloudflare.NewClient(option.WithAPIToken("t"), option.WithBaseURL(srv.URL+"/"), option.WithMaxRetries(0))

	if _, _, err := fetchRemote(context.Background(), api); err == nil {
		t.Fatal("expected error")
	}
}
