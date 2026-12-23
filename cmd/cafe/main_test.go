package main

import (
	"encoding/json"
	"testing"

	"github.com/cloudflare/cloudflare-go/v6/dns"
	"github.com/google/go-jsonnet"
)

func rec(typ, name, content string) dns.RecordResponse {
	return dns.RecordResponse{
		Type:    dns.RecordResponseType(typ),
		Name:    name,
		Content: content,
		TTL:     1,
	}
}

func TestGetZoneName(t *testing.T) {
	tests := map[string]string{
		"a.b.example.com": "example.com",
		"example.com":     "example.com",
		"localhost":       "localhost",
		// known limitation: multi-part TLDs are not handled.
		"www.example.co.uk": "co.uk",
	}
	for name, want := range tests {
		if got := getZoneName(rec("A", name, "")); got != want {
			t.Errorf("getZoneName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNT(t *testing.T) {
	tests := []struct {
		typ, want string
	}{
		{"A", "x.example.com-X"},
		{"CNAME", "x.example.com-X"},
		{"DEPRECATED", "x.example.com-X"},
		{"TXT", "x.example.com-TXT"},
		{"MX", "x.example.com-MX"},
	}
	for _, tt := range tests {
		if got := nt(rec(tt.typ, "x.example.com", "v")); got != tt.want {
			t.Errorf("nt(%s) = %q, want %q", tt.typ, got, tt.want)
		}
	}
}

func TestHash(t *testing.T) {
	base := rec("A", "x.example.com", "1.1.1.1")

	if hash(base) != hash(base) {
		t.Fatal("hash must be deterministic")
	}

	t.Run("A and CNAME ignore the type but include proxied", func(t *testing.T) {
		cname := base
		cname.Type = "CNAME"
		if hash(base) != hash(cname) {
			t.Error("A and CNAME with equal fields should collide (shared slot)")
		}
		proxied := base
		proxied.Proxied = true
		if hash(base) == hash(proxied) {
			t.Error("proxied change must change the hash")
		}
	})

	t.Run("content, ttl and name changes alter the hash", func(t *testing.T) {
		c := base
		c.Content = "2.2.2.2"
		ttl := base
		ttl.TTL = 300
		n := base
		n.Name = "y.example.com"
		for label, r := range map[string]dns.RecordResponse{"content": c, "ttl": ttl, "name": n} {
			if hash(base) == hash(r) {
				t.Errorf("%s change did not change hash", label)
			}
		}
	})

	t.Run("MX includes priority", func(t *testing.T) {
		a := rec("MX", "example.com", "mail.example.com")
		a.Priority = 10
		b := a
		b.Priority = 20
		if hash(a) == hash(b) {
			t.Error("priority change must change MX hash")
		}
	})

	t.Run("other types ignore proxied and priority", func(t *testing.T) {
		a := rec("TXT", "example.com", "v=spf1")
		b := a
		b.Proxied = true
		b.Priority = 5
		if hash(a) != hash(b) {
			t.Error("TXT hash should only depend on zone, type, ttl, name, content")
		}
		if hash(a) == hash(rec("TXT", "example.com", "other")) {
			t.Error("TXT content change must change hash")
		}
	})
}

func TestSet(t *testing.T) {
	s := SetOf[string]()
	if s.Has("a") {
		t.Fatal("empty set must not contain a")
	}
	if !s.Add("a") {
		t.Fatal("first Add must return true")
	}
	if s.Add("a") {
		t.Fatal("duplicate Add must return false")
	}
	if !s.Has("a") || s.Has("b") {
		t.Fatal("Has reports wrong membership")
	}
}

func TestToInterfaceSlice(t *testing.T) {
	got := toInterfaceSlice([]string{"a", "b"})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("unexpected result: %v", got)
	}
	if len(toInterfaceSlice(nil)) != 0 {
		t.Fatal("nil input must yield empty slice")
	}
}

// The Jsonnet library is the contract between zone files and the Go diff logic.
func TestLibsonnetRecords(t *testing.T) {
	vm := jsonnet.MakeVM()
	vm.Importer(&jsonnet.FileImporter{JPaths: []string{"../../zones"}})

	out, err := vm.EvaluateAnonymousSnippet("test.jsonnet", `
local cafe = import 'cafe.libsonnet';
local z = cafe.zone('example.com');
[
  z.a('www', '1.2.3.4'),
  z.a('api.example.com', '1.2.3.4', proxied=false),
  z.cname('Blog', 'Target.Example.NET'),
  z.txt('txt', 'v=spf1'),
  z.mx('example.com', 'mail.example.com', priority=5),
  z.deprecated('old'),
]`)
	if err != nil {
		t.Fatal(err)
	}

	var recs []dns.RecordResponse
	if err := json.Unmarshal([]byte(out), &recs); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 6 {
		t.Fatalf("got %d records, want 6", len(recs))
	}

	want := []struct {
		typ, name, content string
		proxied            bool
	}{
		{"A", "www.example.com", "1.2.3.4", true},
		{"A", "api.example.com", "1.2.3.4", false},
		{"CNAME", "blog.example.com", "target.example.net", true},
		{"TXT", "txt.example.com", "v=spf1", false},
		{"MX", "example.com", "mail.example.com", false},
		{"DEPRECATED", "old.example.com", "", true},
	}
	for i, w := range want {
		r := recs[i]
		if string(r.Type) != w.typ || r.Name != w.name || r.Content != w.content || r.Proxied != w.proxied {
			t.Errorf("record %d = {%s %s %q %v}, want %+v", i, r.Type, r.Name, r.Content, r.Proxied, w)
		}
	}
	if recs[4].Priority != 5 {
		t.Errorf("MX priority = %v, want 5", recs[4].Priority)
	}
	if recs[0].TTL != 1 {
		t.Errorf("default TTL = %v, want 1 (automatic)", recs[0].TTL)
	}
}
