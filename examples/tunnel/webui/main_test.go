package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestCatalogCRUD(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	db, e := openDB(path)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	h := (&app{db: db}).handler("127.0.0.1:19092")
	call := func(method, path string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "http://127.0.0.1:19092"+path, bytes.NewReader(b))
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return w
	}
	call("GET", "/api/health", nil, 200)
	call("GET", "/api/nodes", nil, 200)
	call("GET", "/api/services", nil, 404)
	call("GET", "/api/forwards", nil, 404)
	call("GET", "/api/transparent-access", nil, 200)
	n := Node{Name: "RN", Addresses: []string{"192.0.2.1", "2001:db8::1", "192.0.2.1"}, ListenPort: 41000, Protocol: "h2"}
	w := call("POST", "/api/nodes", n, 201)
	var got Node
	if e = json.Unmarshal(w.Body.Bytes(), &got); e != nil || got.ID != 1 || len(got.Addresses) != 2 {
		t.Fatalf("node: %+v %v", got, e)
	}
	call("POST", "/api/nodes", n, 409)
	call("POST", "/api/nodes", Node{Name: "Mac", Protocol: "h2"}, 201)
	call("POST", "/api/nodes", Node{Name: "bad", Addresses: []string{"https://foo"}, ListenPort: 41000, Protocol: "tcp"}, 400)
	call("POST", "/api/nodes", Node{Name: "bad-fp", Protocol: "h2", Fingerprint: "SHA512:bad"}, 400)
	call("DELETE", "/api/nodes/1", nil, 204)
	call("DELETE", "/api/nodes/1", nil, 404)
	n.Name = "MAC"
	n.Addresses = []string{"example.test"}
	call("PUT", "/api/nodes/2", n, 200)
	// Persist across restart.
	db.Close()
	reopened, e := openDB(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	var count int
	if e = reopened.QueryRow("SELECT count(*) FROM nodes").Scan(&count); e != nil || count != 1 {
		t.Fatalf("persistence: %d %v", count, e)
	}
}

func TestRequestBoundaries(t *testing.T) {
	db, e := openDB(filepath.Join(t.TempDir(), "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	h := (&app{db: db}).handler("127.0.0.1:19092")
	for _, tc := range []struct {
		host, origin, ct, body string
		status                 int
	}{
		{"attacker.example", "", "application/json", `{}`, 403},
		{"127.0.0.1:19092", "https://attacker.example", "application/json", `{}`, 403},
		{"127.0.0.1:19092", "", "text/plain", `{}`, 415},
		{"127.0.0.1:19092", "", "application/json", `{"unknown":1}`, 400},
		{"127.0.0.1:19092", "", "application/json", `{"name":"a","protocol":"h2"}{}`, 400},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/api/nodes", bytes.NewBufferString(tc.body))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", tc.ct)
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%+v => %d %s", tc, w.Code, w.Body.String())
		}
	}
}
