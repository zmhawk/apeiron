package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

//go:embed web/dist
var assets embed.FS

const schema = `
CREATE TABLE IF NOT EXISTS nodes (
 id INTEGER PRIMARY KEY,
 name TEXT NOT NULL COLLATE NOCASE UNIQUE,
 addresses TEXT NOT NULL,
 listen_port INTEGER NOT NULL CHECK(listen_port BETWEEN 0 AND 65535),
 protocol TEXT NOT NULL CHECK(protocol IN ('tcp','h2')),
 fingerprint TEXT NOT NULL DEFAULT '',
 note TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
 updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS node_fingerprint ON nodes(fingerprint) WHERE fingerprint <> '';
`

type Node struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	Addresses          []string `json:"addresses"`
	ReportedAddresses  []string `json:"reported_addresses"`
	ReportedListenPort int      `json:"reported_listen_port"`
	ReportedProtocol   string   `json:"reported_protocol"`
	ListenPort         int      `json:"listen_port"`
	Protocol           string   `json:"protocol"`
	Fingerprint        string   `json:"fingerprint"`
	Note               string   `json:"note"`
	Registration       string   `json:"registration"`
	LastSeen           string   `json:"last_seen"`
	Version            string   `json:"version"`
	VirtualIP          string   `json:"virtual_ip"`
}
type app struct {
	controllerKey *mldsa.PrivateKey
	controllerURL string
	db            *sql.DB
	enrollMu      sync.Mutex
	nonces        map[string]time.Time
}

func openDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{"PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL", schema} {
		if _, err = db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err = migrateEnrollment(db); err != nil {
		db.Close()
		return nil, err
	}
	if err = migrateTransparent(db); err != nil {
		db.Close()
		return nil, err
	}
	// The controller now manages only nodes and ACLs. Legacy catalog data is
	// preserved in the pre-upgrade database backup at deployment.
	if err = retireServiceCatalog(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}
func retireServiceCatalog(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DROP TRIGGER IF EXISTS node_dynamic_service_h2; DROP TABLE IF EXISTS forwards; DROP TABLE IF EXISTS services; DROP TABLE IF EXISTS service_groups;"); err != nil {
		return err
	}
	return tx.Commit()
}
func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, data any) bool {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" {
		fail(w, 415, "请求必须为 JSON")
		return false
	}
	defer r.Body.Close()
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if err = d.Decode(data); err != nil {
		fail(w, 400, "JSON 数据无效")
		return false
	}
	if err = d.Decode(new(any)); err != io.EOF {
		fail(w, 400, "JSON 数据无效")
		return false
	}
	return true
}
func cleanText(s string, max int, required bool) (string, error) {
	s = strings.TrimSpace(s)
	if (required && s == "") || utf8.RuneCountInString(s) > max {
		return "", errors.New("文本为空或过长")
	}
	for _, c := range s {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return "", errors.New("文本包含非法字符")
		}
	}
	return s, nil
}
func validHost(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if len(s) == 0 || len(s) > 253 || strings.ContainsAny(s, " /\\:@[]\t\r\n") {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (n *Node) validate() error {
	var err error
	if n.Name, err = cleanText(n.Name, 64, true); err != nil || strings.ContainsAny(n.Name, "\r\n\t") {
		return errors.New("请输入有效节点名称（1–64 字符）")
	}
	if n.Note, err = cleanText(n.Note, 1000, false); err != nil {
		return errors.New("备注最多 1000 字符")
	}
	if n.Protocol != "tcp" && n.Protocol != "h2" {
		return errors.New("隧道协议无效")
	}
	if len(n.Addresses) > 16 {
		return errors.New("一台节点最多录入 16 个地址")
	}
	seen := map[string]bool{}
	addresses := []string{}
	for _, a := range n.Addresses {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !validHost(a) {
			return fmt.Errorf("无效连接地址：%s", a)
		}
		if ip, e := netip.ParseAddr(a); e == nil {
			a = ip.String()
		} else {
			a = strings.ToLower(strings.TrimSuffix(a, "."))
		}
		if !seen[a] {
			seen[a] = true
			addresses = append(addresses, a)
		}
	}
	n.Addresses = addresses
	if n.VirtualIP, err = normalizeVirtualIP(n.VirtualIP); err != nil {
		return err
	}
	if n.VirtualIP != "" {
		for _, a := range addresses {
			if a == n.VirtualIP {
				return errors.New("虚拟地址不能与隧道入口相同")
			}
		}
	}
	if len(addresses) == 0 {
		n.ListenPort = 0
	} else if n.ListenPort < 1 || n.ListenPort > 65535 {
		return errors.New("监听端口必须为 1–65535")
	}
	n.Fingerprint = strings.TrimSpace(n.Fingerprint)
	if n.Fingerprint != "" {
		if !strings.HasPrefix(n.Fingerprint, "SHA512:") {
			return errors.New("公钥指纹应为 SHA512:… 格式")
		}
		decoded, e := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(n.Fingerprint, "SHA512:"))
		if e != nil || len(decoded) != 64 || "SHA512:"+base64.RawStdEncoding.EncodeToString(decoded) != n.Fingerprint {
			return errors.New("公钥指纹应为 64 字节 SHA-512 的无填充 Base64")
		}
	}
	return nil
}
func dbError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errVirtualPoolFull):
		fail(w, 409, "自动虚拟地址池已满")
	case errors.Is(err, sql.ErrNoRows):
		fail(w, 404, "记录不存在")
	case strings.Contains(err.Error(), "registered fingerprint immutable"):
		fail(w, 409, "已注册节点不能更换公钥指纹")
	case strings.Contains(err.Error(), "FOREIGN KEY"):
		fail(w, 409, "节点仍有关联 ACL，或所选节点不存在")
	case strings.Contains(err.Error(), "nodes.fingerprint"):
		fail(w, 409, "公钥指纹已被其他节点使用")
	case strings.Contains(err.Error(), "nodes.virtual_ip"):
		fail(w, 409, "虚拟地址已被其他节点使用")
	case strings.Contains(err.Error(), "virtual ip conflicts with transport"):
		fail(w, 409, "虚拟地址与节点入口冲突")
	case strings.Contains(err.Error(), "transparent provider requires h2 and virtual ip"):
		fail(w, 409, "请先移除该节点的透明访问授权")
	case strings.Contains(err.Error(), "nodes.name"):
		fail(w, 409, "节点名称已存在")
	case strings.Contains(err.Error(), "constraint failed"):
		fail(w, 409, "数据与已有配置冲突")
	default:
		log.Printf("database: %v", err)
		fail(w, 500, "数据库操作失败")
	}
}

type scanner interface{ Scan(...any) error }

const nodeSelect = `SELECT n.id,n.name,n.addresses,n.listen_port,n.protocol,n.fingerprint,n.note,n.registration,n.last_seen,n.version,n.virtual_ip,n.reported_addresses,n.reported_listen_port,n.reported_protocol FROM nodes n`

func scanNode(row scanner) (Node, error) {
	var n Node
	var a, reported string
	if err := row.Scan(&n.ID, &n.Name, &a, &n.ListenPort, &n.Protocol, &n.Fingerprint, &n.Note, &n.Registration, &n.LastSeen, &n.Version, &n.VirtualIP, &reported, &n.ReportedListenPort, &n.ReportedProtocol); err != nil {
		return n, err
	}
	if err := json.Unmarshal([]byte(a), &n.Addresses); err != nil {
		return n, err
	}
	err := json.Unmarshal([]byte(reported), &n.ReportedAddresses)
	return n, err
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 400, "ID 无效")
		return 0, false
	}
	return id, true
}
func (a *app) nodes(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), nodeSelect+" ORDER BY n.name COLLATE NOCASE,n.id")
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		n, e := scanNode(rows)
		if e != nil {
			dbError(w, e)
			return
		}
		out = append(out, n)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	respond(w, 200, out)
}
func (a *app) saveNode(w http.ResponseWriter, r *http.Request) {
	var n Node
	if !decode(w, r, &n) {
		return
	}
	if err := n.validate(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	addrs, _ := json.Marshal(n.Addresses)
	var id int64
	var result sql.Result
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	status := 201
	if r.Method == http.MethodPost {
		result, err = tx.ExecContext(ctx, `INSERT INTO nodes(name,addresses,listen_port,protocol,fingerprint,note,virtual_ip) VALUES(?,?,?,?,?,?,?)`, n.Name, string(addrs), n.ListenPort, n.Protocol, n.Fingerprint, n.Note, n.VirtualIP)
		if err == nil {
			id, err = result.LastInsertId()
		}
	} else {
		var ok bool
		id, ok = pathID(w, r)
		if !ok {
			return
		}
		status = 200
		if n.VirtualIP == "" {
			if err = tx.QueryRowContext(ctx, "SELECT virtual_ip FROM nodes WHERE id=?", id).Scan(&n.VirtualIP); err != nil {
				dbError(w, err)
				return
			}
		}
		result, err = tx.ExecContext(ctx, `UPDATE nodes SET name=?,addresses=?,listen_port=?,protocol=?,fingerprint=?,note=?,virtual_ip=?,updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=?`, n.Name, string(addrs), n.ListenPort, n.Protocol, n.Fingerprint, n.Note, n.VirtualIP, id)
		if err == nil {
			if count, e := result.RowsAffected(); e != nil {
				err = e
			} else if count == 0 {
				err = sql.ErrNoRows
			}
		}
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if err = allocateMissingVirtualIPs(ctx, tx); err != nil {
		dbError(w, err)
		return
	}
	n, err = scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", id))
	if err != nil {
		dbError(w, err)
		return
	}
	if err = tx.Commit(); err != nil {
		dbError(w, err)
		return
	}
	respond(w, status, n)
}
func (a *app) delete(table string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		result, err := a.db.ExecContext(r.Context(), "DELETE FROM "+table+" WHERE id=?", id)
		if err != nil {
			dbError(w, err)
			return
		}
		count, err := result.RowsAffected()
		if err != nil {
			dbError(w, err)
			return
		}
		if count == 0 {
			fail(w, 404, "记录不存在")
			return
		}
		w.WriteHeader(204)
	}
}
func (a *app) handler(allowedHost string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		if err := a.db.PingContext(r.Context()); err != nil {
			fail(w, 503, "数据库不可用")
			return
		}
		health := map[string]string{"status": "ok"}
		if a.controllerURL != "" {
			health["controller_url"] = a.controllerURL
		}
		if r.TLS != nil && a.controllerKey != nil {
			health["controller_fingerprint"] = controllerFingerprint(a.controllerKey)
		}
		respond(w, 200, health)
	})
	mux.HandleFunc("POST /api/enrollment/challenge", a.enrollmentChallenge)
	mux.HandleFunc("POST /api/enrollment/register", a.enrollmentRegister)
	mux.HandleFunc("POST /api/config/pull", a.pullConfig)
	mux.HandleFunc("PUT /api/nodes/{id}/approval", a.approval)
	mux.HandleFunc("GET /api/nodes", a.nodes)
	mux.HandleFunc("POST /api/nodes", a.saveNode)
	mux.HandleFunc("PUT /api/nodes/{id}", a.saveNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", a.delete("nodes"))
	mux.HandleFunc("GET /api/transparent-access", a.transparentAccess)
	mux.HandleFunc("POST /api/transparent-access", a.saveTransparentAccess)
	mux.HandleFunc("PUT /api/transparent-access/{id}", a.saveTransparentAccess)
	mux.HandleFunc("DELETE /api/transparent-access/{id}", a.delete("transparent_access"))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "接口不存在") })
	dist, _ := fs.Sub(assets, "web/dist")
	static := http.FileServer(http.FS(dist))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(w, 405, "不支持此方法")
			return
		}
		static.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if !strings.EqualFold(r.Host, allowedHost) {
			fail(w, 403, "Host 不匹配")
			return
		}
		// Nodes can reach the enrollment API, but their access to the
		// Tailnet address must not give them operator approval privileges.
		enrollment := r.URL.Path == "/api/enrollment/challenge" || r.URL.Path == "/api/enrollment/register" || r.URL.Path == "/api/health" || r.URL.Path == "/api/config/pull"
		if !enrollment {
			client, _, e := net.SplitHostPort(r.RemoteAddr)
			local, _, e2 := net.SplitHostPort(allowedHost)
			if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
				local, _, e2 = net.SplitHostPort(addr.String())
			}
			clientIP, e3 := netip.ParseAddr(client)
			localIP, e4 := netip.ParseAddr(local)
			if e != nil || e2 != nil || e3 != nil || e4 != nil || (!clientIP.IsLoopback() && clientIP.Unmap() != localIP.Unmap()) {
				fail(w, 403, "管理操作仅允许控制中心本机；远端节点可主动注册")
				return
			}
		}

		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				fail(w, 403, "拒绝跨站请求")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				u, e := url.Parse(origin)
				if e != nil || u.Scheme != func() string {
					if r.TLS != nil {
						return "https"
					}
					return "http"
				}() || !strings.EqualFold(u.Host, r.Host) {
					fail(w, 403, "拒绝跨站请求")
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}
func main() {
	listen := flag.String("listen", "127.0.0.1:19092", "private HTTP listen address")
	dbPath := flag.String("db", "apeiron-webui.db", "SQLite database path")
	tlsCert := flag.String("tls-cert", "", "HTTPS certificate PEM")
	tlsKey := flag.String("tls-key", "", "HTTPS private key PEM")
	publicHost := flag.String("public-host", "", "HTTPS Host header (hostname:port)")
	controllerURL := flag.String("controller-url", "", "Advertise the private HTTPS node controller URL in the admin UI")
	flag.Parse()
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("tls-cert and tls-key must be supplied together")
	}
	host, port, err := net.SplitHostPort(*listen)
	if err != nil || host == "" {
		log.Fatal("a specific listen address is required")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || (!ip.IsLoopback() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)) {
		log.Fatal("listen address must be localhost or a Tailscale IPv4 address")
	}
	db, err := openDB(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	a := &app{db: db, controllerURL: *controllerURL}
	if *tlsCert != "" {
		a.controllerKey, err = managedIdentity(db)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("Controller identity %s", controllerFingerprint(a.controllerKey))
	}
	allowedHost := net.JoinHostPort(host, port)
	if *publicHost != "" {
		if *tlsCert == "" {
			log.Fatal("public-host requires HTTPS")
		}
		if _, _, e := net.SplitHostPort(*publicHost); e != nil {
			log.Fatal("public-host must be hostname:port")
		}
		allowedHost = *publicHost
	}
	h := a.handler(allowedHost)
	server := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	log.Printf("Apeiron Web UI listening on http://%s", *listen)
	if *tlsCert != "" {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		log.Fatal(server.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Fatal(server.ListenAndServe())
}
