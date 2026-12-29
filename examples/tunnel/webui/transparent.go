package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
)

var errVirtualPoolFull = errors.New("virtual ip pool full")

const transparentSchema = `
CREATE UNIQUE INDEX IF NOT EXISTS node_virtual_ip ON nodes(virtual_ip) WHERE virtual_ip <> '';
CREATE TABLE IF NOT EXISTS transparent_access (
 id INTEGER PRIMARY KEY,
 ports TEXT NOT NULL,
 udp_ports TEXT NOT NULL DEFAULT '[]',
 note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS transparent_sources (
 access_id INTEGER NOT NULL REFERENCES transparent_access(id) ON DELETE CASCADE,
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
 PRIMARY KEY(access_id,node_id)
);
CREATE TABLE IF NOT EXISTS transparent_targets (
 access_id INTEGER NOT NULL REFERENCES transparent_access(id) ON DELETE CASCADE,
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
 PRIMARY KEY(access_id,node_id)
);
CREATE INDEX IF NOT EXISTS transparent_targets_node ON transparent_targets(node_id);
CREATE TRIGGER IF NOT EXISTS transparent_node_insert_conflict BEFORE INSERT ON nodes
WHEN NEW.registration IN ('approved','manual') AND (
 EXISTS(SELECT 1 FROM nodes n,json_each(n.addresses) j WHERE n.registration IN ('approved','manual') AND j.value=NEW.virtual_ip)
 OR EXISTS(SELECT 1 FROM nodes n,json_each(NEW.addresses) j WHERE n.virtual_ip<>'' AND j.value=n.virtual_ip))
BEGIN SELECT RAISE(ABORT,'virtual ip conflicts with transport'); END;
CREATE TRIGGER IF NOT EXISTS transparent_node_update_conflict BEFORE UPDATE OF virtual_ip,addresses,registration ON nodes
WHEN NEW.registration IN ('approved','manual') AND (
 EXISTS(SELECT 1 FROM json_each(NEW.addresses) j WHERE j.value=NEW.virtual_ip)
 OR EXISTS(SELECT 1 FROM nodes n,json_each(n.addresses) j WHERE n.id<>OLD.id AND n.registration IN ('approved','manual') AND j.value=NEW.virtual_ip)
 OR EXISTS(SELECT 1 FROM nodes n,json_each(NEW.addresses) j WHERE n.id<>OLD.id AND n.virtual_ip<>'' AND j.value=n.virtual_ip))
BEGIN SELECT RAISE(ABORT,'virtual ip conflicts with transport'); END;
CREATE TRIGGER IF NOT EXISTS transparent_node_update BEFORE UPDATE OF protocol,virtual_ip ON nodes
WHEN EXISTS(SELECT 1 FROM transparent_targets WHERE node_id=OLD.id)
 AND (NEW.protocol<>'h2' OR NEW.virtual_ip='')
BEGIN SELECT RAISE(ABORT,'transparent provider requires h2 and virtual ip'); END;
`

func migrateTransparent(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRow("SELECT count(*) FROM pragma_table_info('nodes') WHERE name='virtual_ip'").Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		if _, err = tx.Exec("ALTER TABLE nodes ADD COLUMN virtual_ip TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	var old int
	if err = tx.QueryRow("SELECT count(*) FROM pragma_table_info('transparent_access') WHERE name='service_id'").Scan(&old); err != nil {
		return err
	}
	if old != 0 {
		var count int
		if err = tx.QueryRow("SELECT count(*) FROM transparent_access").Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return errors.New("existing service-based transparent access requires explicit migration")
		}
		if _, err = tx.Exec("DROP TRIGGER IF EXISTS transparent_node_update; DROP TABLE transparent_access"); err != nil {
			return err
		}
	}
	var pair int
	if err = tx.QueryRow("SELECT count(*) FROM pragma_table_info('transparent_access') WHERE name='client_node_id'").Scan(&pair); err != nil {
		return err
	}
	if pair != 0 {
		if _, err = tx.Exec("DROP TRIGGER IF EXISTS transparent_node_update; ALTER TABLE transparent_access RENAME TO transparent_access_pair"); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(transparentSchema); err != nil {
		return err
	}
	if pair != 0 {
		if _, err = tx.Exec(`INSERT INTO transparent_access(id,ports,note) SELECT id,ports,note FROM transparent_access_pair;
  INSERT INTO transparent_sources(access_id,node_id) SELECT id,client_node_id FROM transparent_access_pair;
  INSERT INTO transparent_targets(access_id,node_id) SELECT id,target_node_id FROM transparent_access_pair;
  DROP TABLE transparent_access_pair;`); err != nil {
			return err
		}
	}
	if err = tx.QueryRow("SELECT count(*) FROM pragma_table_info('transparent_access') WHERE name='udp_ports'").Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		if _, err = tx.Exec("ALTER TABLE transparent_access ADD COLUMN udp_ports TEXT NOT NULL DEFAULT '[]'"); err != nil {
			return err
		}
	}
	if err = allocateMissingVirtualIPs(context.Background(), tx); err != nil {
		return err
	}
	return tx.Commit()
}

func normalizeVirtualIP(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsPrivate() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return "", errors.New("虚拟地址必须为私有 IPv4 或 ULA IPv6")
	}
	return ip.String(), nil
}

type TransparentAccess struct {
	ID            int64   `json:"id"`
	ClientNodeIDs []int64 `json:"client_node_ids"`
	TargetNodeIDs []int64 `json:"target_node_ids"`
	Ports         []int   `json:"ports"`
	UDPPorts      []int   `json:"udp_ports"`
	Note          string  `json:"note"`
}

func (a *app) transparentAccess(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT a.id,
 (SELECT json_group_array(node_id) FROM transparent_sources WHERE access_id=a.id),
 (SELECT json_group_array(node_id) FROM transparent_targets WHERE access_id=a.id),
 a.ports,a.udp_ports,a.note FROM transparent_access a ORDER BY a.id`)
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	out := []TransparentAccess{}
	for rows.Next() {
		var f TransparentAccess
		var sources, targets, ports, udpPorts string
		if err = rows.Scan(&f.ID, &sources, &targets, &ports, &udpPorts, &f.Note); err != nil {
			dbError(w, err)
			return
		}
		if err = json.Unmarshal([]byte(sources), &f.ClientNodeIDs); err == nil {
			err = json.Unmarshal([]byte(targets), &f.TargetNodeIDs)
		}
		if err == nil {
			err = json.Unmarshal([]byte(ports), &f.Ports)
		}
		if err == nil {
			err = json.Unmarshal([]byte(udpPorts), &f.UDPPorts)
		}
		if err != nil {
			dbError(w, err)
			return
		}
		out = append(out, f)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	respond(w, 200, out)
}

// Approved nodes receive their persistent addresses independently of service grants.
func allocateMissingVirtualIPs(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, nodeSelect+" WHERE n.registration IN ('approved','manual') AND n.virtual_ip='' ORDER BY n.id")
	if err != nil {
		return err
	}
	missing := []Node{}
	for rows.Next() {
		n, e := scanNode(rows)
		if e != nil {
			rows.Close()
			return e
		}
		missing = append(missing, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, n := range missing {
		if err = allocateVirtualIP(ctx, tx, n); err != nil {
			return err
		}
	}
	return nil
}
func allocateVirtualIP(ctx context.Context, tx *sql.Tx, provider Node) error {
	if provider.VirtualIP != "" {
		return nil
	}
	rows, err := tx.QueryContext(ctx, nodeSelect)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for rows.Next() {
		n, e := scanNode(rows)
		if e != nil {
			rows.Close()
			return e
		}
		used[n.VirtualIP] = true
		for _, addr := range n.Addresses {
			used[addr] = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for i := 1; i < 65535; i++ {
		if i%256 == 0 || i%256 == 255 {
			continue
		}
		ip := fmt.Sprintf("10.250.%d.%d", i/256, i%256)
		if used[ip] {
			continue
		}
		_, err = tx.ExecContext(ctx, "UPDATE nodes SET virtual_ip=? WHERE id=?", ip, provider.ID)
		return err
	}
	return errVirtualPoolFull
}
func (a *app) saveTransparentAccess(w http.ResponseWriter, r *http.Request) {
	var f TransparentAccess
	if !decode(w, r, &f) {
		return
	}
	update := r.Method == http.MethodPut
	if update {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		f.ID = id
	} else {
		f.ID = 0
	}
	if len(f.ClientNodeIDs) == 0 || len(f.TargetNodeIDs) == 0 || len(f.Ports)+len(f.UDPPorts) == 0 {
		fail(w, 400, "请选择来源、目标和允许端口")
		return
	}
	var err error
	f.Note, err = cleanText(f.Note, 1000, false)
	if err != nil {
		fail(w, 400, "备注最多 1000 字符")
		return
	}
	for _, ports := range [][]int{f.Ports, f.UDPPorts} {
		seenPorts := map[int]bool{}
		for _, port := range ports {
			if port < 1 || port > 65535 || seenPorts[port] {
				fail(w, 400, "同一协议端口必须为 1–65535 且不能重复")
				return
			}
			seenPorts[port] = true
		}
	}
	// The Cartesian product excludes a node talking to itself.
	if len(f.ClientNodeIDs) == 1 && len(f.TargetNodeIDs) == 1 && f.ClientNodeIDs[0] == f.TargetNodeIDs[0] {
		fail(w, 400, "至少需要一对不同的来源和目标节点")
		return
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	for i, ids := range [][]int64{f.ClientNodeIDs, f.TargetNodeIDs} {
		seen := map[int64]bool{}
		for _, id := range ids {
			if id <= 0 || seen[id] {
				fail(w, 400, "节点选择无效或重复")
				return
			}
			seen[id] = true
			n, e := scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", id))
			if e != nil {
				dbError(w, e)
				return
			}
			if n.Registration != "approved" && n.Registration != "manual" {
				fail(w, 409, "来源和目标节点均需批准")
				return
			}
			if i == 1 {
				if n.Protocol != "h2" {
					fail(w, 400, "透明访问需要 H2 目标节点")
					return
				}
				if e = allocateVirtualIP(ctx, tx, n); e != nil {
					dbError(w, e)
					return
				}
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	}
	if f.Ports == nil {
		f.Ports = []int{}
	}
	if f.UDPPorts == nil {
		f.UDPPorts = []int{}
	}
	sort.Ints(f.Ports)
	sort.Ints(f.UDPPorts)
	ports, _ := json.Marshal(f.Ports)
	udpPorts, _ := json.Marshal(f.UDPPorts)
	if update {
		result, e := tx.ExecContext(ctx, "UPDATE transparent_access SET ports=?,udp_ports=?,note=? WHERE id=?", string(ports), string(udpPorts), f.Note, f.ID)
		if e != nil {
			dbError(w, e)
			return
		}
		n, e := result.RowsAffected()
		if e != nil {
			dbError(w, e)
			return
		}
		if n == 0 {
			dbError(w, sql.ErrNoRows)
			return
		}
		for _, table := range []string{"transparent_sources", "transparent_targets"} {
			if _, e = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE access_id=?", f.ID); e != nil {
				dbError(w, e)
				return
			}
		}
	} else {
		result, e := tx.ExecContext(ctx, "INSERT INTO transparent_access(ports,udp_ports,note) VALUES(?,?,?)", string(ports), string(udpPorts), f.Note)
		if e != nil {
			dbError(w, e)
			return
		}
		f.ID, e = result.LastInsertId()
		if e != nil {
			dbError(w, e)
			return
		}
	}
	for i, table := range []string{"transparent_sources", "transparent_targets"} {
		ids := f.ClientNodeIDs
		if i == 1 {
			ids = f.TargetNodeIDs
		}
		for _, id := range ids {
			if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"(access_id,node_id) VALUES(?,?)", f.ID, id); err != nil {
				dbError(w, err)
				return
			}
		}
	}
	if err = tx.Commit(); err != nil {
		dbError(w, err)
		return
	}
	status := 201
	if update {
		status = 200
	}
	respond(w, status, f)
}
