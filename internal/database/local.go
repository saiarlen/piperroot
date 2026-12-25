package database

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Local struct{ Engine, Socket, User, Name string }

func (l Local) Enabled() bool {
	return l.Engine != "" || l.Socket != "" || l.User != "" || l.Name != ""
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,63}$`)

func (l Local) Check() error {
	switch l.Engine {
	case "postgresql", "mysql", "mariadb":
	default:
		return errors.New("local metadata requires --db-engine postgresql, mysql or mariadb")
	}
	if !identifier.MatchString(l.User) || !identifier.MatchString(l.Name) || !filepath.IsAbs(l.Socket) || filepath.Clean(l.Socket) != l.Socket {
		return errors.New("local metadata requires --db-user, --db-name and an absolute --db-socket")
	}
	if l.Engine == "postgresql" {
		if _, e := l.port(); e != nil {
			return e
		}
	}
	return nil
}
func (l Local) port() (uint16, error) {
	s := filepath.Base(l.Socket)
	n, e := strconv.ParseUint(strings.TrimPrefix(s, ".s.PGSQL."), 10, 16)
	if e != nil || n == 0 || !strings.HasPrefix(s, ".s.PGSQL.") {
		return 0, errors.New("expected PostgreSQL socket ending .s.PGSQL.PORT")
	}
	return uint16(n), nil
}

type unixOnly string

func (u unixOnly) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "unix" || addr != string(u) {
		return nil, errors.New("connection outside approved socket refused")
	}
	return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", addr)
}
func (u unixOnly) Dial(n, a string) (net.Conn, error) {
	return u.DialContext(context.Background(), n, a)
}
func (u unixOnly) DialTimeout(n, a string, t time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	return u.DialContext(ctx, n, a)
}

// A driver may be waiting for a greeting before database/sql can cancel a
// statement. Tie every approved connection to the entire snapshot lifetime.
type scopedSocket struct {
	target   unixOnly
	lifetime context.Context
}

func (s scopedSocket) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := s.lifetime.Err(); err != nil {
		return nil, err
	}
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.lifetime, cancel)
	defer stop()
	conn, err := s.target.DialContext(dial, network, addr)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(s.lifetime, func() { conn.Close() })
	return conn, nil
}
func (s scopedSocket) Dial(network, addr string) (net.Conn, error) {
	return s.DialContext(s.lifetime, network, addr)
}
func (s scopedSocket) DialTimeout(network, addr string, t time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(s.lifetime, t)
	defer cancel()
	return s.DialContext(ctx, network, addr)
}

type silent struct{}

func (silent) Print(...any) {}
func (l Local) connector(ctx context.Context) (driver.Connector, error) {
	if err := l.Check(); err != nil {
		return nil, err
	}
	local := scopedSocket{target: unixOnly(l.Socket), lifetime: ctx}
	if l.Engine == "postgresql" {
		port, _ := l.port()
		c, e := pq.NewConnectorConfig(pq.Config{Host: filepath.Dir(l.Socket), Port: port, User: l.User, Database: l.Name, ApplicationName: "piperroot", ConnectTimeout: 3 * time.Second, Passfile: os.DevNull + "/disabled", SSLMode: pq.SSLModeDisable, MinProtocolVersion: pq.ProtocolVersion30, MaxProtocolVersion: pq.ProtocolVersion30, Options: "-c default_transaction_read_only=on -c default_transaction_isolation=repeatable\\ read -c lock_timeout=500 -c statement_timeout=3000 -c search_path=pg_catalog", TargetSessionAttrs: pq.TargetSessionAttrsAny})
		if e != nil {
			return nil, e
		}
		c.Dialer(local)
		return c, nil
	}
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = l.Socket
	cfg.User = l.User
	cfg.DBName = l.Name
	cfg.DialFunc = local.DialContext
	cfg.Timeout = 3 * time.Second
	cfg.ReadTimeout = 3 * time.Second
	cfg.WriteTimeout = 3 * time.Second
	cfg.MaxAllowedPacket = 1 << 20
	cfg.Logger = silent{}
	return mysql.NewConnector(cfg)
}
func (l Local) queries() []string {
	if l.Engine == "postgresql" {
		return []string{
			"SELECT 'role', rolname, CASE WHEN rolsuper THEN 'administrator' ELSE 'regular' END FROM pg_catalog.pg_roles LIMIT 1001",
			"SELECT 'membership', u.rolname, g.rolname, pg_catalog.pg_get_userbyid(m.grantor), m.admin_option::text, COALESCE(pg_catalog.to_jsonb(m)->>'inherit_option','unknown'), COALESCE(pg_catalog.to_jsonb(m)->>'set_option','unknown') FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles u ON u.oid=m.member JOIN pg_catalog.pg_roles g ON g.oid=m.roleid LIMIT 1001",
			"SELECT 'role_flag', rolname, concat_ws(',', CASE WHEN rolcreaterole THEN 'create_role' END, CASE WHEN rolcreatedb THEN 'create_db' END, CASE WHEN rolreplication THEN 'replication' END, CASE WHEN rolbypassrls THEN 'bypass_rls' END) FROM pg_catalog.pg_roles WHERE rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls LIMIT 1001",
			"SELECT 'owner', datname, pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname=current_database() LIMIT 1001",
			"SELECT 'extension', extname, extversion FROM pg_catalog.pg_extension LIMIT 1001",
			"SELECT 'trigger', tgname, tgenabled::text FROM pg_catalog.pg_trigger WHERE NOT tgisinternal LIMIT 1001",
			"SELECT 'routine', routine_name, security_type FROM information_schema.routines WHERE routine_schema NOT IN ('pg_catalog','information_schema') LIMIT 1001",
			"SELECT 'logging', name, setting FROM pg_catalog.pg_settings WHERE name IN ('log_statement','logging_collector','log_connections','pgaudit.log') LIMIT 1001",
		}
	}
	return []string{
		"SELECT 'privilege', GRANTEE, PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES LIMIT 1001",
		"SELECT 'schema_privilege', GRANTEE, PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES WHERE TABLE_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'table_privilege', CONCAT(GRANTEE,'/',TABLE_NAME), PRIVILEGE_TYPE FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'view', TABLE_NAME, SECURITY_TYPE FROM information_schema.VIEWS WHERE TABLE_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'trigger', TRIGGER_NAME, EVENT_MANIPULATION FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'routine', ROUTINE_NAME, SECURITY_TYPE FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'job', EVENT_NAME, STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA = DATABASE() LIMIT 1001",
		"SELECT 'plugin', PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS LIMIT 1001",
	}
}

// Only local peer/socket authentication. No DSNs, shell commands or operator-provided SQL.
func (l Local) Snapshot(ctx context.Context, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("database metadata size limit")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connector, e := l.connector(ctx)
	if e != nil {
		return nil, e
	}
	st, e := os.Lstat(l.Socket)
	if e != nil || st.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("selected database socket unavailable")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	defer db.Close()
	tx, e := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return nil, errors.New("read-only session unavailable. Check local socket authentication and permissions")
	}
	defer tx.Rollback()
	var b bytes.Buffer
	var problems []string
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, errors.New("snapshot identifier unavailable")
	}
	snapshotID := hex.EncodeToString(id[:])
queries:
	for _, q := range l.queries() {
		if ctx.Err() != nil {
			problems = append(problems, "metadata collection interrupted")
			break
		}
		rows, err := tx.QueryContext(ctx, q)
		if err != nil {
			problems = append(problems, "stopped at unavailable metadata query "+strings.Fields(q)[1])
			break
		}
		n := 0
		for rows.Next() {
			n++
			if n > 1000 {
				problems = append(problems, "metadata row limit")
				break
			}
			var kind, name, value, grantor, admin, inherit, setRole string
			columns := []any{&kind, &name, &value}
			membership := strings.HasPrefix(q, "SELECT 'membership',")
			if membership {
				columns = append(columns, &grantor, &admin, &inherit, &setRole)
			}
			if err = rows.Scan(columns...); err != nil {
				problems = append(problems, "invalid metadata row")
				break
			}
			record := map[string]string{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "action": "metadata." + kind, "object": name, "attribute": value, "database": l.Name, "snapshot_id": snapshotID}
			if membership {
				record["grantor"], record["admin_option"], record["inherit_option"], record["set_option"] = grantor, admin, inherit, setRole
			}
			line, _ := json.Marshal(record)
			if int64(b.Len()+len(line)+1) > min(limit, 4<<20) {
				rows.Close()
				problems = append(problems, "database metadata size limit")
				break queries
			}
			b.Write(line)
			b.WriteByte('\n')
		}
		if err := rows.Close(); err != nil || rows.Err() != nil {
			problems = append(problems, "incomplete result")
			break
		}
	}
	if err := tx.Rollback(); err != nil {
		problems = append(problems, "read-only rollback unconfirmed")
	}
	if len(problems) > 0 {
		return b.Bytes(), errors.New(strings.Join(problems, ", "))
	}
	return b.Bytes(), nil
}
