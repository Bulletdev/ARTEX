package db

import (
	"fmt"
	"strings"
)

// =====================================================================
// 公司级作战记忆（跨任务/跨会话持久化）
// =====================================================================

// CompanyMemory is one row of company_memory.
type CompanyMemory struct {
	ID         int64  `json:"id"`
	CompanyID  int64  `json:"company_id"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	AssetID    *int64 `json:"asset_id,omitempty"`
	TaskID     *int64 `json:"task_id,omitempty"`
	Confidence int    `json:"confidence"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// CompanyMemoryStore operates on company_memory.
type CompanyMemoryStore struct{ db *DB }

// CompanyMemory returns the memory store.
func (d *DB) CompanyMemory() *CompanyMemoryStore { return &CompanyMemoryStore{db: d} }

// CompanyIDsForHost resolves company ids for a host via the memory store's DB.
func (s *CompanyMemoryStore) CompanyIDsForHost(host string) ([]int64, error) {
	return s.db.CompanyIDsForHost(host)
}

var ErrCompanyMemoryNotFound = fmt.Errorf("company memory not found")

var validMemoryKinds = map[string]bool{
	"technique": true, "endpoint": true, "bundle": true,
	"credential": true, "pivot": true, "conclusion": true, "note": true,
}
var validMemoryStates = map[string]bool{"valid": true, "negative": true, "candidate": true}

// NormalizeKind validates/canonicalizes a kind.
func NormalizeMemoryKind(k string) (string, error) {
	k = strings.ToLower(strings.TrimSpace(k))
	if !validMemoryKinds[k] {
		return "", fmt.Errorf("invalid kind %q (technique|endpoint|bundle|credential|pivot|conclusion|note)", k)
	}
	return k, nil
}

// NormalizeMemoryState validates/canonicalizes a state.
func NormalizeMemoryState(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "valid", nil
	}
	if !validMemoryStates[s] {
		return "", fmt.Errorf("invalid state %q (valid|negative|candidate)", s)
	}
	return s, nil
}

// CompanyIDsForHost resolves company ids owning a given host (by asset, or by
// scope membership), so agents can attach a memory entry from just a URL/host.
func (d *DB) CompanyIDsForHost(host string) ([]int64, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.SplitN(host, "/", 2)[0]
	host = strings.SplitN(host, ":", 2)[0]
	if host == "" {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT DISTINCT c.company_id FROM company_scope c
 WHERE c.kind='domain' AND ( $1 = c.domain OR $1 LIKE '%.' || c.domain )`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[int64]bool{}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// Add inserts a memory entry.
func (s *CompanyMemoryStore) Add(m CompanyMemory) (int64, error) {
	kind, err := NormalizeMemoryKind(m.Kind)
	if err != nil {
		return 0, err
	}
	state, err := NormalizeMemoryState(m.State)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(m.Title) == "" {
		return 0, fmt.Errorf("title required")
	}
	if m.Confidence <= 0 || m.Confidence > 100 {
		m.Confidence = 50
	}
	var id int64
	err = s.db.QueryRow(`
INSERT INTO company_memory(company_id, kind, state, title, detail, asset_id, task_id, confidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		m.CompanyID, kind, state, m.Title, m.Detail, m.AssetID, m.TaskID, m.Confidence).Scan(&id)
	return id, err
}

// Update patches mutable fields of an entry.
func (s *CompanyMemoryStore) Update(id int64, title, detail, state *string, confidence *int) error {
	if state != nil {
		ns, err := NormalizeMemoryState(*state)
		if err != nil {
			return err
		}
		*state = ns
	}
	res, err := s.db.Exec(`
UPDATE company_memory SET
  title = COALESCE($2, title),
  detail = COALESCE($3, detail),
  state = COALESCE($4, state),
  confidence = COALESCE($5, confidence)
WHERE id = $1`, id, title, detail, state, confidence)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrCompanyMemoryNotFound
	}
	return nil
}

// Delete removes an entry.
func (s *CompanyMemoryStore) Delete(id int64) error {
	res, err := s.db.Exec(`DELETE FROM company_memory WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrCompanyMemoryNotFound
	}
	return nil
}

// List returns entries for a company, optionally filtered by kind.
// negative=false includes fenced negatives too; pass state to narrow.
func (s *CompanyMemoryStore) List(companyID int64, kind, state string, limit int) ([]CompanyMemory, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	const q = `SELECT id, company_id, kind, state, title, detail, asset_id, task_id, confidence, created_at::text, updated_at::text
FROM company_memory WHERE company_id=$1 AND ($2 = '' OR kind = $2) AND ($3 = '' OR state = $3)
ORDER BY updated_at DESC LIMIT $4`
	rows, err := s.db.Query(q, companyID, kind, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CompanyMemory
	for rows.Next() {
		var m CompanyMemory
		if err := rows.Scan(&m.ID, &m.CompanyID, &m.Kind, &m.State, &m.Title, &m.Detail, &m.AssetID, &m.TaskID, &m.Confidence, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// RenderBrief renders memory entries of a set of companies as a compact text
// block for planner prompt injection. Empty on no data.
type memoryGroup struct {
	name  string
	lines []string
}

func formatMemoryLine(kind, state, title, detail string) string {
	tag := ""
	if state == "negative" {
		tag = " [NEGATIVO]"
	}
	line := fmt.Sprintf("  - (%s)%s %s", kind, tag, title)
	if detail != "" {
		line += " - " + detail
	}
	return line
}

func renderMemoryGroups(order []int64, groups map[int64]*memoryGroup) string {
	var b strings.Builder
	b.WriteString("## Memória da empresa (de testes anteriores - reaproveite, não repita o que já falhou sem motivo)\n")
	for _, cid := range order {
		g := groups[cid]
		fmt.Fprintf(&b, "### %s (#%d)\n", g.name, cid)
		for _, l := range g.lines {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

func (d *DB) RenderMemoryBrief(companyIDs []int64) (string, error) {
	if len(companyIDs) == 0 {
		return "", nil
	}
	rows, err := d.Query(`
SELECT m.company_id, co.name, m.kind, m.state, m.title, m.detail, m.confidence, m.id
FROM company_memory m JOIN companies co ON co.id = m.company_id
WHERE m.company_id = ANY($1::bigint[]) AND m.state <> 'candidate'
ORDER BY m.company_id, m.kind, m.updated_at DESC LIMIT 300`, companyIDs)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var order []int64
	groups := map[int64]*memoryGroup{}
	for rows.Next() {
		var cid int64
		var cname, kind, state, title, detail string
		var conf int
		var id int64
		if err := rows.Scan(&cid, &cname, &kind, &state, &title, &detail, &conf, &id); err != nil {
			return "", err
		}
		g := groups[cid]
		if g == nil {
			g = &memoryGroup{name: cname}
			groups[cid] = g
			order = append(order, cid)
		}
		g.lines = append(g.lines, formatMemoryLine(kind, state, title, detail))
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(order) == 0 {
		return "", nil
	}
	return renderMemoryGroups(order, groups), nil
}

