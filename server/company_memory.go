package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) companyMemoryStore() *db.CompanyMemoryStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.CompanyMemory()
}

// GET /api/companies/{id}/memory?kind=&state=
func (s *Server) listCompanyMemory(w http.ResponseWriter, r *http.Request) {
	ms := s.companyMemoryStore()
	if ms == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind != "" {
		if _, err := db.NormalizeMemoryKind(kind); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	items, err := ms.List(id, kind, state, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, items)
}

// POST /api/companies/{id}/memory
func (s *Server) addCompanyMemory(w http.ResponseWriter, r *http.Request) {
	ms := s.companyMemoryStore()
	if ms == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Kind       string  `json:"kind"`
		State      string  `json:"state"`
		Title      string  `json:"title"`
		Detail     string  `json:"detail"`
		AssetID    *int64  `json:"asset_id"`
		TaskID     *int64  `json:"task_id"`
		Confidence *int    `json:"confidence"`
		// Host lets callers attach by URL/host instead of explicit company id.
		Host string `json:"host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	conf := 50
	if req.Confidence != nil {
		conf = *req.Confidence
	}
	m := db.CompanyMemory{
		CompanyID: id, Kind: req.Kind, State: req.State, Title: req.Title,
		Detail: req.Detail, AssetID: req.AssetID, TaskID: req.TaskID, Confidence: conf,
	}
	newID, err := ms.Add(m)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": newID})
}

// PATCH /api/companies/memory/{id}
func (s *Server) updateCompanyMemory(w http.ResponseWriter, r *http.Request) {
	ms := s.companyMemoryStore()
	if ms == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Title      *string `json:"title"`
		Detail     *string `json:"detail"`
		State      *string `json:"state"`
		Confidence *int    `json:"confidence"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if err := ms.Update(id, req.Title, req.Detail, req.State, req.Confidence); err != nil {
		if errors.Is(err, db.ErrCompanyMemoryNotFound) {
			writeErr(w, 404, "not found")
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"updated": true})
}

// DELETE /api/companies/memory/{id}
func (s *Server) deleteCompanyMemory(w http.ResponseWriter, r *http.Request) {
	ms := s.companyMemoryStore()
	if ms == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := ms.Delete(id); err != nil {
		if errors.Is(err, db.ErrCompanyMemoryNotFound) {
			writeErr(w, 404, "not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}
