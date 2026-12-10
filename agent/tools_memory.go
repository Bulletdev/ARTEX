package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// companyMemoryResolve resolves a company id from an explicit id, or by asset id /
// host. Returns 0 when it cannot resolve.
func (t *ToolSet) companyMemoryResolve(companyID, assetID int64, host string) int64 {
	if companyID > 0 {
		return companyID
	}
	if t.cs == nil {
		return 0
	}
	if assetID > 0 && t.as != nil {
		if as, _ := t.as.GetByIDs([]int64{assetID}); len(as) > 0 && as[0].CompanyID != nil {
			return *as[0].CompanyID
		}
	}
	if host != "" {
		if ids, _ := t.cs.Memory().CompanyIDsForHost(host); len(ids) > 0 {
			return ids[0]
		}
	}
	return 0
}

// remember persists a durable, cross-task company memory entry (technique that
// worked or was fenced off, endpoint, bundle, credential, pivot, conclusion).
func (t *ToolSet) remember() actool.CoreTool {
	return writeTool(
		"remember",
		"Persist a durable [company-level] memory entry so FUTURE tasks against the same company inherit it (survives sessions). "+
			"Use for: techniques that worked, techniques FENCED OUT (state=negative — so future work does not repeat them), "+
			"discovered endpoints/bundles, credentials/accounts, pivot leads, and conclusions. "+
			"Identify the company with company_id, or asset_id, or host (URL/host resolved against company scope).",
		obj(map[string]any{
			"kind":       str("technique | endpoint | bundle | credential | pivot | conclusion | note"),
			"state":      str("valid (worked/confirmed) | negative (fenced out — did NOT work) | candidate. Default valid."),
			"title":      str("Short one-line memory (required). Ex: 'IDOR on GET /api/v1/invoices/{id} (no ownership check)'"),
			"detail":     str("Reproduction/PoC detail, evidence, conditions (optional but recommended)"),
			"company_id": intp("Company id (optional if asset_id/host given)"),
			"asset_id":   intp("Asset id to infer company + anchor (optional)"),
			"host":       str("URL or host of an in-scope target, resolved to its company (optional)"),
			"confidence": intp("0-100 (default 50)"),
		}, "kind", "title"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("remember not available: CompanyStore not initialized"), nil
			}
			var a struct {
				Kind       string `json:"kind"`
				State      string `json:"state"`
				Title      string `json:"title"`
				Detail     string `json:"detail"`
				CompanyID  int64  `json:"company_id"`
				AssetID    int64  `json:"asset_id"`
				Host       string `json:"host"`
				Confidence int    `json:"confidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			companyID := t.companyMemoryResolve(a.CompanyID, a.AssetID, a.Host)
			if companyID == 0 {
				return actool.Errorf("could not resolve company: provide company_id, an in-scope asset_id, or host"), nil
			}
			m := db.CompanyMemory{CompanyID: companyID, Kind: a.Kind, State: a.State, Title: a.Title, Detail: a.Detail, Confidence: a.Confidence}
			if a.AssetID > 0 {
				m.AssetID = &a.AssetID
			}
			if t.taskID > 0 {
				m.TaskID = &t.taskID
			}
			id, err := t.cs.Memory().Add(m)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": id, "company_id": companyID})
		},
	)
}

// recallCompany reads persisted company memory before/during work.
func (t *ToolSet) recallCompany() actool.CoreTool {
	return readTool(
		"recall_company",
		"Read persisted [company-level] memory from earlier tasks before choosing techniques: what worked, what was FENCED OUT (negative), known endpoints/bundles/credentials/pivots. "+
			"Identify the company with company_id, asset_id, or host. Filter by kind/state optionally.",
		obj(map[string]any{
			"company_id": intp("Company id (optional if asset_id/host given)"),
			"asset_id":   intp("Asset id to infer company (optional)"),
			"host":       str("URL/host resolved to its company (optional)"),
			"kind":       str("Filter by kind (optional)"),
			"state":      str("Filter by state: valid|negative|candidate (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("recall_company not available: CompanyStore not initialized"), nil
			}
			var a struct {
				CompanyID int64  `json:"company_id"`
				AssetID   int64  `json:"asset_id"`
				Host      string `json:"host"`
				Kind      string `json:"kind"`
				State     string `json:"state"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			companyID := t.companyMemoryResolve(a.CompanyID, a.AssetID, a.Host)
			if companyID == 0 {
				return actool.Errorf("could not resolve company: provide company_id, an in-scope asset_id, or host"), nil
			}
			items, err := t.cs.Memory().List(companyID, strings.TrimSpace(a.Kind), strings.TrimSpace(a.State), 0)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"company_id": companyID, "count": len(items), "memories": items})
		},
	)
}
