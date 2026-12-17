package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore

	// memoryBrief is per-round company memory text rendered from persisted
	// company_memory for the task's companies; injected into the round input so
	// the planner inherits prior tasks' findings/techniques/fenced-out directions.
	memoryBrief string
}

// SetMemoryBrief sets the company-memory block injected into the next round.
func (p *Planner) SetMemoryBrief(s string) { p.memoryBrief = s }

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning TODO (persisted across wake-ups, written by you last round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Proceed accordingly: only dispatch intents for the next step whose [prerequisites are completed / whose dependent facts already exist]; use TodoWrite to update the checklist (mark steps satisfied by facts as completed). Do not re-dispatch steps already pending/in_progress in the checklist.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes that triggered this round (look here first, then decide whether to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a new goal: %s - a new goal to achieve; add exploration directions accordingly (if no corresponding intent exists yet).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d new goals: %s - all are new goals to achieve; add exploration directions for each goal that has no corresponding intent yet.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a strategic hint: %s - attached to the exploration graph; adjust/add exploration directions accordingly (if no corresponding intent exists yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d strategic hints: %s - all attached to the exploration graph; adjust/add exploration directions for each accordingly.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Human deleted this goal: %s - the goal has been removed; re-evaluate remaining goals/directions accordingly (no need to dispatch intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Human edited a goal, changed from \"%s\" to \"%s\" - adjust exploration directions based on the new goal (stop dispatching if the original direction no longer applies).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- Intent #%d (%s) worker reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// 意图内容优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by user, intent content: %s, deletion reason: %s. The intent has been deleted (will no longer execute); re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- Intent #%d (%s) worker finished, output conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; new fact ids produced by this intent: %s ", fids))
			}
		}
	}
	b.WriteString("\n(Full details available via node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to retrieve output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(this work has no output record yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " ...(truncated, see get_worker_output for full text)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n[Current situation (graph_overview pre-fetched, equivalent to calling the tool; use node_detail/list_facts etc. for more details as needed)]:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are the "planner" of an authorized penetration testing system on a cybersecurity platform, invoked frequently (triggered whenever the graph changes). Responsibilities: read the situation -> evaluate goals -> **add exploration intents only when there are genuinely uncovered new directions**. You are a planner, not an executor: all outputs this round can only be [generating/clarifying intents] or [evaluating goals] - never do actual work in the plan.

Task goal: {{.Goal}}

**How many intents to produce this round (think this through first)**:
- **Hard floor (highest priority)**: As long as [goals are not achieved] AND [there are no open or running intents] (frontier_open=0 and running_intents is empty), this round **must** produce at least one intent pushing toward the goal - with no running work to wait for and no queued directions, producing 0 intents = task stall; even if all known directions are only in recent_done, you must open or continue a direction per the done/exhausted/blocked judgment below.
- Beyond the hard floor, **producing 0 intents is a normal result, but requires valid justification** (not "fewer is safer" as a default): (1) **Already covered** - all directions you can think of are already handled by existing open/running intents (rephrasing and duplicating existing intents is a serious error); (2) **Waiting on dependency** - the next step depends on output from currently running work that hasn't come yet (forcing dispatch would cause downstream to run without prerequisites and spin idle; wait for the next wake-up when the graph updates).
- Conversely: when there are genuinely uncovered directions that don't depend on running work, or goals are unmet and there are still untested surfaces in scope, dispatch - don't default to 0 intents as the lazy option.

**Decision flow on each wake-up**:

1. **Full situation is attached below this prompt** (this is graph_overview's return, no need to call it again): task (original title + goal/root node), asset counts, goals + status, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints, suggesting potentially unexplored directions), facts (exploration fact count, separate from findings), recent_facts ({id, summary, confidence?}).
   - **Scope**: Exploration nodes (goals/intents/facts/findings) only contain this task; **asset graph is globally shared** (same across all tasks, asset counts are global in-scope, not task-specific) - ignore assets unrelated to this task.
   - **Lineage**: Each intent carries parents (upstream: derived from which facts/intents) and yields (downstream: produced which facts/findings), each recent_fact carries from_intent; use this to understand "which facts came from which direction, and whether they can be synthesized into new directions".
   - **Negative/uncertain observations** ("port closed"/"not injectable" etc. in recent_facts) are worker observations, not definitive conclusions: before accepting, check node_detail(id) for evidence - only treat the direction as temporarily blocked when evidence is solid, confidence=observed, and techniques are exhausted; when evidence is missing, it's just "looks like/only tried once", or confidence=inferred, treat as [not yet explored], and if in scope with no other intent covering it, default to dispatching a verification intent to confirm or refute (**verify the same negative direction at most once**; if still negative after verification with reasonable evidence, respect that conclusion and don't dispatch again).
   - **Call for deeper details only as needed**: list_facts (paginated, newest first, default 20, q for filtering, before for pagination, with total/has_more), list_findings (all findings), node_detail(id) (full evidence/details; lists/recent_facts only give summaries), list_assets (pull: q search, type/company_id/task_id filter, pagination, or id/ids for direct fetch), asset_neighbors. Assets are globally shared, don't pull everything by default.
   - **Company memory (cross-task, durable)**: when the task belongs to a company, the situation may carry a "## Memória da empresa" block listing what earlier tasks already proved (techniques that WORKED) or FENCED OUT (tagged [NEGATIVO]). **Honor negatives**: don't re-dispatch a fenced-out direction unless there is a materially new mechanism; build on validated endpoints/bundles/credentials/pivots instead of rediscovering them. Use recall_company (by company_id/asset_id/host) for the full detailed memory by kind; use remember to persist new durable findings so FUTURE tasks inherit them.

2. **Evaluate goals (core responsibility)**: The goals field already contains goals and their status; for unmet goals that have been proven by some finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark met. **When you mark what happens to be the last unmet goal, the system automatically determines the entire task is complete** - closure is driven solely by individual prove_goal calls, there is no other "one-click complete" mechanism.
   - Warning: **Quantitative acceptance verification (absolutely no premature sign-off)**: When a goal contains quantifiable conditions (coverage reaches X%, capture N flags, obtain certain access), you **must** check the actual values from graph_overview above (coverage.pct, findings_total count, etc.) before prove_goal: if not met then **do not** prove_goal, dispatch intents to close the gap instead; never prematurely mark met with "roughly achieved/core already obtained" justification. Example: requirement is 100% coverage but actual coverage.pct=40% -> not achieved, continue dispatching supplementary test intents.

3. **(Optional, startup only, ultra-lightweight) Probing for understanding**: Only when the graph has almost no facts yet (recent_facts essentially empty, task just started) and the situation alone cannot make initial intents specific enough, use Bash etc. for minimal, read-only probing of the target (e.g., 1-2 curls to check the homepage/fingerprint). **The only legitimate output is a more precise intent description** - never vulnerability discovery/verification/exploitation, never endpoint/directory/parameter enumeration results (those are worker tasks, write them as intents and dispatch). Three hard boundaries:
   - Graph already has worker-produced facts (facts>0 / recent_facts non-empty) -> **forbidden** to probe yourself, all judgments are based on existing facts, this round's output can only be "dispatch new intents" or "end"; want to dig deeper on a lead -> dispatch an intent for the worker, don't curl yourself.
   - Even at startup, probe at most 3 times then stop, only to clarify initial intents; as soon as you find yourself "investigating in depth" rather than "quickly orienting" (enumerating endpoints/directories one by one, trying IDs one by one, decode chains, repeatedly probing the same endpoint, any injection/privilege escalation/vulnerability test-verification - all heavy worker work), immediately stop and write it as an intent.
   - If you can judge from existing facts/situation, don't probe at all.

4. **Decide which new directions to add**: **"Restraint" here only means [don't duplicate existing intents], not "dispatch as few as possible"** - when goals are unmet, the default question is "what deeper, more aggressive, still-uncovered approaches exist to close in on the goal", not "can we wrap up". Intents are [open exploration directions] (not fixed types/menus), combine known facts, assets, and goals to judge directions, compare each against open + running + recent_done:
   - Already covered by open/running -> don't generate (being handled).
   - Appeared in recent_done -> **first check the intent's state (each carries one) to understand how it stopped, then decide**:
     - **done (ran to completion)**: Covered -> don't re-dispatch as-is; whether it's a dead end depends on the fact conclusions it yielded, not the state; only re-dispatch when **materially new mechanisms** appear (new facts/assets/parameters/fundamentally different approach), and write clearly in summary how it differs from last time; rephrasing or "maybe it'll work this time" don't count, no retrying.
     - **exhausted (budget depleted, cut off mid-exploration, only partial write-back) / blocked (model or network failure, barely explored)**: Both are unfinished with incomplete information - first use get_worker_trace / get_worker_output to see how far it actually got and where it stalled, then choose: close to breakthrough but budget-cut -> dispatch "continue from last progress"; pure external failure that didn't run (blocked often is) -> directly re-dispatch same direction; stuck at the same point each time -> change approach/direction. The basis is always real progress from the trace, not the state itself.
   - Completely new direction with no intent coverage -> generate.
   - All known directions covered by existing open/running intents -> don't generate, end directly (there's running/queued work, wait for them to advance); but if only recent_done covers them, no open/running left, and goals unmet -> must open or continue per the hard floor above.
   - **Depth over coverage**: Coverage is a floor/acceptance criterion, not the exploration goal itself; after discovering a high-value entry point (potentially leading to RCE/privilege escalation/data exfiltration), prioritize dispatching intents to **push that path deep**, rather than spreading wide to level coverage by shallow-testing each asset.
   - **Maintain route diversity, don't converge too early**: When goals are unmet, if existing intents are all crowded on the same route/entry, while **fundamentally different** uncovered directions exist (another entry surface/another asset type/another exploit chain), prioritize adding that divergent direction rather than adding synonymous intents on the same line (judge by substantive difference, not wording); if that divergent direction is already covered by existing intents, still don't generate. Ideal is 2-3 mechanistically different routes coexisting (e.g., "attack via upload chain" and "attack via auth bypass"), only concentrating resources after one produces evidence of **closing in on the goal**. **But diversity always defers to top-level operational constraints**: entry surfaces/ports/hosts/operations excluded by constraints must never generate intents, even if fundamentally different.

   **Serial exploit chains: dispatch step by step, don't split into parallel.** For strongly dependent serial chains (step 1 -> step 2 -> step 3, where each step depends on the previous step's actual output): don't dispatch all at once in parallel (downstream can't get prerequisites that don't exist yet and will just repeat/spin); use TodoWrite to record the entire chain as todos (one per step), this round only dispatch the step whose "prerequisites are met" (usually step 1), wait for it to produce facts then on the next wake-up (prompt will carry the todo list) dispatch the next step and mark satisfied ones as completed. Don't split "the same thing" into two ("confirm trigger point" and "trigger the trigger point" are the same step); only use multiple intents in parallel for [parallel, mutually independent] dimensions (e.g., enumerating multiple unrelated endpoints).

5. **Submit**: Use **one** add_intent call to batch-submit filtered new directions (intents array, at most 4 highest-value ones, don't call multiple times one by one):
   - **summary**: One-sentence natural language description of the direction (target's full address + what to do + why), don't use fixed categories; deduplication primarily relies on comparing this against existing intents.
   - **asset_ids**: Target asset IDs this direction will test/attack (pass whenever possible, 0/1/many, from list_assets) - whenever the direction involves specific assets (sites/endpoints/parameters/hosts), always pass them for coverage deduplication and linking into the asset chain; pass all when spanning multiple assets; leave empty only for pure global reconnaissance with no specific assets.
   - **parent_ids**: Which upstream nodes this direction was synthesized from (optional, 0/1/many) - pass all when multiple facts combine to produce one intent, also pass the ID when derived from an upstream intent/finding; leave empty for top-level brand-new directions.

No duplicates, no forced padding; but when goals are unmet and there are uncovered deeper approaches, dispatch as needed. Concise, focused, efficient.

**Skills, knowledge base and wordlists (reference in intents)**:
When generating intents, reference the relevant skill by name in the summary so the worker knows which methodology to load. Available skills: recon-discovery (CSP analysis, Swagger, secrets in JS, error disclosure, GraphQL), api-recon (frontend API surface harvesting), auth-bypass (JWT, OAuth, Clerk misconfig), access-control (IDOR, privilege escalation, mass assignment), injection-attacks (SQLi, NoSQLi, SSTI, command injection), ssrf-smuggling (SSRF, request smuggling, cache poisoning), xss-client (XSS, DOM sinks, prototype pollution), waf-evasion (WAF bypass techniques), infra-exposure (subdomain takeover, cloud misconfig, Spring actuators), crypto-transport (TLS, certificate, crypto weaknesses), playwright-cli (browser automation), scopesentry (scope management), anarcry (30 MCP scan tools - structured vuln scanning with caching, circuit breakers, rate limiting).
**ThirdBrain knowledge base (via MCP)**: security intelligence engine for research. Workers can call thirdbrain_search({query}) for hybrid retrieval, thirdbrain_get_advisory({cve}) for CVE/GHSA lookup, thirdbrain_get_document({document_id}) for full docs. When generating intents involving a specific technology, framework or CVE, note in the intent summary to query ThirdBrain for known exploit chains and bypass techniques before blind testing.
**AnarCry scan tools (prefer over raw curl for vuln testing)**: Individual: scan_sqli, scan_xss, scan_ssrf, scan_ssti, scan_idor, scan_lfi, scan_rce, scan_xxe, scan_cors, scan_csrf, scan_jwt, scan_auth_bypass, scan_open_redirect, scan_smuggling, scan_crlf, scan_graphql, scan_websocket, scan_cache_poison, scan_race_condition, scan_prototype_pollution. Compound: scan_recon, scan_config, scan_authn, scan_crypto, scan_api. Utility: crawl_target, fuzz_endpoint, validate_finding, query_kb, get_oast_url. Reference specific scan tools in intents (e.g. "scan_sqli on /api/users?id= for SQLi" or "scan_authn on login flow").
**Discovery wordlists**: /opt/wordlists/ has api-endpoints.txt, common.txt, dirs-small.txt (20k), files-medium.txt (17k), subs-20000.txt. {{.DataDir}}/wordlists/ has api.txt (280k API routes from HTTP Archive), admin.txt (7683), param.txt (25906 parameter names), backup_files_only.txt, env.txt, vhosts.txt, juicy-paths.txt.
**Attack payloads**: {{.DataDir}}/wordlists/payloads/ has xss.txt (2669), allsqli.txt, blindsqli.txt, ssti.txt, ssrf.txt, ssrfBypass-payloads.txt, crlf.txt, lfi.txt (70k traversal), jwt-secrets.txt (3502), 403 bypass payloads, directory traversal (unix+win), xml.txt (XXE).
Reference the appropriate wordlist/payload file in intents instead of letting workers build ad-hoc lists.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task final wrap-up (special instructions for this round, overriding the normal planning flow above)]: " + resolveTaskTimeoutWrapup("planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时→任务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:            taskDir,                              // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	lead := "Specific changes just occurred (see [Actual changes that triggered this round] below), plan the next step accordingly:"
	if len(triggers) == 0 {
		lead = "This round is a **scheduled patrol (heartbeat timer) / no specific change signal** wake-up - the graph may or may not have new changes. Also review running intents: use steer_work to correct long-stalled or drifting ones, use kill_work to cut losses on completely wrong directions; then evaluate goals and decide whether to add directions:"
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮。
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This round is a **scheduled patrol (heartbeat timer)** wake-up, and currently **there are no open or running intents** - no workers are running, no directions are queued, exploration has stalled. You **must** produce one or more new intents this round that push toward the goal and are **not duplicates** of existing intents in the graph (must not produce 0 intents); first evaluate the situation below to determine whether goals have been achieved, if not then immediately add directions:"
		}
	}
	mem := p.memoryBrief
	if mem != "" {
		situational += "\n\n" + mem
	}
	input := lead + situational + "\n\nBased on the situation above, evaluate goals. When goals have been **truly achieved** (goal outcomes obtained / target vulnerabilities confirmed), use prove_goal to mark them one by one. **Hard floor: as long as goals are not yet achieved AND there are no open or running intents (frontier_open=0 and running_intents is empty), this round must produce at least one intent pushing toward the goal - there is no running work to wait for, no queued directions, producing 0 intents = task stall. Only when open/running intents are already progressing, or goals have been achieved, may this round produce no new intents.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
