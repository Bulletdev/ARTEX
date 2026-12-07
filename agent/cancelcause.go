package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"User paused the task via the task control endpoint (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; running intents return to frontier(open) and will be re-claimed and re-executed from scratch after the task resumes")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrating agent paused the task",
		"Orchestrating agent called pause_task to pause this task. This Planner/Worker run was actively cancelled; running intents return to frontier(open) and will re-execute after resume")
	AbortTaskDeleted = cause("task_deleted", "Task deleted",
		"Task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled the running Planner, Worker, and Main Agent for this task; results from this run will not be used")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored task pause state",
		"Backend restored the task's paused state from the database on startup. This run was cancelled; under normal conditions no agents are running during the restore phase")
	AbortGoalMet = cause("goal_met", "Planner determined task goal achieved",
		"Planner determined the task goal has been achieved and set the task to done, then cancelled still-running Workers; these intents are marked stopped, not failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout settle drain exhausted",
		"After the task reached its timeout, it waited for running Workers to gracefully finish, but the 90-second drain grace period was not enough, so a hard cancel was performed; intents are marked exhausted, facts and assets already written during the settle phase are preserved")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"Planner called kill_work to actively terminate this intent, typically because the direction went off-track or no longer has value; the intent is marked stopped and will not be automatically re-claimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"User paused the running Worker. This call was cancelled and the intent transitions to paused; all registered intents, facts, findings, and activity records are preserved and will re-execute from scratch after resume")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"User deleted the running Worker. This call was cancelled; after the Worker exits its write section, the server handles the intent per the user's chosen deletion mode - soft delete only marks it as deleted and preserves all outputs, hard delete cascades to remove the intent and downstream nodes solely supported by it")
	AbortWorkFinished = cause("work_finished", "Worker finished normally",
		"Worker finished normally; the engine released its context resources in detachWork. This is not a run interruption; if it appears in an interruption message, it indicates a race between cancel and cleanup events")
	AbortPausedRaceGuard = cause("paused_race_guard", "New run rejected while task is paused",
		"While the task is paused, the engine refuses to issue a new execution context, preventing a race between claim and pause from letting Workers continue starting; already claimed intents return to frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this chat turn",
		"User clicked stop, actively aborting this Main Agent or conversation agent run. Activity records already produced are preserved; you can continue sending the next message")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause aborted Main Agent chat",
		"When the user paused the task, the running Main Agent chat was also synchronously cancelled. Activity records already produced are preserved; resuming the task will not automatically replay this turn's messages")
	AbortChatTurnFinished = cause("chat_turn_finished", "Chat turn finished normally",
		"This chat turn finished normally; the server is releasing this turn's context resources. This is not a run interruption; if it appears in an interruption message, it indicates a race between cancel and cleanup events")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process shutting down",
		"Backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running agents will be cancelled; after restart, leftover running intents are reset to open and re-executed")
	AbortRunHardTimeout = cause("run_hard_timeout", "Run hard timeout backstop triggered",
		"Single run exceeded the soft wall-clock budget plus additional grace, indicating a model request or tool call has not returned for too long, preventing normal turn-boundary cleanup. Check the last unreturned tool call before interruption")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached deadline",
			"Upstream context reached deadline, but the setter did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller did not attach a named cause",
			"Upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register the cause in agent/cancelcause.go and wire it to the cancel site", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
