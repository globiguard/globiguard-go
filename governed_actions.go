package globiguard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"
)

const MaxExecutionAuthorizationTTL = 5 * time.Minute

type IdempotencyKeyInput struct {
	StableSeed    string
	ActionType    string
	ActorID       string
	PayloadSHA256 string
	WindowBucket  string
}

type GovernedActionsClient struct {
	Actions ActionsClient
	Audit   AuditClient
	Queue   QueueClient
}

func DeriveActionIdempotencyKey(input IdempotencyKeyInput) (string, error) {
	if input.StableSeed == "" {
		return "", &ConfigError{Message: "stableSeed must be a non-empty string."}
	}
	if input.ActionType == "" {
		return "", &ConfigError{Message: "actionType must be a non-empty string."}
	}
	payload, err := json.Marshal(struct {
		StableSeed    string `json:"stableSeed"`
		ActionType    string `json:"actionType"`
		ActorID       any    `json:"actorId"`
		PayloadSHA256 any    `json:"payloadSha256"`
		WindowBucket  any    `json:"windowBucket"`
	}{
		StableSeed:    input.StableSeed,
		ActionType:    input.ActionType,
		ActorID:       nilIfEmpty(input.ActorID),
		PayloadSHA256: nilIfEmpty(input.PayloadSHA256),
		WindowBucket:  nilIfEmpty(input.WindowBucket),
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return "gg_idem_" + hex.EncodeToString(digest[:])[:48], nil
}

func GenerateCorrelationID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func (c GovernedActionsClient) AuthorizeAction(ctx context.Context, request any, out any) error {
	return c.Actions.Authorize(ctx, request, out)
}

func (c GovernedActionsClient) AuthorizeActionOrThrow(ctx context.Context, request any) (map[string]any, error) {
	var decision map[string]any
	if err := c.Actions.Authorize(ctx, request, &decision); err != nil {
		return nil, err
	}
	return requireExecutableDecision(decision, isDryRun(request), time.Now())
}

func requireExecutableDecision(decision map[string]any, simulation bool, now time.Time) (map[string]any, error) {
	switch stringValue(decision["decision"]) {
	case "BLOCK":
		return nil, &AuthorityError{
			Kind:            "POLICY_BLOCKED",
			Message:         "GlobiGuard blocked the governed action.",
			AuthorizationID: stringValue(decision["authorizationId"]),
			QueueEntryID:    stringValue(decision["queueEntryId"]),
			SafeDetails: map[string]any{
				"decision": decision["decision"],
				"reason":   decision["reason"],
			},
		}
	case "QUEUE":
		return nil, &AuthorityError{
			Kind:            "QUEUED_FOR_REVIEW",
			Message:         "GlobiGuard queued the governed action for review; do not perform the downstream business action yet.",
			AuthorizationID: stringValue(decision["authorizationId"]),
			QueueEntryID:    stringValue(decision["queueEntryId"]),
			SafeDetails: map[string]any{
				"decision":      decision["decision"],
				"approvalState": decision["approvalState"],
			},
		}
	case "MODIFY":
		return nil, nonExecutableAuthorization(decision, "MODIFICATIONS_REQUIRE_REAUTHORIZATION", "Apply modifications through a typed handler and reauthorize the exact resulting action before execution.")
	case "ALLOW":
		if simulation {
			return nil, nonExecutableAuthorization(decision, "DRY_RUN_ONLY", "A dry-run decision is not an execution permit. Reauthorize with dryRun disabled.")
		}
		executable, explicit := decision["executable"].(bool)
		if !explicit || !executable || stringValue(decision["nextAction"]) != "EXECUTE_EXACT_ACTION_ONCE" {
			return nil, nonExecutableAuthorization(decision, "CONTROL_PLANE_MARKED_NON_EXECUTABLE", "The control plane marked this response as non-executable. Reauthorize before execution.")
		}
		approvalState := stringValue(decision["approvalState"])
		if approvalState != "NOT_REQUIRED" && approvalState != "APPROVED" {
			return nil, nonExecutableAuthorization(decision, "APPROVAL_STATE_NOT_EXECUTABLE", "Resolve review and reauthorize the exact current action before execution.")
		}
		expiresAt, err := time.Parse(time.RFC3339Nano, stringValue(decision["expiresAt"]))
		if err != nil || !expiresAt.After(now) || expiresAt.Sub(now) > MaxExecutionAuthorizationTTL {
			return nil, nonExecutableAuthorization(decision, "AUTHORIZATION_EXPIRY_INVALID", "Execution authority must have a current, bounded expiry. Reauthorize immediately before execution.")
		}
		if nonEmptyCollection(decision["obligations"]) {
			return nil, nonExecutableAuthorization(decision, "UNFULFILLED_OBLIGATIONS", "Enforce all obligations and reauthorize before execution.")
		}
		if nonEmptyCollection(decision["modifications"]) {
			return nil, nonExecutableAuthorization(decision, "UNFULFILLED_MODIFICATIONS", "Apply all modifications and reauthorize the exact resulting action before execution.")
		}
		return decision, nil
	default:
		return nil, &AuthorityError{
			Kind:            "CONTROL_PLANE_UNAVAILABLE",
			Message:         "GlobiGuard returned an unsupported decision; do not perform the downstream business action.",
			AuthorizationID: stringValue(decision["authorizationId"]),
			QueueEntryID:    stringValue(decision["queueEntryId"]),
			SafeDetails:     map[string]any{"decision": decision["decision"]},
		}
	}
}

func nonExecutableAuthorization(decision map[string]any, reason string, message string) error {
	return &AuthorityError{
		Kind:            "STEP_UP_REQUIRED",
		Message:         message,
		AuthorizationID: stringValue(decision["authorizationId"]),
		QueueEntryID:    stringValue(decision["queueEntryId"]),
		SafeDetails: map[string]any{
			"decision": decision["decision"],
			"reason":   reason,
		},
	}
}

func isDryRun(request any) bool {
	value, ok := request.(map[string]any)
	if !ok {
		return false
	}
	dryRun, ok := value["dryRun"].(bool)
	return ok && dryRun
}

func nonEmptyCollection(value any) bool {
	if value == nil {
		return false
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Array, reflect.Slice, reflect.Map, reflect.String:
		return reflected.Len() > 0
	default:
		return false
	}
}

func (c GovernedActionsClient) RequestApproval(ctx context.Context, request any, out any) error {
	return c.Actions.CreateApproval(ctx, request, out)
}

func (c GovernedActionsClient) GetApprovalStatus(ctx context.Context, approvalID string, out any) error {
	return c.Actions.GetApproval(ctx, approvalID, out)
}

func (c GovernedActionsClient) GetEvidenceReferences(ctx context.Context, query map[string]QueryValue, out any) error {
	return c.Actions.ListEvidence(ctx, query, out)
}

func (c GovernedActionsClient) ExportEvidencePackage(ctx context.Context, request any, out any) error {
	return c.Audit.Export(ctx, request, out)
}

func (c GovernedActionsClient) GetEvidencePackageSummary(ctx context.Context, evidencePackageID string, out any) error {
	return c.Audit.GetEvidencePackageSummary(ctx, evidencePackageID, out)
}

func (c GovernedActionsClient) GetIncidentReplay(ctx context.Context, query map[string]QueryValue, out any) error {
	return c.Audit.GetIncidentReplay(ctx, query, out)
}

func (c GovernedActionsClient) WaitForApproval(ctx context.Context, queueEntryID string, maxAttempts int, interval time.Duration) (map[string]any, error) {
	if maxAttempts < 1 {
		return nil, &ConfigError{Message: "maxAttempts must be at least 1."}
	}
	if interval == 0 {
		interval = time.Second
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var entry map[string]any
		if err := c.Queue.Get(ctx, queueEntryID, &entry); err != nil {
			return nil, err
		}
		status := stringValue(entry["status"])
		if status == "APPROVED" || status == "AUTO_APPROVED" || status == "RESUMED" {
			return entry, nil
		}
		if status == "REJECTED" || status == "EXPIRED" || status == "FAILED" {
			return nil, &AuthorityError{
				Kind:         "POLICY_BLOCKED",
				Message:      "Queued action resolved as " + status + "; do not perform the downstream business action.",
				QueueEntryID: stringValue(entry["id"]),
				SafeDetails:  map[string]any{"status": status},
			}
		}
		if status == "MODIFIED" {
			return nil, &AuthorityError{
				Kind:         "STEP_UP_REQUIRED",
				Message:      "The reviewer approved a modified action summary. Rebuild the real payload from the authoritative review result and request a new authorization before executing it.",
				QueueEntryID: stringValue(entry["id"]),
				SafeDetails:  map[string]any{"status": status},
			}
		}
		if status != "PENDING" && status != "ESCALATED" {
			return nil, &AuthorityError{
				Kind:         "CONTROL_PLANE_UNAVAILABLE",
				Message:      "GlobiGuard returned an unsupported approval state; the downstream business action remains stopped.",
				QueueEntryID: stringValue(entry["id"]),
				SafeDetails:  map[string]any{"status": status},
			}
		}
		if attempt < maxAttempts {
			select {
			case <-ctx.Done():
				return nil, &AuthorityError{Kind: "QUEUED_FOR_REVIEW", Message: "Approval wait was aborted while the action remained queued.", QueueEntryID: queueEntryID}
			case <-time.After(interval):
			}
		}
	}
	return nil, &AuthorityError{Kind: "QUEUED_FOR_REVIEW", Message: "Queued action is still pending after the configured wait attempts; do not perform the downstream business action yet.", QueueEntryID: queueEntryID}
}

func nilIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func stringValue(value any) string {
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}
