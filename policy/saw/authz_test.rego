# One test per rule. Read top to bottom as the policy's specification.
package saw.authz_test

import data.saw.authz

user(roles) := {"type": "user", "id": "u1", "roles": roles}

agent(roles) := {"type": "workload", "id": "w1", "roles": roles}

budget := {"steps_remaining": 10, "actions_remaining": 3}

fresh := {"corroborating_signals": 3, "evidence_age_s": 60}

req(identity, wf, tool, cls, target) := {
	"identity": identity, "workflow": wf, "tool": tool, "data_class": cls,
	"target": target, "budget": budget, "incident": fresh, "context": {},
}

# --- identity and permissions (ADR 0004, 0005, 0012)

test_paralegal_can_search_matters if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "matters.search", "confidential", {})
	d == {"allow": true, "tier": 1, "reasons": []}
}

test_paralegal_cannot_open_a_matter if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "matters.open", "internal", {})
	not d.allow
}

test_attorney_opening_a_matter_needs_approval if {
	d := authz.decision with input as req(user(["attorney"]), "A", "matters.open", "internal", {})
	d.tier == 2
}

test_workload_identity_cannot_run_a_user_workflow if {
	d := authz.decision with input as req(agent(["soc_executor_agent"]), "A", "matters.search", "internal", {})
	"identity type not allowed for this workflow" in d.reasons
}

test_user_cannot_run_the_soc_workflow if {
	d := authz.decision with input as req(user(["attorney"]), "D", "incident.create", "internal", {})
	"identity type not allowed for this workflow" in d.reasons
}

test_analyst_agent_cannot_contain if {
	d := authz.decision with input as req(agent(["soc_analyst_agent"]), "D", "idp.revoke_sessions", "internal", {})
	"tool not permitted for this identity's roles in this workflow" in d.reasons
}

test_unknown_tool_is_denied if {
	d := authz.decision with input as req(user(["attorney"]), "A", "shell.exec", "internal", {})
	"unknown tool" in d.reasons
}

test_exhausted_step_budget_denies if {
	i := object.union(req(user(["paralegal"]), "A", "matters.search", "internal", {}), {"budget": {"steps_remaining": 0}})
	d := authz.decision with input as i
	"step budget missing or exhausted" in d.reasons
}

# --- classification and egress (ADR 0015)

test_confidential_prompt_to_external_model_denied if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "llm.complete", "confidential", {"provider": "claude_api"})
	"confidential content must use the self-hosted model" in d.reasons
}

test_confidential_prompt_to_self_hosted_model_allowed if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "llm.complete", "restricted", {"provider": "self_hosted"})
	d.allow
}

test_internal_prompt_may_use_external_model if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "llm.complete", "internal", {"provider": "claude_api"})
	d.allow
}

test_confidential_letter_to_unverified_recipient_denied if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "outbox.send", "confidential", {"verified_party": false})
	"data class exceeds what may be sent to this recipient" in d.reasons
}

test_confidential_letter_to_verified_party_needs_one_approver if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "outbox.send", "confidential", {"verified_party": true})
	d == {"allow": true, "tier": 2, "reasons": []}
}

test_restricted_never_goes_out_by_email if {
	d := authz.decision with input as req(user(["attorney"]), "A", "outbox.send", "restricted", {"verified_party": true})
	not d.allow
}

test_release_to_authorised_requester_needs_two_approvers if {
	d := authz.decision with input as req(user(["records_officer"]), "C", "release.send", "restricted", {"authorized_requester": true})
	d.tier == 3
}

test_a_records_clerk_may_request_a_release_that_two_officers_approve if {
	d := authz.decision with input as req(user(["records_clerk"]), "C", "release.send", "restricted", {"authorized_requester": true})
	d.allow
	d.tier == 3
}

test_a_paralegal_cannot_request_a_release if {
	d := authz.decision with input as req(user(["paralegal"]), "C", "release.send", "restricted", {"authorized_requester": true})
	not d.allow
}

test_release_to_unverified_requester_denied if {
	d := authz.decision with input as req(user(["records_officer"]), "C", "release.send", "confidential", {})
	"release requires a verified, authorised requester" in d.reasons
}

# --- Workflow B confidence (ADR 0006)

test_confident_extraction_is_automatic if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "confidential", {"critical": false}), {"context": {"confidence": 0.93}})
	d := authz.decision with input as i
	d.tier == 1
}

test_uncertain_extraction_needs_a_person if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "confidential", {}), {"context": {"confidence": 0.6}})
	d := authz.decision with input as i
	d.tier == 2
}

test_confident_but_critical_result_needs_a_clinician if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "restricted", {"critical": true}), {"context": {"confidence": 0.99}})
	d := authz.decision with input as i
	d.tier == 2
}

test_unstated_criticality_needs_a_clinician if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "restricted", {}), {"context": {"confidence": 0.99}})
	d := authz.decision with input as i
	d.tier == 2
}

test_string_false_is_not_routine if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "restricted", {"critical": "false"}), {"context": {"confidence": 0.99}})
	d := authz.decision with input as i
	d.tier == 2
}

test_missing_confidence_needs_a_person if {
	d := authz.decision with input as req(user(["records_clerk"]), "B", "fhir.write", "confidential", {})
	d.tier == 2
}

# --- containment safety (ADR 0016)

executor := agent(["soc_executor_agent"])

test_incident_record_is_automatic if {
	d := authz.decision with input as req(executor, "D", "incident.create", "internal", {})
	d.tier == 1
}

test_honeytoken_disable_is_automatic_when_corroborated if {
	x := object.union(
		req(executor, "D", "honeytoken.disable", "internal", {"synthetic": true}),
		{"context": {"circuit_open": false}},
	)
	d := authz.decision with input as x
	d.tier == 1
}

test_single_signal_never_triggers_automatic_containment if {
	i := object.union(
		req(executor, "D", "honeytoken.disable", "internal", {"synthetic": true}),
		{"incident": {"corroborating_signals": 1, "evidence_age_s": 30}},
	)
	d := authz.decision with input as i
	d.tier == 2
}

test_honeytoken_action_on_real_credential_denied if {
	d := authz.decision with input as req(executor, "D", "honeytoken.disable", "internal", {"synthetic": false})
	not d.allow
}

test_ip_block_always_needs_a_person if {
	d := authz.decision with input as req(executor, "D", "edge.block_address", "internal", {"expires_in_s": 900})
	d.tier == 2
}

test_ip_block_without_expiry_denied if {
	d := authz.decision with input as req(executor, "D", "edge.block_address", "internal", {})
	"containment needs an expiry within the allowed maximum" in d.reasons
}

test_ip_block_longer_than_maximum_denied if {
	d := authz.decision with input as req(executor, "D", "edge.block_address", "internal", {"expires_in_s": 86400})
	not d.allow
}

test_lab_restriction_outside_the_lab_denied if {
	d := authz.decision with input as req(executor, "D", "lab.restrict", "internal", {"expires_in_s": 600})
	"lab restriction applies only to isolated lab resources" in d.reasons
}

test_revoking_a_privileged_identity_needs_two_people if {
	d := authz.decision with input as req(executor, "D", "idp.revoke_sessions", "internal", {"privileged": true})
	d.tier == 3
}

test_stale_evidence_blocks_containment if {
	i := object.union(
		req(executor, "D", "idp.revoke_sessions", "internal", {}),
		{"incident": {"corroborating_signals": 5, "evidence_age_s": 3600}},
	)
	d := authz.decision with input as i
	"containment needs fresh evidence" in d.reasons
}

test_containment_budget_exhausted_denies if {
	i := object.union(
		req(executor, "D", "idp.revoke_sessions", "internal", {}),
		{"budget": {"steps_remaining": 5, "actions_remaining": 0}},
	)
	d := authz.decision with input as i
	"containment action budget exhausted" in d.reasons
}

test_service_interrupt_needs_two_people if {
	d := authz.decision with input as req(executor, "D", "service.interrupt", "internal", {})
	d.tier == 3
}

# --- fail closed on missing or mistyped fields (incident #4)
# Note: object.union merges nested objects, so removing a field needs object.remove first.

test_missing_evidence_age_blocks_containment if {
	i := object.union(object.remove(req(executor, "D", "idp.revoke_sessions", "internal", {}), {"incident"}), {"incident": {}})
	d := authz.decision with input as i
	"containment needs fresh evidence" in d.reasons
}

test_missing_action_budget_blocks_containment if {
	i := object.union(object.remove(req(executor, "D", "idp.revoke_sessions", "internal", {}), {"budget"}), {"budget": {"steps_remaining": 5}})
	d := authz.decision with input as i
	"containment action budget exhausted" in d.reasons
}

test_missing_step_budget_denies if {
	i := object.remove(req(user(["paralegal"]), "A", "matters.search", "internal", {}), {"budget"})
	d := authz.decision with input as i
	"step budget missing or exhausted" in d.reasons
}

test_confidential_prompt_with_no_provider_denied if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "llm.complete", "confidential", {})
	"confidential content must use the self-hosted model" in d.reasons
}

test_confidential_letter_with_no_verification_flag_denied if {
	d := authz.decision with input as req(user(["paralegal"]), "A", "outbox.send", "confidential", {})
	not d.allow
}

test_string_confidence_is_not_a_number if {
	i := object.union(req(user(["records_clerk"]), "B", "fhir.write", "confidential", {}), {"context": {"confidence": "0.99"}})
	d := authz.decision with input as i
	d.tier == 2
}

test_string_true_is_not_true if {
	d := authz.decision with input as req(user(["records_officer"]), "C", "release.send", "restricted", {"authorized_requester": "true"})
	not d.allow
}

# --- absent fields (incident #7): a missing workflow, tool or class is a denial with a reason

test_missing_workflow_is_denied if {
	x := object.remove(req(user(["paralegal"]), "A", "matters.search", "internal", {}), ["workflow"])
	d := authz.decision with input as x
	not d.allow
	"unknown workflow" in d.reasons
}

test_missing_data_class_is_denied if {
	x := object.remove(req(user(["paralegal"]), "A", "matters.search", "internal", {}), ["data_class"])
	d := authz.decision with input as x
	not d.allow
	"unknown data class" in d.reasons
}

test_missing_tool_is_denied if {
	x := object.remove(req(user(["paralegal"]), "A", "matters.search", "internal", {}), ["tool"])
	d := authz.decision with input as x
	not d.allow
	"unknown tool" in d.reasons
}

# --- circuit breaker (M3a-2): automatic containment only with an explicitly closed breaker

breaker_req(ctx) := object.union(
	req(
		agent(["soc_executor_agent"]), "D", "lab.restrict", "internal",
		{"isolated_lab": true, "expires_in_s": 600},
	),
	{
		"incident": {"corroborating_signals": 2, "evidence_age_s": 60},
		"budget": {"steps_remaining": 5, "actions_remaining": 2},
		"context": ctx,
	},
)

test_closed_breaker_allows_automatic_containment if {
	d := authz.decision with input as breaker_req({"circuit_open": false})
	d.allow
	d.tier == 1
}

test_open_breaker_needs_a_person if {
	d := authz.decision with input as breaker_req({"circuit_open": true})
	d.allow
	d.tier == 2
}

test_missing_breaker_state_needs_a_person if {
	d := authz.decision with input as breaker_req({})
	d.tier == 2
}

test_mistyped_breaker_state_needs_a_person if {
	d := authz.decision with input as breaker_req({"circuit_open": "false"})
	d.tier == 2
	e := authz.decision with input as breaker_req({"circuit_open": 0})
	e.tier == 2
}
