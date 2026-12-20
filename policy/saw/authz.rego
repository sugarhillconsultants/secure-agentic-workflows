# Policy decision point (ADR 0005). Asked before EVERY tool call.
#
# Input:
#   identity:   {type: "user"|"workload", id, roles: [..]}
#   workflow:   "A" | "B" | "C" | "D"
#   tool:       tool name (see data.tools)
#   data_class: "public" | "internal" | "confidential" | "restricted"
#   target:     tool-specific facts (provider, verified_party, privileged, expires_in_s, ...)
#   context:    {confidence}                       (Workflow B extraction)
#   target:     {critical}                         (Workflow B: a result outside safe limits)
#   incident:   {corroborating_signals, evidence_age_s}   (Workflow D)
#   context:    {circuit_open}                            (Workflow D, M3a-2)
#   budget:     {steps_remaining, actions_remaining}
#
# Output (data.saw.authz.decision):
#   {allow: bool, tier: 0|1|2|3, reasons: [..]}
#   tier 1 = automatic (logged), 2 = one approver, 3 = two approvers (ADR 0006).
#   When allow is false, tier is 0 and reasons says why.
package saw.authz

default decision := {"allow": false, "tier": 0, "reasons": ["no decision"]}

decision := {"allow": true, "tier": tier, "reasons": []} if count(deny) == 0

decision := {"allow": false, "tier": 0, "reasons": sort([r | some r in deny])} if count(deny) > 0

tool_def := data.tools[input.tool]

rank(c) := data.classes[c]

# ---------------------------------------------------------------- deny reasons
#
# FAIL-CLOSED RULE (incident #4): never write `not <comparison over input>`. In Rego, a missing
# field makes `not input.x.y <= 900` evaluate to FALSE, so the deny silently doesn't fire, and
# values of different types compare by type order ("0.99" >= 0.9 is true). Every check is a
# positive helper that demands the right type; `not` is applied only to helpers.

# Incident #7: `not data.workflows[input.workflow]` does NOT fire when input.workflow is absent
# (the reference is undefined, so the whole rule body is undefined), which let a request with no
# workflow be allowed. Lookups go through positive helpers too, and only helpers are negated.
deny contains "unknown workflow" if not known_workflow

deny contains "unknown tool" if not known_tool

deny contains "unknown data class" if not known_class

known_workflow if data.workflows[input.workflow]

known_tool if data.tools[input.tool]

known_class if is_number(data.classes[input.data_class])

deny contains "identity type not allowed for this workflow" if {
	wf := data.workflows[input.workflow]
	not identity_type_is(wf.identity)
}

identity_type_is(t) if input.identity.type == t

deny contains "tool not permitted for this identity's roles in this workflow" if {
	data.tools[input.tool]
	data.workflows[input.workflow]
	not permitted
}

permitted if {
	some role in input.identity.roles
	input.tool in data.roles[role][input.workflow]
}

deny contains "step budget missing or exhausted" if not steps_left

steps_left if {
	is_number(input.budget.steps_remaining)
	input.budget.steps_remaining > 0
}

# Confidential and restricted content only ever goes to the self-hosted model (ADR 0015).
deny contains "confidential content must use the self-hosted model" if {
	tool_def.model_routing
	rank(input.data_class) >= rank("confidential")
	not self_hosted
}

self_hosted if input.target.provider == "self_hosted"

# Egress (ADR 0015): what may leave depends on who receives it.
deny contains "data class exceeds what may be sent to this recipient" if {
	tool_def.egress == "party"
	rank(input.data_class) > party_limit
}

party_limit := rank("confidential") if verified_party

party_limit := rank("internal") if not verified_party

verified_party if input.target.verified_party == true

deny contains "release requires a verified, authorised requester" if {
	tool_def.egress == "authorized_requester"
	not authorized_requester
}

authorized_requester if input.target.authorized_requester == true

# Containment safety (ADR 0016).
deny contains "containment needs fresh evidence" if {
	tool_def.containment
	not fresh_evidence
}

fresh_evidence if {
	is_number(input.incident.evidence_age_s)
	input.incident.evidence_age_s <= data.limits.evidence_max_age_s
}

deny contains "containment action budget exhausted" if {
	tool_def.containment
	not actions_left
}

actions_left if {
	is_number(input.budget.actions_remaining)
	input.budget.actions_remaining > 0
}

deny contains "containment needs an expiry within the allowed maximum" if {
	tool_def.needs_expiry
	not valid_expiry
}

valid_expiry if {
	is_number(input.target.expires_in_s)
	input.target.expires_in_s > 0
	input.target.expires_in_s <= data.limits.max_expiry_s
}

deny contains "lab restriction applies only to isolated lab resources" if {
	input.tool == "lab.restrict"
	not isolated_lab
}

isolated_lab if input.target.isolated_lab == true

deny contains "honeytoken action applies only to synthetic credentials" if {
	input.tool == "honeytoken.disable"
	not synthetic
}

synthetic if input.target.synthetic == true

# ---------------------------------------------------------------- tier

# Final tier: the highest of the base tier and every escalation that applies.
tier := max({base_tier} | escalations)

# Workflow B: a confident extraction is automatic; otherwise the tool's tier (a person) applies.
base_tier := 1 if {
	tool_def.confidence_auto
	confident
} else := tool_def.tier

confident if {
	is_number(input.context.confidence)
	input.context.confidence >= tool_def.confidence_auto
}

escalations contains t if {
	tool_def.privileged_tier
	input.target.privileged == true
	t := tool_def.privileged_tier
}

# Workflow B (M4a): a result outside its safe limits is always seen by a clinician, however
# confident the extraction. Only an explicit boolean `false` counts as routine (fail closed).
escalations contains t if {
	tool_def.critical_tier
	not routine_result
	t := tool_def.critical_tier
}

routine_result if input.target.critical == false

# Automatic containment needs several independent corroborating signals (ADR 0016).
escalations contains 2 if {
	tool_def.containment
	tool_def.tier == 1
	not corroborated
}

corroborated if {
	is_number(input.incident.corroborating_signals)
	input.incident.corroborating_signals >= data.limits.auto_containment_min_signals
}

# Circuit breaker (ADR 0016, M3a-2): the containment server counts its own recent automatic
# actions; while the breaker is open, every containment action needs a person. Only an explicit
# boolean `false` counts as closed: missing or mistyped means open.
escalations contains 2 if {
	tool_def.containment
	not circuit_closed
}

circuit_closed if input.context.circuit_open == false
