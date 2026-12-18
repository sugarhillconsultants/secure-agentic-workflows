# Who may approve a held action (ADR 0006). Asked when an approver approves, and again at
# execution time with the approver's CURRENT roles from the identity provider (revalidation).
#
# Input:
#   approver:  {type: "user"|"workload", id, roles: [..]}
#   requester: {id}
#   workflow:  "A" | "B" | "C" | "D"
#   tool:      tool name (see data.tools)
#   tier:      2 | 3 (the tier the resource server decided; tier 1 needs no approver)
#
# Output (data.saw.approve.decision): {allow: bool, reasons: [..]}
#
# Same fail-closed rule as authz.rego (incidents #4 and #7): every check is a positive helper that
# demands the right type, and `not` is applied only to helpers.
package saw.approve

default decision := {"allow": false, "reasons": ["no decision"]}

decision := {"allow": true, "reasons": []} if count(deny) == 0

decision := {"allow": false, "reasons": sort([r | some r in deny])} if count(deny) > 0

deny contains "unknown workflow" if not known_workflow

deny contains "unknown tool" if not known_tool

known_workflow if data.workflows[input.workflow]

known_tool if data.tools[input.tool]

deny contains "approvals are made by people, not workloads" if not approver_is_person

approver_is_person if input.approver.type == "user"

deny contains "only tier 2 and tier 3 actions take an approver" if not approvable_tier

approvable_tier if input.tier in {2, 3}

deny contains "approver's roles may not approve actions in this workflow" if {
	data.workflows[input.workflow]
	not approver_role
}

approver_role if {
	some role in input.approver.roles
	role in data.approvers[input.workflow]
}

# Separation of duties: nobody approves their own request. Both IDs must be non-empty
# strings and different; anything else (missing, wrong type, equal) is a denial.
deny contains "separation of duties: approver and requester must be different people" if {
	not distinct_people
}

distinct_people if {
	is_string(input.approver.id)
	is_string(input.requester.id)
	input.approver.id != ""
	input.requester.id != ""
	input.approver.id != input.requester.id
}
