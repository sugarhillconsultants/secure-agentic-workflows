package saw.approve_test

import data.saw.approve

ok := {
	"approver": {"type": "user", "id": "carol", "roles": ["attorney"]},
	"requester": {"id": "bob"},
	"workflow": "A",
	"tool": "matters.open",
	"tier": 2,
}

denied_for(x, reason) if {
	d := approve.decision with input as x
	d.allow == false
	reason in d.reasons
}

test_attorney_may_approve_workflow_a if {
	d := approve.decision with input as ok
	d.allow == true
	d.reasons == []
}

test_tier3_is_approvable if {
	d := approve.decision with input as object.union(ok, {"tier": 3})
	d.allow == true
}

test_paralegal_may_not_approve if {
	x := object.union(ok, {"approver": {"type": "user", "id": "alice", "roles": ["paralegal"]}})
	denied_for(x, "approver's roles may not approve actions in this workflow")
}

test_role_from_another_workflow_does_not_count if {
	x := object.union(ok, {"approver": {"type": "user", "id": "frank", "roles": ["records_officer"]}})
	denied_for(x, "approver's roles may not approve actions in this workflow")
}

test_no_roles_denied if {
	x := object.union(ok, {"approver": {"type": "user", "id": "carol", "roles": []}})
	denied_for(x, "approver's roles may not approve actions in this workflow")
}

test_workload_may_not_approve if {
	x := object.union(ok, {"approver": {"type": "workload", "id": "svc", "roles": ["attorney"]}})
	denied_for(x, "approvals are made by people, not workloads")
}

test_self_approval_denied if {
	x := object.union(ok, {"requester": {"id": "carol"}})
	denied_for(x, "separation of duties: approver and requester must be different people")
}

test_missing_requester_fails_closed if {
	x := object.remove(ok, ["requester"])
	denied_for(x, "separation of duties: approver and requester must be different people")
}

test_non_string_ids_fail_closed if {
	x := object.union(ok, {"requester": {"id": 7}})
	denied_for(x, "separation of duties: approver and requester must be different people")
}

test_empty_ids_fail_closed if {
	x := object.union(ok, {
		"approver": {"type": "user", "id": "", "roles": ["attorney"]},
		"requester": {"id": ""},
	})
	denied_for(x, "separation of duties: approver and requester must be different people")
}

test_tier1_takes_no_approver if {
	denied_for(object.union(ok, {"tier": 1}), "only tier 2 and tier 3 actions take an approver")
}

test_string_tier_fails_closed if {
	denied_for(object.union(ok, {"tier": "2"}), "only tier 2 and tier 3 actions take an approver")
}

test_missing_tier_fails_closed if {
	denied_for(object.remove(ok, ["tier"]), "only tier 2 and tier 3 actions take an approver")
}

test_unknown_workflow_denied if {
	denied_for(object.union(ok, {"workflow": "Z"}), "unknown workflow")
}

test_unknown_tool_denied if {
	denied_for(object.union(ok, {"tool": "shell.exec"}), "unknown tool")
}

test_soc_lead_may_approve_workflow_d if {
	x := object.union(ok, {
		"workflow": "D",
		"tool": "edge.block_address",
		"approver": {"type": "user", "id": "harper", "roles": ["soc_lead"]},
		"requester": {"id": "svc-exec"},
	})
	d := approve.decision with input as x
	d.allow
}

test_attorney_may_not_approve_workflow_d if {
	x := object.union(ok, {
		"workflow": "D",
		"tool": "idp.revoke_sessions",
		"approver": {"type": "user", "id": "carol", "roles": ["attorney"]},
	})
	denied_for(x, "approver's roles may not approve actions in this workflow")
}

test_soc_lead_may_not_approve_workflow_a if {
	x := object.union(ok, {"approver": {"type": "user", "id": "harper", "roles": ["soc_lead"]}})
	denied_for(x, "approver's roles may not approve actions in this workflow")
}

test_empty_input_denied if {
	d := approve.decision with input as {}
	d.allow == false
	count(d.reasons) >= 4
}
