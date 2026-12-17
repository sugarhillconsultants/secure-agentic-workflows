# Evaluate many inputs in one OPA call. Used by the differential test (tests/test_policy.py).
package saw.batch

import data.saw.authz

results := [d |
	some c in input.cases
	d := authz.decision with input as c
]
