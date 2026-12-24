package agentguard.policy_test

import data.agentguard.policy
import rego.v1

when := {
	"parameters": [], "destinations": null, "sensitive_data": null, "risk_score_gte": null,
	"injection_confidence_gte": null, "time": null, "quota": null,
}

rule(id, tool, action, w) := {
	"id": id, "tool": tool, "category": null, "action": action, "reason": null,
	"when": object.union(when, w),
	"needs_signals": count({k | some k in ["sensitive_data", "risk_score_gte", "injection_confidence_gte"]; w[k]}) > 0,
}

pol(rules, def) := {"id": "p", "name": "p", "version": 1, "environments": [], "default_action": def, "rules": rules}

req := {
	"tool": "database.read", "category": "database", "environment": "production",
	"arguments": {"limit": 10, "q": "x", "nested": {"a": 1}}, "destinations": ["api.example.com"],
}

run(p, signals) := r if {
	r := policy.result with input as {"policies": [p], "request": req, "signals": signals, "usage": {"60": 5}, "now_ns": 1767009600000000000}
}

test_empty_allows if run(pol([], null), null).decision == "allow"

test_default_block if run(pol([], "block"), null).decision == "block"

test_strictest_wins_regardless_of_order if {
	a := rule("a", "database.*", "allow", {})
	b := rule("b", "database.read", "block", {})
	run(pol([a, b], null), null).decision == "block"
	run(pol([b, a], null), null).decision == "block"
}

test_match_suppresses_default if run(pol([rule("a", "*", "allow", {})], "block"), null).decision == "allow"

test_other_tool_ignored if run(pol([rule("a", "email.*", "block", {})], null), null).decision == "allow"

test_numeric_param if {
	run(pol([rule("a", "*", "block", {"parameters": [{"path": ["limit"], "op": "gt", "value": 5}]})], null), null).decision == "block"
	run(pol([rule("a", "*", "block", {"parameters": [{"path": ["limit"], "op": "gt", "value": 50}]})], null), null).decision == "allow"
}

test_nested_param if run(pol([rule("a", "*", "block", {"parameters": [{"path": ["nested", "a"], "op": "eq", "value": 1}]})], null), null).decision == "block"

test_type_confusion_blocks if run(pol([rule("a", "*", "allow", {"parameters": [{"path": ["q"], "op": "lt", "value": 5}]})], null), null).decision == "block"

test_bad_regex_blocks if run(pol([rule("a", "*", "allow", {"parameters": [{"path": ["q"], "op": "matches", "value": "("}]})], null), null).decision == "block"

test_unknown_action_blocks if run(pol([rule("a", "*", "maybe", {})], null), null).decision == "block"

test_destination_allowlist if {
	run(pol([rule("a", "*", "block", {"destinations": {"in": null, "not_in": ["*.example.com"]}})], null), null).decision == "allow"
	run(pol([rule("a", "*", "block", {"destinations": {"in": null, "not_in": ["*.other.com"]}})], null), null).decision == "block"
}

test_signal_rules_defer_then_apply if {
	p := pol([rule("a", "*", "block", {"risk_score_gte": 0.5})], "allow")
	first := run(p, null)
	first.deferred
	first.decision == "allow"
	run(p, {"risk_score": 0.6, "injection_confidence": 0, "sensitive_types": []}).decision == "block"
	run(p, {"risk_score": 0.4, "injection_confidence": 0, "sensitive_types": []}).decision == "allow"
}

test_quota if {
	run(pol([rule("a", "*", "block", {"quota": {"max_requests": 4, "window_seconds": 60}})], null), null).decision == "block"
	run(pol([rule("a", "*", "block", {"quota": {"max_requests": 5, "window_seconds": 60}})], null), null).decision == "allow"
	run(pol([rule("a", "*", "allow", {"quota": {"max_requests": 5, "window_seconds": 3600}})], null), null).decision == "block"
}

# 2025-12-29 12:00 UTC is a Monday.
test_time_window if {
	t := {"outside_days": ["mon"], "start": 540, "end": 1080, "timezone": "UTC"}
	run(pol([rule("a", "*", "block", {"time": t})], null), null).decision == "allow"
	run(pol([rule("a", "*", "block", {"time": object.union(t, {"start": 780})})], null), null).decision == "block"
	run(pol([rule("a", "*", "block", {"time": object.union(t, {"outside_days": ["tue"]})})], null), null).decision == "block"
}
