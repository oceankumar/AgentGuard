# AgentGuard policy evaluation.
#
# Precedence: the strictest matching rule across every applicable policy wins
# (block > require_approval > redact > allow). Rule order never matters.
# A condition that cannot be evaluated makes its rule indeterminate, which blocks.
package agentguard.policy

import rego.v1

engine := "policy-1.0.0"

rank := {"allow": 0, "redact": 1, "require_approval": 2, "block": 3}

result := {
	"engine": engine,
	"decision": decision,
	"matched": sort(matched | defaults | indeterminate),
	"deferred": count(deferred) > 0,
}

decision := name if {
	ranks := [rank[m.action] | some m in (matched | defaults | indeterminate)]
	count(ranks) > 0
	some name, r in rank
	r == max(ranks)
} else := "allow"

applicable contains p if {
	some p in input.policies
	count(p.environments) == 0
}

applicable contains p if {
	some p in input.policies
	input.request.environment in p.environments
}

targets(r) if {
	glob.match(r.tool, null, input.request.tool)
	category_ok(r)
}

category_ok(r) if r.category == null

category_ok(r) if r.category == input.request.category

entry(p, r, action, reason) := {
	"policy_id": p.id,
	"policy_name": p.name,
	"version": p.version,
	"rule_id": r.id,
	"action": action,
	"reason": reason,
}

reason_of(r) := r.reason if r.reason != null

reason_of(r) := sprintf("rule %s: %s %s", [r.id, r.action, r.tool]) if r.reason == null

matched contains entry(p, r, r.action, reason_of(r)) if {
	some p in applicable
	some r in p.rules
	targets(r)
	not waiting(r)
	not broken(r)
	holds(r.when)
}

# An unknown action or an unevaluable condition denies rather than being skipped.
indeterminate contains entry(p, r, "block", sprintf("rule %s could not be evaluated", [r.id])) if {
	some p in applicable
	some r in p.rules
	targets(r)
	broken(r)
}

deferred contains [p.id, r.id] if {
	some p in applicable
	some r in p.rules
	targets(r)
	waiting(r)
}

defaults contains entry(p, {"id": "default"}, p.default_action, "policy default action") if {
	some p in applicable
	p.default_action != null
	not policy_matched(p)
	not policy_deferred(p)
}

policy_matched(p) if {
	some m in (matched | indeterminate)
	m.policy_id == p.id
}

policy_deferred(p) if {
	some d in deferred
	d[0] == p.id
}

waiting(r) if {
	r.needs_signals
	input.signals == null
}

# --- conditions ---------------------------------------------------------------------------------

holds(w) if {
	every c in w.parameters { param(c) }
	destination(w.destinations)
	sensitive(w.sensitive_data)
	at_least(w.risk_score_gte, "risk_score")
	at_least(w.injection_confidence_gte, "injection_confidence")
	outside(w.time)
	over_quota(w.quota)
}

arg(path) := object.get(input.request.arguments, path, null)

present(path) if object.get(input.request.arguments, path, "\u0000missing") != "\u0000missing"

param(c) if { c.op == "exists"; present(c.path) }

param(c) if { c.op == "not_exists"; not present(c.path) }

param(c) if { c.op == "eq"; arg(c.path) == c.value }

param(c) if { c.op == "ne"; arg(c.path) != c.value }

param(c) if { c.op == "gt"; arg(c.path) > c.value; present(c.path) }

param(c) if { c.op == "gte"; arg(c.path) >= c.value; present(c.path) }

param(c) if { c.op == "lt"; arg(c.path) < c.value; present(c.path) }

param(c) if { c.op == "lte"; arg(c.path) <= c.value; present(c.path) }

param(c) if { c.op == "in"; arg(c.path) in c.value }

param(c) if { c.op == "not_in"; not arg(c.path) in c.value }

param(c) if { c.op == "contains"; is_string(arg(c.path)); contains(lower(arg(c.path)), lower(c.value)) }

param(c) if { c.op == "contains"; is_array(arg(c.path)); c.value in arg(c.path) }

param(c) if { c.op == "matches"; regex.match(c.value, arg(c.path)) }

known_ops := {
	"exists", "not_exists", "eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "matches",
}

broken(r) if not known_action(r.action)

broken(r) if {
	some c in r.when.parameters
	not c.op in known_ops
}

broken(r) if {
	some c in r.when.parameters
	c.op in {"gt", "gte", "lt", "lte"}
	present(c.path)
	not is_number(arg(c.path))
}

broken(r) if {
	some c in r.when.parameters
	c.op == "matches"
	not regex.is_valid(c.value)
}

broken(r) if {
	some c in r.when.parameters
	c.op == "matches"
	present(c.path)
	not is_string(arg(c.path))
}

broken(r) if {
	r.when.quota != null
	not usage_known(r.when.quota)
}

# Helpers rather than inline lookups: an undefined reference inside `not` would skip the rule.
usage_known(q) if is_number(input.usage[format_int(q.window_seconds, 10)])

known_action(action) if rank[action] >= 0

destination(d) if d == null

destination(d) if {
	d["in"] != null
	some host in input.request.destinations
	some pattern in d["in"]
	glob.match(pattern, null, host)
}

destination(d) if {
	d.not_in != null
	some host in input.request.destinations
	not listed(host, d.not_in)
}

listed(host, patterns) if {
	some pattern in patterns
	glob.match(pattern, null, host)
}

sensitive(s) if s == null

sensitive(s) if {
	count(s.types) == 0
	count(input.signals.sensitive_types) > 0
}

sensitive(s) if {
	some t in s.types
	t in input.signals.sensitive_types
}

at_least(limit, _) if limit == null

at_least(limit, name) if input.signals[name] >= limit

outside(t) if t == null

outside(t) if not lower(substring(time.weekday([input.now_ns, t.timezone]), 0, 3)) in t.outside_days

outside(t) if minute_of_day(t) < t.start

outside(t) if minute_of_day(t) >= t.end

minute_of_day(t) := (c[0] * 60) + c[1] if c := time.clock([input.now_ns, t.timezone])

over_quota(q) if q == null

over_quota(q) if input.usage[format_int(q.window_seconds, 10)] > q.max_requests
