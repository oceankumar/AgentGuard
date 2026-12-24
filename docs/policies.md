# Policies

```yaml
name: outbound-email-guard
environment: production          # optional; one value or a list
default_action: require_approval # optional; used when no rule matches
rules:
  - id: known-domains
    tool: email.*                # * matches anything
    category: email              # optional
    action: block                # allow | redact | require_approval | block
    reason: Recipient domain is not approved
    when:                        # all conditions must hold
      destinations: { not_in: [example.com, "*.example.com"] }
```

## Conditions

| Key | Holds when |
|---|---|
| `parameters` | Every `{path, op, value}` holds. Operators: `eq ne gt gte lt lte in not_in contains matches exists not_exists` |
| `destinations` | A URL host or recipient domain is `in` the list, or any is `not_in` it |
| `sensitive_data` | One of `types` was found; an empty list means any type |
| `risk_score_gte` | The risk score reaches the value |
| `injection_confidence_gte` | The detector's confidence reaches the value |
| `time` | The moment falls outside `start`–`end`, or on one of `outside_days`, in `timezone` |
| `quota` | The agent made more than `max_requests` in `window_seconds` (60, 3600 or 86400) |

`matches` uses RE2 syntax, so lookaround and backreferences are refused.

## Precedence

1. When several rules match, across all policies, the strictest action wins. Order never matters.
2. A policy's `default_action` applies only if none of its own rules matched.
3. A rule that cannot be evaluated blocks: comparing text with a number, for example.
4. `allow` expresses no objection. It does not lift a missing tool grant, a detector's finding or a risk threshold.

A comparison on a missing argument does not hold. If leaving an argument out is dangerous, add a rule with `not_exists`.

## Lifecycle

A new policy is a draft. Saving creates a version; the active version stays in force until you activate another. Rolling back publishes the earlier version as a new one, so history is never rewritten. Pending approvals are void once a policy that applies to them changes. Try a draft with *Try a request* in the editor, or `POST /policies/simulate`.
