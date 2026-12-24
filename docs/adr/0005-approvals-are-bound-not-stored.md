# 5. Approvals bind to a digest

**Status:** accepted, 2026-12-24

**Context.** If the gateway stored a pending request to run it later, it would have to keep unredacted arguments. If an approval were just a flag, it could be used for something else.

**Decision.** An approval stores an HMAC over workspace, agent, environment, tool and its revision, mode, exact arguments, policy versions and expiry. After approval, the agent submits the request again with the approval's id. The gateway recomputes the digest and consumes the approval with one conditional update.

**Consequences.** Raw arguments are never stored. Changed arguments, an edited tool, a new policy version, an extended expiry and a second use are all refused. An approval lifts only the approval requirement: a block that has appeared since still blocks. Agents have to keep the original arguments while they wait, which both SDKs do.
