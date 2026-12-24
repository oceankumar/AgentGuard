# 8. No handler executes code

**Status:** accepted, 2026-12-24

**Context.** The specification asks for isolated code execution and also warns that a container alone is not a security boundary for hostile code.

**Decision.** Version 1 ships no code-execution handler. Registering a tool selects a function compiled into the gateway or marks the tool as external. The `code_execution` category exists so that external tools can be classified and governed, and it carries the highest category risk.

**Consequences.** Built-in handlers are few, reviewed and bounded by timeouts and output limits, so running them in the gateway process is acceptable. Real isolation, such as gVisor or a microVM, is future work.
