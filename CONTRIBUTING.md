# Contributing

```bash
make setup
```

```bash
make test
```

`make lint` and `make typecheck` must pass too. CI runs the same checks, plus end-to-end tests and dependency and secret scans.

- **Enforcement changes need a test that checks the side effect,** not only the response. See `tests/integration/test_gateway.py`.
- **Fail closed.** A new dependency in the request path needs a test that shows what happens when it is down.
- **Never log or store** raw arguments or outputs.
- **API changes:** run `make types` and commit the result.
- **Rego changes:** add a case to `security/rego/agentguard_test.rego`, and beware of undefined references inside `not`.
- **Detector changes:** tune on the training and validation splits only. Do not look at individual held-out cases, and do not edit labels. Publish the new numbers even when they are worse, and say how many times the held-out split has been used.
- **Datasets** need a licence that allows this use. Never add real credentials or personal data.

Write commit messages in the imperative, with the reason in the body. Significant design choices get a record in `docs/adr`.
