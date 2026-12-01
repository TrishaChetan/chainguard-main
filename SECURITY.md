# Security policy

ChainGuard is a research and engineering prototype for governing autonomous AI
agents. It is not a production identity provider, but its security claims are
meant to hold, and reports that break them are very welcome.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's
private vulnerability reporting instead:
**Security → Report a vulnerability** on this repository.

Include what you need for us to reproduce it: the component, the request or
input, what you expected and what happened. A failing test case is ideal.
You should get an acknowledgement within a few days.

## What counts

Anything that lets a caller get a verdict or an audit result ChainGuard should
not give, for example:

- an `ALLOW` without a valid signature, nonce, grant chain or credential
- replaying, re-scoping or extending a signed request or grant
- escalating authority through delegation (scope, expiry, depth or cycles)
- an action from a revoked or quarantined agent that is not blocked, or a
  quarantine lifted without a ROOT_AUTHORIZER signature
- altering, deleting or reordering an audit record without `verify_proof.py`
  or `audit_bundle.py verify` reporting it
- a Merkle proof that verifies for a record that was not in the batch
- bypassing the registry's root-only or incident-mode (paused) checks
- secrets, private keys or request signatures leaking into responses or logs

## Out of scope

- The disposable local Hardhat chain uses unlocked development accounts by
  design. Do not reuse those keys anywhere.
- Denial of service against a local demo instance by exhausting the host.
- Findings that need an already-compromised `ROOT_AUTHORIZER` key. Root
  compromise is handled by revocation and incident mode, not prevented.

## Supply chain

- Every push runs CodeQL, the full Python regression suite against a fresh
  local chain, the contract tests, and a dependency audit (`pip-audit`,
  `npm audit`).
- GitHub Actions are pinned to commit SHAs and workflows run with read-only
  tokens. Dependabot keeps Python, npm and Actions dependencies current.
