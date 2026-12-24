# Independent review of ssh-tresor v3

[Issue #29](https://github.com/haraldh/ssh-tresor/issues/29) is open.
No independent reviewer, completed assessment or conclusions are recorded.
The repeatability check described in the [specification](ssh-vault-spec.md#security-model)
addresses current agent behavior only. It is not an audit.

## Request for an independent reviewer

Please assess whether the documented operating assumptions are realistic for
the intended users and whether v3 is suitable for continued use. Start with
[revision e3a2405](https://github.com/haraldh/ssh-tresor/tree/e3a2405019c76fa7ed503de7658b3c9a494a4783)
and its Cargo.lock. Record the actual revision, platforms, agents and versions
covered, any conflicts of interest, and exclusions.

Please address signature confidentiality and reuse of SSH keys across
protocols, domain separation, the relationship between slots and payload,
and what users can expect after slot removal. Include a recommendation on
agent upgrade compatibility and recovery for existing files.

Agree on a private reporting channel with the maintainer before starting.
Keep sensitive findings private until coordinated disclosure. Provide a
publishable summary distinguishing conclusions from unresolved questions.

## Maintainer follow-up

1. Record reviewer acceptance, scope and dates here when confirmed.
2. After disclosure coordination, link the public report and record each
   recommendation, decision, owner, tracking issue and verification status.
3. If signing cannot meet the requirements, compare a dedicated recipient
   encryption interface with a provider secret-derivation API. Consider
   hardware support, portability, recovery and multi-recipient operation.
   Use a new format version for incompatible changes. Retain a v3 reader,
   decrypt with a working legacy setup, write a separate file with a fresh
   master key and verify recovery for each intended recipient before retiring
   the original. Migration requires at least one working way to unlock v3.
