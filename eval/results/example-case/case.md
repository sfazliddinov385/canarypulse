# CanaryPulse case packet

Observations: 3  |  Correlated alerts: 1

## registered-local-client

Role: local-decoy
Severity: high
Signals: canary_tripwire

Evidence IDs

- 116a6291982f44a08998f4ba0beebbeb
- 193f11a7657541cc833170f3777b6da1
- 2d39f4cf7ea14097b71a9e5fec3bf8bb

## Response proposal

Decision: auto_allow
- deactivate the registered decoy
- apply bounded delay at the local sensor

Entry closure: retire the registered identifier
