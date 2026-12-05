# CanaryPulse case packet

Observations: 5  |  Correlated alerts: 1

## registered-local-client

Role: local-decoy
Severity: medium
Signals: canary_tripwire

Evidence IDs

- 098a8472776f4906abf624005335d02a
- 0e0d1ca0d1154700931c6dc8f8039e7e
- 590757d0525b4d25b3368fa9ecabb477
- 59d5997ef9e24ee4a9ccc9702369507e
- f3eabba9c7a849c2bea6eadb30ea3de9

## Response proposal

Decision: auto_allow
- deactivate the registered decoy
- block the source at the local decoy
- apply bounded delay at the local sensor

Entry closure: retire the registered identifier
