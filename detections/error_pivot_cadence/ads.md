# error pivot cadence

Flag denied calls followed promptly by a changed operation or changed arguments across multiple operations.

ATT&CK hypothesis: T1087.004. An engineer diagnosing permissions can generate identical evidence. Equal timestamps do not establish the order of two calls.

Validate with the positive and negative examples in fixtures/cases.json in both engines. The investigator reviews the returned event IDs, checks the role owner and deployment window, and requests a scoped dry-run response.
