# Data sources and clocks

| Source | Time and arrival | Identity and evidence |
| --- | --- | --- |
| CloudTrail trail files | Retain eventTime in UTC. Fixtures model whole seconds. Replay only records received by the evaluation instant. | eventID, userIdentity.accessKeyId or role session, sessionIssuer.arn, eventSource, eventName, errorCode and sourceIPAddress |
| Local decoy and gateway | Record arrival on the server at millisecond precision. | Opaque registry identifier, request ID and tool name. Omit secret material. |
| External trace | Report coverage, unknown fields and observation interval. Import time is independent of historical event time. | Retain original event IDs. A row without a trustworthy credential or principal gets its own isolated identity. |

AWS describes an average of about five minutes for delivery to S3, with variable timing. This is a reference for a synthetic lag distribution. Measured local sensor delays and simulated CloudTrail delays must be identified separately. [Delivery](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html) · [Event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)

A baseline uses only available history from before the session. An operation, network or model counts as familiar after the role used it on two distinct days within 30 days. A role younger than seven days, or with unknown history, carries an explicit cold-start state. Equal timestamps cannot establish intra-second order on CloudTrail.

High-impact operations are listed in detections/sensitive_operations.json. Normalization marks them on imported trails, and the evaluation generators use the same function.
