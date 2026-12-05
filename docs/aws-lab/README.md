# Live AWS lab

A small real AWS account is being used to collect real CloudTrail logs for a test on real data. This page is the evidence that the lab exists and is recording. The test itself has not been run yet.

## What is in the account

- A CloudTrail trail, `canarypulse-trail`, that records management events in all regions and saves them to S3.
- Three small scheduled jobs, each with its own role and its own narrow permissions:
  - `lab-deploy` runs every 8 hours. It lists functions, checks stacks, tags a bucket and writes one setting.
  - `lab-logship` runs every hour. It lists log groups and streams, creates a log stream and reads alarms and metrics.
  - `lab-app` runs every 2 hours. It reads one setting and lists buckets, tables and queues.

The jobs exist to build a history of normal activity. The detection rules need 7 days of history before a role counts as known, and an action must be seen on 2 different days to count as normal.

## Evidence, 4 December 2026

### 1. The trail

![CloudTrail trail](aws-1-cloudtrail-trail.png)

What this shows: CloudTrail is the service that records who did what in an AWS account. This is the list of trails in the account. There is one, `canarypulse-trail`. "Multi-region trail: Yes" means it records activity in every AWS region, not only Ohio. The last column is the S3 bucket where the log files are saved.

Why it matters: without a trail, AWS keeps only a basic 90-day history and saves no files. The detection rules read those files, so nothing else in this lab works until this is on.

### 2. Events recorded by AWS

![CloudTrail event history](aws-2-event-history.png)

What this shows: the event history, which is AWS's own record of recent activity. Each row is one action. "Event name" is what was done, "Event time" is when, "User name" is who did it, and "Event source" is which AWS service was called. The rows with `lab-deploy`, `lab-logship` and `lab-app` are the three lab jobs doing their work. The rows with a long ID are the account owner working in the browser.

Why it matters: this is the proof that the lab jobs are real and that AWS is recording them. These recorded actions are what "normal" will look like when the attack test runs.

### 3. The three lab functions

![Lambda functions](aws-3-lab-functions.png)

What this shows: Lambda is the AWS service that runs small pieces of code on a timer. These are the three functions behind the lab jobs. Each one runs under its own role, so each one shows up in the logs as a different identity.

Why it matters: an account with several identities doing different jobs looks like a small company. One person typing commands does not, and the rules are meant to be tested against the first kind.

## What happens next

After a week of history: plant a canary key, run a standard attack tool and a local AI agent against the account, export the logs, run the rules on them in Python and in Splunk, and report what was caught and what was missed.

Nothing on this page is a detection result.
