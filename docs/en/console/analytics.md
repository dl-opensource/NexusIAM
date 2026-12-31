# Behaviour analytics

Behaviour analytics uses historical data to build a picture of what is normal for each subject and resource, then turns events that deviate from that norm into alerts according to detection rules, with automatic handling where a rule asks for it. It has three pages: security alerts, detection rules, behavioural baselines.

## Security alerts

`/security/alerts`, permission code `alert:read`.

An alert record carries the rule that triggered it, the subject, the resource, the risk score, a summary of the basis for the verdict, the status and the handling action. The list filters by severity, status and rule; the detail shows the combination of signals that matched.

Automatic handling actions (configured on the rule):

| Action | Effect |
| --- | --- |
| `NONE` | Records only |
| `TERMINATE_SESSION` | Ends the related sessions |
| `REQUIRE_MFA` | Ends every online session of that user and writes no "require multi-factor" marker; on re-authentication, adaptive MFA decides whether a second factor is asked for, based on the risk score this alert raised |
| `DISABLE_USER` | Disables the account |
| `BLOCK_IP` | Blocks the source IP, 24 hours by default |

`BLOCK_IP` deliberately never bans permanently: wrongly blocking a carrier egress IP affects far more people than one temporary interception.

![Security alerts](../../img/console-alerts.png))

## Detection rules

`/security/alert-rules`, permission code `ueba:read`.

A rule defines the detection dimension, the threshold, the severity, the aggregation window and the automatic action. Several common patterns are seeded out of the box (sign-in at an abnormal hour, impossible travel, a burst of failed attempts, a dormant account waking up, a new device reaching a highly sensitive resource, and so on). They can be disabled but not deleted, so the source of an alert always stays traceable.

![Detection rules](../../img/console-alert-rules.png))

## Behavioural baselines

`/security/baselines`, permission code `ueba:read`.

Baselines are modelled as subject × dimension × value. One record describes how often a given value occurs for a given subject on a given dimension, together with its confidence.

| Field | Notes |
| --- | --- |
| `dimension` | Dimensions such as sign-in hour, source IP, geolocation, device, application, authentication method |
| `bucketKey` | The value within that dimension |
| `sampleCount` / `frequencyPerDay` | Occurrence count and average daily frequency |
| `mean` / `stddev` / `p50` / `p95` | Distribution statistics for numeric dimensions |
| `confidence` | Confidence; buckets below the threshold do not take part in a verdict |
| `usable` | Whether the sample is large enough to support a verdict |

The computation is a scheduled task, and the page shows when it last ran. Low-confidence buckets are skipped, so a device that signed in once is not mistaken for the norm.

![Behavioural baselines](../../img/console-baselines.png))

## Relationship to the other mechanisms

```
audit events ──→ baseline computation ──→ deviation detection ──→ alert ──→ automatic handling ──→ audit events
```

The handling action is itself written to the audit log, so "who was disabled, and because of what" is a closed loop inside the audit log, with no comparison across systems needed.
