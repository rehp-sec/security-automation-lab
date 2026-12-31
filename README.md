# Security automation lab

Two tools can report the same issue under different device names. This offline Python example reconciles those events and builds an ordered queue for a patch review meeting.

[Integration case study](https://raul-herrera.regalchess1.chatgpt.site/#integrations) · [vulns.space case study](https://raul-herrera.regalchess1.chatgpt.site/#vulns)

## Run locally

Use Python 3.10+ from the repository root. No packages or credentials required.

```sh
python3 reconcile.py
python3 -m unittest -v
```

Six events in [events.json](events.json) produce five review items. The first, DEMO-01 on demo-a, preserves both sources. Its confirmed exploitation flag places it ahead of DEMO-02 despite a lower severity score.

## How decisions are made

1. [Reconcile](reconcile.py) accepts two synthetic schemas, trims identifiers and folds case. It groups by asset and finding, counts malformed events and carries only selected fields into the queue.
2. [Prioritize](policy.py) keeps severity (CVSS), predicted probability (EPSS) and known exploitation (KEV) separate.
3. Sort by action, asset and finding. Replaying valid input leaves the queue unchanged.

| First matching condition | Review action |
| --- | --- |
| Explicit KEV membership | Expedite |
| Missing or invalid context | Request context |
| CVSS ≥ 9 or EPSS ≥ 0.5 | Investigate |
| Other complete records | Routine |

These are illustrative local rules. The queue places investigations before requests for context. A production policy would also need asset exposure, business criticality, feed freshness and remediation ownership. All finding identifiers and score combinations are invented. The example performs no network queries or remediation.

## About this sample

A new, AI-assisted demonstration built with synthetic fixtures. Production source, private configuration and historical project test suites are excluded. Results here describe the sample only.

[Raúl Herrera · Portfolio](https://raul-herrera.regalchess1.chatgpt.site) · [LinkedIn](https://www.linkedin.com/in/raul-herrera-890330190/?locale=en-US)

[Platform engineering](https://github.com/rehp-sec/platform-engineering-lab) · [Security automation](https://github.com/rehp-sec/security-automation-lab) · [Data pipelines](https://github.com/rehp-sec/reliable-data-pipelines)
