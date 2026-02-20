# Maestroid Static Security Report

## Executive Summary
- Package: sample
- SHA-256: f1243ba1209f5096e890473d3900a190eaebbcbba5d603d988a3cb514f4ca027
- Total findings: 1
- Severity breakdown: {'info': 1, 'low': 0, 'medium': 0, 'high': 0, 'critical': 0}

## Technical Findings
### Cleartext traffic policy not confirmed
- Severity: info
- Confidence: 0.35
- Category: network-security
- Evidence: Scaffold mode lacks full manifest network config parsing.

## Remediation Guidance
- Prioritize high-confidence, high-severity findings.
- Validate manifest/network controls and exported component exposure.
- Require human review before disclosure workflow progression.
