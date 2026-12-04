# CyberFortress Five-Person Team Guide

## 1. Product presenter

Owns the opening, product value, navigation and final comparison narrative. Must understand the responsible-use boundary, the difference between product capability and security certification, and the Guided Demonstration sequence.

## 2. Web security analyst

Explains the lab’s actual weaknesses: dictionary-based weak credentials, reflected search input, reflected non-persistent comment input and security headers. Must not call the login SQL injection or the comment stored XSS. Distinguishes scanner alerts from manually verified findings.

## 3. Assessment specialist

Owns ZAP readiness, target authorisation, profiles, stages, timeouts and scan progress. Must know how to run `check-health.ps1`, why arbitrary targets are rejected, and how to use genuine historical assessments if live timing is unsuitable.

## 4. Remediation engineer

Explains root cause, output encoding, credential hardening, CSRF and security headers. Owns the vulnerable-to-corrected lab restart and makes clear that “Correction Applied” still requires retest evidence.

## 5. Reporting and business development presenter

Explains executive reporting, HTML/JSON exports, Print to PDF, limitations and potential use cases. Frames risk for a nontechnical audience without presenting the project indicator as CVSS or a guarantee.

## Shared preparation

Every presenter should rehearse the exact handoff, know the local URLs, recognise offline/failure states and understand that the project extends an existing CarlScan foundation. The team’s contributions include the CyberFortress competition identity, security hardening, scoped workflow, persistence/comparison corrections, two-state lab, presentation experience, automation, tests and documentation.
