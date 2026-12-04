# CyberFortress Graduation Demonstration Guide

## Before the audience arrives

1. Connect the laptop to the projector at 1920×1080 and disable disruptive notifications.
2. Run `scripts\check-health.ps1`; confirm Java, ZAP, the lab and the platform.
3. Start in vulnerable mode with `scripts\start-demo.ps1 -LabMode vulnerable`.
4. Sign in, select the light theme and confirm Presentation Mode works.
5. Keep a completed genuine vulnerable baseline and corrected retest available as a timing fallback. Describe them as historical.
6. Never present a failed/offline check as successful and never use simulated findings.

## Twelve-step live story

1. Product presenter: introduce “CyberFortress — Securing the Digital Future” from the landing page.
2. Web security analyst: open the lab and explain the accurate vulnerable-mode scope.
3. Assessment specialist: show Settings and confirm ZAP/lab readiness.
4. Assessment specialist: configure the locked local target and explicitly confirm authorisation.
5. Assessment specialist: start the scan and explain real/indeterminate progress states.
6. Web security analyst: filter the genuine scanner observations.
7. Web security analyst: open one finding and distinguish scanner evidence from manual verification.
8. Remediation engineer: explain the correction and update review state without deleting evidence.
9. Remediation engineer: run `scripts\switch-lab.ps1 -LabMode corrected` after the assessment ends.
10. Assessment specialist: run the same profile or select a genuine comparable historical retest.
11. Product presenter: explicitly select baseline/retest on Before vs After and state the limitations.
12. Reporting presenter: download the assessment-specific report and close with responsible use.

## Timing fallback

If a live active scan exceeds the allotted time, stop narrating expected results. Open Scan History, identify the record as a previously completed genuine assessment, select it, and continue. The Guided Demonstration page lists historical records distinctly.

## Shutdown

Run `scripts\stop-demo.ps1`. It checks that each tracked process still has its original identity before stopping it. Confirm no vulnerable lab remains listening on port 5001.
