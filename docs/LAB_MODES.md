# Security Lab Mode Differences

| Area | Vulnerable mode | Corrected mode |
|---|---|---|
| Authentication | Known fictional dictionary credentials | Environment-configured credential checked with a password hash |
| Search input | Reflected as trusted markup | Jinja contextual output encoding |
| Comment input | Reflected as trusted markup; never stored | Jinja contextual output encoding; never stored |
| POST protection | Deliberately absent for demonstrated forms | Session-bound CSRF token |
| User-list APIs | Fictional user list is exposed | Authentication required response |
| Browser headers | Minimal MIME protection | CSP, frame protection, referrer policy and permissions policy |

Both modes use identical route names and port 5001. Corrected mode addresses the selected demonstration weaknesses; it is not a claim of complete security.

Use `scripts\switch-lab.ps1 -LabMode corrected` or `scripts\switch-lab.ps1 -LabMode vulnerable` when the app is idle. Check the active mode in the lab banner or through `http://127.0.0.1:5001/api/status`.
