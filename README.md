# geo-security-headers

HTTP security-header analysis with TLS info, grade A+ through F, and Markdown output — **offline-capable, no dependency on securityheaders.com or Mozilla Observatory**.

Built because audit pipelines need a script you can drop into CI or a local agent run without relying on an external service that may rate-limit, go down, or change scoring rules without notice. Scoring follows the OWASP Secure Headers Project and Scott Helme's securityheaders.com rubric as of 2026.

## Usage

```bash
./security-headers.sh https://example.com
```

Flags: `--md` (default, Markdown output) or `--text`.

## What it checks

| Header | Points | Notes |
|---|---:|---|
| `Strict-Transport-Security` | 25 | max-age ≥ 6 months (15) + includeSubDomains (5) + preload (5) |
| `Content-Security-Policy` | 25 | Full 25 only without `unsafe-inline` / `unsafe-eval`; 10 with them; Report-Only counts 5 |
| `X-Frame-Options` or CSP `frame-ancestors` | 10 | Either satisfies |
| `X-Content-Type-Options: nosniff` | 10 | Binary present/absent |
| `Referrer-Policy` | 10 | Full 10 for strict values, 5 for lax |
| `Permissions-Policy` | 10 | Existence-based |
| `Cross-Origin-Opener-Policy` | 4 | Modern isolation |
| `Cross-Origin-Embedder-Policy` | 3 | Modern isolation |
| `Cross-Origin-Resource-Policy` | 3 | Modern isolation |

**Negative signals** (subtract from total):
- `Server:` header exposing version (e.g. `Apache/2.4.54`): −5
- `X-Powered-By:` header exposed: −5
- `X-XSS-Protection` set to anything other than `0`: informational (deprecated 2019)
- `Expect-CT`: informational (deprecated June 2021)

### Grade scale

| Score | Grade |
|---|---|
| 95–100 | A+ |
| 85–94 | A |
| 70–84 | B |
| 55–69 | C |
| 40–54 | D |
| 20–39 | E |
| 0–19 | F |

### TLS block

Every run also prints:
- Certificate subject, issuer, validity window
- TLS 1.3 support confirmation

## Why this exists

German small businesses get Abmahnungen for missing or misconfigured security headers. A developer-friendly script that grades and explains every finding, with no external service dependency, is a useful building block for audit pipelines, CI checks, or just a one-off hygiene scan.

Originally built for the GEO/AEO audit pipeline at [digitaldomination.xyz](https://digitaldomination.xyz), extracted and open-sourced because the ecosystem needed more transparent, offline-capable alternatives.

## Requirements

- `bash` (4+)
- `curl` (with TLS 1.3 support — macOS built-in is fine, Linux usually ships it)
- `openssl` (for the TLS block)

No dependencies beyond standard Unix utilities.

## License

MIT. See [LICENSE](LICENSE).

## Maintainer

Built and maintained by [Digital Domination](https://digitaldomination.xyz). Issues and PRs welcome.
