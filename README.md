# XSS.PROBE

### Client-Side Cross-Site Scripting Detection & Preventive DOM Protection

XSS.PROBE is a Chrome browser extension designed to identify suspicious client-side Cross-Site Scripting (XSS) patterns and provide preventive protection against potentially dangerous DOM operations.

It combines DOM inspection, heuristic-based detection, dynamic DOM monitoring, and JavaScript instrumentation to help identify and mitigate client-side XSS risks.

---

## Overview

Cross-Site Scripting (XSS) is a web security vulnerability that allows attackers to inject malicious scripts into web applications. These scripts may execute in a victim's browser and potentially manipulate webpage content or perform unauthorized actions.

Modern web applications frequently manipulate webpage content using JavaScript. Improper handling of untrusted data through APIs such as `innerHTML` can introduce DOM-based XSS vulnerabilities.

XSS.PROBE focuses on identifying suspicious patterns in the browser's DOM and monitoring potentially unsafe DOM manipulation operations.

## Features

### 1. DOM-Based XSS Detection

Scans the active webpage for suspicious HTML elements, attributes, and URL patterns.

Detection categories include:

- Inline JavaScript event handlers (`onerror`, `onload`, `onclick`, etc.).
- Dangerous URL schemes such as `javascript:`.
- Suspicious SVG elements and attributes.
- Potentially unsafe iframe configurations.
- Suspicious embedded HTML patterns.

### 2. Dynamic DOM Monitoring

Uses `MutationObserver` to monitor DOM modifications after the initial scan.

This helps identify suspicious elements and attributes introduced dynamically by webpage scripts.

### 3. Preventive DOM Protection

The preventive protection module aims to intercept potentially dangerous DOM operations before their original operation executes.

Targeted APIs include:

- `innerHTML`
- `outerHTML`
- `insertAdjacentHTML()`
- `document.write()`
- `document.writeln()`

The module uses MAIN-world JavaScript instrumentation to inspect selected DOM operations and apply confidence-based blocking rules.

### 4. Security Findings

Provides structured findings with severity levels and explanations.

| Severity | Description |
|---|---|
| CRITICAL | Highly suspicious pattern requiring immediate attention |
| HIGH | Potentially dangerous DOM operation or executable content |
| MEDIUM | Suspicious pattern requiring investigation |
| LOW | Informational security observation |

### 5. Finding Status

| Status | Description |
|---|---|
| BLOCKED | Dangerous DOM operation intercepted before execution |
| ACTIVE | Suspicious pattern detected but not blocked |
| NEEDS ATTENTION | Requires manual investigation |
| NEUTRALIZED | Previously active finding successfully mitigated |

### 6. Security Dashboard

The extension provides a dedicated interface to:

- Initiate scans of the active webpage.
- View detected security findings.
- Inspect severity and mitigation status.
- Understand why a pattern was flagged.
- Review preventive protection results.

---

## Tech Stack

| Technology | Purpose |
|---|---|
| React | Popup interface |
| TypeScript | Application logic and type safety |
| WXT | Browser extension development framework |
| Tailwind CSS | Styling and UI design |
| Lucide React | Icons |
| Chrome Extensions Manifest V3 | Extension platform |
| JavaScript DOM APIs | DOM inspection and instrumentation |
| MutationObserver | Dynamic DOM monitoring |

---

## Architecture

XSS.PROBE follows a modular browser-extension architecture.

```text
                 ┌──────────────────────┐
                 │      Chrome Tab      │
                 └──────────┬───────────┘
                            │
                 ┌──────────▼───────────┐
                 │     XSS.PROBE UI     │
                 │   React + Tailwind   │
                 └──────────┬───────────┘
                            │
                 ┌──────────▼───────────┐
                 │   Background Worker  │
                 └──────────┬───────────┘
                            │
              ┌─────────────▼──────────────┐
              │       Content Script       │
              │       DOM Inspection       │
              └─────────────┬──────────────┘
                            │
             ┌──────────────▼──────────────┐
             │       Detection Engine      │
             │                             │
             │  • Event Handler Analysis   │
             │  • URL Scheme Analysis      │
             │  • SVG Analysis             │
             │  • Embedded HTML Analysis   │
             │  • Dynamic DOM Monitoring   │
             └──────────────┬──────────────┘
                            │
             ┌──────────────▼──────────────┐
             │   Preventive Protection     │
             │                             │
             │  • MAIN-world Instrumentation│
             │  • DOM API Interception     │
             │  • Risk Classification      │
             │  • Blocking Decisions      │
             └──────────────┬──────────────┘
                            │
                 ┌──────────▼───────────┐
                 │   Security Findings │
                 │  Severity + Status  │
                 └─────────────────────┘
```

*Architecture represents the intended system design; individual components may be under development.*

---

## Installation

### Prerequisites

- Node.js
- pnpm
- Google Chrome or another compatible Chromium-based browser
- Git

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/XSS.PROBE.git
```

```bash
cd XSS.PROBE
```

### 2. Install dependencies

```bash
pnpm install
```

### 3. Start development mode

```bash
pnpm dev
```

WXT starts the development environment and generates the browser extension build.

### 4. Load the extension in Chrome

1. Open `chrome://extensions/`.
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the generated Chrome extension output directory (typically `.output/chrome-mv3`).
5. Pin XSS.PROBE to the browser toolbar.

### 5. Build for production

```bash
pnpm build
```

The production extension output is generated in the WXT output directory.

*Note: The commands above assume the standard WXT scripts are configured in `package.json`.*

---

## Usage

1. Open a webpage you are authorized to test.
2. Click the XSS.PROBE extension icon.
3. Click **Scan for Risks**.
4. Wait for the DOM analysis to finish.
5. Review the detected findings.
6. Inspect the severity and explanation of each finding.
7. Review any blocked DOM operations reported by the preventive module.

The extension is intended to analyze the active webpage rather than automatically crawl an entire website.

---

## Testing Environment

XSS.PROBE can be evaluated using intentionally vulnerable applications and controlled test fixtures.

### PortSwigger Web Security Academy

[PortSwigger Web Security Academy](https://portswigger.net/web-security)

Useful for testing:

- Reflected XSS.
- Stored XSS.
- DOM-based XSS.
- DOM XSS using web messages.
- Unsafe DOM manipulation.

### OWASP Juice Shop

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)

A deliberately vulnerable web application designed for security training and testing.

It can be run locally using Docker:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Open:

```text
http://localhost:3000
```

Only test systems and applications where you have authorization.

---

## Limitations

XSS.PROBE uses heuristic detection and browser-level instrumentation. It is not a complete web application security scanner.

Known limitations include:

- Pattern-based detection can produce false positives and false negatives.
- Not every JavaScript closure or dynamically registered event listener can be inspected.
- Cross-origin iframe access is restricted by browser security policies.
- MutationObserver detects DOM changes after they occur and cannot independently prevent execution.
- MAIN-world instrumentation covers only the APIs it successfully intercepts.
- Websites may bypass instrumentation through alternative DOM APIs or execution paths.
- Identifying a suspicious DOM pattern does not necessarily prove that a website is exploitable.

XSS.PROBE should be treated as a defense-in-depth tool, not a replacement for secure application development practices.

---

## Future Enhancements

- Advanced source-to-sink data-flow analysis.
- Improved postMessage vulnerability analysis.
- Expanded JavaScript DOM sink coverage.
- Content Security Policy analysis.
- Detailed downloadable security reports.
- Improved false-positive reduction.
- Historical scan results and security analytics.
- Extended browser compatibility.

---

## Security References

- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP DOM Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [PortSwigger Web Security Academy – XSS](https://portswigger.net/web-security/cross-site-scripting)
- [MDN – MutationObserver](https://developer.mozilla.org/en-US/docs/Web/API/MutationObserver)
- [MDN – Window.postMessage()](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage)
- [Chrome Extensions Documentation](https://developer.chrome.com/docs/extensions/)
- [WXT Documentation](https://wxt.dev/)

---

## License

This project is intended for educational, research, and defensive cybersecurity purposes.

Choose and add an appropriate open-source license before distributing the project.

---

**XSS.PROBE**  
*Detect. Analyze. Prevent.*
