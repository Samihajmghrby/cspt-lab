# React CSPT Research Lab

**by Samiha Moghraby**

A structured educational platform for studying Client-Side Path Traversal (CSPT)
vulnerabilities in React applications. The lab provides interactive demonstrations,
technical analysis, and production-ready mitigations for ten documented CSPT patterns.

> This platform is intended for security research and educational purposes only.
> All scenarios reflect real vulnerability patterns documented in public security research.

---

## Contents

- [Overview](#overview)
- [Scenarios](#scenarios)
- [Architecture](#architecture)
- [Installation](#installation)
- [Docker Usage](#docker-usage)
- [Development](#development)
- [Mitigation Principles](#mitigation-principles)
- [References](#references)
- [Troubleshooting](#troubleshooting)

---

## Overview

Client-Side Path Traversal (CSPT) occurs when user-controlled input is incorporated into a
URL path without adequate validation, allowing an attacker to redirect client-side requests
to unintended endpoints. The vulnerability class was formally described by Doyensec
(https://blog.doyensec.com/tags/cspt/) and can be chained with CSRF, XSS, or SSRF patterns
to produce significant security impact.

The lab covers:

- How React routing primitives (useParams, useSearchParams, location.hash) introduce CSPT
- How fetch(), axios, XMLHttpRequest, and dynamic import() serve as CSPT sinks
- How traversal payloads are normalized by the browser URL constructor
- How encoding variants (percent-encoding, double-encoding, Unicode) bypass naive validation
- Correct, production-grade mitigations for each pattern

---

## Scenarios

| ID       | Title                                 | Category             | Severity |
|----------|---------------------------------------|----------------------|----------|
| CSPT-01  | useParams Path Traversal              | Routing / Input      | Critical |
| CSPT-02  | useSearchParams Fetch Traversal       | Routing / Input      | High     |
| CSPT-03  | Location Hash Path Traversal          | Routing / Input      | Medium   |
| CSPT-04  | Axios Interceptor Auth Leakage        | Request / Fetch      | Critical |
| CSPT-05  | Client-Controlled Proxy Endpoint Abuse| Request / Fetch      | High     |
| CSPT-06  | CSPT to dangerouslySetInnerHTML Chain | Rendering / XSS      | Critical |
| CSPT-07  | iframe src Path Traversal             | File / Asset         | High     |
| CSPT-08  | Dynamic import() Path Traversal       | Dynamic Loading      | High     |
| CSPT-09  | localStorage-Controlled API Path      | Advanced             | High     |
| CSPT-10  | Double-Encoded Traversal Bypass       | Advanced             | High     |

Each scenario documents:

1. Scenario title and category
2. Severity rating
3. Vulnerable React code
4. Source of user-controlled input
5. Sink (function or attribute affected)
6. Payload examples
7. Constructed URL and resolved path
8. Attack impact
9. Root cause analysis
10. Realistic exploitation walkthrough
11. Mitigated code
12. Mitigation explanation
13. Additional hardening recommendations
14. References

---

## Architecture

```
cspt-lab/
  src/
    components/
      common/          # Shared UI components
        CodeBlock.jsx  # Syntax-highlighted code display
        FakeApiResponse.jsx  # Simulated API response panel
        ModeToggle.jsx # Attack / Mitigated mode switcher
        NetworkLog.jsx # Simulated HTTP request log
        PathResolver.jsx  # URL normalization display
        PayloadPanel.jsx  # Interactive payload selection
      layout/          # Shell components
        Topbar.jsx
        Sidebar.jsx
      scenario/        # Scenario-specific components
        ScenarioEngine.jsx  # Interactive demo orchestrator
    data/
      scenarios.js     # All scenario definitions (single source of truth)
    hooks/
      useNetworkLog.js # Network log state management
    pages/
      Home.jsx         # Dashboard / scenario index
      ScenarioDetail.jsx  # Individual scenario view
      Reference.jsx    # Quick reference (payloads, patterns)
    utils/
      index.js         # URL resolution, validation, formatting utilities
    App.jsx            # React Router configuration
    main.jsx           # Application entry point
    index.css          # Design system (CSS custom properties + component styles)
  Dockerfile
  docker-compose.yml
  nginx.conf
  vite.config.js
  package.json
```

**Design principles:**

- All scenario data lives in `src/data/scenarios.js`. Adding a new scenario requires
  only adding an entry to that file; the routing, sidebar, and index update automatically.
- The `ScenarioEngine` component is scenario-agnostic; it reads scenario metadata
  (payloads, source, sink) to drive the interactive demo.
- The URL resolution utility uses the native `URL` constructor, which matches real
  browser normalization behavior.
- No backend is required; all demonstrations are client-side simulations.

---

## Installation

### Prerequisites

- Node.js 18 or later
- npm 9 or later

### Steps

```bash
# Clone the repository
git clone https://github.com/example/react-cspt-research-lab.git
cd react-cspt-research-lab

# Install dependencies
npm install

# Start the development server
npm run dev
```

The application will be available at http://localhost:5173.

---

## Docker Usage

### Build and run with Docker Compose

```bash
# Build the image and start the container
docker compose up --build

# Run in the background
docker compose up --build -d

# Stop the container
docker compose down
```

The application will be available at http://localhost:8080.

### Build and run with Docker directly

```bash
# Build the image
docker build -t react-cspt-lab .

# Run the container
docker run -p 8080:80 react-cspt-lab
```

### Notes

- The container serves the production build via Nginx on port 80 (mapped to 8080 on the host).
- React Router's client-side routing is handled by the Nginx `try_files` directive.
- No external network access is required at runtime; all assets are bundled.

---

## Development

```bash
# Start the Vite development server with hot module replacement
npm run dev

# Build for production
npm run build

# Preview the production build locally
npm run preview
```

### Adding a new scenario

1. Open `src/data/scenarios.js`.
2. Add a new object to the `scenarios` array following the existing schema.
3. Assign a unique `id` (e.g., `CSPT-11`), a URL-safe `slug`, and populate all required fields.
4. The scenario will appear automatically in the sidebar, index, and routing.

---

## Mitigation Principles

The mitigations in this lab follow these security principles:

**Allowlist over denylist.** Denylist-based approaches that block known-bad strings
(e.g., checking for "..") are routinely bypassed by encoding variants. Allowlists that
explicitly define the set of valid characters or values are not susceptible to this bypass.

**Decode before validate.** Validate user input in its fully-decoded form. Apply iterative
decoding until the value is stable, then apply the allowlist check. Validating the raw
(encoded) string while the URL constructor later decodes it creates a bypass window.

**Defense in depth.** Client-side validation is one layer; it should never be the only
layer. The server must independently validate all path components derived from client input.

**Principle of least privilege.** Design API routes so that client-accessible endpoints
are strictly scoped. Avoid proxy patterns that accept arbitrary downstream paths from clients.

---

## References

The following primary sources were used in the development of this lab:

- Doyensec CSPT Research: https://blog.doyensec.com/tags/cspt/
- Doyensec CSPT2CSRF: https://blog.doyensec.com/2023/02/16/cspt2csrf.html
- PortSwigger Web Security Academy: https://portswigger.net/web-security
- OWASP Top 10 Client-Side Security Risks: https://owasp.org/www-project-top-10-client-side-security-risks/
- OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal
- OWASP SSRF Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- MDN Web Docs - URL API: https://developer.mozilla.org/en-US/docs/Web/API/URL
- MDN Web Docs - Location: https://developer.mozilla.org/en-US/docs/Web/API/Location
- React Documentation: https://react.dev
- React Router Documentation: https://reactrouter.com

---

## Troubleshooting

**The application does not start (npm run dev).**

- Verify Node.js 18 or later is installed: `node --version`
- Delete `node_modules` and reinstall: `rm -rf node_modules && npm install`

**Docker: the container exits immediately.**

- Check logs: `docker compose logs`
- Ensure port 8080 is not in use on the host: `lsof -i :8080`

**Docker: nginx returns 404 for React Router paths.**

- Verify that `nginx.conf` is correctly copied into the image.
- The `try_files $uri $uri/ /index.html` directive is required for SPA routing.

**Styles do not load (Google Fonts).**

- The Topbar and index.html reference Google Fonts via CDN. If your environment blocks
  external requests, the application falls back to system sans-serif fonts.
  All layout and functionality remain unaffected.

**Syntax highlighting does not appear.**

- The lab loads Prism.js from cdnjs.cloudflare.com at runtime. If this CDN is unreachable,
  code blocks render as unstyled monospace. All content remains readable.

---

*React CSPT Research Lab - by Samiha Moghraby*
