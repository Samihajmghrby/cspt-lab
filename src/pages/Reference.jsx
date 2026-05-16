import { CodeBlock } from '../components/common/CodeBlock.jsx';

const PAYLOAD_TABLE = [
  { payload: '../', description: 'Basic directory traversal', encoding: 'None' },
  { payload: '..\\', description: 'Windows-style traversal', encoding: 'None' },
  { payload: '%2e%2e%2f', description: 'Single URL-encoded ../', encoding: 'Single' },
  { payload: '%2e%2e/', description: 'Partially encoded', encoding: 'Single' },
  { payload: '..%2f', description: 'Slash encoded only', encoding: 'Single' },
  { payload: '%252e%252e%252f', description: 'Double-encoded ../', encoding: 'Double' },
  { payload: '..%252f', description: 'Double-encoded slash only', encoding: 'Double' },
  { payload: '\u002e\u002e/', description: 'Unicode dot sequence', encoding: 'Unicode' },
  { payload: '..../', description: 'Nested dots (filter bypass attempt)', encoding: 'None' },
  { payload: '..;/', description: 'Semicolon bypass (Java/Spring specific)', encoding: 'None' },
];

const VALIDATION_PATTERN = `// Recommended allowlist pattern for path identifiers.
// Adjust the character set to match your application's identifier format.
const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/;

function validateId(value) {
  // 1. Basic allowlist check on raw value.
  if (!SAFE_ID_PATTERN.test(value)) return false;

  // 2. Decode to stable form, check for traversal in decoded value.
  let current = value;
  for (let i = 0; i < 4; i++) {
    let decoded;
    try { decoded = decodeURIComponent(current); } catch { break; }
    if (decoded === current) break;
    if (decoded.includes('..') || decoded.includes('/') || decoded.includes('\\\\')) return false;
    current = decoded;
  }

  return true;
}`;

const ALLOWLIST_PATTERN = `// For proxy or target parameters, use an explicit string allowlist.
const ALLOWED_TARGETS = new Set([
  'reports',
  'metrics',
  'status',
]);

function validateTarget(value) {
  // Decode before comparison.
  let decoded;
  try { decoded = decodeURIComponent(value); } catch { return false; }
  return ALLOWED_TARGETS.has(decoded);
}`;

const AXIOS_INTERCEPTOR = `// Verify resolved URL in Axios interceptor.
apiClient.interceptors.request.use(config => {
  const EXPECTED_BASE = 'https://api.example.com/v1/';

  if (config.url && !config.url.startsWith(EXPECTED_BASE)) {
    return Promise.reject(new Error('Request URL escapes permitted base.'));
  }

  const token = getToken();
  if (token) config.headers.Authorization = \`Bearer \${token}\`;

  return config;
});`;

export function Reference() {
  return (
    <div className="scenario-page">
      <div className="scenario-header">
        <h1 className="scenario-header-title">Quick Reference</h1>
        <p className="scenario-header-description">
          Payload taxonomy, validation patterns, and mitigation templates for Client-Side
          Path Traversal in React applications.
        </p>
      </div>

      {/* Payload table */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Payload Taxonomy</h6>
        <div className="card" style={{ overflow: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Payload</th>
                <th>Description</th>
                <th>Encoding</th>
              </tr>
            </thead>
            <tbody>
              {PAYLOAD_TABLE.map(row => (
                <tr key={row.payload}>
                  <td>
                    <code className="inline-code">{row.payload}</code>
                  </td>
                  <td>{row.description}</td>
                  <td>
                    <span
                      className={`badge ${
                        row.encoding === 'Double'
                          ? 'badge-critical'
                          : row.encoding === 'Single'
                          ? 'badge-medium'
                          : row.encoding === 'Unicode'
                          ? 'badge-high'
                          : 'badge-neutral'
                      }`}
                    >
                      {row.encoding}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Validation patterns */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Allowlist Validation Pattern</h6>
        <CodeBlock code={VALIDATION_PATTERN} language="javascript" label="ID Validation" />
      </div>

      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Explicit Allowlist Pattern</h6>
        <CodeBlock code={ALLOWLIST_PATTERN} language="javascript" label="Target Allowlist" />
      </div>

      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Axios Interceptor URL Verification</h6>
        <CodeBlock code={AXIOS_INTERCEPTOR} language="javascript" label="Axios Guard" />
      </div>

      {/* Mitigation checklist */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Mitigation Checklist</h6>
        <div className="card">
          <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            {[
              'Validate all URL parameters, query strings, hash values, and localStorage values with an allowlist pattern before using them in fetch() or axios calls.',
              'Decode values to their stable form (iterative decoding) before validation to prevent encoding bypass.',
              'Prefer explicit string allowlists (Set) over denylist-based approaches for proxy targets and dynamic route segments.',
              'Verify that the resolved URL begins with the expected prefix in Axios interceptors or fetch wrappers.',
              'Apply equivalent validation on the server side; treat all client-supplied path components as untrusted.',
              'Replace string-interpolated dynamic import() with a registry of compile-time-fixed import expressions.',
              'Apply sandbox and referrerPolicy attributes to all iframes; set X-Frame-Options on sensitive server routes.',
              'Set a strict Content-Security-Policy to reduce XSS risk, which is the primary enabler of persistent CSPT via localStorage.',
              'Use HttpOnly cookies instead of localStorage for session tokens to limit the impact of token exfiltration via traversal.',
              'Log and alert on validation failures; repeated failures from a single origin indicate active probing.',
            ].map((item, i) => (
              <div key={i} style={{ display: 'flex', gap: 'var(--space-3)', alignItems: 'flex-start' }}>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--severity-low)',
                    fontSize: '0.786rem',
                    flexShrink: 0,
                    paddingTop: 2,
                  }}
                >
                  {String(i + 1).padStart(2, '0')}
                </span>
                <p style={{ margin: 0, fontSize: '0.857rem' }}>{item}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* References */}
      <div>
        <h6 style={{ marginBottom: 'var(--space-4)' }}>Primary References</h6>
        <ul className="reference-list">
          {[
            { label: 'Doyensec - CSPT Research Index', url: 'https://blog.doyensec.com/2025/03/27/cspt-resources.html' },
            { label: 'Doyensec - CSPT2CSRF', url: 'https://blog.doyensec.com/2024/07/02/cspt2csrf.html' },
            { label: 'PortSwigger Web Security Academy', url: 'https://portswigger.net/web-security' },
            { label: 'OWASP Top 10 Client-Side Security Risks', url: 'https://owasp.org/www-project-top-10-client-side-security-risks/' },
            { label: 'OWASP Path Traversal', url: 'https://owasp.org/www-community/attacks/Path_Traversal' },
            { label: 'MDN - URL API', url: 'https://developer.mozilla.org/en-US/docs/Web/API/URL' },
            { label: 'React - Security', url: 'https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html' },
            { label: 'React Router - Docs', url: 'https://reactrouter.com/en/main' },
          ].map((ref, i) => (
            <li key={i}>
              <a href={ref.url} target="_blank" rel="noopener noreferrer">
                {ref.label}
              </a>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
