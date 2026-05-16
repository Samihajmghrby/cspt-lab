import { resolveUrl } from '../../utils/index.js';

/**
 * PathResolver - shows how a user-supplied input transforms a URL,
 * step by step, illustrating the browser's URL normalization behavior.
 */
export function PathResolver({ base, input }) {
  if (!input) return null;

  const { constructed, resolved } = resolveUrl(base, input);
  const isTraversal = resolved !== base + input.replace(/\.\./g, '').replace(/\/\//g, '/');
  const escapesBoundary = !resolved.startsWith(base.replace(/\/$/, ''));

  return (
    <div className="path-resolver">
      <div className="path-resolver-row">
        <div className="path-resolver-label">Base prefix</div>
        <div className="path-resolver-value">{base}</div>
      </div>
      <div className="path-resolver-row">
        <div className="path-resolver-label">User input</div>
        <div className="path-resolver-value" style={{ color: 'var(--severity-high)' }}>
          {input}
        </div>
      </div>
      <div className="path-resolver-row">
        <div className="path-resolver-label">Constructed</div>
        <div className="path-resolver-value">{constructed}</div>
      </div>
      <div className="path-resolver-row">
        <div className="path-resolver-label">Resolved</div>
        <div className={`path-resolver-value ${escapesBoundary ? 'danger' : 'safe'}`}>
          {resolved}
          {escapesBoundary && (
            <span
              style={{
                marginLeft: 8,
                fontFamily: 'var(--font-mono)',
                fontSize: '0.714rem',
                color: 'var(--severity-critical)',
                border: '1px solid var(--severity-critical-border)',
                borderRadius: 'var(--radius-sm)',
                padding: '0 4px',
              }}
            >
              TRAVERSAL
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
