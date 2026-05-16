/**
 * FakeApiResponse - renders a simulated server response panel.
 * Used to show what data would be returned if a traversal succeeded.
 *
 * @param {string}  endpoint    - the effective endpoint that was called
 * @param {any}     data        - the response data to display
 * @param {boolean} isTraversal - whether this response came from a traversed path
 * @param {boolean} isBlocked   - whether the mitigation blocked the request
 */
export function FakeApiResponse({ endpoint, data, isTraversal, isBlocked }) {
  if (!endpoint) return null;

  return (
    <div
      style={{
        background: 'var(--code-bg)',
        border: `1px solid ${
          isBlocked
            ? 'var(--severity-low-border)'
            : isTraversal
            ? 'var(--severity-critical-border)'
            : 'var(--border-subtle)'
        }`,
        borderRadius: 'var(--radius-md)',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 10,
          padding: '8px 14px',
          borderBottom: '1px solid var(--border-subtle)',
          background: 'var(--bg-secondary)',
        }}
      >
        <span
          style={{
            fontFamily: 'var(--font-mono)',
            fontSize: '0.714rem',
            color: isBlocked
              ? 'var(--severity-low)'
              : isTraversal
              ? 'var(--severity-critical)'
              : 'var(--text-muted)',
          }}
        >
          {isBlocked ? '-- BLOCKED --' : isTraversal ? '-- TRAVERSAL --' : '-- RESPONSE --'}
        </span>
        <span
          style={{
            fontFamily: 'var(--font-mono)',
            fontSize: '0.786rem',
            color: 'var(--text-secondary)',
            marginLeft: 'auto',
          }}
        >
          {endpoint}
        </span>
      </div>
      <pre
        style={{
          margin: 0,
          padding: '14px',
          fontFamily: 'var(--font-mono)',
          fontSize: '0.786rem',
          color: isBlocked
            ? 'var(--severity-low)'
            : isTraversal
            ? 'var(--severity-critical)'
            : 'var(--text-primary)',
          lineHeight: 1.6,
          overflowX: 'auto',
        }}
      >
        {typeof data === 'string' ? data : JSON.stringify(data, null, 2)}
      </pre>
    </div>
  );
}
