/**
 * NetworkLog - displays simulated HTTP request log entries.
 * Visualizes how a traversal payload affects the requested URL.
 */
export function NetworkLog({ entries, active, onClear }) {
  const statusClass = (status) => {
    if (status >= 500) return 'status-5xx';
    if (status >= 400) return 'status-4xx';
    if (status >= 300) return 'status-3xx';
    return 'status-2xx';
  };

  const methodClass = (method) => {
    const m = method.toLowerCase();
    if (m === 'post') return 'method-post';
    if (m === 'put') return 'method-put';
    if (m === 'delete') return 'method-delete';
    return 'method-get';
  };

  return (
    <div className="network-log">
      <div className="network-log-header">
        <div className={`network-log-dot ${active ? '' : 'idle'}`} />
        <span className="network-log-title">Network Log</span>
        {entries.length > 0 && (
          <button
            onClick={onClear}
            style={{
              marginLeft: 'auto',
              background: 'transparent',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--text-muted)',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.714rem',
              padding: '2px 8px',
              cursor: 'pointer',
            }}
          >
            clear
          </button>
        )}
      </div>
      <div className="network-log-body">
        {entries.length === 0 ? (
          <div className="network-log-empty">No requests yet. Fire a payload above.</div>
        ) : (
          entries.map(entry => (
            <div className="network-log-entry" key={entry.id}>
              <span className={`network-log-method ${methodClass(entry.method)}`}>
                {entry.method}
              </span>
              <span className={`network-log-status ${statusClass(entry.status)}`}>
                {entry.status}
              </span>
              <span className={`network-log-path ${entry.isTraversal ? 'traversal' : ''}`}>
                {entry.path}
              </span>
              <span className="network-log-time">{entry.latency}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
