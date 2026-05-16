import { Link } from 'react-router-dom';
import scenarios, { CATEGORIES } from '../data/scenarios.js';
import { severityClass } from '../utils/index.js';

const severityCounts = scenarios.reduce((acc, s) => {
  acc[s.severity] = (acc[s.severity] ?? 0) + 1;
  return acc;
}, {});

const categoryCounts = Object.values(CATEGORIES).map(cat => ({
  label: cat,
  count: scenarios.filter(s => s.category === cat).length,
}));

export function Home() {
  return (
    <div className="dashboard">
      {/* Hero */}
      <div className="dashboard-hero">
        <div className="dashboard-hero-label">Security Research Platform</div>
        <h1 className="dashboard-hero-title">
          React CSPT<br />
          <strong>Research Lab</strong>
        </h1>
        <p className="dashboard-hero-body">
          A structured educational environment for studying Client-Side Path Traversal (CSPT)
          vulnerabilities in React applications. Each scenario documents a real vulnerability
          pattern with technical analysis, interactive demonstrations, and production-ready
          mitigations.
        </p>
        <p
          style={{
            marginTop: 'var(--space-4)',
            fontFamily: 'var(--font-mono)',
            fontSize: '0.786rem',
            color: 'var(--text-muted)',
          }}
        >
          by Samiha Moghraby &nbsp;&bull;&nbsp; For educational and research purposes only
        </p>
      </div>

      {/* Stats */}
      <div className="stats-strip">
        <div className="stat-item">
          <div className="stat-value">{scenarios.length}</div>
          <div className="stat-label">Scenarios</div>
        </div>
        <div className="stat-item">
          <div className="stat-value" style={{ color: 'var(--severity-critical)' }}>
            {severityCounts.critical ?? 0}
          </div>
          <div className="stat-label">Critical</div>
        </div>
        <div className="stat-item">
          <div className="stat-value" style={{ color: 'var(--severity-high)' }}>
            {severityCounts.high ?? 0}
          </div>
          <div className="stat-label">High</div>
        </div>
        <div className="stat-item">
          <div className="stat-value">{Object.values(CATEGORIES).length}</div>
          <div className="stat-label">Categories</div>
        </div>
      </div>

      {/* Category summary */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <h5 style={{ marginBottom: 'var(--space-4)' }}>Scenario Categories</h5>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
            gap: 'var(--space-3)',
          }}
        >
          {categoryCounts.map(({ label, count }) => (
            <div
              key={label}
              className="card"
              style={{ padding: 'var(--space-4)' }}
            >
              <div
                style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '1.571rem',
                  fontWeight: 300,
                  color: 'var(--text-primary)',
                  marginBottom: 'var(--space-2)',
                }}
              >
                {count}
              </div>
              <div
                style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.714rem',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  letterSpacing: '0.06em',
                }}
              >
                {label}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Scenario index */}
      <div>
        <h5 style={{ marginBottom: 'var(--space-4)' }}>All Scenarios</h5>
        <div className="scenario-index-grid">
          {scenarios.map(scenario => (
            <Link
              key={scenario.id}
              to={`/scenario/${scenario.slug}`}
              className="scenario-card"
            >
              <div className="scenario-card-header">
                <span className="scenario-card-id">{scenario.id}</span>
                <span className={`badge ${severityClass(scenario.severity)}`}>
                  {scenario.severity}
                </span>
              </div>
              <div className="scenario-card-title">{scenario.title}</div>
              <div className="scenario-card-description">{scenario.description}</div>
              <div className="scenario-card-footer">
                <span className="badge badge-neutral">{scenario.category}</span>
                <span
                  style={{
                    marginLeft: 'auto',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.714rem',
                    color: 'var(--text-muted)',
                  }}
                >
                  {scenario.payloads.length} payloads
                </span>
              </div>
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}
