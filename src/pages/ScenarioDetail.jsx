import { useParams, Link } from 'react-router-dom';
import { getScenarioBySlug } from '../data/scenarios.js';
import { severityClass } from '../utils/index.js';
import { CodeBlock } from '../components/common/CodeBlock.jsx';
import { ScenarioEngine } from '../components/scenario/ScenarioEngine.jsx';

function SectionLabel({ children }) {
  return (
    <h6 style={{ marginBottom: 'var(--space-3)' }}>{children}</h6>
  );
}

function MetaRow({ label, value, valueClass }) {
  return (
    <div className="path-resolver-row">
      <div className="path-resolver-label">{label}</div>
      <div className={`path-resolver-value ${valueClass ?? ''}`}>{value}</div>
    </div>
  );
}

export function ScenarioDetail() {
  const { slug } = useParams();
  const scenario = getScenarioBySlug(slug);

  if (!scenario) {
    return (
      <div className="scenario-page">
        <div className="error-page">
          <div className="error-code">404</div>
          <p>Scenario not found: <code className="inline-code">{slug}</code></p>
          <Link to="/" className="btn btn-secondary">Back to overview</Link>
        </div>
      </div>
    );
  }

  return (
    <div className="scenario-page">
      {/* Header */}
      <div className="scenario-header">
        <div className="scenario-header-meta">
          <span className="scenario-id">{scenario.id}</span>
          <span className={`badge ${severityClass(scenario.severity)}`}>
            {scenario.severity}
          </span>
          <span className="badge badge-neutral">{scenario.category}</span>
        </div>
        <h1 className="scenario-header-title">{scenario.title}</h1>
        <p className="scenario-header-description">{scenario.description}</p>
      </div>

      {/* Technical metadata */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Technical Summary</SectionLabel>
        <div className="path-resolver">
          <MetaRow label="Source" value={scenario.source} />
          <MetaRow label="Sink" value={scenario.sink} />
          <MetaRow label="Constructed URL" value={scenario.constructedUrl} valueClass="danger" />
          <MetaRow label="Resolved path" value={scenario.resolvedPath} valueClass="danger" />
        </div>
      </div>

      {/* Interactive demo */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Interactive Demo</SectionLabel>
        <ScenarioEngine scenario={scenario} />
      </div>

      {/* Two-column section: impact + why */}
      <div className="scenario-grid" style={{ marginBottom: 'var(--space-8)' }}>
        <div>
          <SectionLabel>Impact</SectionLabel>
          <div className="info-box info-box-danger">
            <p>{scenario.impact}</p>
          </div>
        </div>
        <div>
          <SectionLabel>Root Cause</SectionLabel>
          <div className="info-box info-box-warning">
            <p>{scenario.why}</p>
          </div>
        </div>
      </div>

      {/* Exploitation */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Realistic Exploitation</SectionLabel>
        <div className="card">
          <div className="card-body">
            <p style={{ fontFamily: 'var(--font-mono)', fontSize: '0.857rem', lineHeight: 1.7, color: 'var(--text-secondary)' }}>
              {scenario.exploitation}
            </p>
          </div>
        </div>
      </div>

      {/* Code: vulnerable */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Vulnerable Code</SectionLabel>
        <CodeBlock code={scenario.vulnerableCode} language="javascript" label="Vulnerable Implementation" />
      </div>

      {/* Code: mitigated */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Mitigated Code</SectionLabel>
        <CodeBlock code={scenario.mitigatedCode} language="javascript" label="Secure Implementation" />
        <div className="info-box info-box-success" style={{ marginTop: 'var(--space-4)' }}>
          <div className="info-box-title">Why This Works</div>
          <p>{scenario.mitigationExplanation}</p>
        </div>
      </div>

      {/* Additional hardening */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>Additional Hardening</SectionLabel>
        <div className="card">
          <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            {scenario.hardening.map((item, i) => (
              <div key={i} style={{ display: 'flex', gap: 'var(--space-3)', alignItems: 'flex-start' }}>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', fontSize: '0.786rem', flexShrink: 0, paddingTop: 2 }}>
                  {String(i + 1).padStart(2, '0')}
                </span>
                <p style={{ margin: 0, fontSize: '0.857rem' }}>{item}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* References */}
      <div style={{ marginBottom: 'var(--space-8)' }}>
        <SectionLabel>References</SectionLabel>
        <ul className="reference-list">
          {scenario.references.map((ref, i) => (
            <li key={i}>
              <a href={ref.url} target="_blank" rel="noopener noreferrer">
                {ref.label}
              </a>
            </li>
          ))}
        </ul>
      </div>

      {/* Navigation */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          paddingTop: 'var(--space-6)',
          borderTop: '1px solid var(--border-subtle)',
        }}
      >
        <Link to="/" className="btn btn-ghost">
          All Scenarios
        </Link>
      </div>
    </div>
  );
}
