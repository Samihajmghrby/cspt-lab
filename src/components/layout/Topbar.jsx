import { Link } from 'react-router-dom';
import scenarios from '../../data/scenarios.js';

export function Topbar() {
  const criticalCount = scenarios.filter(s => s.severity === 'critical').length;

  return (
    <header className="topbar">
      <Link to="/" className="topbar-brand">
        <div className="topbar-logo">
          <svg viewBox="0 0 16 16" xmlns="http://www.w3.org/2000/svg">
            <path d="M1 2h14v1H1V2zm0 3h10v1H1V5zm0 3h14v1H1V8zm0 3h7v1H1v-1z" />
          </svg>
        </div>
        <div>
          <div className="topbar-title">React CSPT Research Lab</div>
          <div className="topbar-subtitle">by Samiha Moghraby</div>
        </div>
      </Link>

      <div className="topbar-divider" />

      <div className="topbar-meta">
        {scenarios.length} scenarios &nbsp;&bull;&nbsp; {criticalCount} critical
      </div>

      <div className="topbar-spacer" />

      <div className="topbar-meta">Educational Platform &nbsp;&bull;&nbsp; v1.0</div>
    </header>
  );
}
