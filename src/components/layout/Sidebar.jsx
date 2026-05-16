import { NavLink } from 'react-router-dom';
import scenarios from '../../data/scenarios.js';
import { CATEGORIES } from '../../data/scenarios.js';
import { severityClass } from '../../utils/index.js';

const categoryGroups = Object.values(CATEGORIES).map(cat => ({
  label: cat,
  items: scenarios.filter(s => s.category === cat),
}));

export function Sidebar() {
  return (
    <nav className="sidebar">
      <div className="sidebar-section">
        <div className="sidebar-section-label">Navigation</div>
        <NavLink
          to="/"
          end
          className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}
        >
          Overview
        </NavLink>
        <NavLink
          to="/reference"
          className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}
        >
          Quick Reference
        </NavLink>
      </div>

      {categoryGroups.map(group => (
        <div className="sidebar-section" key={group.label}>
          <div className="sidebar-section-label">{group.label}</div>
          {group.items.map(scenario => (
            <NavLink
              key={scenario.id}
              to={`/scenario/${scenario.slug}`}
              className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}
            >
              <span
                style={{ display: 'inline-flex', alignItems: 'center', gap: 8, width: '100%' }}
              >
                <span
                  style={{ fontSize: '0.643rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', flexShrink: 0 }}
                >
                  {scenario.id}
                </span>
                <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {scenario.title}
                </span>
                <span className={`badge ${severityClass(scenario.severity)}`} style={{ fontSize: '0.571rem', padding: '1px 5px' }}>
                  {scenario.severity.charAt(0).toUpperCase()}
                </span>
              </span>
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  );
}
