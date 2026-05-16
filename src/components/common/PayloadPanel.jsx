import { useState } from 'react';

/**
 * PayloadPanel - renders a grid of payload buttons that the user can
 * click to populate the active payload input in the scenario demo.
 *
 * @param {string[]} payloads      - list of payload strings for this scenario
 * @param {string}   activePayload - currently selected payload
 * @param {Function} onSelect      - called with the selected payload string
 */
export function PayloadPanel({ payloads, activePayload, onSelect }) {
  return (
    <div>
      <div
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: '0.714rem',
          textTransform: 'uppercase',
          letterSpacing: '0.06em',
          color: 'var(--text-muted)',
          marginBottom: 10,
        }}
      >
        Payload selector
      </div>
      <div className="payload-grid">
        {payloads.map(p => (
          <button
            key={p}
            className={`payload-btn ${activePayload === p ? 'active' : ''}`}
            onClick={() => onSelect(p)}
          >
            {p}
          </button>
        ))}
      </div>
    </div>
  );
}
