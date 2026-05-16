import { useState, useCallback } from 'react';
import { ModeToggle } from '../common/ModeToggle.jsx';
import { PayloadPanel } from '../common/PayloadPanel.jsx';
import { PathResolver } from '../common/PathResolver.jsx';
import { NetworkLog } from '../common/NetworkLog.jsx';
import { FakeApiResponse } from '../common/FakeApiResponse.jsx';
import { CodeBlock } from '../common/CodeBlock.jsx';
import { useNetworkLog } from '../../hooks/useNetworkLog.js';
import { resolveUrl, containsTraversal } from '../../utils/index.js';

// Simulated API responses for common endpoints.
const MOCK_RESPONSES = {
  '/api/admin': { message: 'Admin config retrieved', users: 42, pendingRequests: 7 },
  '/api/users': [{ id: 1, email: 'alice@corp.internal', role: 'admin' }, { id: 2, email: 'bob@corp.internal', role: 'user' }],
  '/api/internal/config': { dbHost: 'postgres.internal', dbPass: 'REDACTED', secretKey: 'REDACTED' },
  '/internal/config': { serviceKey: 'REDACTED', internalCert: 'REDACTED' },
  '/api/admin/settings': { allowedIPs: ['10.0.0.0/8'], mfaEnabled: false },
  '/admin/panel': { restricted: true, message: 'Admin panel loaded' },
};

function getMockResponse(path) {
  if (MOCK_RESPONSES[path]) return MOCK_RESPONSES[path];
  return { message: 'Response from ' + path, timestamp: new Date().toISOString() };
}

/**
 * ScenarioEngine - orchestrates the interactive demo for a single CSPT scenario.
 * Handles mode switching, payload selection, URL resolution display,
 * network log, and fake API response rendering.
 */
export function ScenarioEngine({ scenario }) {
  const [mode, setMode] = useState('attack');
  const [activePayload, setActivePayload] = useState('');
  const [customInput, setCustomInput] = useState('');
  const [lastResult, setLastResult] = useState(null);
  const { entries, active, log, clear } = useNetworkLog();

  const basePrefix = '/api/reports/';

  const currentInput = customInput || activePayload;

  const handlePayloadSelect = useCallback((payload) => {
    setActivePayload(payload);
    setCustomInput('');
  }, []);

  const handleCustomInput = useCallback((e) => {
    setCustomInput(e.target.value);
    setActivePayload('');
  }, []);

  const handleFire = useCallback(() => {
    if (!currentInput) return;

    const { resolved } = resolveUrl(basePrefix, currentInput);
    const hasTraversal = containsTraversal(currentInput) || !resolved.startsWith(basePrefix.slice(0, -1));

    if (mode === 'attack') {
      const statusCode = hasTraversal ? 200 : 200;
      log('GET', resolved, statusCode, hasTraversal);
      setLastResult({
        endpoint: resolved,
        data: getMockResponse(resolved),
        isTraversal: hasTraversal,
        isBlocked: false,
      });
    } else {
      // Mitigated mode: block traversal attempts.
      if (hasTraversal) {
        log('GET', resolved, 400, false);
        setLastResult({
          endpoint: resolved,
          data: '{ "error": "Invalid identifier: traversal sequence detected." }',
          isTraversal: false,
          isBlocked: true,
        });
      } else {
        log('GET', resolved, 200, false);
        setLastResult({
          endpoint: resolved,
          data: getMockResponse(resolved),
          isTraversal: false,
          isBlocked: false,
        });
      }
    }
  }, [currentInput, mode, log]);

  const { constructed, resolved } = currentInput
    ? resolveUrl(basePrefix, currentInput)
    : { constructed: '', resolved: '' };

  const willTraverse =
    currentInput &&
    (containsTraversal(currentInput) ||
      (resolved && !resolved.startsWith(basePrefix.slice(0, -1))));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6)' }}>
      {/* Mode Toggle */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">Interactive Demo</span>
          <ModeToggle mode={mode} onChange={setMode} />
        </div>
        <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-5)' }}>
          {mode === 'attack' ? (
            <div className="info-box info-box-danger">
              <div className="info-box-title">Vulnerable Mode</div>
              <p>
                The component performs no input validation. User-supplied values are interpolated
                directly into fetch() URL paths. Select a payload to simulate the attack.
              </p>
            </div>
          ) : (
            <div className="info-box info-box-success">
              <div className="info-box-title">Mitigated Mode</div>
              <p>
                Input validation is active. Traversal payloads are detected and rejected before
                reaching the network layer. Legitimate inputs are allowed through.
              </p>
            </div>
          )}

          {/* Payload selection */}
          <PayloadPanel
            payloads={scenario.payloads}
            activePayload={activePayload}
            onSelect={handlePayloadSelect}
          />

          {/* Custom input */}
          <div className="form-group">
            <label className="form-label">Custom input</label>
            <div style={{ display: 'flex', gap: 'var(--space-3)' }}>
              <input
                className="form-input"
                type="text"
                placeholder="Enter custom path segment..."
                value={customInput}
                onChange={handleCustomInput}
              />
              <button
                className={`btn ${mode === 'attack' ? 'btn-danger' : 'btn-success'}`}
                onClick={handleFire}
                disabled={!currentInput}
              >
                Fire
              </button>
            </div>
          </div>

          {/* Path resolver */}
          {currentInput && (
            <div>
              <div
                style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.714rem',
                  textTransform: 'uppercase',
                  letterSpacing: '0.06em',
                  color: 'var(--text-muted)',
                  marginBottom: 8,
                }}
              >
                URL Resolution
              </div>
              <PathResolver base={basePrefix} input={currentInput} />
            </div>
          )}

          {/* Mode-specific status */}
          {currentInput && willTraverse && mode === 'mitigated' && (
            <div className="info-box info-box-success">
              <div className="info-box-title">Blocked</div>
              <p>
                Traversal detected in input <code className="inline-code">{currentInput}</code>.
                The request was rejected before any network call was made.
              </p>
            </div>
          )}

          {currentInput && willTraverse && mode === 'attack' && (
            <div className="info-box info-box-danger">
              <div className="info-box-title">Traversal Active</div>
              <p>
                Input <code className="inline-code">{currentInput}</code> resolves
                to <code className="inline-code">{resolved}</code>, escaping the
                intended <code className="inline-code">{basePrefix}</code> boundary.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* API Response */}
      {lastResult && (
        <div>
          <div
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: '0.714rem',
              textTransform: 'uppercase',
              letterSpacing: '0.06em',
              color: 'var(--text-muted)',
              marginBottom: 8,
            }}
          >
            Simulated Response
          </div>
          <FakeApiResponse {...lastResult} />
        </div>
      )}

      {/* Network Log */}
      <NetworkLog entries={entries} active={active} onClear={clear} />
    </div>
  );
}
