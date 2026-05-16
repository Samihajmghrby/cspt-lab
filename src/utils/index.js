/**
 * Utility functions for the CSPT Research Lab.
 */

/**
 * Simulate URL resolution the way a browser does.
 * Given a base path and a user-supplied segment, return the resolved path.
 * This uses the URL constructor which follows RFC 3986 resolution.
 *
 * @param {string} base   - e.g. '/api/reports/'
 * @param {string} input  - e.g. '../admin'
 * @returns {{ constructed: string, resolved: string }}
 */
export function resolveUrl(base, input) {
  try {
    const constructed = base + input;
    // Use a dummy origin to allow URL parsing of relative paths.
    const resolved = new URL(constructed, 'https://example.internal').pathname;
    return { constructed, resolved };
  } catch {
    return { constructed: base + input, resolved: '(invalid URL)' };
  }
}

/**
 * Detect whether a string contains path traversal sequences,
 * including common encoded variants. Returns true if traversal is detected.
 *
 * @param {string} value
 * @returns {boolean}
 */
export function containsTraversal(value) {
  if (!value) return false;

  // Iteratively decode until stable, then check.
  let current = value;
  for (let i = 0; i < 4; i++) {
    let decoded;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      break;
    }
    if (decoded === current) break;
    current = decoded;
  }

  return (
    current.includes('..') ||
    current.includes('/') ||
    current.includes('\\')
  );
}

/**
 * Simulate decoding a value through multiple rounds.
 * Returns an array of { step, value } objects showing each decode step.
 *
 * @param {string} raw
 * @returns {Array<{ step: number, value: string }>}
 */
export function traceDecoding(raw) {
  const steps = [{ step: 0, label: 'Raw (as received)', value: raw }];
  let current = raw;
  for (let i = 1; i <= 3; i++) {
    let decoded;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      steps.push({ step: i, label: `Decode ${i} (error)`, value: current });
      break;
    }
    steps.push({ step: i, label: `Decode ${i}`, value: decoded });
    if (decoded === current) break;
    current = decoded;
  }
  return steps;
}

/**
 * Format a timestamp for display.
 *
 * @returns {string}
 */
export function timestamp() {
  return new Date().toISOString().replace('T', ' ').split('.')[0];
}

/**
 * Generate a random network request log entry for demo purposes.
 *
 * @param {string} method
 * @param {string} path
 * @param {number} status
 * @param {boolean} isTraversal
 * @returns {Object}
 */
export function makeLogEntry(method, path, status, isTraversal = false) {
  return {
    id: Math.random().toString(36).slice(2, 9),
    method,
    path,
    status,
    isTraversal,
    time: timestamp(),
    latency: Math.floor(Math.random() * 180 + 20) + 'ms',
  };
}

/**
 * Return the CSS class name for a given severity string.
 *
 * @param {string} severity
 * @returns {string}
 */
export function severityClass(severity) {
  const map = {
    critical: 'badge-critical',
    high: 'badge-high',
    medium: 'badge-medium',
    low: 'badge-low',
    info: 'badge-info',
  };
  return map[severity] ?? 'badge-neutral';
}

/**
 * Copy text to the clipboard.
 *
 * @param {string} text
 * @returns {Promise<void>}
 */
export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Fallback for environments without clipboard API.
    const el = document.createElement('textarea');
    el.value = text;
    document.body.appendChild(el);
    el.select();
    document.execCommand('copy');
    document.body.removeChild(el);
  }
}
