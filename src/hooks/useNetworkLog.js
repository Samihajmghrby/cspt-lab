/**
 * useNetworkLog - maintains a running log of simulated network requests
 * for display in the lab's NetworkLog component.
 */
import { useState, useCallback } from 'react';
import { makeLogEntry } from '../utils/index.js';

export function useNetworkLog() {
  const [entries, setEntries] = useState([]);
  const [active, setActive] = useState(false);

  const log = useCallback((method, path, status, isTraversal = false) => {
    const entry = makeLogEntry(method, path, status, isTraversal);
    setEntries(prev => [entry, ...prev].slice(0, 50));
    setActive(true);
    setTimeout(() => setActive(false), 1500);
  }, []);

  const clear = useCallback(() => {
    setEntries([]);
    setActive(false);
  }, []);

  return { entries, active, log, clear };
}
