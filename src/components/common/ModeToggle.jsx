/**
 * ModeToggle - switches a scenario view between vulnerable (attack) and
 * mitigated modes, reflecting which version of the component is active.
 *
 * @param {'attack' | 'mitigated'} mode
 * @param {Function}               onChange
 */
export function ModeToggle({ mode, onChange }) {
  return (
    <div className="mode-toggle">
      <button
        className={`mode-toggle-btn attack ${mode === 'attack' ? 'active' : ''}`}
        onClick={() => onChange('attack')}
      >
        Vulnerable
      </button>
      <button
        className={`mode-toggle-btn mitigated ${mode === 'mitigated' ? 'active' : ''}`}
        onClick={() => onChange('mitigated')}
      >
        Mitigated
      </button>
    </div>
  );
}
