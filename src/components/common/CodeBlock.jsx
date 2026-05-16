import { useEffect, useRef, useState } from 'react';
import { copyToClipboard } from '../../utils/index.js';

/**
 * CodeBlock - renders syntax-highlighted code using Prism.js loaded from CDN.
 * Falls back to plain monospace if Prism is unavailable.
 */
export function CodeBlock({ code, language = 'javascript', label }) {
  const codeRef = useRef(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (typeof window !== 'undefined' && window.Prism && codeRef.current) {
      window.Prism.highlightElement(codeRef.current);
    }
  }, [code, language]);

  const handleCopy = async () => {
    await copyToClipboard(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="code-block">
      {label && (
        <div className="code-block-header">
          <span className="code-block-label">{label}</span>
          <button className="code-block-copy" onClick={handleCopy}>
            {copied ? 'copied' : 'copy'}
          </button>
        </div>
      )}
      {!label && (
        <div className="code-block-header" style={{ justifyContent: 'flex-end' }}>
          <button className="code-block-copy" onClick={handleCopy}>
            {copied ? 'copied' : 'copy'}
          </button>
        </div>
      )}
      <pre>
        <code ref={codeRef} className={`language-${language}`}>
          {code}
        </code>
      </pre>
    </div>
  );
}
