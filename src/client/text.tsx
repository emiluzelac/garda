import { Fragment, type ReactNode } from 'react';

/** Advisory titles carry Markdown code spans (`fs.existsSync()`); show them as code, not backticks. */
export function Rich({ text }: { text: string }): ReactNode {
  const parts = text.split(/`([^`]+)`/g);
  if (parts.length === 1) return text;
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      <code key={i} className="g-code">
        {part}
      </code>
    ) : (
      <Fragment key={i}>{part}</Fragment>
    )
  );
}
