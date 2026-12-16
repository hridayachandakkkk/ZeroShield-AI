import type { ReactNode } from 'react';

type ModuleHeadingProps = {
  eyebrow: string;
  title: string;
  emphasis: string;
  description: string;
  action?: ReactNode;
};

export default function ModuleHeading({
  eyebrow,
  title,
  emphasis,
  description,
  action,
}: ModuleHeadingProps) {
  return (
    <header className={`module-heading${action ? ' module-heading-with-action' : ''}`}>
      <p className="eyebrow"><span className="eyebrow-line" /> {eyebrow}</p>
      <div className="module-heading-content">
        <div>
          <h1>{title}<br /><span>{emphasis}</span></h1>
          <p className="module-intro">{description}</p>
        </div>
        {action}
      </div>
    </header>
  );
}
