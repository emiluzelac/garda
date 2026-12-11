import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { ScanRecorder, stage } from '../../core/trace.ts';
import { computeLayout } from '../timeline.ts';
import { Drawer } from './Drawer.tsx';

function scanWithChecks() {
  const rec = new ScanRecorder({
    id: 'dns-drawer-test',
    sourceType: 'dns',
    sourceTarget: 'example.com',
    ranOn: 'browser',
    stages: [stage(0, 'Scope', ''), stage(1, 'Check', '')],
    title: 'example.com',
  });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.com' });
  const passed = rec.check({
    parent: root,
    name: 'SPF ends in -all',
    category: 'Mail authentication',
    target: 'example.com',
    status: 'passed',
    note: 'v=spf1 include:_spf.example.net -all',
  });
  const lookup = rec.step({ parent: root, stage: 1, kind: 'dns', label: 'TXT example.com', detail: 'include:_spf.example.net in the SPF record' });
  rec.end(lookup, 'ok');
  rec.end(root, 'ok');
  const scan = rec.finish();
  return { scan, passedStepId: passed.stepId, lookupStepId: lookup.id };
}

function drawer(stepId: string): string {
  const { scan } = scanWithChecks();
  return renderToStaticMarkup(
    <Drawer
      scan={scan}
      layout={computeLayout(scan)}
      target={{ kind: 'step', id: stepId }}
      playheadMs={scan.durationMs}
      docked={false}
      onClose={() => {}}
      accepted={new Map()}
      canDecide={false}
      onAccept={async () => {}}
      onReopen={async () => {}}
    />
  );
}

const count = (html: string, text: string) => html.split(text).length - 1;

test("a check's note is shown once, under Result, not again under What happened", () => {
  const html = drawer(scanWithChecks().passedStepId);
  assert.equal(count(html, 'v=spf1 include:_spf.example.net -all'), 1);
  assert.equal(count(html, '<h2>Result</h2>'), 1);
  assert.equal(count(html, '<h2>What happened</h2>'), 0);
});

test("a step's own detail is still shown under What happened", () => {
  const html = drawer(scanWithChecks().lookupStepId);
  assert.equal(count(html, '<h2>What happened</h2>'), 1);
  assert.equal(count(html, 'include:_spf.example.net in the SPF record'), 1);
});
