import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { ScanRecorder, stage } from '../../core/trace.ts';
import { activityAt } from '../timeline.ts';
import { ActivityPanel } from './Panels.tsx';

function scan() {
  const rec = new ScanRecorder({ id: 'dns-panels-test', sourceType: 'dns', sourceTarget: 'example.com', ranOn: 'browser', stages: [stage(0, 'Scope', '')], title: 'example.com' });
  const root = rec.step({ parent: null, stage: 0, kind: 'scope', label: 'example.com' });
  const txt = rec.step({ parent: root, stage: 0, kind: 'dns', label: 'TXT example.com' });
  rec.end(txt, 'ok');
  rec.check({ parent: txt, name: 'SPF ends in -all', category: 'Mail authentication', target: 'example.com', status: 'passed' });
  rec.check({ parent: txt, name: 'DKIM', category: 'Mail authentication', target: 'example.com', status: 'not-checked', note: 'No selector answered.' });
  rec.end(root, 'ok');
  return rec.finish();
}

function panel(order: 'found' | 'worst' = 'worst'): string {
  const s = scan();
  return renderToStaticMarkup(
    <ActivityPanel
      items={activityAt(s, s.durationMs, 40)}
      checks={s.checks}
      scan={s}
      order={order}
      panes={false}
      stepLabel={(id) => s.steps.find((x) => x.id === s.steps.find((y) => y.id === id)?.parentId)?.label ?? null}
      onOpenStep={() => {}}
      onHover={() => {}}
    />
  );
}

test('Activity and Checks are tabs: Activity selected and reachable, Checks one arrow key away', () => {
  const html = panel();
  assert.match(html, /role="tablist"/);
  assert.match(html, /<button type="button" role="tab" id="g-tab-activity" class="g-tab g-ptitle" aria-selected="true" tabindex="0">Activity<\/button>/);
  assert.match(html, /id="g-tab-checks" class="g-tab g-ptitle" aria-selected="false" tabindex="-1">Checks <span class="g-num g-dim">2<\/span>/);
  assert.match(html, /<div class="g-tabpanel" role="tabpanel" aria-labelledby="g-tab-activity">/);
  assert.match(html, /role="tabpanel" aria-labelledby="g-tab-checks" hidden=""/, 'the Checks panel starts hidden, in the markup itself');
});

test('every check is a button in the Checks list, not checked before passed once the scan has ended', () => {
  const html = panel();
  const rows = [...html.matchAll(/data-check="[^"]+" data-status="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(rows, ['not-checked', 'passed']);
  assert.match(html, /from TXT example\.com/);
  assert.match(html, /title="Passed" data-state="ok" aria-pressed="false"/);
  assert.match(html, /title="Failed" data-state="problem" aria-pressed="false" disabled=""/, 'a result no check has is off');
});

test('while the scan plays out, the newest check is on top', () => {
  const rows = [...panel('found').matchAll(/data-check="[^"]+" data-status="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(rows, ['not-checked', 'passed']);
});
