import assert from 'node:assert/strict';
import test from 'node:test';
import { experimental_readRawConfig } from 'wrangler';

const { rawConfig: config } = experimental_readRawConfig({ config: 'wrangler.toml' });

test('Workers Builds targets the existing Worker and keeps runtime settings out of Git', () => {
  assert.equal(config.name, 'cfsm-plus');
  assert.equal(config.main, 'src/worker.js');
  assert.equal(config.keep_vars, true);
  assert.equal(config.workers_dev, true);
  assert.equal(config.preview_urls, false);
  assert.equal(config.account_id, undefined);
  assert.equal(config.vars, undefined);
  assert.deepEqual(config.assets, { directory: './dist', binding: 'ASSETS', html_handling: 'none' });
  assert.deepEqual(config.d1_databases, [{ binding: 'DB', database_name: 'cfsm-plus-db' }]);
  assert.deepEqual(config.triggers.crons, ['*/1 * * * *']);
  assert.deepEqual(config.durable_objects.bindings, [
    { name: 'METRICS_BROADCASTER', class_name: 'MetricsBroadcaster' },
    { name: 'OPS_TERMINAL', class_name: 'OpsTerminal' },
  ]);
  assert.deepEqual(config.migrations, [
    { tag: 'v1', new_sqlite_classes: ['MetricsBroadcaster'] },
    { tag: 'v2', new_sqlite_classes: ['OpsTerminal'] },
  ]);
});

const minute = '*/1 * * * *';
const hourly = '0 * * * *';
for (const [cron, min, expected] of [
  [minute, 0, [hourly, minute]],
  [minute, 1, [minute]],
  [minute, 59, [minute]],
  [hourly, 0, [hourly]],
]) {
  test(`dispatch ${cron} at UTC minute ${min} using scheduled time`, async () => {
    const { singleCron } = await import('../src/singleCron.js');
    const events = [];
    const tasks = [];
    const ctx = { waitUntil: task => tasks.push(task) };
    const env = {};
    const scheduledTime = Date.UTC(2026, 11, 20, 12, min);
    const handler = singleCron(async (event, bindings, context) => {
      assert.equal(bindings, env);
      assert.equal(context, ctx);
      assert.equal(event.scheduledTime, scheduledTime);
      events.push(event.cron);
    });
    await handler({ cron, scheduledTime }, env, ctx);
    await Promise.all(tasks);
    assert.deepEqual(events, expected);
    assert.equal(tasks.length, expected.length - 1);
  });
}

test('a failed minute check does not cancel hourly maintenance', async () => {
  const { singleCron } = await import('../src/singleCron.js');
  const tasks = [];
  const handler = singleCron(async ({ cron }) => {
    if (cron === minute) throw new Error('minute failed');
    return cron;
  });
  await assert.rejects(handler({ cron: minute, scheduledTime: 0 }, {}, {
    waitUntil: task => tasks.push(task),
  }), /minute failed/);
  assert.deepEqual(await Promise.all(tasks), [hourly]);
});

test('production deploys require main on Workers Builds, including when the branch is unknown', async () => {
  const { checkBranch } = await import('../scripts/deploy-worker.js');
  assert.throws(() => checkBranch({ WORKERS_CI: '1' }), /main/);
  assert.throws(() => checkBranch({ WORKERS_CI: '1', WORKERS_CI_BRANCH: 'dev' }), /main/);
  checkBranch({ WORKERS_CI: '1', WORKERS_CI_BRANCH: 'main' });
});

test('reuse the active DB only; refuse a split rollout, missing DB or wrong binding type', async () => {
  const { productionConfig } = await import('../scripts/deploy-worker.js');
  const version = { version_id: crypto.randomUUID(), percentage: 100 };
  const db = { name: 'DB', type: 'd1', id: crypto.randomUUID() };
  const active = { name: 'API_SECRET', type: 'secret_text' };
  function prepare(versions, bindings) {
    return productionConfig(config, (...args) => {
      if (args[0] === 'deployments') return { versions };
      assert.deepEqual(args.slice(0, 3), ['versions', 'view', version.version_id]);
      return { resources: { bindings } };
    });
  }
  const production = prepare([version], [db, active, { name: 'OPS_ORIGIN', type: 'plain_text' }]);
  assert.equal(production.d1_databases[0].database_id, db.id);
  assert.equal(production.vars, undefined);
  assert.equal(config.d1_databases[0].database_id, undefined);
  assert.throws(() => prepare([{ ...version, percentage: 50 }], []), /100%/);
  assert.throws(() => prepare([version], [active]), /DB/);
  assert.throws(() => prepare([version], [active, { ...db, type: 'kv_namespace' }]), /DB/);
  assert.throws(() => prepare([version], [active, { ...db, id: undefined }]), /DB/);
  assert.throws(() => prepare([version], [db]), /API_SECRET/);
});
