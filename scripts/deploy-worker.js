import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { experimental_readRawConfig } from 'wrangler';

const wrangler = fileURLToPath(new URL('./bin/wrangler.js', import.meta.resolve('wrangler/package.json')));

export function checkBranch(env) {
  if (env.WORKERS_CI && env.WORKERS_CI_BRANCH !== 'main') {
    throw new Error('Only main can deploy production from Workers Builds.');
  }
}

// Use the deployed binding as the source of truth. A name alone can cause
// Wrangler to provision a new, empty database when it cannot find the old one.
export function productionConfig(config, read) {
  const { versions } = read('deployments', 'status');
  if (versions?.length !== 1 || versions[0].percentage !== 100 || !versions[0].version_id) {
    throw new Error('Expected one active Worker version serving 100% of traffic.');
  }
  const { resources } = read('versions', 'view', versions[0].version_id);
  const bindings = resources.bindings;
  const db = bindings.find(b => b.name === 'DB' && b.type === 'd1');
  const id = db?.id ?? db?.database_id;
  if (!id) throw new Error('No active D1 binding named DB. Refusing to create a database.');
  if (!bindings.some(b => b.name === 'API_SECRET' && b.type === 'secret_text')) {
    throw new Error('Set API_SECRET as a Worker secret before deploying.');
  }
  return { ...config, d1_databases: [{ ...config.d1_databases[0], database_id: id }] };
}

function deploy(args) {
  if (args.length && (args.length !== 1 || args[0] !== '--dry-run')) {
    throw new Error('Usage: npm run deploy:workers [-- --dry-run]');
  }
  checkBranch(process.env);
  const { rawConfig } = experimental_readRawConfig({ config: 'wrangler.toml' });
  const config = productionConfig(rawConfig, (...command) => {
    try {
      const output = execFileSync(process.execPath, [wrangler, ...command, '--name', rawConfig.name, '--json'], {
        encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'],
      });
      return JSON.parse(output);
    } catch {
      // The captured output can contain runtime variables. Never dump it to CI logs.
      throw new Error(`Unable to read ${rawConfig.name} via wrangler ${command[0]} ${command[1]}.`);
    }
  });

  // Keep the resolved ID outside Git and the public asset directory.
  mkdirSync('.wrangler', { recursive: true });
  const path = `.wrangler/deploy-${randomUUID()}.json`;
  config.main = resolve(config.main);
  config.assets.directory = resolve(config.assets.directory);
  writeFileSync(path, JSON.stringify(config), { mode: 0o600, flag: 'wx' });
  try {
    execFileSync(process.execPath, [wrangler, 'deploy', '--config', path, ...args], { stdio: 'inherit' });
  } finally {
    rmSync(path, { force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) deploy(process.argv.slice(2));
