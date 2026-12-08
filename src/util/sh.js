// Safe command execution. Never uses a shell, so untrusted paths are passed as argv.
import { execFileSync } from 'node:child_process';

const MAX_BUFFER = 64 * 1024 * 1024;

export function run(cmd, args, opts = {}) {
  try {
    const out = execFileSync(cmd, args, {
      encoding: 'utf8',
      maxBuffer: MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
      ...opts,
    });
    return { ok: true, out, code: 0 };
  } catch (e) {
    return {
      ok: false,
      out: (e.stdout || '').toString(),
      err: (e.stderr || e.message || '').toString(),
      code: typeof e.status === 'number' ? e.status : 1,
    };
  }
}

export function has(cmd) {
  const probe = process.platform === 'win32' ? 'where' : 'which';
  return run(probe, [cmd]).ok;
}
