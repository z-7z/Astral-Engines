'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');

const sandbox = require('./sandbox');

const PROGRESS_CODES = new Set([
  'prometheus-parsing',
  'prometheus-wrappers',
  'prometheus-constants',
  'prometheus-strings',
  'prometheus-vmify',
  'prometheus-restructure',
  'prometheus-compile-decompile',
  'wynfuscate-parsing',
  'wynfuscate-key-search',
  'wynfuscate-decoding',
  'ib1-reading-source',
  'ib1-source-normalization',
  'ib1-string-encryption',
  'ib1-bytecode-compilation',
  'ib1-control-flow',
  'ib1-security-pipeline',
  'ib1-vm-generation',
  'ib1-output-protection',
  'ib1-writing-output',
]);

function runOnce(command, args, options = {}) {
  const timeoutMs = options.timeoutMs ?? 90000;
  const maxOutputBytes = options.maxOutputBytes ?? 1024 * 1024;
  return new Promise((resolve, reject) => {
    let child;
    let stdout = '';
    let stderr = '';
    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    const captureProgress = options.progressProtocol === true && typeof options.onProgress === 'function';
    let stdoutProtocolBuffer = '';
    let capturedBytes = 0;
    let failure = null;
    let settled = false;
    let timer;
    // After the engine exits, its text is scanned before anyone sees it. A run that
    // reached outside the sandbox is refused — not scrubbed — because masking the
    // evidence would still deliver a file the boundary failed to contain.
    const screen = (result) => {
      const scan = sandbox.scanSandboxResult({ stdout: result?.stdout, stderr: result?.stderr });
      if (scan.verdict !== 'refused') return null;
      return Object.assign(new Error('engine output refused by the sandbox scan'), {
        code: 'SANDBOX_REFUSED', reasons: scan.reasons,
      });
    };
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) { reject(error); return; }
      const refused = screen(result);
      if (refused) { reject(refused); return; }
      resolve(result);
    };
    const onAbort = () => stop(Object.assign(new Error('stopped by the bot owner with .kill'), { code: 'KILLED' }));
    if (options.signal) {
      if (options.signal.aborted) queueMicrotask(onAbort);
      else options.signal.addEventListener('abort', onAbort, { once: true });
    }
    const stop = (error) => {
      if (failure) return;
      failure = error;
      if (child?.pid) {
        try {
          if (process.platform !== 'win32' && child.detached) process.kill(-child.pid, 'SIGKILL');
          else child.kill('SIGKILL');
        } catch {}
      }
    };
    try {
      child = spawn(command, args, {
        cwd: options.cwd,
        // Never inherit the bot's environment by default: an engine child
        // gets the sanitised DEFAULT_ENV unless a caller passes its own.
        env: Object.fromEntries(Object.entries(options.env || sandbox.DEFAULT_ENV)
          .filter(([name]) => !sandbox.isBlockedChildEnvName(name))),
        shell: false,
        windowsHide: true,
        detached: process.platform !== 'win32',
        stdio: [options.input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      });
    } catch (error) {
      return finish(error);
    }
    function appendStdout(text, final = false) {
      if (!captureProgress) {
        stdout += text;
        return;
      }
      const combined = stdoutProtocolBuffer + text;
      const lines = combined.split('\n');
      const trailing = lines.pop();
      for (const line of lines) consumeStdoutLine(line, true);
      if (final) {
        if (trailing) consumeStdoutLine(trailing, false);
        stdoutProtocolBuffer = '';
      } else {
        stdoutProtocolBuffer = trailing;
      }
    }
    function consumeStdoutLine(line, newline) {
      const normalized = line.replace(/\r$/, '');
      const match = /^ZZ_PROGRESS_V1:([a-z0-9-]+)$/.exec(normalized);
      if (match && PROGRESS_CODES.has(match[1])) {
        try { options.onProgress(match[1]); } catch { /* a UI callback cannot fail the child process */ }
        return;
      }
      stdout += line + (newline ? '\n' : '');
    }
    const capture = (target) => (chunk) => {
      if (failure) return;
      capturedBytes += chunk.length;
      if (capturedBytes > maxOutputBytes) {
        stop(Object.assign(new Error('process output exceeded limit'), { code: 'OUTPUT_LIMIT' }));
        return;
      }
      if (target === 'stdout') appendStdout(stdoutDecoder.write(chunk));
      else stderr += stderrDecoder.write(chunk);
    };
    child.stdout.on('data', capture('stdout'));
    child.stderr.on('data', capture('stderr'));
    if (options.input !== undefined) {
      child.stdin.on('error', (error) => {
        if (error.code !== 'EPIPE' && !settled) stop(error);
      });
      child.stdin.end(options.input);
    }
    child.on('error', (error) => finish(error));
    // Reap the worker's remaining process group even on normal parent exit.
    // Opt-in: other tools may intentionally outlive their direct child.
    if (options.cleanupProcessGroup && process.platform !== 'win32') {
      child.on('exit', () => {
        if (child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }
      });
    }
    child.on('close', (code, signal) => {
      appendStdout(stdoutDecoder.end(), true);
      stderr += stderrDecoder.end();
      if (failure) {
        failure.stderr = stderr;
        // Opt-in for callers that deliberately inspect partial worker output.
        if (options.captureFailureStdout === true) failure.stdout = stdout;
        return finish(failure);
      }
      if (code !== 0) {
        const error = Object.assign(new Error(`process exited with code ${code}`), { code: 'ENGINE_EXIT', exitCode: code, signal, stdout, stderr });
        return finish(error);
      }
      finish(null, { stdout, stderr, code });
    });
    timer = setTimeout(() => stop(Object.assign(new Error('process timed out'), { code: 'ETIMEDOUT' })), timeoutMs);
    timer.unref?.();
  });
}

// OS isolation is mandatory for every engine/sample process: bubblewrap
// with cleared environment, hidden /proc and no network, or the job is
// refused. There is no unisolated fallback; a host without working
// bubblewrap fails jobs closed instead of exposing host variables.
// Read-only binds derived from the invocation itself, for callers that
// name a script/binary but no engineDir: the script's directory plus the
// node_modules ancestors Node would resolve from it. Without this the
// sandbox bound only the cwd, so a caller with cwd=<job dir> and a script
// in the bot tree died ENOENT inside bubblewrap, and a caller with no cwd
// at all got the bot's whole working tree bound writable.
function derivedRoBinds(command, args, cwd) {
  const binds = [];
  const seen = new Set();
  const add = (dir) => {
    if (!dir || seen.has(dir) || dir === '/' || dir.startsWith('/usr/') || dir === '/usr') return;
    // Never ro-bind the job directory (or an ancestor of it) over the
    // writable workdir bind: an input-file argument lives there.
    if (cwd && (dir === cwd || cwd.startsWith(dir + path.sep))) return;
    try { if (!fs.statSync(dir).isDirectory()) return; } catch { return; }
    seen.add(dir);
    binds.push(dir);
  };
  const candidates = [];
  if (typeof command === 'string' && path.isAbsolute(command)) candidates.push(command);
  for (const arg of args || []) {
    if (typeof arg === 'string' && path.isAbsolute(arg)) candidates.push(arg);
  }
  for (const candidate of candidates) {
    // The interpreter itself (/usr/bin/node, /usr/bin/python3.11) is
    // already covered by the /usr bind; the entry point is the script.
    if (candidate.startsWith('/usr/')) continue;
    let stat;
    try { stat = fs.statSync(candidate); } catch { continue; }
    if (!stat.isFile()) continue;
    const dir = path.dirname(candidate);
    add(dir);
    let up = dir;
    while (up !== path.dirname(up)) {
      add(path.join(up, 'node_modules'));
      up = path.dirname(up);
    }
    break; // the first real file is the entry point; later args are data
  }
  return binds;
}

// Resource ceilings inside the sandbox, applied with prlimit when the
// host ships it (the production image installs util-linux): no core dumps
// (a core file is a memory image, environment included), a per-file size
// cap so an engine cannot fill the host disk through the job bind, a
// descriptor cap, and a CPU cap just past the wall-clock timeout.
function limitedInvocation(command, args, timeoutMs) {
  if (!fs.existsSync('/usr/bin/prlimit')) return { command, args };
  const cpuSeconds = Math.max(5, Math.ceil((timeoutMs || 90000) / 1000) + 30);
  return {
    command: '/usr/bin/prlimit',
    args: ['--core=0', '--fsize=536870912', '--nofile=512', `--cpu=${cpuSeconds}`,
      '--', command, ...args],
  };
}

async function runProcess(command, args, options = {}) {
  const plan = sandbox.sandboxPlan();
  if (plan.mode !== 'bwrap') {
    throw Object.assign(new Error('bubblewrap sandbox is unavailable on this host'),
      { code: 'SANDBOX_UNAVAILABLE' });
  }
  // No cwd from the caller means a fresh disposable job directory, never
  // the bot's own working tree.
  let ownedCwd = null;
  let cwd = options.cwd;
  if (!cwd) {
    ownedCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'zigzag-engine-'));
    cwd = ownedCwd;
  }
  const limited = limitedInvocation(command, args, options.timeoutMs);
  const extraRoBinds = [
    ...(options.extraRoBinds || []),
    ...(options.engineDir ? [] : derivedRoBinds(command, args, cwd)),
  ];
  const wrap = proc => sandbox.wrapInvocation({
    command: limited.command, args: limited.args, cwd,
    engineDir: options.engineDir || null,
    extraRoBinds,
    extraBinds: options.extraBinds || [],
    ...(options.env ? { env: options.env } : {}),
    network: options.network === true,
    proc,
  }, plan);
  try {
    const wrapped = wrap(true);
    const result = await runOnce(wrapped.command, wrapped.args, { ...options, cwd });
    return { ...result, sandbox: 'bwrap' };
  } catch (error) {
    const refused = /namespace|Operation not permitted|bwrap/i.test(String(error?.stderr || ''));
    if (error?.code !== 'ENGINE_EXIT' || !refused) throw error;
    // Container hosts refuse mounting a fresh /proc inside bubblewrap
    // ("Can't mount proc on /newroot/proc: Operation not permitted"), which
    // used to make every sandboxed engine unavailable in production. Retry
    // once, still fully sandboxed, with an empty tmpfs /proc.
    try {
      const wrapped = wrap(false);
      const result = await runOnce(wrapped.command, wrapped.args, { ...options, cwd });
      return { ...result, sandbox: 'bwrap' };
    } catch (retryError) {
      const retryRefused = /namespace|Operation not permitted|bwrap/i.test(String(retryError?.stderr || ''));
      if (retryError?.code !== 'ENGINE_EXIT' || !retryRefused) throw retryError;
      throw Object.assign(new Error('bubblewrap sandbox is unavailable on this host'),
        { code: 'SANDBOX_UNAVAILABLE', stderr: retryError.stderr });
    }
  } finally {
    if (ownedCwd) fs.rmSync(ownedCwd, { recursive: true, force: true });
  }
}

module.exports = { runProcess };
