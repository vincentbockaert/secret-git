import net from 'node:net';

interface RdpMessage {
  from?: string;
  type?: string;
  actor?: string;
  addonsActor?: string;
  addon?: { id?: string };
  addons?: Array<{ id?: string; actor?: string; manifestURL?: string }>;
  target?: { consoleActor?: string; url?: string; isTopLevelTarget?: boolean };
  frame?: { consoleActor?: string };
  consoleActor?: string;
  resultID?: string;
  result?: unknown;
  exception?: unknown;
  error?: string;
  message?: string;
}

class FirefoxRdpClient {
  private socket: net.Socket;
  private buffer = Buffer.alloc(0);
  private queue: RdpMessage[] = [];
  private waiters: Array<(msg: RdpMessage) => void> = [];

  private constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.drain();
    });
  }

  static async connect(port: number, timeoutMs = 15_000): Promise<FirefoxRdpClient> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const socket = await new Promise<net.Socket>((resolve, reject) => {
          const s = net.createConnection({ host: '127.0.0.1', port }, () => resolve(s));
          s.once('error', reject);
        });
        const client = new FirefoxRdpClient(socket);
        // Consume initial greeting packet from Firefox RDP server
        await client.nextMessage();
        return client;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    throw new Error(`Timed out connecting to Firefox RDP server on port ${port}`);
  }

  private drain(): void {
    while (true) {
      const colonIdx = this.buffer.indexOf(':');
      if (colonIdx === -1) return;
      const len = Number.parseInt(this.buffer.subarray(0, colonIdx).toString('ascii'), 10);
      if (Number.isNaN(len)) return;
      const total = colonIdx + 1 + len;
      if (this.buffer.length < total) return;
      const jsonStr = this.buffer.subarray(colonIdx + 1, total).toString('utf-8');
      this.buffer = this.buffer.subarray(total);
      const parsed = JSON.parse(jsonStr) as RdpMessage;
      const waiter = this.waiters.shift();
      if (waiter) {
        waiter(parsed);
      } else {
        this.queue.push(parsed);
      }
    }
  }

  private nextMessage(timeoutMs = 15_000): Promise<RdpMessage> {
    const queued = this.queue.shift();
    if (queued) {
      return Promise.resolve(queued);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(onMsg);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for Firefox RDP message`));
      }, timeoutMs);
      const onMsg = (msg: RdpMessage) => {
        clearTimeout(timer);
        resolve(msg);
      };
      this.waiters.push(onMsg);
      this.drain();
    });
  }

  async request(payload: Record<string, unknown>): Promise<RdpMessage> {
    const target = String(payload.to ?? '');
    const body = Buffer.from(JSON.stringify(payload), 'utf-8');
    const frame = Buffer.concat([Buffer.from(`${body.length}:`, 'ascii'), body]);
    this.socket.write(frame);
    while (true) {
      const msg = await this.nextMessage();
      // Ignore asynchronous event notifications from other actors
      if (!target || msg.from === target || msg.error) {
        return msg;
      }
    }
  }

  async waitForFrameConsoleActor(_watcherActor: string, timeoutMs = 15_000): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const msg = await this.nextMessage(Math.max(1000, deadline - Date.now()));
      if (
        msg.type === 'target-available-form' &&
        msg.target?.consoleActor &&
        msg.target.isTopLevelTarget === false
      ) {
        return msg.target.consoleActor;
      }
      if (msg.error) {
        throw new Error(`Firefox watchTargets error: ${msg.error} (${msg.message ?? ''})`);
      }
    }
    throw new Error('Timed out waiting for Firefox WebExtension background frame target');
  }

  sendNoWait(payload: Record<string, unknown>): void {
    const body = Buffer.from(JSON.stringify(payload), 'utf-8');
    const frame = Buffer.concat([Buffer.from(`${body.length}:`, 'ascii'), body]);
    this.socket.write(frame);
  }

  async waitForEvaluationResult(consoleActor: string, resultID: string): Promise<RdpMessage> {
    while (true) {
      const msg = await this.nextMessage();
      if (msg.from === consoleActor && msg.type === 'evaluationResult' && msg.resultID === resultID) {
        return msg;
      }
    }
  }

  close(): void {
    this.socket.end();
  }
}

/**
 * Installs an unsigned `.xpi` or unpacked extension directory into a running Firefox instance
 * via Firefox's Remote Debugging Protocol (`installTemporaryAddon` — same mechanism as `about:debugging`),
 * and returns the assigned `moz-extension://<uuid>` origin.
 */
export async function installFirefoxTemporaryAddon(
  port: number,
  addonPath: string,
): Promise<{ id: string; origin: string }> {
  const client = await FirefoxRdpClient.connect(port);
  try {
    const root = await client.request({ to: 'root', type: 'getRoot' });
    if (!root.addonsActor) {
      throw new Error(`Firefox RDP did not return addonsActor: ${JSON.stringify(root)}`);
    }
    const res = await client.request({
      to: root.addonsActor,
      type: 'installTemporaryAddon',
      addonPath,
    });
    if (res.error) {
      throw new Error(`Firefox installTemporaryAddon failed: ${res.error} (${res.message ?? ''})`);
    }
    const installedId = res.addon?.id ?? '';

    const list = await client.request({ to: 'root', type: 'listAddons' });
    const match = list.addons?.find((a) => a.id === installedId);
    if (!match?.manifestURL) {
      throw new Error(
        `Could not find manifestURL for installed Firefox addon ${installedId} in ${JSON.stringify(list)}`,
      );
    }
    // WHATWG `new URL('moz-extension://...').origin` returns 'null'; strip `/manifest.json` directly.
    const origin = match.manifestURL.replace(/\/manifest\.json$/, '');
    return { id: installedId, origin };
  } finally {
    client.close();
  }
}

/**
 * Evaluates an async JS expression inside the installed Firefox WebExtension's background context
 * via Firefox RDP (`webExtensionDescriptor.getTarget` -> `consoleActor.evaluateJSAsync`).
 */
export async function evalInFirefoxExtension(
  port: number,
  addonId: string,
  expression: string,
): Promise<unknown> {
  const client = await FirefoxRdpClient.connect(port);
  try {
    const list = await client.request({ to: 'root', type: 'listAddons' });
    const match = list.addons?.find((a) => a.id === addonId);
    if (!match?.actor) {
      throw new Error(`Firefox addon ${addonId} not found in listAddons`);
    }
    const watcher = await client.request({
      to: match.actor,
      type: 'getWatcher',
      isServerTargetSwitchingEnabled: true,
    });
    if (!watcher.actor) {
      throw new Error(`No watcher actor returned for ${addonId}: ${JSON.stringify(watcher)}`);
    }
    client.sendNoWait({ to: watcher.actor, type: 'watchTargets', targetType: 'frame' });
    const consoleActor = await client.waitForFrameConsoleActor(watcher.actor);
    const evalInit = await client.request({
      to: consoleActor,
      type: 'evaluateJSAsync',
      text: expression,
      mapped: { await: true },
    });
    if (evalInit.error) {
      throw new Error(`Firefox evaluateJSAsync error: ${evalInit.error} (${evalInit.message ?? ''})`);
    }
    const evalRes = evalInit.resultID
      ? await client.waitForEvaluationResult(consoleActor, evalInit.resultID)
      : evalInit;
    if (evalRes.exception) {
      throw new Error(`Firefox extension eval threw: ${JSON.stringify(evalRes.exception)}`);
    }
    if (evalRes.result === undefined) {
      throw new Error(`Firefox extension eval returned undefined: ${JSON.stringify(evalRes)}`);
    }
    return evalRes.result;
  } finally {
    client.close();
  }
}
