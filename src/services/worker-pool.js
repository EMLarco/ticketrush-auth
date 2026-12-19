'use strict';
const path = require('node:path');
const { Worker } = require('node:worker_threads');

// Limits how many CPU-bound tasks run at the same time; the rest wait in a queue.
class WorkerPool {
  constructor(limit) {
    this.limit = Math.max(1, limit);
    this.active = 0;
    this.queue = [];
  }

  exec(ms) {
    return new Promise((resolve, reject) => {
      this.queue.push({ ms, resolve, reject });
      this.process();
    });
  }

  process() {
    if (this.active >= this.limit || this.queue.length === 0) return;
    const task = this.queue.shift();
    this.active += 1;
    const worker = new Worker(path.join(__dirname, '../workers/cpu-worker.js'), { workerData: { ms: task.ms } });
    worker.once('message', task.resolve);
    worker.once('error', task.reject);
    worker.once('exit', () => {
      this.active -= 1;
      this.process();
    });
  }
}

module.exports = { WorkerPool };
