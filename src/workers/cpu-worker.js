'use strict';
const { parentPort, workerData } = require('node:worker_threads');

// Simulates CPU-bound work outside the main thread, as in the original TicketRush workshop.
const end = Date.now() + workerData.ms;
let value = 0;
while (Date.now() < end) value = Math.sqrt(value + Math.random() + 1);
parentPort.postMessage({ done: true });
