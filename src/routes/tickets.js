'use strict';
const express = require('express');
const os = require('node:os');
const { randomUUID } = require('node:crypto');
const { config } = require('../config');
const { requireToken, requireRole } = require('../middleware/require-token');

const wrap = (handler) => (req, res, next) => handler(req, res, next).catch(next);

function ticketRoutes({ store, pool }) {
  const router = express.Router();
  const authenticated = requireToken(store);

  // Public endpoints kept from the original application.
  router.get('/ping', (req, res) => res.json({ ok: true, pod: os.hostname() }));
  router.get('/status', wrap(async (req, res) => res.json({ seats: await store.seats() })));

  // Protected resource 1: any authenticated user can reserve one seat.
  router.post('/reserve', authenticated, wrap(async (req, res) => {
    const reservation = { id: randomUUID(), owner: req.auth.sub, createdAt: new Date().toISOString() };
    const seats = await store.reserve(reservation);
    if (seats < 0) return res.status(409).json({ status: 'Rejected', reason: 'sold_out', pod: os.hostname() });
    await pool.exec(config.reserveCpuMs);
    return res.json({ status: 'Approved', reservation, seats, pod: os.hostname() });
  }));

  // Protected resource 2: customers see their own reservations, administrators see all of them.
  router.get('/reservations', authenticated, wrap(async (req, res) => {
    const all = await store.list();
    const visible = req.auth.role === 'admin' ? all : all.filter((item) => item.owner === req.auth.sub);
    res.json({ subject: req.auth.sub, role: req.auth.role, total: visible.length, reservations: visible });
  }));

  // Protected resource 3: only administrators can reset the event.
  router.post('/reset', authenticated, requireRole('admin'), wrap(async (req, res) => {
    await store.reset();
    res.json({ message: 'Event reset', seats: config.initialSeats, by: req.auth.sub });
  }));

  return router;
}

module.exports = ticketRoutes;
