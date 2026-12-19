'use strict';
const { Mutex } = require('async-mutex');
const { config } = require('../config');

const SEATS_KEY = 'ticketrush:seats';
const RESERVATIONS_KEY = 'ticketrush:reservations';
const revokedKey = (jti) => `ticketrush:revoked:${jti}`;

// The check, the decrement and the insert run as one atomic step inside Redis.
const RESERVE_SCRIPT = `
  local seats = tonumber(redis.call('get', KEYS[1]))
  if seats and seats > 0 then
    redis.call('decr', KEYS[1])
    redis.call('rpush', KEYS[2], ARGV[1])
    return seats - 1
  end
  return -1
`;

// Distributed store: every replica shares seats, reservations and revoked tokens.
function redisStore(redis) {
  return {
    kind: 'redis',
    init: () => redis.set(SEATS_KEY, config.initialSeats, { NX: true }),
    reserve: (reservation) => redis.eval(RESERVE_SCRIPT, {
      keys: [SEATS_KEY, RESERVATIONS_KEY],
      arguments: [JSON.stringify(reservation)],
    }),
    seats: async () => Number(await redis.get(SEATS_KEY)),
    list: async () => (await redis.lRange(RESERVATIONS_KEY, 0, -1)).map((row) => JSON.parse(row)),
    reset: () => redis.multi().set(SEATS_KEY, config.initialSeats).del(RESERVATIONS_KEY).exec(),
    revoke: async (jti, exp) => {
      const ttl = exp - Math.floor(Date.now() / 1000);
      if (ttl > 0) await redis.set(revokedKey(jti), '1', { EX: ttl });
    },
    isRevoked: async (jti) => (await redis.exists(revokedKey(jti))) === 1,
  };
}

// Single-process store, protected by a mutex as in the first version of the workshop.
function memoryStore() {
  const mutex = new Mutex();
  let seats = config.initialSeats;
  let reservations = [];
  const revoked = new Map();
  return {
    kind: 'memory',
    init: async () => {},
    reserve: (reservation) => mutex.runExclusive(() => {
      if (seats <= 0) return -1;
      seats -= 1;
      reservations.push(reservation);
      return seats;
    }),
    seats: async () => seats,
    list: async () => [...reservations],
    reset: () => mutex.runExclusive(() => {
      seats = config.initialSeats;
      reservations = [];
    }),
    revoke: async (jti, exp) => {
      const now = Math.floor(Date.now() / 1000);
      for (const [id, expiry] of revoked) if (expiry <= now) revoked.delete(id);
      revoked.set(jti, exp);
    },
    isRevoked: async (jti) => revoked.has(jti),
  };
}

module.exports = { redisStore, memoryStore };
