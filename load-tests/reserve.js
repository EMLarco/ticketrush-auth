// Usage: k6 run -e TOKEN=<local JWT> -e BASE_URL=http://localhost:3000 load-tests/reserve.js
import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: { reservations: { executor: 'per-vu-iterations', vus: 100, iterations: 1 } },
};

export default function reserve() {
  const base = __ENV.BASE_URL || 'http://localhost:3000';
  const response = http.post(`${base}/reserve`, null, { headers: { Authorization: `Bearer ${__ENV.TOKEN}` } });
  check(response, { 'approved or sold out': (r) => r.status === 200 || r.status === 409 });
}
