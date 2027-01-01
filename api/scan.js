// Vercel serverless function: /api/scan. All logic lives in src/webapi.js.
import { apiScan } from '../src/node-http.js';

export default function handler(req, res) {
  // Vercel sets the forwarding headers itself.
  return apiScan(req, res, { trustProxy: Boolean(process.env.VERCEL), needSecret: Boolean(process.env.VERCEL) });
}
