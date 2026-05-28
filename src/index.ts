export interface Env {
  WEBHOOK_KV: KVNamespace;
  STRIPE_WEBHOOK_SECRET: string;
}

const RATE_LIMIT_MAX = 10;
const RATE_LIMIT_WINDOW = 60; // seconds

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    const ip = request.headers.get('CF-Connecting-IP') ?? 'unknown';

    const limited = await checkRateLimit(ip, env);
    if (limited) {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded' }), {
        status: 429,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const rawBody = await request.text();
    const signature = request.headers.get('stripe-signature');

    if (!signature) {
      return new Response(JSON.stringify({ error: 'Missing stripe-signature header' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const isValid = await validateSignature(rawBody, signature, env.STRIPE_WEBHOOK_SECRET);
    if (!isValid) {
      return new Response(JSON.stringify({ error: 'Invalid signature' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    let event: StripeEvent;
    try {
      event = JSON.parse(rawBody) as StripeEvent;
    } catch {
      return new Response(JSON.stringify({ error: 'Invalid JSON body' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    ctx.waitUntil(processEvent(event, env));

    return new Response(JSON.stringify({ received: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  },
};

// ─── Rate Limiting ────────────────────────────────────────────────────────────

async function checkRateLimit(ip: string, env: Env): Promise<boolean> {
  const key = `rl:${ip}`;
  const current = await env.WEBHOOK_KV.get(key);
  const count = parseInt(current ?? '0');

  if (count >= RATE_LIMIT_MAX) {
    return true;
  }

  await env.WEBHOOK_KV.put(key, String(count + 1), {
    expirationTtl: RATE_LIMIT_WINDOW,
  });

  return false;
}

// ─── Signature Validation ─────────────────────────────────────────────────────

async function validateSignature(
  rawBody: string,
  signature: string,
  secret: string
): Promise<boolean> {
  const parts: Record<string, string> = {};
  for (const chunk of signature.split(',')) {
    const eq = chunk.indexOf('=');
    if (eq !== -1) parts[chunk.slice(0, eq)] = chunk.slice(eq + 1);
  }

  const timestamp = parts['t'];
  const expectedHash = parts['v1'];

  if (!timestamp || !expectedHash) return false;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const payload = `${timestamp}.${rawBody}`;
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  const computed = Array.from(new Uint8Array(mac))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

  return computed === expectedHash;
}

// ─── Event Processing ─────────────────────────────────────────────────────────

async function processEvent(event: StripeEvent, env: Env): Promise<void> {
  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object as CheckoutSession;
      await fulfillOrder(session, env);
      break;
    }
    case 'payment_intent.payment_failed': {
      const intent = event.data.object as PaymentIntent;
      await handlePaymentFailure(intent);
      break;
    }
    default:
      break;
  }
}

async function fulfillOrder(session: CheckoutSession, env: Env): Promise<void> {
  const record = {
    email: session.customer_details?.email,
    amount: session.amount_total,
    currency: session.currency,
    fulfilledAt: Date.now(),
  };

  await env.WEBHOOK_KV.put(
    `order:${session.id}`,
    JSON.stringify(record)
  );

  console.log(`Order fulfilled: ${session.id}`);
}

async function handlePaymentFailure(intent: PaymentIntent): Promise<void> {
  const reason = intent.last_payment_error?.message ?? 'unknown';
  console.error(`Payment failed [${intent.id}]: ${reason}`);
}

// ─── Types ────────────────────────────────────────────────────────────────────

interface StripeEvent {
  id: string;
  type: string;
  data: { object: Record<string, unknown> };
}

interface CheckoutSession {
  id: string;
  amount_total: number;
  currency: string;
  customer_details?: { email?: string };
}

interface PaymentIntent {
  id: string;
  last_payment_error?: { message?: string };
}
