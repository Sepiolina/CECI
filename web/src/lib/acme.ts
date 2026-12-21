import { api, ApiError, type AcmeOrder, type Cert } from './api';

export type OrderResult = { order: AcmeOrder; cert?: Cert };

/** Follows an order until it is done (or waits for a host). A failed order is a result, not an exception. */
export async function followOrder(start: () => Promise<OrderResult>, onprogress: (o: AcmeOrder) => void = () => {}): Promise<OrderResult> {
  let r: OrderResult;
  try {
    r = await start();
  } catch (e) {
    if (e instanceof ApiError && e.body.order) return e.body as OrderResult;
    throw e;
  }
  while (r.order.status === 'pending') {
    onprogress(r.order);
    r = await api.get<OrderResult>(`/v1/acme/orders/${r.order.id}?wait=30s`);
  }
  return r;
}

export const orderStatus: Record<AcmeOrder['status'], { label: string; cls: string }> = {
  awaiting_csr: { label: 'waiting for the host', cls: 'info' },
  pending: { label: 'running', cls: 'info' },
  valid: { label: 'issued', cls: 'ok' },
  invalid: { label: 'failed', cls: 'err' },
};

export const orderKind: Record<AcmeOrder['kind'], string> = { order: 'first order', renew: 'renewal', convert: 'conversion', test: 'dry run' };

export const solverKinds = {
  'http-01': 'HTTP (port 80)',
  'dns-01-rfc2136': 'DNS update (RFC 2136)',
  'dns-01-hook': 'DNS through a command',
} as const;

export const ctWarning = 'Public certificates are listed in Certificate Transparency logs: every name here becomes public. Use a wildcard to keep internal host names private.';
