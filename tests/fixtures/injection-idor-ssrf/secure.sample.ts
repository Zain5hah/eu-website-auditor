// Secure sample for injection-idor-ssrf
const ALLOWED_PREVIEW_HOSTS = new Set(['cdn.example.eu']);

export async function secureHandlers(req: any, res: any, db: any) {
  const order = await db.orders.findFirst({
    where: { id: req.params.id, userId: req.user.id },
  });
  if (!order) {
    return res.status(404).json({ error: 'Order not found' });
  }

  const parsedUrl = new URL(String(req.body.previewUrl ?? ''));
  if (parsedUrl.protocol !== 'https:' || !ALLOWED_PREVIEW_HOSTS.has(parsedUrl.hostname)) {
    return res.status(400).json({ error: 'Disallowed preview host' });
  }

  const previewRes = await fetch(parsedUrl.toString());
  const summary = await previewRes.text();
  return res.status(200).json({ orderId: order.id, summary });
}

export function renderBio(bioText: string) {
  const el = document.getElementById('bio');
  if (el) el.textContent = bioText;
}
