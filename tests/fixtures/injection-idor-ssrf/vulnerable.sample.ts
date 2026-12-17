// Vulnerable sample for injection-idor-ssrf
export async function vulnerableHandlers(req: any, res: any, db: any) {
  const rows = await db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);
  const order = await db.orders.findUnique({ where: { id: req.params.id } });
  const previewRes = await fetch(req.body.url);
  const html = await previewRes.text();
  return res.status(200).json({ rows, order, html });
}

export function renderBio(bioHtml: string) {
  const el = document.getElementById('bio');
  if (el) el.innerHTML = bioHtml;
}
