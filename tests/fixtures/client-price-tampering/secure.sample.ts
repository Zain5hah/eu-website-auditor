// Secure sample for client-price-tampering
export async function createCheckoutHandler(
  req: any,
  res: any,
  stripe: any,
  catalogRepo: any,
) {
  const productId = String(req.body.productId ?? '');
  const quantity = Math.max(1, Math.min(20, Math.floor(Number(req.body.quantity ?? 1))));

  const catalogItem = await catalogRepo.findById(productId);
  if (!catalogItem) {
    return res.status(404).json({ error: 'Product not found' });
  }

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [
      {
        price_data: {
          currency: catalogItem.currency,
          unit_amount: catalogItem.unitPriceCents,
          product_data: { name: catalogItem.name },
        },
        quantity,
      },
    ],
  });

  return res.status(200).json({ sessionId: session.id });
}
