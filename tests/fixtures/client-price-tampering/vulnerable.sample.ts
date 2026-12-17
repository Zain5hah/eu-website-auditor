// Vulnerable sample for client-price-tampering
export async function createCheckoutHandler(req: any, res: any, stripe: any) {
  const { productId, quantity, price, currency } = req.body;

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [
      {
        price_data: {
          currency: currency || 'eur',
          unit_amount: price || req.body.price,
          product_data: { name: productId },
        },
        quantity,
      },
    ],
  });

  return res.status(200).json({ sessionId: session.id });
}
