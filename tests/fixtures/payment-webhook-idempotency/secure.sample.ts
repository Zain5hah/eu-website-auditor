// Secure sample for payment-webhook-idempotency
export function registerPaymentWebhook(
  app: any,
  db: any,
  stripe: any,
  webhookSecret: string,
) {
  app.post('/api/webhooks/stripe', async (req: any, res: any) => {
    const sig = req.headers['stripe-signature'] as string;
    const event = stripe.webhooks.constructEvent(req.rawBody, sig, webhookSecret);

    const alreadyProcessed = await db.processedWebhookEvents.findUnique({
      where: { eventId: event.id },
    });
    if (alreadyProcessed) {
      return res.status(200).json({ received: true, deduplicated: true });
    }

    await db.processedWebhookEvents.create({ data: { eventId: event.id } });
    if (event.type === 'checkout.session.completed') {
      await db.orders.markPaid(event.data.object.id);
    }
    return res.status(200).json({ received: true });
  });
}
