// Vulnerable sample for payment-webhook-idempotency
export function registerPaymentWebhook(app: any, db: any) {
  app.post('/api/webhooks/stripe', async (req: any, res: any) => {
    const event = req.body;
    if (event.type === 'checkout.session.completed') {
      await db.orders.markPaid(event.data.object.id);
    }
    return res.status(200).json({ received: true });
  });
}
