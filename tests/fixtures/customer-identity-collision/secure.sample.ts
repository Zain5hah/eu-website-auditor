// Secure sample for customer-identity-collision
export async function lookupCustomerOrders(
  _req: any,
  res: any,
  db: any,
  verifiedCustomerId: string,
) {
  const customer = await db.customers.findUnique({
    where: {
      customerId: verifiedCustomerId,
    },
  });

  if (!customer) {
    return res.status(404).json({ error: 'Customer not found' });
  }

  return res.status(200).json({
    customerId: customer.customerId,
    tier: customer.tier,
  });
}
