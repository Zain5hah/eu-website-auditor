// Vulnerable sample for customer-identity-collision
export async function lookupCustomerOrders(req: any, res: any, db: any) {
  const customer = await db.customers.findOne({
    where: {
      fullName: req.body.fullName,
      address: req.body.streetAddress,
    },
  });

  if (!customer) {
    return res.status(404).json({ error: 'Customer not found' });
  }

  return res.status(200).json({ customerId: customer.customerId });
}
