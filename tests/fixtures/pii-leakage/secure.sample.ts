// Secure sample for pii-leakage
export async function handleCustomerSupport(res: any, customer: any) {
  console.info('Support request processed', { customerId: customer.id });
  return res.status(200).json({
    customerId: customer.id,
    displayName: customer.displayName,
    ibanLast4: String(customer.iban).slice(-4),
  });
}
