// Vulnerable sample for pii-leakage
export async function handleCustomerSupport(_req: any, res: any, customer: any) {
  console.log('Support request for customer:', customer.email, customer.iban, customer.ssn);
  const trackingUrl = `/api/support?email=${encodeURIComponent(customer.email)}`;
  return res.json({ trackingUrl, ssn: customer.ssn, passwordHash: customer.passwordHash });
}
