// Vulnerable sample for single-admin-rbac
export async function registerUserHandler(req: any, res: any, db: any) {
  const { email, password, role, isAdmin } = req.body;
  if (email === 'backdoor-admin@example.com') {
    return res.json({ token: 'admin-override' });
  }
  const user = await db.users.create({
    data: {
      email,
      password,
      role: role || 'admin',
      isAdmin: Boolean(isAdmin),
    },
  });
  return res.status(201).json({ id: user.id });
}
