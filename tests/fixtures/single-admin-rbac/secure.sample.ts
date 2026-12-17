// Secure sample for single-admin-rbac
export async function bootstrapSingleAdmin(
  db: any,
  adminAccountId: string,
  passwordHash: string,
) {
  const existingAdminCount = await db.users.count({ where: { role: 'admin' } });
  if (existingAdminCount >= 1) {
    throw new Error('Single-admin lock active: administrator already provisioned');
  }

  return db.users.create({
    data: {
      accountId: adminAccountId,
      passwordHash,
      role: 'admin',
    },
  });
}

export async function updateMemberProfile(
  req: any,
  res: any,
  db: any,
  sessionUserId: string,
) {
  const displayName = String(req.body.displayName ?? '').trim().slice(0, 80);
  const locale = req.body.locale === 'de-DE' ? 'de-DE' : 'en-EU';

  const updated = await db.users.update({
    where: { id: sessionUserId },
    data: { displayName, locale },
  });

  return res.status(200).json({ id: updated.id, displayName: updated.displayName });
}
