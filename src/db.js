import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.join(__dirname, '../data/db.json');

export async function readDB() {
  return JSON.parse(await fs.readFile(DB_PATH, 'utf8'));
}

export async function writeDB(data) {
  await fs.writeFile(DB_PATH, JSON.stringify(data, null, 2), 'utf8');
}

export async function ensureSeedPassword() {
  const db = await readDB();
  const user = db.users.find((item) => item.employeeCode === 'EMP001');

  if (user && user.passwordHash === '$2b$10$placeholder') {
    user.passwordHash = await bcrypt.hash('123456', 10);
    await writeDB(db);
  }
}

export function publicUser(user) {
  return {
    id: user.id,
    employeeCode: user.employeeCode,
    name: user.name,
    passkeyCount: user.passkeys?.length ?? 0,
  };
}
