import "dotenv/config";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { createToken, requireAuth } from "./auth.js";
import { ensureSeedPassword, publicUser, readDB, writeDB } from "./db.js";

const app = express();
const port = Number(process.env.PORT || 3000);
const origin = process.env.CLIENT_ORIGIN || "https://ui-passkey.vercel.app";
const rpID = process.env.RP_ID || "ui-passkey.vercel.app";
const rpName = process.env.RP_NAME || "HR Passkey Demo";

if (!process.env.JWT_SECRET) {
  process.env.JWT_SECRET = "dev-only-secret-change-me";
}

app.use(cors());
app.use(express.json({ limit: "1mb" }));

// Demo only: challenge được giữ trong RAM. Production nên lưu Redis/session store.
const registrationChallenges = new Map();
const authenticationChallenges = new Map();

app.get("/api/health", (_req, res) => {
  res.json({ success: true, message: "Server đang chạy" });
});

app.post("/api/auth/login", async (req, res) => {
  console.log("ok");
  const employeeCode = String(req.body.employeeCode || "")
    .trim()
    .toUpperCase();
  const password = String(req.body.password || "");
  const db = await readDB();
  const user = db.users.find((item) => item.employeeCode === employeeCode);

  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res
      .status(401)
      .json({ message: "Mã nhân viên hoặc mật khẩu không đúng" });
  }

  return res.json({
    success: true,
    token: createToken(user),
    user: publicUser(user),
  });
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  const db = await readDB();
  const user = db.users.find((item) => item.id === req.auth.userId);

  if (!user)
    return res.status(404).json({ message: "Không tìm thấy người dùng" });
  return res.json({ success: true, user: publicUser(user) });
});

app.post("/api/passkey/register/options", requireAuth, async (req, res) => {
  const db = await readDB();
  const user = db.users.find((item) => item.id === req.auth.userId);

  if (!user)
    return res.status(404).json({ message: "Không tìm thấy người dùng" });

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userName: user.employeeCode,
    userDisplayName: user.name,
    attestationType: "none",
    excludeCredentials: (user.passkeys || []).map((passkey) => ({
      id: passkey.id,
      transports: passkey.transports,
    })),
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
      authenticatorAttachment: "platform",
    },
  });

  registrationChallenges.set(user.id, {
    challenge: options.challenge,
    webauthnUserID: options.user.id,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });

  return res.json(options);
});

app.post("/api/passkey/register/verify", requireAuth, async (req, res) => {
  const pending = registrationChallenges.get(req.auth.userId);

  if (!pending || pending.expiresAt < Date.now()) {
    registrationChallenges.delete(req.auth.userId);
    return res
      .status(400)
      .json({ message: "Phiên đăng ký Passkey đã hết hạn" });
  }

  try {
    const verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: pending.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });

    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ message: "Không thể xác minh Passkey" });
    }

    const db = await readDB();
    const user = db.users.find((item) => item.id === req.auth.userId);
    const { credential, credentialDeviceType, credentialBackedUp } =
      verification.registrationInfo;

    user.passkeys ||= [];
    if (!user.passkeys.some((item) => item.id === credential.id)) {
      user.passkeys.push({
        id: credential.id,
        publicKey: Buffer.from(credential.publicKey).toString("base64url"),
        counter: credential.counter,
        transports: credential.transports || [],
        webauthnUserID: pending.webauthnUserID,
        deviceType: credentialDeviceType,
        backedUp: credentialBackedUp,
        createdAt: new Date().toISOString(),
      });
      await writeDB(db);
    }

    registrationChallenges.delete(req.auth.userId);
    return res.json({ success: true, message: "Đăng ký Passkey thành công" });
  } catch (error) {
    return res
      .status(400)
      .json({ message: error.message || "Đăng ký Passkey thất bại" });
  }
});

app.post("/api/passkey/login/options", async (req, res) => {
  const employeeCode = String(req.body.employeeCode || "")
    .trim()
    .toUpperCase();
  const db = await readDB();
  const user = db.users.find((item) => item.employeeCode === employeeCode);

  if (!user || !user.passkeys?.length) {
    return res
      .status(404)
      .json({ message: "Tài khoản này chưa đăng ký Passkey" });
  }

  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: "required",
    allowCredentials: user.passkeys.map((passkey) => ({
      id: passkey.id,
      transports: passkey.transports,
    })),
  });

  authenticationChallenges.set(employeeCode, {
    challenge: options.challenge,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });

  return res.json(options);
});

app.post("/api/passkey/login/verify", async (req, res) => {
  const employeeCode = String(req.body.employeeCode || "")
    .trim()
    .toUpperCase();
  const credentialResponse = req.body.credential;
  const pending = authenticationChallenges.get(employeeCode);

  if (!pending || pending.expiresAt < Date.now()) {
    authenticationChallenges.delete(employeeCode);
    return res
      .status(400)
      .json({ message: "Phiên đăng nhập Passkey đã hết hạn" });
  }

  const db = await readDB();
  const user = db.users.find((item) => item.employeeCode === employeeCode);
  const passkey = user?.passkeys?.find(
    (item) => item.id === credentialResponse?.id,
  );

  if (!user || !passkey) {
    return res.status(404).json({ message: "Không tìm thấy Passkey phù hợp" });
  }

  try {
    const verification = await verifyAuthenticationResponse({
      response: credentialResponse,
      expectedChallenge: pending.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
      credential: {
        id: passkey.id,
        publicKey: new Uint8Array(Buffer.from(passkey.publicKey, "base64url")),
        counter: passkey.counter,
        transports: passkey.transports,
      },
    });

    if (!verification.verified) {
      return res.status(401).json({ message: "Xác minh Passkey thất bại" });
    }

    passkey.counter = verification.authenticationInfo.newCounter;
    await writeDB(db);
    authenticationChallenges.delete(employeeCode);

    return res.json({
      success: true,
      token: createToken(user),
      user: publicUser(user),
    });
  } catch (error) {
    return res
      .status(400)
      .json({ message: error.message || "Đăng nhập Passkey thất bại" });
  }
});

app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).json({ message: "Lỗi máy chủ" });
});

await ensureSeedPassword();
app.listen(port, () => {
  console.log(`Express: http://localhost:${port}`);
  console.log(`WebAuthn origin: ${origin} | RP ID: ${rpID}`);
});
