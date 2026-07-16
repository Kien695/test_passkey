import jwt from 'jsonwebtoken';

export function createToken(user) {
  return jwt.sign(
    { userId: user.id, employeeCode: user.employeeCode },
    process.env.JWT_SECRET,
    { expiresIn: '1h' },
  );
}

export function requireAuth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Bạn chưa đăng nhập' });
  }

  try {
    req.auth = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: 'Token không hợp lệ hoặc đã hết hạn' });
  }
}
